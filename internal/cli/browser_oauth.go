package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

const browserAuthorizationTimeout = 5 * time.Minute

var errAuthorizationDenied = errors.New("authorization denied")

type cliAuthorizationStart struct {
	RequestID        string `json:"request_id"`
	AuthorizationURL string `json:"authorization_url"`
}

type cliCredentialResponse struct {
	CredentialID string   `json:"credential_id"`
	Credential   string   `json:"credential"`
	NetworkIDs   []string `json:"network_ids"`
}

type loopbackCallback struct {
	code  string
	state string
	err   error
}

type loopbackCallbackServer struct {
	server   *http.Server
	listener net.Listener
	result   chan loopbackCallback
	mu       sync.Mutex
	accepted bool
}

func (callback *loopbackCallbackServer) accept(result loopbackCallback) bool {
	callback.mu.Lock()
	defer callback.mu.Unlock()
	if callback.accepted {
		return false
	}
	select {
	case callback.result <- result:
		callback.accepted = true
		return true
	default:
		return false
	}
}

func (callback *loopbackCallbackServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := callback.server.Shutdown(ctx); err != nil {
		_ = callback.server.Close()
		return err
	}
	return nil
}

func isTerminalInput(reader io.Reader) bool {
	file, ok := reader.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

type preparedCLIJoin struct {
	options          joinOptions
	apiURL           string
	deviceID         string
	layout           paths.Layout
	previousScope    []cliNetworkScopeEntry
	previousNetworks []string
}

func prepareCLIJoin(ctx context.Context, app *application, options joinOptions) (preparedCLIJoin, error) {
	apiURL := options.apiURL
	if apiURL == "" {
		if !isTerminalInput(app.in) {
			return preparedCLIJoin{}, errors.New("browser enrollment needs a terminal or --api-url; provide --token/--token-file for automation")
		}
		suggestions, err := configuredAPIURLSuggestions(options.dirs)
		if err != nil {
			return preparedCLIJoin{}, err
		}
		selection, err := promptAPIURL(app.in, app.promptOut, suggestions, shouldColor(app.promptOut, app.color))
		if err != nil {
			return preparedCLIJoin{}, err
		}
		apiURL = selection.apiURL
		options.allowInsecureHTTP = options.allowInsecureHTTP || selection.allowInsecureHTTP
	}
	apiURL, err := validateServiceAPIURL(apiURL, options.allowInsecureHTTP)
	if err != nil {
		return preparedCLIJoin{}, err
	}
	if options.listenPortSet && (options.listenPort < 1 || options.listenPort > maxUDPPort) {
		return preparedCLIJoin{}, errors.New("--listen-port must be between 1 and 65535")
	}
	resolvedNodeID, err := resolveNodeID(options.nodeID)
	if err != nil {
		return preparedCLIJoin{}, err
	}
	if !config.ValidIdentifier(resolvedNodeID) {
		return preparedCLIJoin{}, errors.New("resolved node ID is invalid; use letters, numbers, dots, hyphens, or underscores")
	}
	options.nodeID = resolvedNodeID
	deviceID, err := loadOrCreateCLIInstallationID(ctx, options.dirs)
	if err != nil {
		return preparedCLIJoin{}, err
	}
	layout, err := paths.Resolve(options.dirs)
	if err != nil {
		return preparedCLIJoin{}, err
	}
	previousScope, err := snapshotServiceManagedCLINetworkScope(layout.StateDir, apiURL, deviceID)
	if err != nil {
		return preparedCLIJoin{}, fmt.Errorf("cannot safely determine this device's existing CLI scope; repair or restore the managed metadata and credential files, then rerun browser authorization: %w", err)
	}
	return preparedCLIJoin{
		options:          options,
		apiURL:           apiURL,
		deviceID:         deviceID,
		layout:           layout,
		previousScope:    previousScope,
		previousNetworks: cliScopeNetworkIDs(previousScope),
	}, nil
}

func printPreviousCLIScopeWarning(output io.Writer, previousNetworks []string) error {
	if len(previousNetworks) == 0 {
		return nil
	}
	if _, err := fmt.Fprintf(output, "This device already has CLI-managed networks for this service: %s. Approve every listed network in the dashboard to retain sync access; approving fewer replaces the credential's network scope.\n", strings.Join(previousNetworks, ", ")); err != nil {
		return errors.New("could not display existing CLI network scope")
	}
	return nil
}

func runBrowserJoin(ctx context.Context, app *application, options joinOptions) error {
	prepared, err := prepareCLIJoin(ctx, app, options)
	if err != nil {
		return err
	}
	state, err := randomURLToken(32)
	if err != nil {
		return errors.New("could not create browser authorization state")
	}
	callbackServer, callbackURL, err := startLoopbackCallback(state)
	if err != nil {
		return err
	}
	defer callbackServer.Close()
	verifier, err := randomURLToken(32)
	if err != nil {
		return errors.New("could not create browser authorization verifier")
	}
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	deviceName := defaultCLICredentialName(prepared.options.nodeID)
	start, err := createCLIAuthorization(ctx, prepared.apiURL, callbackURL, state, challenge, deviceName, prepared.deviceID, prepared.options.allowInsecureHTTP)
	if err != nil {
		return err
	}
	if start.RequestID == "" || !validAuthorizationURL(start.AuthorizationURL) {
		return errors.New("service returned an invalid browser authorization URL")
	}
	if err := printPreviousCLIScopeWarning(app.promptOut, prepared.previousNetworks); err != nil {
		return err
	}
	browserErr := openAuthorizationBrowser(ctx, start.AuthorizationURL)
	if err := printAuthorizationURL(app.promptOut, start.AuthorizationURL, browserErr); err != nil {
		return err
	}
	if !isTerminalInput(app.in) {
		if _, err := fmt.Fprintln(app.promptOut, "Waiting for dashboard approval in the browser..."); err != nil {
			return errors.New("could not display browser authorization status")
		}
	}

	waitCtx, cancel := context.WithTimeout(ctx, browserAuthorizationTimeout)
	defer cancel()
	var callback loopbackCallback
	if isTerminalInput(app.in) {
		callback, err = awaitBrowserCallbackOrManual(waitCtx, callbackServer, app.in, app.promptOut, callbackURL, state)
	} else {
		callback, err = awaitLoopbackCallback(waitCtx, callbackServer, state)
	}
	if err != nil {
		return err
	}
	return completeCLIJoinWithExchange(ctx, app, prepared, func() (cliCredentialResponse, error) {
		return exchangeCLIAuthCode(ctx, prepared.apiURL, callback.code, callbackURL, verifier, prepared.options.allowInsecureHTTP)
	})
}

func completeCLIJoinWithExchange(ctx context.Context, app *application, prepared preparedCLIJoin, exchange func() (cliCredentialResponse, error)) error {
	options, apiURL, deviceID, layout, previousScope, previousNetworks := prepared.options, prepared.apiURL, prepared.deviceID, prepared.layout, prepared.previousScope, prepared.previousNetworks
	joinLock, err := acquireJoinLock(ctx, layout.StateDir)
	if err != nil {
		return fmt.Errorf("cannot serialize network enrollment: %w", err)
	}
	defer joinLock.Close()
	currentScope, err := snapshotServiceManagedCLINetworkScope(layout.StateDir, apiURL, deviceID)
	if err != nil {
		return fmt.Errorf("cannot safely verify this device's existing CLI scope; no credential exchange was performed. Repair or restore the managed metadata and credential files, then rerun browser authorization: %w", err)
	}
	if !reflect.DeepEqual(previousScope, currentScope) {
		return errors.New("managed network metadata or credential changed while authorization was open; no credential exchange was performed. Rerun join and approve every current network in the dashboard")
	}
	credential, err := exchange()
	if err != nil {
		return fmt.Errorf("browser credential exchange outcome is uncertain; the service may have rotated the previous credential before the response was lost. Resolve the service error and rerun browser authorization for the full network scope: %w", err)
	}
	if credential.CredentialID == "" || credential.Credential == "" || len(credential.NetworkIDs) == 0 {
		return credentialExchangeRecoveryError(errors.New("service returned an incomplete CLI credential"))
	}
	if !strings.HasPrefix(credential.Credential, "pmcli_") {
		return credentialExchangeRecoveryError(errors.New("service returned an invalid managed CLI credential"))
	}
	if err := validateCredentialNetworks(credential.NetworkIDs); err != nil {
		return credentialExchangeRecoveryError(err)
	}
	allBundles := make([]serviceapi.JoinBundle, 0, len(credential.NetworkIDs))
	allOptions := make([]joinOptions, 0, len(credential.NetworkIDs))
	for _, networkID := range credential.NetworkIDs {
		bundle, err := encodeCredentialBundle(apiURL, networkID, credential.Credential, options.allowInsecureHTTP)
		if err != nil {
			return credentialExchangeRecoveryError(err)
		}
		joinOptions := options
		allBundles = append(allBundles, bundle)
		allOptions = append(allOptions, joinOptions)
	}
	ownedIDs, ownedOptions, ownedBundles, localPreflightErr := selectSafeCLINetworks(layout, allOptions, allBundles, deviceID)
	if localPreflightErr != nil && len(ownedIDs) == 0 {
		return noPersistableCLINetworksError(localPreflightErr)
	}
	metadataSnapshots, err := snapshotCLINetworkMetadata(layout.StateDir, ownedIDs)
	if err != nil {
		return credentialExchangeRecoveryError(err)
	}
	if err := savePendingCLINetworkMetadata(layout.StateDir, ownedIDs, ownedOptions, ownedBundles, deviceID, credential.CredentialID); err != nil {
		return credentialExchangeRecoveryError(errors.Join(err, restoreCLINetworkMetadata(metadataSnapshots)))
	}
	if err := storeManagedCLICredential(layout.StateDir, ownedIDs, credential.Credential); err != nil {
		return fmt.Errorf("service credential was rotated; successfully written network credentials were retained, while later network files may still hold invalid previous tokens; resolve the file error and rerun browser authorization for the full scope: %w", errors.Join(err, reconcileCLIMetadataAfterCredentialFailure(metadataSnapshots, credential.Credential)))
	}
	omittedNetworks, invalidateErr := invalidateOmittedCLICredentials(layout.StateDir, apiURL, deviceID, previousNetworks, credential.NetworkIDs)
	registrationOptions, registrationBundles, registrationPreflightErr := preflightBrowserRegistrationTargets(ownedOptions, ownedBundles, options.listenPortSet, func(candidate joinOptions, bundle serviceapi.JoinBundle) error {
		return preflightCLINetworkJoin(ctx, app.debug, candidate, bundle)
	})

	joined, registeredNetworks, registrationFailures := attemptBrowserRegistrations(registrationBundles, func(index int, bundle serviceapi.JoinBundle) ([]byte, error) {
		var output bytes.Buffer
		previousOutput := app.out
		app.out = &output
		joinErr := runJoinBundleWithLock(ctx, app, registrationOptions[index], bundle, joinLock)
		app.out = previousOutput
		return output.Bytes(), joinErr
	})
	if len(registrationFailures) > 0 {
		return summarizeBrowserJoinFailures(registeredNetworks, omittedNetworks, errors.Join(append(registrationFailures, localPreflightErr, registrationPreflightErr, invalidateErr)...))
	}
	if canContinueAfterSkippedJoinTokenNetworks(localPreflightErr, registrationPreflightErr, invalidateErr, registeredNetworks) {
		skippedNetworks := networkIDsNotRegistered(credential.NetworkIDs, registeredNetworks)
		result := map[string]any{
			"state": "registered", "credential_id": credential.CredentialID, "networks": joined,
			"skipped_networks":            skippedNetworks,
			"locally_active_without_sync": omittedNetworks.active,
			"pending_without_sync":        omittedNetworks.pending,
		}
		actions := make([]string, 0, 2)
		if len(skippedNetworks) > 0 {
			actions = append(actions, "for each skipped join-token network, run `peerimeter-agent leave <network-id> --local-only` before rejoining; reuse its existing node ID to update the server peer, or remove the old peer in the dashboard before changing IDs")
		}
		if len(omittedNetworks.active)+len(omittedNetworks.pending) > 0 {
			actions = append(actions, "reauthorize the listed active or pending networks to restore sync access, or use leave --local-only to remove their local enrollment")
		}
		if len(actions) > 0 {
			result["action_required"] = strings.Join(actions, "; ")
		}
		return json.NewEncoder(app.out).Encode(result)
	}
	if localPreflightErr != nil || registrationPreflightErr != nil || invalidateErr != nil {
		return fmt.Errorf("eligible approved networks were registered (%s); other approved networks were skipped or need local credential cleanup; active networks omitted from the new scope: %s; pending networks omitted from the new scope: %s. If a saved configuration or key lacks a verifiable fingerprint, the rotated credential may be saved while that file is retained; stop the tunnel, back up and inspect the file, then move unverified files out of config-dir before retrying: %w", strings.Join(registeredNetworks, ", "), strings.Join(omittedNetworks.active, ", "), strings.Join(omittedNetworks.pending, ", "), errors.Join(localPreflightErr, registrationPreflightErr, invalidateErr))
	}
	if len(omittedNetworks.active)+len(omittedNetworks.pending) > 0 {
		return json.NewEncoder(app.out).Encode(map[string]any{"state": "registered", "credential_id": credential.CredentialID, "networks": joined, "locally_active_without_sync": omittedNetworks.active, "pending_without_sync": omittedNetworks.pending, "action_required": "reauthorize these networks to restore sync access, or use leave --local-only to remove their local enrollment"})
	}
	return json.NewEncoder(app.out).Encode(map[string]any{"state": "registered", "credential_id": credential.CredentialID, "networks": joined})
}

func awaitBrowserCallbackOrManual(ctx context.Context, server *loopbackCallbackServer, input io.Reader, output io.Writer, callbackURL, state string) (loopbackCallback, error) {
	if _, err := fmt.Fprint(output, "Waiting for dashboard approval. If the callback cannot reach this machine, paste its full URL here: "); err != nil {
		return loopbackCallback{}, errors.New("could not display callback URL prompt")
	}
	type manualResult struct {
		callback loopbackCallback
		err      error
	}
	inputReader := bufio.NewReader(input)
	for {
		manual := make(chan manualResult, 1)
		go func() {
			callback, err := readManualBrowserCallback(inputReader, callbackURL, state)
			manual <- manualResult{callback: callback, err: err}
		}()
		select {
		case <-ctx.Done():
			return loopbackCallback{}, errors.New("browser authorization timed out or was canceled; rerun join to start a new approval")
		case callback := <-server.result:
			return validateLoopbackCallback(callback, state)
		case result := <-manual:
			if result.err == nil {
				return result.callback, nil
			}
			if errors.Is(result.err, errBrowserCallbackInputUnavailable) {
				return loopbackCallback{}, result.err
			}
			if _, err := fmt.Fprintf(output, "Callback URL not accepted: %v\nPaste the full callback URL: ", result.err); err != nil {
				return loopbackCallback{}, errors.New("could not display callback URL error")
			}
		}
	}
}

var errBrowserCallbackInputUnavailable = errors.New("could not read browser callback URL")

func readManualBrowserCallback(input *bufio.Reader, callbackURL, state string) (loopbackCallback, error) {
	line, err := input.ReadString('\n')
	if len(line) > maxAPIURLLength {
		return loopbackCallback{}, errors.New("browser callback URL is too long")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return loopbackCallback{}, errBrowserCallbackInputUnavailable
	}
	if len(line) == 0 && errors.Is(err, io.EOF) {
		return loopbackCallback{}, errBrowserCallbackInputUnavailable
	}
	return parseManualBrowserCallback(strings.TrimSpace(line), callbackURL, state)
}

func parseManualBrowserCallback(raw, expectedURL, expectedState string) (loopbackCallback, error) {
	callbackURL, err := url.Parse(raw)
	if err != nil || callbackURL.User != nil || callbackURL.Fragment != "" {
		return loopbackCallback{}, errors.New("browser callback URL is invalid")
	}
	expected, err := url.Parse(expectedURL)
	if err != nil || !strings.EqualFold(callbackURL.Scheme, expected.Scheme) || !strings.EqualFold(callbackURL.Host, expected.Host) || callbackURL.Path != expected.Path {
		return loopbackCallback{}, errors.New("browser callback URL does not match this authorization request")
	}
	query, err := url.ParseQuery(callbackURL.RawQuery)
	if err != nil {
		return loopbackCallback{}, errors.New("browser callback URL is invalid")
	}
	returnedState, stateOK := exactlyOneQueryValue(query, "state")
	if !stateOK || !constantTimeStateEqual(returnedState, expectedState) {
		return loopbackCallback{}, errors.New("authorization callback state did not match; use the link from the current browser session")
	}
	if denial, denied := exactlyOneQueryValue(query, "error"); denied && denial != "" {
		return loopbackCallback{}, errors.New("browser authorization was denied")
	}
	code, codeOK := exactlyOneQueryValue(query, "code")
	if !codeOK || code == "" {
		return loopbackCallback{}, errors.New("browser callback URL does not contain one authorization code")
	}
	return loopbackCallback{code: code, state: returnedState}, nil
}

func summarizeBrowserJoinFailures(registeredNetworks []string, omitted omittedCLINetworks, cause error) error {
	return fmt.Errorf("browser enrollment completed with per-network failures; locally completed networks: %s; active networks omitted from the new scope: %s; pending networks omitted from the new scope: %s; resolve each network result before retrying: %w", strings.Join(registeredNetworks, ", "), strings.Join(omitted.active, ", "), strings.Join(omitted.pending, ", "), cause)
}

func attemptBrowserRegistrations(bundles []serviceapi.JoinBundle, register func(int, serviceapi.JoinBundle) ([]byte, error)) ([]json.RawMessage, []string, []error) {
	var joined []json.RawMessage
	var registeredNetworks []string
	var failures []error
	for index, bundle := range bundles {
		output, err := register(index, bundle)
		var result json.RawMessage
		if len(output) > 0 && json.Unmarshal(output, &result) == nil {
			joined = append(joined, result)
			var registration struct {
				NetworkID string `json:"network_id"`
			}
			if json.Unmarshal(result, &registration) == nil && registration.NetworkID != "" {
				registeredNetworks = append(registeredNetworks, registration.NetworkID)
			}
		}
		if err != nil {
			failures = append(failures, describeBrowserJoinFailure(bundle.NetworkID, registeredNetworks, err))
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				break
			}
		}
	}
	return joined, registeredNetworks, failures
}

type cliNetworkScopeEntry struct {
	networkID           string
	metadataFingerprint string
	tokenFingerprint    string
	tokenExists         bool
}

func snapshotServiceManagedCLINetworkScope(stateDir, apiURL, deviceID string) ([]cliNetworkScopeEntry, error) {
	networkIDs, err := sameServiceManagedCLINetworks(stateDir, apiURL, deviceID)
	if err != nil {
		return nil, err
	}
	scope := make([]cliNetworkScopeEntry, 0, len(networkIDs))
	for _, networkID := range networkIDs {
		metadataPath := filepath.Join(stateDir, "managed", networkID+".yaml")
		metadata, err := secret.ReadProtectedText(metadataPath, maxCredentialFileBytes)
		if err != nil {
			return nil, diagnostic.WithResource(errors.New("cannot read CLI network scope metadata safely"), metadataPath, "operation=read; reason=metadata_unavailable")
		}
		entry := cliNetworkScopeEntry{networkID: networkID, metadataFingerprint: fingerprintText(metadata)}
		tokenPath := filepath.Join(stateDir, "managed", networkID+".token")
		token, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
		if err == nil {
			entry.tokenExists = true
			entry.tokenFingerprint = fingerprintText(token)
		} else if _, statErr := os.Lstat(tokenPath); !os.IsNotExist(statErr) {
			return nil, diagnostic.WithResource(errors.New("cannot read CLI network credential safely"), tokenPath, "operation=read; reason=credential_unavailable")
		}
		scope = append(scope, entry)
	}
	return scope, nil
}

func fingerprintText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func cliScopeNetworkIDs(scope []cliNetworkScopeEntry) []string {
	ids := make([]string, len(scope))
	for index := range scope {
		ids[index] = scope[index].networkID
	}
	return ids
}

func preflightBrowserRegistrationTargets(options []joinOptions, bundles []serviceapi.JoinBundle, listenPortRequested bool, preflight func(joinOptions, serviceapi.JoinBundle) error) ([]joinOptions, []serviceapi.JoinBundle, error) {
	registrationOptions := make([]joinOptions, 0, len(bundles))
	registrationBundles := make([]serviceapi.JoinBundle, 0, len(bundles))
	var firstError error
	listenPortAssigned := false
	for index, bundle := range bundles {
		candidate := options[index]
		candidate.listenPortSet = listenPortRequested && !listenPortAssigned
		if err := preflight(candidate, bundle); err != nil {
			if firstError == nil {
				firstError = fmt.Errorf("approved network %s could not be prepared; its CLI credential is saved: %w", bundle.NetworkID, err)
			}
			continue
		}
		if candidate.listenPortSet {
			listenPortAssigned = true
		}
		registrationOptions = append(registrationOptions, candidate)
		registrationBundles = append(registrationBundles, bundle)
	}
	return registrationOptions, registrationBundles, firstError
}

func noPersistableCLINetworksError(blocker error) error {
	return fmt.Errorf("browser authorization exchange succeeded, but no approved network passed local ownership checks; the returned credential was not stored. If this exchange reauthorized the same installation, its previous credential may now be invalid; resolve the local conflict and rerun browser authorization: %w", blocker)
}

func credentialExchangeRecoveryError(cause error) error {
	return fmt.Errorf("browser authorization exchange succeeded, but the returned credential was not fully saved locally; a previous credential for this installation may now be invalid. Resolve the reported issue and rerun browser authorization for the full scope: %w", cause)
}

func describeBrowserJoinFailure(networkID string, completedNetworks []string, cause error) error {
	var remoteFailure *joinRemoteRegistrationError
	if errors.As(cause, &remoteFailure) {
		if remoteFailure.state == "registered" {
			return fmt.Errorf("approved network %s has a remote peer registration, but local enrollment did not finish; verify the peer before removing anything; locally completed networks: %s: %w", networkID, strings.Join(completedNetworks, ", "), cause)
		}
		if remoteFailure.state == "unknown" {
			return fmt.Errorf("approved network %s registration outcome is unknown; inspect the dashboard before retrying or cleaning up; locally completed networks: %s: %w", networkID, strings.Join(completedNetworks, ", "), cause)
		}
	}
	if len(completedNetworks) > 0 {
		return fmt.Errorf("approved network %s could not be registered; already registered networks: %s; rerun browser authorization with the same --node-id and approve every existing network so the rotated credential retains their scope; registration updates the same node ID on earlier networks: %w", networkID, strings.Join(completedNetworks, ", "), cause)
	}
	return fmt.Errorf("could not register approved network %s: %w", networkID, cause)
}

func selectSafeCLINetworks(layout paths.Layout, options []joinOptions, bundles []serviceapi.JoinBundle, deviceID string) ([]string, []joinOptions, []serviceapi.JoinBundle, error) {
	ownedIDs := make([]string, 0, len(bundles))
	ownedOptions := make([]joinOptions, 0, len(bundles))
	ownedBundles := make([]serviceapi.JoinBundle, 0, len(bundles))
	var blockers []error
	for index, bundle := range bundles {
		if err := preflightCLIServiceIdentity(layout.StateDir, bundle.NetworkID, bundle.APIURL); err != nil {
			blockers = append(blockers, fmt.Errorf("approved network %s failed service identity checks: %w", bundle.NetworkID, err))
			continue
		}
		metadata, metadataErr := readManagedNetworkMetadata(layout.StateDir, bundle.NetworkID)
		if metadataErr == nil && metadata.CLIManaged && metadata.CLIDeviceID != "" && metadata.CLIDeviceID != deviceID {
			blockers = append(blockers, diagnostic.WithResource(errors.New("network enrollment belongs to a different CLI installation; run leave --local-only before adopting it"), filepath.Join(layout.StateDir, "managed", bundle.NetworkID+".yaml"), "operation=compare; reason=device_id_mismatch"))
			continue
		}
		if metadataErr != nil {
			if _, statErr := os.Lstat(filepath.Join(layout.StateDir, "managed", bundle.NetworkID+".yaml")); statErr == nil {
				blockers = append(blockers, metadataErr)
				continue
			}
		}
		canPersist, err := preflightCLIEnrollmentOwnership(layout, options[index], bundle)
		if canPersist {
			ownedIDs = append(ownedIDs, bundle.NetworkID)
			ownedOptions = append(ownedOptions, options[index])
			ownedBundles = append(ownedBundles, bundle)
		}
		if err != nil {
			blockers = append(blockers, fmt.Errorf("approved network %s failed local ownership checks: %w", bundle.NetworkID, err))
		}
	}
	return ownedIDs, ownedOptions, ownedBundles, errors.Join(blockers...)
}

func canContinueAfterSkippedJoinTokenNetworks(localPreflightErr, registrationPreflightErr, invalidateErr error, registeredNetworks []string) bool {
	return len(registeredNetworks) > 0 && registrationPreflightErr == nil && invalidateErr == nil && onlyPreservedJoinTokenConflicts(localPreflightErr)
}

func onlyPreservedJoinTokenConflicts(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !onlyPreservedJoinTokenConflicts(cause) {
				return false
			}
		}
		return true
	}
	if _, detail, ok := diagnostic.Resource(err); ok {
		return detail == "operation=compare; reason=credential_type_mismatch"
	}
	if cause := errors.Unwrap(err); cause != nil {
		return onlyPreservedJoinTokenConflicts(cause)
	}
	return false
}

func networkIDsNotRegistered(approved, registered []string) []string {
	registeredIDs := make(map[string]struct{}, len(registered))
	for _, networkID := range registered {
		registeredIDs[networkID] = struct{}{}
	}
	var skipped []string
	for _, networkID := range approved {
		if _, ok := registeredIDs[networkID]; !ok {
			skipped = append(skipped, networkID)
		}
	}
	return skipped
}

func sameServiceManagedCLINetworks(stateDir, apiURL, deviceID string) ([]string, error) {
	managedDir := filepath.Join(stateDir, "managed")
	entries, err := os.ReadDir(managedDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, managedNetworkDirectoryError(managedDir, err)
	}
	networks := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		if isLegacyCleanupMarkerEntry(managedDir, entry.Name()) {
			continue
		}
		networkID := strings.TrimSuffix(entry.Name(), ".yaml")
		if !config.ValidIdentifier(networkID) {
			continue
		}
		metadata, err := readManagedNetworkMetadata(stateDir, networkID)
		if err != nil {
			return nil, err
		}
		if metadata.CLIManaged && metadata.CLIDeviceID == deviceID && sameServiceEndpoint(metadata.APIURL, apiURL) {
			networks = append(networks, networkID)
		}
	}
	sort.Strings(networks)
	return networks, nil
}

func isLegacyCleanupMarkerEntry(managedDir, filename string) bool {
	const suffix = ".leave.yaml"
	if !strings.HasSuffix(filename, suffix) {
		return false
	}
	networkID := strings.TrimSuffix(filename, suffix)
	if !config.ValidIdentifier(networkID) {
		return false
	}
	data, err := secret.ReadProtectedText(filepath.Join(managedDir, filename), maxCredentialFileBytes)
	if err != nil {
		return false
	}
	var marker legacyCleanupMarker
	return json.Unmarshal([]byte(data), &marker) == nil && marker.NetworkID == networkID && marker.ConfigHash != "" && marker.KeyHash != ""
}

func sameNetworkList(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}

type omittedCLINetworks struct {
	active  []string
	pending []string
}

func invalidateOmittedCLICredentials(stateDir, apiURL, deviceID string, previouslyManaged, authorized []string) (omittedCLINetworks, error) {
	approved := make(map[string]struct{}, len(authorized))
	for _, networkID := range authorized {
		approved[networkID] = struct{}{}
	}
	omitted := omittedCLINetworks{}
	var cleanupErrors []error
	for _, networkID := range previouslyManaged {
		if _, ok := approved[networkID]; ok {
			continue
		}
		metadata, err := readManagedNetworkMetadata(stateDir, networkID)
		if err != nil {
			cleanupErrors = append(cleanupErrors, err)
			continue
		}
		if !metadata.CLIManaged || metadata.CLIDeviceID != deviceID || !sameServiceEndpoint(metadata.APIURL, apiURL) {
			continue
		}
		tokenPath := filepath.Join(stateDir, "managed", networkID+".token")
		token, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
		if err != nil {
			if _, statErr := os.Lstat(tokenPath); os.IsNotExist(statErr) {
				omitted = addOmittedCLINetwork(omitted, networkID, metadata)
				continue
			}
			cleanupErrors = append(cleanupErrors, diagnostic.WithResource(errors.New("cannot inspect omitted CLI credential"), tokenPath, "operation=read; reason=credential_path_unavailable"))
			omitted = addOmittedCLINetwork(omitted, networkID, metadata)
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(token), "pmcli_") {
			continue
		}
		if err := removeManagedFile(tokenPath); err != nil {
			cleanupErrors = append(cleanupErrors, diagnostic.WithResource(errors.New("cannot remove invalidated CLI credential"), tokenPath, "operation=remove; reason=credential_cleanup_failed"))
		}
		omitted = addOmittedCLINetwork(omitted, networkID, metadata)
	}
	return omitted, errors.Join(cleanupErrors...)
}

func addOmittedCLINetwork(omitted omittedCLINetworks, networkID string, metadata managedNetworkMetadata) omittedCLINetworks {
	if metadata.CLIPending && !metadata.CLIConfigOwned {
		omitted.pending = append(omitted.pending, networkID)
		return omitted
	}
	omitted.active = append(omitted.active, networkID)
	return omitted
}

func preflightCLINetworkJoin(ctx context.Context, debug bool, options joinOptions, bundle serviceapi.JoinBundle) error {
	return preflightCLINetworkJoinWithUnderlay(ctx, debug, options, bundle, discovery.PrimaryUnderlay)
}

func preflightCLINetworkJoinWithUnderlay(ctx context.Context, debug bool, options joinOptions, bundle serviceapi.JoinBundle, primaryUnderlay func(context.Context) (discovery.Underlay, error)) error {
	layout, err := paths.Resolve(options.dirs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		return diagnostic.WithResource(errors.New("cannot create protected agent configuration directory"), layout.ConfigDir, "operation=create; reason=directory_unavailable")
	}
	if err := localJoinDirectory(layout.ConfigDir); err != nil {
		return err
	}
	if err := local.ValidateOperator(options.operator); err != nil {
		return err
	}
	nodeID, err := resolveNodeID(options.nodeID)
	if err != nil {
		return err
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	metadataPath := filepath.Join(managedDir, bundle.NetworkID+".yaml")
	unregisteredEnrollment := false
	if _, err := os.Lstat(metadataPath); err == nil {
		metadata, err := readManagedNetworkMetadata(layout.StateDir, bundle.NetworkID)
		if err != nil {
			return err
		}
		if metadata.NetworkID != bundle.NetworkID || (!metadata.Unregistered && metadata.NodeID != nodeID) {
			return errors.New("existing enrollment metadata does not match the selected network or node ID")
		}
		unregisteredEnrollment = metadata.Unregistered
		if !sameServiceEndpoint(metadata.APIURL, bundle.APIURL) {
			return diagnostic.WithResource(errors.New("this network is enrolled with a different service; run leave --local-only before enrolling it here"), metadataPath, "operation=compare; reason=api_url_mismatch")
		}
		if err := validatePendingFileOwnership(layout.ConfigDir, bundle.NetworkID, metadata); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect existing enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	} else {
		tokenPath := filepath.Join(managedDir, bundle.NetworkID+".token")
		existing, readErr := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
		if readErr == nil && strings.HasPrefix(strings.TrimSpace(existing), "pmcli_") {
			return diagnostic.WithResource(errors.New("saved CLI credential has no service metadata; run leave --local-only before enrolling again"), tokenPath, "operation=compare; reason=missing_service_metadata")
		}
		if _, statErr := os.Lstat(tokenPath); statErr == nil && readErr != nil {
			return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), tokenPath, "operation=read; reason=missing_or_unsafe_file")
		} else if statErr != nil && !os.IsNotExist(statErr) {
			return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), tokenPath, statErr.Error())
		}
	}
	if err := validateLeaveConfiguration(layout.ConfigDir, bundle.NetworkID); err != nil {
		return err
	}
	if err := rejectMatchingServiceSnapshot(layout.ConfigDir, bundle.NetworkID); err != nil {
		return err
	}
	if err := rejectSharedNetworkKey(layout.ConfigDir, bundle.NetworkID); err != nil {
		return err
	}
	keyPath := filepath.Join(layout.ConfigDir, bundle.NetworkID+".key")
	if _, err := os.Lstat(keyPath); err == nil {
		if _, err := secret.Load(keyPath); err != nil {
			return diagnostic.WithResource(errors.New("existing WireGuard private key is not readable safely"), keyPath, "operation=read; reason=key_unavailable")
		}
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect existing WireGuard private key"), keyPath, "operation=inspect; reason=key_path_unavailable")
	}
	revocationPath := filepath.Join(managedDir, bundle.NetworkID+".revoke")
	if _, err := os.Lstat(revocationPath); err == nil && !unregisteredEnrollment {
		if _, err := revocation.LoadPrivateKey(revocationPath); err != nil {
			return diagnostic.WithResource(errors.New("existing self-unregistration key is not readable safely"), revocationPath, "operation=read; reason=key_unavailable")
		}
	} else if err != nil && !os.IsNotExist(err) && !unregisteredEnrollment {
		return diagnostic.WithResource(errors.New("cannot inspect existing self-unregistration key"), revocationPath, "operation=inspect; reason=key_path_unavailable")
	}
	client := serviceapi.NewWithDebug(bundle, debug)
	network, err := client.GetNetwork(ctx, bundle.NetworkID)
	if err != nil {
		return err
	}
	if err := validateJoinableNetwork(network); err != nil {
		return err
	}
	if options.listenPortSet {
		if _, err := resolveOrAllocateJoinPort(options, layout, bundle.NetworkID); err != nil {
			return err
		}
	}
	if _, err := primaryUnderlay(ctx); err != nil {
		return err
	}
	return nil
}

func preflightCLIServiceIdentity(stateDir, networkID, apiURL string) error {
	managedDir := filepath.Join(stateDir, "managed")
	metadataPath := filepath.Join(managedDir, networkID+".yaml")
	if _, err := os.Lstat(metadataPath); err == nil {
		metadata, err := readManagedNetworkMetadata(stateDir, networkID)
		if err != nil {
			return err
		}
		if metadata.NetworkID != networkID || !sameServiceEndpoint(metadata.APIURL, apiURL) {
			return diagnostic.WithResource(errors.New("this network is enrolled with a different service; run leave --local-only before enrolling it here"), metadataPath, "operation=compare; reason=api_url_mismatch")
		}
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect existing enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	} else {
		tokenPath := filepath.Join(managedDir, networkID+".token")
		if _, statErr := os.Lstat(tokenPath); statErr == nil {
			return diagnostic.WithResource(errors.New("saved managed credential has no trusted service metadata; run leave --local-only before enrolling again"), tokenPath, "operation=compare; reason=missing_service_metadata")
		} else if !os.IsNotExist(statErr) {
			return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), tokenPath, "operation=inspect; reason=credential_path_unavailable")
		}
	}
	tokenPath := filepath.Join(managedDir, networkID+".token")
	if _, err := os.Lstat(tokenPath); err != nil {
		if !os.IsNotExist(err) {
			return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), tokenPath, "operation=inspect; reason=credential_path_unavailable")
		}
		return nil
	}
	previous, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil {
		return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), tokenPath, "operation=read; reason=missing_or_unsafe_file")
	}
	if !strings.HasPrefix(strings.TrimSpace(previous), "pmcli_") {
		message := fmt.Sprintf("existing network credential for %s is a join token, not a browser CLI credential, and was preserved; run `peerimeter-agent leave %s --local-only` before browser enrollment, then rejoin. Local-only leave keeps the server peer registration: reuse its existing node ID to update that peer, or remove the old peer in the dashboard if changing IDs", networkID, networkID)
		return diagnostic.WithResource(errors.New(message), tokenPath, "operation=compare; reason=credential_type_mismatch")
	}
	return nil
}

func preflightCLIEnrollmentOwnership(layout paths.Layout, options joinOptions, bundle serviceapi.JoinBundle) (bool, error) {
	managedDir := filepath.Join(layout.StateDir, "managed")
	metadataPath := filepath.Join(managedDir, bundle.NetworkID+".yaml")
	if _, err := os.Lstat(metadataPath); err == nil {
		metadata, err := readManagedNetworkMetadata(layout.StateDir, bundle.NetworkID)
		if err != nil {
			return true, err
		}
		if err := validatePendingFileOwnership(layout.ConfigDir, bundle.NetworkID, metadata); err != nil {
			return canPersistCredentialAfterOwnershipFailure(metadata, err), err
		}
		nodeID, err := resolveNodeID(options.nodeID)
		if err != nil {
			return true, err
		}
		if err := validateLeaveConfiguration(layout.ConfigDir, bundle.NetworkID); err != nil {
			return true, err
		}
		if err := rejectMatchingServiceSnapshot(layout.ConfigDir, bundle.NetworkID); err != nil {
			return true, err
		}
		if err := rejectSharedNetworkKey(layout.ConfigDir, bundle.NetworkID); err != nil {
			return true, err
		}
		keyPath := filepath.Join(layout.ConfigDir, bundle.NetworkID+".key")
		if _, err := os.Lstat(keyPath); err == nil {
			if _, err := secret.Load(keyPath); err != nil {
				return true, diagnostic.WithResource(errors.New("existing WireGuard private key is not readable safely"), keyPath, "operation=read; reason=key_unavailable")
			}
		} else if !os.IsNotExist(err) {
			return true, diagnostic.WithResource(errors.New("cannot inspect existing WireGuard private key"), keyPath, "operation=inspect; reason=key_path_unavailable")
		}
		if !metadata.Unregistered && metadata.NodeID != nodeID {
			return true, errors.New("this network is already joined with a different node ID; leave it before changing the ID")
		}
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, diagnostic.WithResource(errors.New("cannot inspect existing enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	}
	if _, err := os.Lstat(filepath.Join(layout.ConfigDir, bundle.NetworkID+".yaml")); err == nil {
		path := filepath.Join(layout.ConfigDir, bundle.NetworkID+".yaml")
		return false, diagnostic.WithResource(errors.New("an offline network configuration already uses this network ID; it was preserved"), path, "operation=compare; reason=static_config_collision")
	} else if !os.IsNotExist(err) {
		return false, diagnostic.WithResource(errors.New("cannot inspect existing network configuration"), filepath.Join(layout.ConfigDir, bundle.NetworkID+".yaml"), "operation=inspect; reason=config_path_unavailable")
	}
	keyPath := filepath.Join(layout.ConfigDir, bundle.NetworkID+".key")
	if _, err := os.Lstat(keyPath); err == nil {
		return false, diagnostic.WithResource(errors.New("an offline network key already uses this network ID; it was preserved"), keyPath, "operation=compare; reason=static_key_collision")
	} else if !os.IsNotExist(err) {
		return false, diagnostic.WithResource(errors.New("cannot inspect existing network key"), keyPath, "operation=inspect; reason=key_path_unavailable")
	}
	if err := rejectMatchingServiceSnapshot(layout.ConfigDir, bundle.NetworkID); err != nil {
		return false, err
	}
	if _, err := resolveNodeID(options.nodeID); err != nil {
		return false, err
	}
	return true, nil
}

func canPersistCredentialAfterOwnershipFailure(metadata managedNetworkMetadata, err error) bool {
	if !metadata.CLIManaged || metadata.CLIDeviceID == "" {
		return false
	}
	_, detail, ok := diagnostic.Resource(err)
	if !ok {
		return false
	}
	return strings.Contains(detail, "config_fingerprint_") || strings.Contains(detail, "key_fingerprint_")
}

func validatePendingFileOwnership(configDir, networkID string, metadata managedNetworkMetadata) error {
	if !metadata.CLIPending && !metadata.CLIConfigOwned && !metadata.CLIKeyOwned {
		return nil
	}
	for _, candidate := range []struct {
		path  string
		owned bool
		name  string
	}{
		{path: filepath.Join(configDir, networkID+".yaml"), owned: metadata.CLIConfigOwned, name: "configuration"},
		{path: filepath.Join(configDir, networkID+".key"), owned: metadata.CLIKeyOwned, name: "private key"},
	} {
		if _, err := os.Lstat(candidate.path); err == nil && metadata.CLIPending && !candidate.owned {
			return diagnostic.WithResource(fmt.Errorf("pending enrollment does not own this existing network %s; it was preserved", candidate.name), candidate.path, "operation=compare; reason=pending_ownership_mismatch")
		} else if err != nil && !os.IsNotExist(err) {
			return diagnostic.WithResource(fmt.Errorf("cannot inspect pending network %s", candidate.name), candidate.path, "operation=inspect; reason=path_unavailable")
		}
	}
	configPath := filepath.Join(configDir, networkID+".yaml")
	if metadata.CLIConfigOwned {
		if _, err := os.Lstat(configPath); err == nil {
			if metadata.CLIConfigFingerprint == "" {
				return diagnostic.WithResource(errors.New("managed enrollment has no recorded configuration identity; refusing to replace an unverified file"), configPath, "operation=compare; reason=config_fingerprint_missing")
			}
			fingerprint, err := configFileFingerprint(configPath)
			if err != nil {
				return err
			}
			if fingerprint != metadata.CLIConfigFingerprint {
				return diagnostic.WithResource(errors.New("managed enrollment configuration changed; refusing to replace the user-modified file"), configPath, "operation=compare; reason=config_fingerprint_mismatch")
			}
		} else if !os.IsNotExist(err) {
			return diagnostic.WithResource(errors.New("cannot inspect pending network configuration"), configPath, "operation=inspect; reason=path_unavailable")
		}
	}
	keyPath := filepath.Join(configDir, networkID+".key")
	if metadata.CLIKeyOwned {
		if _, err := os.Lstat(keyPath); err == nil {
			if metadata.CLIKeyFingerprint == "" {
				return diagnostic.WithResource(errors.New("managed enrollment has no recorded private-key identity; refusing to use an unverified key"), keyPath, "operation=compare; reason=key_fingerprint_missing")
			}
			fingerprint, err := privateKeyFingerprint(keyPath)
			if err != nil {
				return err
			}
			if fingerprint != metadata.CLIKeyFingerprint {
				return diagnostic.WithResource(errors.New("managed enrollment private key changed; refusing to use the replacement key"), keyPath, "operation=compare; reason=key_fingerprint_mismatch")
			}
		} else if !os.IsNotExist(err) {
			return diagnostic.WithResource(errors.New("cannot inspect managed enrollment private key"), keyPath, "operation=inspect; reason=path_unavailable")
		}
	}
	return nil
}

func printAuthorizationURL(output io.Writer, authorizationURL string, browserErr error) error {
	message := "Authorization URL (open manually if the browser does not appear):"
	if browserErr != nil {
		message = "Could not open the browser; open this authorization URL manually:"
	}
	if _, err := fmt.Fprintf(output, "%s\n%s\n", message, authorizationURL); err != nil {
		return errors.New("could not display the browser authorization URL")
	}
	return nil
}

func createCLIAuthorization(ctx context.Context, apiURL, callbackURL, state, challenge, deviceName, deviceID string, allowHTTP bool) (cliAuthorizationStart, error) {
	body, _ := json.Marshal(map[string]string{"callback_uri": callbackURL, "state": state, "code_challenge": challenge, "device_name": deviceName, "device_id": deviceID})
	data, err := postJSON(ctx, apiURL, "/api/v1/cli/authorization", body, allowHTTP)
	if err != nil {
		return cliAuthorizationStart{}, fmt.Errorf("could not start browser authorization: %w", err)
	}
	var result cliAuthorizationStart
	if json.Unmarshal(data, &result) != nil {
		return cliAuthorizationStart{}, errors.New("service returned an invalid browser authorization response")
	}
	return result, nil
}

func defaultCLICredentialName(nodeID string) string {
	if strings.TrimSpace(nodeID) == "" {
		return "Peerimeter CLI"
	}
	return nodeID
}

func exchangeCLIAuthCode(ctx context.Context, apiURL, code, redirectURI, verifier string, allowHTTP bool) (cliCredentialResponse, error) {
	body, _ := json.Marshal(map[string]string{"code": code, "redirect_uri": redirectURI, "code_verifier": verifier})
	data, err := postJSON(ctx, apiURL, "/api/v1/cli/token", body, allowHTTP)
	if err != nil {
		return cliCredentialResponse{}, fmt.Errorf("could not exchange browser authorization code: %w", err)
	}
	var result cliCredentialResponse
	if json.Unmarshal(data, &result) != nil {
		return cliCredentialResponse{}, errors.New("service returned an invalid CLI credential response")
	}
	return result, nil
}

func postJSON(ctx context.Context, apiURL, endpoint string, body []byte, allowHTTP bool) ([]byte, error) {
	base, err := validateServiceAPIURL(apiURL, allowHTTP)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not create service request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	if strings.HasPrefix(base, "http://") {
		parsed, _ := url.Parse(base)
		if parsed != nil && isLoopbackHostname(parsed.Hostname()) {
			client.Transport = loopbackHTTPTransport(base)
		}
	}
	response, err := client.Do(request)
	if err != nil {
		transportErr := &sanitizedTransportError{cause: err}
		return nil, diagnostic.Wrap(diagnostic.WithResource(transportErr, base+endpoint, "operation=post; reason=transport_failure"))
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		rejection := fmt.Errorf("service authorization request was rejected (HTTP %d)", response.StatusCode)
		return nil, diagnostic.WithResource(rejection, base+endpoint, fmt.Sprintf("method=POST; status=%d", response.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil || len(data) >= 64<<10 {
		return nil, errors.New("service returned an invalid authorization response")
	}
	return data, nil
}

func validateServiceAPIURL(raw string, allowHTTP bool) (string, error) {
	apiURL := strings.TrimSpace(raw)
	if apiURL != "" && !strings.Contains(apiURL, "://") {
		apiURL = "https://" + apiURL
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: apiURL, NetworkID: "cli-auth", EnrollmentToken: "placeholder"}
	data, err := json.Marshal(bundle)
	if err != nil {
		return "", errors.New("service API URL is invalid")
	}
	validated, err := serviceapi.DecodeJoinTokenWithInsecureHTTP(base64.RawURLEncoding.EncodeToString(data), allowHTTP)
	if err != nil {
		return "", err
	}
	return validated.APIURL, nil
}

func validAuthorizationURL(raw string) bool {
	target, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || target.Hostname() == "" || target.User != nil || target.Fragment != "" || strings.Contains(raw, "#") || target.Opaque != "" {
		return false
	}
	if target.Scheme == "https" {
		return true
	}
	return target.Scheme == "http" && isLoopbackHostname(target.Hostname())
}

func sameServiceEndpoint(first, second string) bool {
	left, leftErr := url.Parse(first)
	right, rightErr := url.Parse(second)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return strings.EqualFold(left.Scheme, right.Scheme) &&
		strings.EqualFold(strings.TrimSuffix(left.Hostname(), "."), strings.TrimSuffix(right.Hostname(), ".")) &&
		servicePort(left) == servicePort(right) &&
		strings.TrimRight(left.EscapedPath(), "/") == strings.TrimRight(right.EscapedPath(), "/")
}

func servicePort(endpoint *url.URL) string {
	if endpoint.Port() != "" {
		return endpoint.Port()
	}
	if strings.EqualFold(endpoint.Scheme, "https") {
		return "443"
	}
	return "80"
}

type sanitizedTransportError struct{ cause error }

func (err *sanitizedTransportError) Error() string { return "service authorization request failed" }
func (err *sanitizedTransportError) Unwrap() error { return err.cause }

func startLoopbackCallback(expectedState string) (*loopbackCallbackServer, string, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", errors.New("cannot start the local browser callback listener")
	}
	pathToken, err := randomURLToken(16)
	if err != nil {
		_ = listener.Close()
		return nil, "", errors.New("could not create browser callback path")
	}
	callbackPath := "/oauth/callback/" + pathToken
	callbackURL := "http://" + listener.Addr().String() + callbackPath
	result := make(chan loopbackCallback, 1)
	callback := &loopbackCallbackServer{listener: listener, result: result}
	callback.server = &http.Server{ReadHeaderTimeout: 2 * time.Second, MaxHeaderBytes: 16 << 10, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != callbackPath || !requestIsLoopback(r) || r.Host != listener.Addr().String() {
			http.Error(w, "Invalid authorization callback", http.StatusBadRequest)
			return
		}
		if len(r.URL.RawQuery) > 8192 {
			http.Error(w, "Invalid authorization callback", http.StatusBadRequest)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			http.Error(w, "Invalid authorization callback", http.StatusBadRequest)
			return
		}
		if denial, denied := exactlyOneQueryValue(query, "error"); denied && denial != "" {
			returnedState, stateOK := exactlyOneQueryValue(query, "state")
			if !stateOK || len(query) != 2 || !constantTimeStateEqual(returnedState, expectedState) {
				http.Error(w, "Invalid authorization callback", http.StatusBadRequest)
				return
			}
			if !callback.accept(loopbackCallback{state: returnedState, err: errAuthorizationDenied}) {
				http.Error(w, "Authorization callback already received", http.StatusConflict)
				return
			}
			http.Error(w, "Peerimeter authorization was denied", http.StatusForbidden)
			return
		}
		code, ok := exactlyOneQueryValue(query, "code")
		returnedState, stateOK := exactlyOneQueryValue(query, "state")
		if !stateOK || !ok || len(query) != 2 || code == "" || len(code) > 4096 || !constantTimeStateEqual(returnedState, expectedState) {
			http.Error(w, "Invalid authorization callback", http.StatusBadRequest)
			return
		}
		if !callback.accept(loopbackCallback{code: code, state: returnedState}) {
			http.Error(w, "Authorization callback already received", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "Peerimeter authorization received. You can close this window.\n")
	})}
	go func() {
		if err := callback.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case result <- loopbackCallback{err: err}:
			default:
			}
		}
	}()
	return callback, callbackURL, nil
}

func randomURLToken(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func validateCredentialNetworks(networkIDs []string) error {
	if len(networkIDs) == 0 || len(networkIDs) > 64 {
		return errors.New("service authorized an invalid network list")
	}
	seen := make(map[string]struct{}, len(networkIDs))
	for _, networkID := range networkIDs {
		if !config.ValidIdentifier(networkID) {
			return errors.New("service authorized an invalid network list")
		}
		foldedNetworkID := strings.ToLower(networkID)
		if _, ok := seen[foldedNetworkID]; ok {
			return errors.New("service returned a duplicate authorized network")
		}
		seen[foldedNetworkID] = struct{}{}
	}
	return nil
}

func loadOrCreateCLIInstallationID(ctx context.Context, dirs paths.Options) (string, error) {
	layout, err := paths.Resolve(dirs)
	if err != nil {
		return "", err
	}
	lock, err := acquireJoinLock(ctx, layout.StateDir)
	if err != nil {
		return "", fmt.Errorf("cannot serialize CLI credential setup: %w", err)
	}
	defer lock.Close()

	path := filepath.Join(layout.StateDir, "managed", "cli-device-id")
	value, readErr := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if readErr == nil {
		value = strings.TrimSpace(value)
		if validCLIInstallationID(value) {
			return value, nil
		}
		return "", diagnostic.WithResource(errors.New("saved CLI installation ID is invalid"), path, "operation=validate; reason=invalid_installation_id")
	}
	if _, statErr := os.Lstat(path); statErr == nil {
		return "", diagnostic.WithResource(errors.New("saved CLI installation ID is not readable safely"), path, "operation=read; reason=missing_or_unsafe_file")
	} else if !os.IsNotExist(statErr) {
		return "", diagnostic.WithResource(errors.New("cannot inspect saved CLI installation ID"), path, "operation=inspect; reason=path_unavailable")
	}
	value, err = randomURLToken(32)
	if err != nil {
		return "", errors.New("could not create CLI installation ID")
	}
	if err := saveManagedToken(path, value); err != nil {
		return "", diagnostic.WithResource(errors.New("cannot save protected CLI installation ID"), path, "operation=write; reason=credential_store_failed")
	}
	return value, nil
}

func validCLIInstallationID(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

type managedCredentialFile struct {
	path      string
	previous  string
	exists    bool
	unchanged bool
}

type cliMetadataSnapshot struct {
	path    string
	content string
	exists  bool
}

func snapshotCLINetworkMetadata(stateDir string, networkIDs []string) ([]cliMetadataSnapshot, error) {
	snapshots := make([]cliMetadataSnapshot, 0, len(networkIDs))
	for _, networkID := range networkIDs {
		path := filepath.Join(stateDir, "managed", networkID+".yaml")
		content, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
		if err == nil {
			snapshots = append(snapshots, cliMetadataSnapshot{path: path, content: content, exists: true})
			continue
		}
		if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
			snapshots = append(snapshots, cliMetadataSnapshot{path: path})
			continue
		} else if statErr != nil {
			return nil, diagnostic.WithResource(errors.New("cannot inspect approved network metadata"), path, "operation=inspect; reason=metadata_path_unavailable")
		}
		return nil, diagnostic.WithResource(errors.New("approved network metadata is not readable safely"), path, "operation=read; reason=missing_or_unsafe_file")
	}
	return snapshots, nil
}

func restoreCLINetworkMetadata(snapshots []cliMetadataSnapshot) error {
	var failures []error
	for index := len(snapshots) - 1; index >= 0; index-- {
		snapshot := snapshots[index]
		if snapshot.exists {
			if err := writeConfigFile(snapshot.path, []byte(snapshot.content)); err != nil {
				failures = append(failures, diagnostic.WithResource(errors.New("cannot restore prior managed network metadata"), snapshot.path, "operation=rollback; reason=metadata_restore_failed"))
			}
			continue
		}
		if err := removeManagedFile(snapshot.path); err != nil {
			failures = append(failures, diagnostic.WithResource(errors.New("cannot remove pending managed network metadata"), snapshot.path, "operation=rollback; reason=metadata_remove_failed"))
		}
	}
	return errors.Join(failures...)
}

func reconcileCLIMetadataAfterCredentialFailure(snapshots []cliMetadataSnapshot, credential string) error {
	var failures []error
	for index := len(snapshots) - 1; index >= 0; index-- {
		snapshot := snapshots[index]
		tokenPath := strings.TrimSuffix(snapshot.path, ".yaml") + ".token"
		token, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
		if err == nil && strings.TrimSpace(token) == credential {
			continue
		}
		if err != nil {
			if _, statErr := os.Lstat(tokenPath); !os.IsNotExist(statErr) {
				failures = append(failures, diagnostic.WithResource(errors.New("cannot determine credential state; pending metadata was retained"), tokenPath, "operation=inspect; reason=credential_state_unknown"))
				continue
			}
		}
		if err := restoreCLINetworkMetadata([]cliMetadataSnapshot{snapshot}); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func storeManagedCLICredential(stateDir string, networkIDs []string, credential string) error {
	return storeManagedCLICredentialWithWriter(stateDir, networkIDs, credential, func(update managedCredentialFile, value string) error {
		if update.exists {
			return secret.ReplaceProtectedText(update.path, value)
		}
		return saveManagedToken(update.path, value)
	})
}

func storeManagedCLICredentialWithWriter(stateDir string, networkIDs []string, credential string, write func(managedCredentialFile, string) error) error {
	updates := make([]managedCredentialFile, 0, len(networkIDs))
	for _, networkID := range networkIDs {
		path := filepath.Join(stateDir, "managed", networkID+".token")
		previous, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
		if err == nil {
			previous = strings.TrimSpace(previous)
			if previous != credential && !strings.HasPrefix(previous, "pmcli_") {
				return errors.New("existing network credential is unrelated to browser enrollment and was preserved")
			}
			updates = append(updates, managedCredentialFile{path: path, previous: previous, exists: true, unchanged: previous == credential})
			continue
		}
		if _, statErr := os.Lstat(path); statErr == nil {
			return errors.New("existing network credential is not readable safely")
		} else if !os.IsNotExist(statErr) {
			return errors.New("cannot inspect existing network credential")
		}
		updates = append(updates, managedCredentialFile{path: path})
	}

	for index, update := range updates {
		if update.unchanged {
			continue
		}
		if err := write(update, credential); err != nil {
			writeErr := diagnostic.WithResource(errors.New("cannot update approved network credential"), update.path, "operation=write; reason=credential_update_failed")
			pendingIDs := strings.Join(networkIDs[index:], ", ")
			updatedIDs := strings.Join(networkIDs[:index], ", ")
			return fmt.Errorf("server rotated the CLI credential; networks already written (%s) retain the new credential, while network files not confirmed after the write failure (%s) may contain invalid previous tokens: %w", updatedIDs, pendingIDs, writeErr)
		}
	}
	return nil
}

func savePendingCLINetworkMetadata(stateDir string, networkIDs []string, options []joinOptions, bundles []serviceapi.JoinBundle, deviceID, credentialID string) error {
	for index, networkID := range networkIDs {
		path := filepath.Join(stateDir, "managed", networkID+".yaml")
		if _, err := os.Lstat(path); err == nil {
			metadata, err := readManagedNetworkMetadata(stateDir, networkID)
			if err != nil {
				return err
			}
			nodeID, err := resolveNodeID(options[index].nodeID)
			if err != nil {
				return err
			}
			if metadata.Unregistered {
				metadata.NodeID = nodeID
			}
			metadata.APIURL = bundles[index].APIURL
			metadata.CLIManaged = true
			metadata.CLIDeviceID = deviceID
			metadata.CLICredentialID = credentialID
			if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
				return diagnostic.WithResource(errors.New("cannot update approved network CLI metadata"), path, "operation=write; reason=metadata_write_failed")
			}
			continue
		} else if !os.IsNotExist(err) {
			return diagnostic.WithResource(errors.New("cannot inspect approved network metadata"), path, "operation=inspect; reason=metadata_path_unavailable")
		}
		nodeID, err := resolveNodeID(options[index].nodeID)
		if err != nil {
			return err
		}
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: bundles[index].APIURL, NetworkID: networkID, NodeID: nodeID, CLIManaged: true, CLIDeviceID: deviceID, CLICredentialID: credentialID, CLIPending: true, AllowInsecureHTTP: options[index].allowInsecureHTTP}); err != nil {
			return diagnostic.WithResource(errors.New("cannot save pending approved network metadata"), path, "operation=write; reason=metadata_write_failed")
		}
	}
	return nil
}

func encodeCredentialBundle(apiURL, networkID, credential string, allowHTTP bool) (serviceapi.JoinBundle, error) {
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: apiURL, NetworkID: networkID, EnrollmentToken: credential}
	data, err := json.Marshal(bundle)
	if err != nil {
		return serviceapi.JoinBundle{}, errors.New("could not prepare managed CLI credential")
	}
	return serviceapi.DecodeJoinTokenWithInsecureHTTP(base64.RawURLEncoding.EncodeToString(data), allowHTTP)
}

func requestIsLoopback(request *http.Request) bool {
	remote, err := net.ResolveTCPAddr("tcp", request.RemoteAddr)
	return err == nil && remote.IP.IsLoopback()
}

func openAuthorizationBrowser(ctx context.Context, authorizationURL string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "windows":
		command, args = "rundll32", []string{"url.dll,FileProtocolHandler", authorizationURL}
	case "darwin":
		command, args = "open", []string{authorizationURL}
	default:
		if _, err := exec.LookPath("termux-open-url"); err == nil {
			command, args = "termux-open-url", []string{authorizationURL}
		} else {
			command, args = "xdg-open", []string{authorizationURL}
		}
	}
	if _, err := exec.LookPath(command); err != nil {
		return err
	}
	process := exec.CommandContext(ctx, command, args...)
	if err := process.Start(); err != nil {
		return err
	}
	finished := make(chan error, 1)
	go func() { finished <- process.Wait() }()
	select {
	case err := <-finished:
		return err
	case <-time.After(500 * time.Millisecond):
	}
	return nil
}

func loopbackHTTPTransport(apiURL string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		target, err := url.Parse(apiURL)
		if err != nil || !(strings.EqualFold(target.Hostname(), "localhost") || isLoopbackHostname(target.Hostname())) {
			return nil, errors.New("plain HTTP is permitted only to loopback services")
		}
		connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		remote, ok := connection.RemoteAddr().(*net.TCPAddr)
		if !ok || !remote.IP.IsLoopback() {
			connection.Close()
			return nil, errors.New("loopback service resolved to a non-loopback address")
		}
		return connection, nil
	}}
}

func isLoopbackHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	address := net.ParseIP(strings.Trim(host, "[]"))
	return address != nil && address.IsLoopback()
}

func constantTimeStateEqual(provided, expected string) bool {
	return len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func awaitLoopbackCallback(ctx context.Context, server *loopbackCallbackServer, state string) (loopbackCallback, error) {
	select {
	case <-ctx.Done():
		return loopbackCallback{}, errors.New("browser authorization timed out or was canceled; rerun join to start a new approval")
	case callback := <-server.result:
		return validateLoopbackCallback(callback, state)
	}
}

func validateLoopbackCallback(callback loopbackCallback, state string) (loopbackCallback, error) {
	if callback.err != nil {
		if errors.Is(callback.err, errAuthorizationDenied) {
			if !constantTimeStateEqual(callback.state, state) {
				return loopbackCallback{}, errors.New("browser authorization callback state did not match; use the link from the current browser session")
			}
			return loopbackCallback{}, errors.New("browser authorization was denied")
		}
		return loopbackCallback{}, errors.New("browser authorization callback listener failed")
	}
	if !constantTimeStateEqual(callback.state, state) {
		return loopbackCallback{}, errors.New("browser authorization callback state did not match; use the link from the current browser session")
	}
	return callback, nil
}

func exactlyOneQueryValue(query url.Values, key string) (string, bool) {
	values, ok := query[key]
	returnValue := ""
	if ok && len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, ok && len(values) == 1
}
