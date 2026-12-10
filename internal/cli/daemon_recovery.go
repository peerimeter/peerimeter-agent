package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

const (
	recoveryPollInterval         = 5 * time.Second
	healthReportingPeriod        = 15 * time.Second
	endpointAddressCheckInterval = 5 * time.Minute
	listenPortProbeInterval      = 10 * time.Minute
	recoveryCooldown             = 2 * time.Minute
	recoveryRetryLimit           = 3
	recoveryMinimumWindow        = 8 * time.Second
	recoveryReceiveCooldown      = 10 * time.Second
	recoveryRoundLimit           = 35 * time.Second
	auditBatchTimeout            = 5 * time.Second
	auditBatchMaxAttempts        = 3
	auditBatchRetryDelay         = 250 * time.Millisecond
)

type daemonRecovery struct {
	runner                            agent.RecoveryRuntime
	client                            *serviceapi.Client
	networkID, nodeID                 string
	underlay                          discovery.Underlay
	pendingUnderlay                   bool
	pendingEndpointRefresh            bool
	forceListenPortProbe              bool
	lastPublicIP                      netip.Addr
	lastWireGuardEndpoint             string
	degraded                          bool
	retries                           int
	nextRefresh, nextPoll, nextReport time.Time
	nextAddressCheck                  time.Time
	nextRetryCheck                    time.Time
	lastListenPortProbe               time.Time
	attempts                          map[string]time.Time
	lastHealth                        map[string]string
	pendingHealth                     []serviceapi.AuditEvent
	previousAttempts                  map[string]platform.PeerRecovery
	canRecover                        bool
	hostsFileManaged                  *bool
	revocationKeyFile                 string
	backend                           platform.Backend
	authType                          string
	cliDeviceID                       string
	agentUpdateSupported              bool
	nextAttempt                       time.Time
}

type daemonNetworkOptions struct {
	ctx               context.Context
	runner            agent.RecoveryRuntime
	backend           platform.Backend
	base              paths.Layout
	paths             paths.Options
	networkID         string
	preferSudoState   bool
	interval          time.Duration
	canRecover        bool
	debug             bool
	hostsFileManaged  *bool
	allowAgentUpdates bool
	nativeService     bool
}

func runDaemonNetwork(options daemonNetworkOptions) {
	ctx, runner, base, pathOptions, networkID, preferSudoState, interval, canRecover, debug := options.ctx, options.runner, options.base, options.paths, options.networkID, options.preferSudoState, options.interval, options.canRecover, options.debug
	syncOnce := func(ctx context.Context) error {
		return syncActiveDaemonNetwork(activeDaemonSyncOptions{ctx: ctx, layout: base, paths: pathOptions, networkID: networkID, preferSudoState: preferSudoState, debug: debug})
	}
	sudoDir, _ := sudoUserManagedStateDir()
	serviceOptions, joined, err := daemonSyncOptions(base, pathOptions, networkID, sudoDir, preferSudoState)
	if err != nil || !joined {
		runPeriodicSync(ctx, interval, syncOnce)
		return
	}
	layout, err := paths.Resolve(serviceOptions)
	if err != nil {
		runPeriodicSync(ctx, interval, syncOnce)
		return
	}
	metadata, err := readManagedNetworkMetadata(layout.StateDir, networkID)
	if err != nil {
		runPeriodicSync(ctx, interval, syncOnce)
		return
	}
	client, err := managedServiceClient(serviceConfigOptions{networkID: networkID, debug: debug}, layout)
	if err != nil {
		runPeriodicSync(ctx, interval, syncOnce)
		return
	}
	updateClients := &managedUpdateClientSlot{}
	updateClients.store(client)
	if options.allowAgentUpdates && options.nativeService {
		if executable, executableErr := os.Executable(); executableErr == nil {
			worker := &managedUpdateWorker{
				clients: updateClients, networkID: networkID, nodeID: metadata.NodeID,
				stateDir: layout.StateDir, keyPath: filepath.Join(layout.StateDir, "managed", networkID+".revoke"),
				installDir: filepath.Dir(executable), serviceMode: true,
			}
			go worker.run(ctx)
		}
	}
	recovery := daemonRecovery{
		runner: runner, client: client, networkID: networkID, nodeID: metadata.NodeID,
		revocationKeyFile: filepath.Join(layout.StateDir, "managed", networkID+".revoke"),
		attempts:          make(map[string]time.Time), lastHealth: make(map[string]string), previousAttempts: make(map[string]platform.PeerRecovery),
		canRecover: canRecover, hostsFileManaged: options.hostsFileManaged,
		backend: options.backend, authType: managedAuthType(metadata.CLIManaged), cliDeviceID: managedCLIDeviceID(metadata, true),
		agentUpdateSupported: options.allowAgentUpdates && managedAgentUpdateCapability(options.nativeService),
	}
	refreshRecoveryClient := func() bool {
		if err := refreshDaemonRecoveryClient(&recovery, serviceConfigOptions{networkID: networkID, debug: debug}, layout); err != nil {
			slog.Warn("could not refresh the network's Service API credential; reauthorize the network if this continues", "network_id", networkID, "error", err)
			return false
		}
		updateClients.store(recovery.client)
		return true
	}
	recovery.bootstrap(ctx)
	startupHistoryPending := recovery.canRecover
	periodic := time.NewTicker(interval)
	defer periodic.Stop()
	poll := time.NewTicker(recoveryPollInterval)
	defer poll.Stop()
	runSync := func() {
		if err := syncOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("could not refresh the peer list; the agent will retry", "network_id", networkID, "error", err)
		}
	}
	runSync()
	if startupHistoryPending && refreshRecoveryClient() {
		recovery.revalidatePrevious(ctx)
		startupHistoryPending = false
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-periodic.C:
			runSync()
		case <-poll.C:
			if refreshRecoveryClient() {
				if startupHistoryPending {
					recovery.revalidatePrevious(ctx)
					startupHistoryPending = false
				}
				recovery.poll(ctx)
			}
		}
	}
}

func refreshDaemonRecoveryClient(recovery *daemonRecovery, options serviceConfigOptions, layout paths.Layout) error {
	latest, err := managedServiceClient(options, layout)
	if err != nil {
		return err
	}
	recovery.client = latest
	return nil
}

func (loop *daemonRecovery) revalidatePrevious(ctx context.Context) bool {
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	plan, err := loop.client.PreviousRecoveryPlan(pollCtx, loop.networkID, loop.nodeID)
	cancel()
	if err != nil {
		loop.scheduleRetryCheck(time.Now().Add(recoveryPollInterval))
		return false
	}
	if len(plan.History) == 0 {
		return false
	}
	receivedAt := time.Now()
	snapshot, err := loop.runner.Snapshot(ctx)
	if err != nil {
		loop.scheduleRetryCheck(time.Now().Add(recoveryPollInterval))
		return false
	}
	plan.ServerTime = plan.ServerTime.Add(time.Since(receivedAt))
	plan.Offers = plan.History
	for _, offer := range plan.Offers {
		if offer.DelayedAttemptID != "" && offer.StartsAt.After(plan.ServerTime) {
			loop.scheduleRetryCheck(time.Now().Add(offer.StartsAt.Sub(plan.ServerTime)))
		}
	}
	processed := loop.runOffers(ctx, plan, snapshot.PublicKey)
	if !processed && !loop.nextAttempt.IsZero() && time.Now().Before(loop.nextAttempt) &&
		(loop.nextRetryCheck.IsZero() || loop.nextAttempt.Before(loop.nextRetryCheck)) {
		loop.nextRetryCheck = loop.nextAttempt
	}
	return processed
}

func (loop *daemonRecovery) scheduleRetryCheck(deadline time.Time) {
	if loop.nextRetryCheck.IsZero() || deadline.Before(loop.nextRetryCheck) {
		loop.nextRetryCheck = deadline
	}
}

func (loop *daemonRecovery) bootstrap(ctx context.Context) {
	loop.scheduleBootstrapRefresh()
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, err := loop.runner.Snapshot(readCtx)
	if err != nil {
		return
	}
	previous, err := loadManagedRegistration(managedRegistrationOptions{ctx: readCtx, client: loop.client, networkID: loop.networkID, nodeID: loop.nodeID, publicKey: snapshot.PublicKey, desired: loop.runner.Config()})
	if err == nil {
		loop.underlay = discovery.Underlay{Name: previous.PrimaryInterface, Addresses: previous.LocalAddresses}
		loop.lastWireGuardEndpoint = registeredWireGuardEndpoint(previous)
		loop.lastPublicIP = endpointAddress(loop.lastWireGuardEndpoint)
	}
}

func (loop *daemonRecovery) scheduleBootstrapRefresh() {
	loop.pendingEndpointRefresh = true
	loop.forceListenPortProbe = true
}

func registeredWireGuardEndpoint(registration registeredPeer) string {
	if candidate := registration.EndpointCandidate; candidate != nil && candidate.WireGuardEndpoint != "" {
		return candidate.WireGuardEndpoint
	}
	return registration.PublicEndpoint
}

func endpointAddress(raw string) netip.Addr {
	if endpoint, err := netip.ParseAddrPort(raw); err == nil {
		return endpoint.Addr()
	}
	return netip.Addr{}
}

func (loop *daemonRecovery) poll(ctx context.Context) {
	now := time.Now()
	if now.Before(loop.nextPoll) {
		return
	}
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	plan, err := loop.client.RecoveryPlan(pollCtx, loop.networkID, loop.nodeID)
	receivedAt := time.Now()
	cancel()
	if err != nil {
		loop.nextPoll = now.Add(time.Minute)
		return
	}
	snapshot, err := loop.runner.Snapshot(ctx)
	if err != nil {
		return
	}
	reportDue := func() {
		if !now.Before(loop.nextReport) {
			loop.reportHealth(ctx, snapshot, time.Now())
			loop.nextReport = now.Add(healthReportingPeriod)
		}
	}
	if !loop.nextRetryCheck.IsZero() && !now.Before(loop.nextRetryCheck) {
		loop.nextRetryCheck = time.Time{}
		if loop.revalidatePrevious(ctx) {
			reportDue()
			return
		}
	}
	plan.ServerTime = plan.ServerTime.Add(time.Since(receivedAt))
	if loop.runOffers(ctx, plan, snapshot.PublicKey) {
		reportDue()
		return
	}
	reportDue()
	if loop.canRecover {
		loop.checkPublicIP(ctx, now)
		loop.refreshCandidate(ctx, snapshot, now)
	}
}

func (loop *daemonRecovery) checkPublicIP(ctx context.Context, now time.Time) {
	loop.checkPublicIPWith(ctx, now, func(ctx context.Context) (netip.Addr, error) {
		mapped, err := stunprobe.ProbeContext(ctx, 0, "")
		if err != nil {
			return netip.Addr{}, err
		}
		address, err := netip.ParseAddr(mapped.MappedIP)
		if err != nil {
			return netip.Addr{}, err
		}
		return address, nil
	})
}

func (loop *daemonRecovery) checkPublicIPWith(ctx context.Context, now time.Time, probe func(context.Context) (netip.Addr, error)) {
	if now.Before(loop.nextAddressCheck) {
		return
	}
	loop.nextAddressCheck = now.Add(endpointAddressCheckInterval + rand.N(time.Minute))
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	address, err := probe(probeCtx)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("could not check the public IP address; peers may still use the previous endpoint", "error", err)
		}
		return
	}
	if loop.lastPublicIP.IsValid() && address != loop.lastPublicIP {
		slog.Info("public IP changed; scheduling WireGuard endpoint refresh", "old_ip", loop.lastPublicIP, "new_ip", address)
		loop.pendingEndpointRefresh = true
		loop.forceListenPortProbe = true
		loop.retries = 0
		loop.nextRefresh = time.Time{}
	}
}

func (loop *daemonRecovery) reportHealth(ctx context.Context, snapshot platform.Snapshot, now time.Time) {
	if !peerHealthSnapshotIsReportable(snapshot) {
		return
	}

	const peerHealthVerificationWindow = 3 * time.Minute
	observedAt := now.UTC()
	report := serviceapi.PeerHealthReport{Version: 1, PublicKey: snapshot.PublicKey, ObservedAt: observedAt, Paths: []serviceapi.PeerPathReport{}}
	var events []serviceapi.AuditEvent
	states := make(map[string]string)
	for _, peer := range snapshot.Peers {
		if health := peer.PathHealth; health != nil && config.ValidIdentifier(peer.Name) && peer.Name != loop.nodeID {
			state, evidence := health.State, health.Evidence
			lastVerified := health.LastVerifiedHandshake
			endpoint := observedEndpoint(peer, health)
			if lastVerified.After(observedAt) {
				lastVerified = observedAt
			}
			if state == "healthy" && (lastVerified.IsZero() || observedAt.Sub(lastVerified) > peerHealthVerificationWindow) {
				state, evidence = "unknown", "insufficient_evidence"
				lastVerified = time.Time{}
				endpoint = ""
			}
			report.Paths = append(report.Paths, serviceapi.PeerPathReport{
				PeerID: peer.Name, PublicKey: peer.PublicKey, State: state, Evidence: evidence,
				LastVerifiedHandshake: lastVerified, ObservedEndpoint: endpoint,
			})
			states[peer.Name] = state
			if previous := loop.lastHealth[peer.Name]; previous != state {
				events = append(events, serviceapi.AuditEvent{
					EventID: serviceapi.NewEventID(), Kind: "peer_health_changed", PeerID: peer.Name,
					OccurredAt: observedAt, State: state, PreviousState: previous, Evidence: evidence,
					Handshake: lastVerified,
				})
			}
		}
	}
	reportCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := loop.client.ReportPeerHealth(reportCtx, loop.networkID, loop.nodeID, report); err != nil {
		if ctx.Err() == nil {
			slog.Warn("could not report peer connectivity status to Peerimeter Service; dashboard data may be out of date", "network_id", loop.networkID, "error", err)
		}
	}
	loop.lastHealth = states
	loop.pendingHealth = append(loop.pendingHealth, events...)
	loop.pendingHealth = slices.DeleteFunc(loop.pendingHealth, func(event serviceapi.AuditEvent) bool {
		return event.OccurredAt.Before(now.Add(-23 * time.Hour))
	})
	const maxPendingHealthEvents = 2048
	if len(loop.pendingHealth) > maxPendingHealthEvents {
		loop.pendingHealth = slices.Clone(loop.pendingHealth[len(loop.pendingHealth)-maxPendingHealthEvents:])
	}
	if sent := loop.auditBatch(ctx, loop.pendingHealth); sent > 0 {
		loop.pendingHealth = loop.pendingHealth[sent:]
		if len(loop.pendingHealth) == 0 {
			loop.pendingHealth = nil
		}
	}
}

func peerHealthSnapshotIsReportable(snapshot platform.Snapshot) bool {
	if !peerHealthSnapshotIsActive(snapshot) {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(snapshot.PublicKey)
	return err == nil && len(key) == 32 && !config.IsAllZeroKey(key) &&
		snapshot.PublicKey == base64.StdEncoding.EncodeToString(key)
}

func peerHealthSnapshotIsActive(snapshot platform.Snapshot) bool {
	switch snapshot.State {
	case "running", "connected", "up":
		return true
	default:
		return false
	}
}

func observedEndpoint(peer platform.PeerState, health *platform.PeerPathHealth) string {
	if health == nil || health.State != "healthy" || health.LastVerifiedHandshake.IsZero() {
		return ""
	}
	endpoint, err := netip.ParseAddrPort(peer.Endpoint)
	if err != nil || endpoint.Port() == 0 || !validObservedPublicAddress(endpoint.Addr()) {
		return ""
	}
	return endpoint.String()
}

func validObservedPublicAddress(address netip.Addr) bool {
	carrierGradeNAT := netip.MustParsePrefix("100.64.0.0/10")
	return address.IsGlobalUnicast() && !address.IsPrivate() && !carrierGradeNAT.Contains(address) &&
		!address.IsLinkLocalUnicast() && address.Zone() == "" && !address.Is4In6()
}

func (loop *daemonRecovery) runOffers(ctx context.Context, plan serviceapi.RecoveryPlan, nodePublicKey string) bool {
	if time.Now().Before(loop.nextAttempt) {
		return false
	}
	for id, end := range loop.attempts {
		if !plan.ServerTime.Before(end) {
			delete(loop.attempts, id)
		}
	}
	var currentSnapshot platform.Snapshot
	var hasSnapshot bool
	if loop.runner != nil {
		snapshotStarted := time.Now()
		if snap, snapErr := loop.runner.Snapshot(ctx); snapErr == nil {
			currentSnapshot = snap
			hasSnapshot = true
		}
		plan.ServerTime = plan.ServerTime.Add(time.Since(snapshotStarted))
	}
	var offered []agent.RecoveryPeer
	var selected []serviceapi.RecoveryOffer
	var windowEnd time.Time
	for _, offer := range plan.Offers {
		if offer.DelayedAttemptID != "" && offer.StartsAt.After(plan.ServerTime) {
			loop.scheduleRetryCheck(time.Now().Add(offer.StartsAt.Sub(plan.ServerTime)))
			continue
		}
		_, processed := loop.attempts[offer.AttemptID]
		if processed || !validRecoveryOffer(offer, plan.ServerTime) {
			continue
		}
		if offer.DelayedAttemptID == "" && hasSnapshot && shouldSkipHealthyOffer(currentSnapshot, offer) {
			loop.attempts[offer.AttemptID] = offer.EndsAt
			continue
		}
		if windowEnd.IsZero() || offer.EndsAt.Before(windowEnd) {
			windowEnd = offer.EndsAt
		}
		loop.attempts[offer.AttemptID] = offer.EndsAt
		offered = append(offered, agent.RecoveryPeer{Name: offer.PeerID, Endpoint: offer.PeerEndpoint, AttemptID: offer.AttemptID})
		selected = append(selected, offer)
	}
	if len(offered) == 0 {
		return false
	}
	defer func() { loop.nextAttempt = time.Now().Add(recoveryReceiveCooldown) }()
	attempt, cancel := context.WithTimeout(ctx, min(recoveryRoundLimit, windowEnd.Sub(plan.ServerTime)))
	defer cancel()
	began := time.Now().UTC()
	var results map[string]platform.PeerRecovery
	var err error
	delayedVerified := make(map[string]bool)
	recoveryOffers := make([]agent.RecoveryPeer, 0, len(offered))
	var retrySnapshot platform.Snapshot
	for _, offer := range selected {
		if offer.DelayedAttemptID != "" {
			retrySnapshot, _ = loop.runner.Snapshot(attempt)
			break
		}
	}
	for i, offer := range selected {
		if offer.DelayedAttemptID != "" {
			if result, verified := delayedVerification(retrySnapshot, offer); verified {
				if results == nil {
					results = make(map[string]platform.PeerRecovery)
				}
				results[offer.PeerID] = result
				delayedVerified[offer.PeerID] = true
				continue
			}
		}
		recoveryOffers = append(recoveryOffers, offered[i])
	}
	if loop.canRecover && len(recoveryOffers) > 0 {
		recovered, recoveryErr := loop.runner.Recover(attempt, recoveryOffers)
		for peerID, result := range recovered {
			if results == nil {
				results = make(map[string]platform.PeerRecovery)
			}
			results[peerID] = result
		}
		err = recoveryErr
	}
	events := make([]serviceapi.AuditEvent, 0, 3*len(selected))
	allVerified := true
	for _, offer := range selected {
		result, ok := results[offer.PeerID]
		if !ok {
			code := "unsupported"
			if err != nil {
				code = "reconcile_failed"
			}
			result = platform.PeerRecovery{AttemptID: offer.AttemptID, Result: code, At: time.Now().UTC()}
		}
		if result.Result == "unverified" && result.Endpoint == "" {
			result.Endpoint = offer.PeerEndpoint
		}
		if result.Result != "verified" {
			allVerified = false
		}
		slog.Info("endpoint recovery finished", "network_id", loop.networkID, "peer_id", offer.PeerID, "attempt_id", result.AttemptID, "result", result.Result)
		event := serviceapi.AuditEvent{EventID: serviceapi.NewEventID(), Kind: "attempt_started", PeerID: offer.PeerID,
			AttemptID: result.AttemptID, PreviousAttemptID: offer.PreviousAttemptID,
			Revision: offer.OwnRevision, PeerRevision: offer.PeerRevision, OccurredAt: began}
		if offer.DelayedAttemptID != "" {
			retry := event
			retry.EventID, retry.Kind, retry.AttemptID = serviceapi.NewEventID(), "attempt_retry_requested", offer.AttemptID
			retry.PreviousAttemptID = offer.DelayedAttemptID
			events = append(events, retry)
		} else if previous := loop.previousAttempts[offer.PeerID]; previous.AttemptID != "" && previous.Result == "unverified" && began.Sub(previous.At) < 5*time.Minute {
			retry := event
			retry.EventID, retry.Kind, retry.PreviousAttemptID = serviceapi.NewEventID(), "attempt_retry_requested", previous.AttemptID
			events = append(events, retry)
		}
		loop.previousAttempts[offer.PeerID] = result
		if ok && !delayedVerified[offer.PeerID] {
			events = append(events, event)
		}
		switch result.Result {
		case "unverified":
			event.EventID, event.Kind, event.OccurredAt = serviceapi.NewEventID(), "attempt_timed_out", result.At
			events = append(events, event)
		case "cancelled":
			event.EventID, event.Kind, event.OccurredAt = serviceapi.NewEventID(), "attempt_cancelled", result.At
			events = append(events, event)
		}
		event.EventID, event.Kind = serviceapi.NewEventID(), "peer_verification_reported"
		event.OccurredAt, event.Result, event.Handshake, event.Endpoint = result.At, result.Result, result.Handshake, result.Endpoint
		if result.PublicKey != "" {
			event.NodePublicKey, event.PeerPublicKey = nodePublicKey, result.PublicKey
		}
		if delayedVerified[offer.PeerID] {
			event.PreviousAttemptID = ""
		}
		events = append(events, event)
		if result.Result == "unverified" && offer.DelayedAttemptID == "" {
			loop.scheduleRetryCheck(result.At.Add(time.Minute))
		}
	}
	if allVerified {
		loop.pendingUnderlay = false
	}
	loop.audit(context.WithoutCancel(ctx), events)
	if err != nil && ctx.Err() == nil {
		slog.Warn("could not reconcile endpoint recovery results; some peer connectivity checks may remain pending", "network_id", loop.networkID, "error", err)
	}
	return true
}

func shouldSkipHealthyOffer(snapshot platform.Snapshot, offer serviceapi.RecoveryOffer) bool {
	for _, peer := range snapshot.Peers {
		if peer.Name == offer.PeerID {
			return peer.PathHealth != nil && peer.PathHealth.State == "healthy"
		}
	}
	return false
}

func delayedVerification(snapshot platform.Snapshot, offer serviceapi.RecoveryOffer) (platform.PeerRecovery, bool) {
	if offer.DelayedAttemptID == "" || offer.CompletedAt.IsZero() || offer.DelayedEndpoint == "" {
		return platform.PeerRecovery{}, false
	}
	for _, peer := range snapshot.Peers {
		if peer.Name == offer.PeerID && peer.Endpoint == offer.DelayedEndpoint && peer.PathHealth != nil &&
			peer.PathHealth.State == "healthy" && peer.PathHealth.Evidence == "recent_handshake" &&
			peer.PathHealth.LastVerifiedHandshake.After(offer.CompletedAt) {
			return platform.PeerRecovery{
				AttemptID: offer.DelayedAttemptID, Result: "verified", At: time.Now().UTC(),
				Endpoint: peer.Endpoint, Handshake: peer.PathHealth.LastVerifiedHandshake, PublicKey: peer.PublicKey,
			}, true
		}
	}
	return platform.PeerRecovery{}, false
}

func validRecoveryOffer(offer serviceapi.RecoveryOffer, now time.Time) bool {
	if len(offer.AttemptID) != 32 || !config.ValidIdentifier(offer.PeerID) || offer.StartsAt.After(now) ||
		offer.EndsAt.Sub(now) < recoveryMinimumWindow || offer.EndsAt.Sub(offer.StartsAt) > 35*time.Second {
		return false
	}
	if offer.PeerEndpoint == "" {
		return true
	}
	endpoint, err := netip.ParseAddrPort(offer.PeerEndpoint)
	return err == nil && endpoint.Port() > 0 && endpoint.Addr().IsGlobalUnicast() && !endpoint.Addr().IsLinkLocalUnicast() && endpoint.Addr().Zone() == ""
}

func (loop *daemonRecovery) refreshCandidate(ctx context.Context, snapshot platform.Snapshot, now time.Time) {
	loop.refreshCandidateWith(ctx, snapshot, now,
		func(ctx context.Context, port int) (netip.AddrPort, error) {
			mapped, err := stunprobe.ProbeContext(ctx, port, "")
			if err != nil {
				return netip.AddrPort{}, err
			}
			return netip.ParseAddrPort(mapped.MappedAddress)
		},
		func(ctx context.Context) (netip.AddrPort, error) {
			mapped, err := stunprobe.ProbeContext(ctx, 0, "")
			if err != nil {
				return netip.AddrPort{}, err
			}
			return netip.ParseAddrPort(mapped.MappedAddress)
		},
	)
}

func (loop *daemonRecovery) refreshCandidateWith(
	ctx context.Context,
	snapshot platform.Snapshot,
	now time.Time,
	probeListenPort func(context.Context, int) (netip.AddrPort, error),
	probeEphemeral func(context.Context) (netip.AddrPort, error),
) {
	underlay, err := discovery.PrimaryUnderlay(ctx)
	if err != nil {
		return
	}
	if loop.underlay.Name != "" && (underlay.Name != loop.underlay.Name || !slices.Equal(underlay.Addresses, loop.underlay.Addresses)) {
		loop.pendingUnderlay = true
		loop.pendingEndpointRefresh = true
		loop.forceListenPortProbe = true
		loop.retries = 0
		loop.nextRefresh = time.Time{}
	}
	loop.underlay = underlay
	degraded := slices.ContainsFunc(snapshot.Peers, func(peer platform.PeerState) bool {
		return peer.PathHealth != nil && peer.PathHealth.State == "degraded"
	})
	if !loop.pendingUnderlay && !loop.pendingEndpointRefresh && !degraded {
		loop.retries = 0
	}
	if degraded && !loop.degraded {
		loop.retries = 0
		loop.pendingEndpointRefresh = true
		loop.forceListenPortProbe = true
	}
	loop.degraded = degraded
	if (!loop.pendingUnderlay && !loop.pendingEndpointRefresh && !loop.degraded) || now.Before(loop.nextRefresh) {
		return
	}
	if loop.retries >= recoveryRetryLimit {
		loop.retries = 0
		loop.nextRefresh = now.Add(10 * time.Minute)
		return
	}
	loop.retries++
	defer func() {
		loop.nextRefresh = time.Now().Add(recoveryCooldown + rand.N(15*time.Second))
	}()
	correlation := serviceapi.NewEventID()
	refresh, cancel := context.WithTimeout(serviceapi.WithSyncID(ctx, correlation), 30*time.Second)
	defer cancel()
	var mapped string
	var wireGuardEndpoint string
	var probeErr error
	activeSocket := false
	ephemeral := false
	mapped = loop.lastWireGuardEndpoint
	wireGuardEndpoint = loop.lastWireGuardEndpoint
	needsListenPortProbe := loop.forceListenPortProbe || !endpointAddress(mapped).IsValid() ||
		now.Sub(loop.lastListenPortProbe) >= listenPortProbeInterval
	if needsListenPortProbe {
		var probeResult mappedEndpointProbe
		probeResult, probeErr = probeWireGuardMapping(refresh, loop.runner, probeListenPort, probeEphemeral)
		activeSocket = probeResult.activeSocket
		ephemeral = probeResult.ephemeral
		if probeErr == nil && probeResult.endpoint.IsValid() {
			mapped = probeResult.endpoint.String()
			if ephemeral {
				wireGuardEndpoint = ""
			} else {
				wireGuardEndpoint = mapped
				loop.lastWireGuardEndpoint = mapped
				loop.lastListenPortProbe = time.Now()
				loop.forceListenPortProbe = false
			}
		}
	} else if !loop.pendingEndpointRefresh && !degraded {
		return
	}
	result := "stun_failed"
	err = probeErr
	if err == nil && mapped != "" {
		result = "registration_failed"
		source := "standalone_stun"
		if activeSocket {
			source = "wireguard_socket_stun"
		}
		candidate := &serviceapi.EndpointCandidate{Endpoint: mapped, WireGuardEndpoint: wireGuardEndpoint, Source: source, ObservedAt: time.Now().UTC()}
		updated, regErr := registerManagedEndpoint(managedRegistrationOptions{ctx: refresh, client: loop.client, networkID: loop.networkID, nodeID: loop.nodeID, publicKey: snapshot.PublicKey, underlay: underlay, desired: loop.runner.Config(), candidate: candidate, revocationKeyFile: loop.revocationKeyFile, hostsFileManaged: loop.hostsFileManaged, backend: loop.backend, authType: loop.authType, cliDeviceID: loop.cliDeviceID, agentUpdateSupported: loop.agentUpdateSupported})
		err = regErr
		if err == nil {
			result = "candidate_registered"
			if updated.EndpointCandidate != nil && updated.EndpointCandidate.WireGuardEndpoint != "" {
				loop.lastWireGuardEndpoint = updated.EndpointCandidate.WireGuardEndpoint
			} else if candidate.WireGuardEndpoint != "" {
				loop.lastWireGuardEndpoint = candidate.WireGuardEndpoint
			}
			if ephemeral {
				loop.lastListenPortProbe = time.Now()
				loop.forceListenPortProbe = false
			}
			loop.lastPublicIP = endpointAddress(mapped)
			loop.pendingEndpointRefresh = false
			loop.pendingUnderlay = false
		} else if errors.Is(err, errServiceRetainedCandidate) {
			result = "candidate_retained"
			if candidate.WireGuardEndpoint != "" {
				loop.lastWireGuardEndpoint = candidate.WireGuardEndpoint
			}
			if ephemeral {
				loop.lastListenPortProbe = time.Now()
				loop.forceListenPortProbe = false
			}
			loop.lastPublicIP = endpointAddress(mapped)
			loop.pendingEndpointRefresh = false
			loop.pendingUnderlay = false
		}
	} else if loop.pendingUnderlay {
		if _, regErr := registerManagedEndpoint(managedRegistrationOptions{ctx: refresh, client: loop.client, networkID: loop.networkID, nodeID: loop.nodeID, publicKey: snapshot.PublicKey, underlay: underlay, desired: loop.runner.Config(), revocationKeyFile: loop.revocationKeyFile, hostsFileManaged: loop.hostsFileManaged, backend: loop.backend, authType: loop.authType, cliDeviceID: loop.cliDeviceID, agentUpdateSupported: loop.agentUpdateSupported}); regErr == nil {
			loop.pendingUnderlay = false
		}
	}
	loop.audit(ctx, []serviceapi.AuditEvent{{
		EventID: serviceapi.NewEventID(), Kind: "recovery_finished", OccurredAt: time.Now().UTC(), SyncID: correlation, Result: result,
	}})
	if err != nil {
		if errors.Is(err, errServiceRetainedCandidate) {
			slog.Info("endpoint candidate unchanged; service retained earlier candidate", "network_id", loop.networkID)
			return
		}
		if ctx.Err() == nil {
			slog.Warn("could not publish an updated network endpoint; peers may still use the previous address", "network_id", loop.networkID, "error", err)
		}
		return
	}
	slog.Info("endpoint candidate registered", "network_id", loop.networkID)
}

type mappedEndpointProbe struct {
	endpoint     netip.AddrPort
	activeSocket bool
	ephemeral    bool
}

func probeWireGuardMapping(
	ctx context.Context,
	runner agent.RecoveryRuntime,
	probeListenPort func(context.Context, int) (netip.AddrPort, error),
	probeEphemeral func(context.Context) (netip.AddrPort, error),
) (mappedEndpointProbe, error) {
	var lastErr error
	for _, server := range stunprobe.DefaultServers {
		mapped, err := runner.ProbeMappedAddress(ctx, server)
		if err == nil {
			if !mapped.IsValid() || mapped.Port() == 0 {
				return mappedEndpointProbe{activeSocket: true}, errors.New("active WireGuard socket returned an invalid mapped endpoint")
			}
			return mappedEndpointProbe{endpoint: mapped, activeSocket: true}, nil
		}
		if errors.Is(err, platform.ErrMappedEndpointProbeUnavailable) {
			if probeListenPort != nil {
				mapped, probeErr := runner.ProbeListenPort(ctx, probeListenPort)
				if !errors.Is(probeErr, agent.ErrListenPortProbeDisallowed) {
					return mappedEndpointProbe{endpoint: mapped}, probeErr
				}
			}
			if probeEphemeral == nil {
				return mappedEndpointProbe{}, err
			}
			mapped, probeErr := probeEphemeral(ctx)
			return mappedEndpointProbe{endpoint: mapped, ephemeral: true}, probeErr
		}
		if ctx.Err() != nil {
			return mappedEndpointProbe{}, ctx.Err()
		}
		lastErr = err
	}
	return mappedEndpointProbe{}, lastErr
}

func (loop *daemonRecovery) audit(ctx context.Context, events []serviceapi.AuditEvent) bool {
	return loop.auditBatch(ctx, events) == len(events)
}

func (loop *daemonRecovery) auditBatch(ctx context.Context, events []serviceapi.AuditEvent) int {
	if len(events) == 0 {
		return 0
	}
	totalSent := 0
	var lastErr error
	for attempt := 0; attempt < auditBatchMaxAttempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(auditBatchRetryDelay * time.Duration(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				return totalSent
			case <-timer.C:
			}
		}
		record, cancel := context.WithTimeout(ctx, auditBatchTimeout)
		sent, err := loop.client.ReportAuditBatch(record, loop.networkID, loop.nodeID, events[totalSent:])
		cancel()
		totalSent += sent
		if err == nil {
			return totalSent
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr != nil && ctx.Err() == nil {
		slog.Warn("could not send agent audit history to Peerimeter Service; dashboard history may be incomplete", "network_id", loop.networkID, "error", lastErr)
	}
	return totalSent
}
