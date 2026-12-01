package cli

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/netip"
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
	recoveryPollInterval    = 5 * time.Second
	healthReportingPeriod   = 15 * time.Second
	recoveryCooldown        = 2 * time.Minute
	recoveryRetryLimit      = 3
	recoveryMinimumWindow   = 8 * time.Second
	recoveryReceiveCooldown = 10 * time.Second
	recoveryRoundLimit      = 20 * time.Second
)

type daemonRecovery struct {
	runner                            agent.RecoveryRuntime
	client                            *serviceapi.Client
	networkID, nodeID                 string
	underlay                          discovery.Underlay
	pendingUnderlay                   bool
	degraded                          bool
	retries                           int
	nextRefresh, nextPoll, nextReport time.Time
	attempts                          map[string]time.Time
	lastHealth                        map[string]string
	pendingHealth                     []serviceapi.AuditEvent
	previousAttempts                  map[string]platform.PeerRecovery
	canRecover                        bool
	nextAttempt                       time.Time
}

type daemonNetworkOptions struct {
	ctx             context.Context
	runner          agent.RecoveryRuntime
	base            paths.Layout
	paths           paths.Options
	networkID       string
	preferSudoState bool
	interval        time.Duration
	canRecover      bool
	debug           bool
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
	recovery := daemonRecovery{
		runner: runner, client: client, networkID: networkID, nodeID: metadata.NodeID,
		attempts: make(map[string]time.Time), lastHealth: make(map[string]string), previousAttempts: make(map[string]platform.PeerRecovery),
		canRecover: canRecover,
	}
	recovery.bootstrap(ctx)
	periodic := time.NewTicker(interval)
	defer periodic.Stop()
	poll := time.NewTicker(recoveryPollInterval)
	defer poll.Stop()
	runSync := func() {
		if err := syncOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("daemon sync failed", "network_id", networkID, "error", err)
		}
	}
	runSync()
	if recovery.canRecover {
		recovery.revalidatePrevious(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-periodic.C:
			runSync()
		case <-poll.C:
			recovery.poll(ctx)
		}
	}
}

func (loop *daemonRecovery) revalidatePrevious(ctx context.Context) {
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	plan, err := loop.client.PreviousRecoveryPlan(pollCtx, loop.networkID, loop.nodeID)
	cancel()
	if err != nil || len(plan.History) == 0 {
		return
	}
	receivedAt := time.Now()
	snapshot, err := loop.runner.Snapshot(ctx)
	if err != nil {
		return
	}
	plan.ServerTime = plan.ServerTime.Add(time.Since(receivedAt))
	plan.Offers = plan.History
	loop.runOffers(ctx, plan, snapshot.PublicKey)
}

func (loop *daemonRecovery) bootstrap(ctx context.Context) {
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, err := loop.runner.Snapshot(readCtx)
	if err != nil {
		return
	}
	previous, err := loadManagedRegistration(managedRegistrationOptions{ctx: readCtx, client: loop.client, networkID: loop.networkID, nodeID: loop.nodeID, publicKey: snapshot.PublicKey, desired: loop.runner.Config()})
	if err == nil {
		loop.underlay = discovery.Underlay{Name: previous.PrimaryInterface, Addresses: previous.LocalAddresses}
	}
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
	if !now.Before(loop.nextReport) {
		loop.reportHealth(ctx, snapshot, time.Now())
		loop.nextReport = now.Add(healthReportingPeriod)
	}
	plan.ServerTime = plan.ServerTime.Add(time.Since(receivedAt))
	if loop.runOffers(ctx, plan, snapshot.PublicKey) {
		return
	}
	if loop.canRecover {
		loop.refreshCandidate(ctx, snapshot, now)
	}
}

func (loop *daemonRecovery) reportHealth(ctx context.Context, snapshot platform.Snapshot, now time.Time) {
	report := serviceapi.PeerHealthReport{Version: 1, PublicKey: snapshot.PublicKey, ObservedAt: now.UTC(), Paths: []serviceapi.PeerPathReport{}}
	var events []serviceapi.AuditEvent
	states := make(map[string]string)
	for _, peer := range snapshot.Peers {
		if health := peer.PathHealth; health != nil && config.ValidIdentifier(peer.Name) && peer.Name != loop.nodeID {
			report.Paths = append(report.Paths, serviceapi.PeerPathReport{
				PeerID: peer.Name, PublicKey: peer.PublicKey, State: health.State, Evidence: health.Evidence,
				LastVerifiedHandshake: health.LastVerifiedHandshake, ObservedEndpoint: observedEndpoint(peer, health),
			})
			states[peer.Name] = health.State
			if previous := loop.lastHealth[peer.Name]; previous != health.State {
				events = append(events, serviceapi.AuditEvent{
					EventID: serviceapi.NewEventID(), Kind: "peer_health_changed", PeerID: peer.Name,
					OccurredAt: now.UTC(), State: health.State, PreviousState: previous, Evidence: health.Evidence,
					Handshake: health.LastVerifiedHandshake,
				})
			}
		}
	}
	reportCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := loop.client.ReportPeerHealth(reportCtx, loop.networkID, loop.nodeID, report); err != nil {
		if ctx.Err() == nil {
			slog.Warn("peer health report failed", "network_id", loop.networkID, "error", err)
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
	var offered []agent.RecoveryPeer
	var selected []serviceapi.RecoveryOffer
	var windowEnd time.Time
	for _, offer := range plan.Offers {
		_, processed := loop.attempts[offer.AttemptID]
		if processed || !validRecoveryOffer(offer, plan.ServerTime) {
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
	if loop.canRecover {
		results, err = loop.runner.Recover(attempt, offered)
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
		if result.Result != "verified" {
			allVerified = false
		}
		slog.Info("endpoint recovery finished", "network_id", loop.networkID, "peer_id", offer.PeerID, "attempt_id", result.AttemptID, "result", result.Result)
		event := serviceapi.AuditEvent{EventID: serviceapi.NewEventID(), Kind: "attempt_started", PeerID: offer.PeerID,
			AttemptID: result.AttemptID, PreviousAttemptID: offer.PreviousAttemptID,
			Revision: offer.OwnRevision, PeerRevision: offer.PeerRevision, OccurredAt: began}
		if previous := loop.previousAttempts[offer.PeerID]; previous.AttemptID != "" && previous.Result == "unverified" && began.Sub(previous.At) < 5*time.Minute {
			retry := event
			retry.EventID, retry.Kind, retry.PreviousAttemptID = serviceapi.NewEventID(), "attempt_retry_requested", previous.AttemptID
			events = append(events, retry)
		}
		loop.previousAttempts[offer.PeerID] = result
		if ok {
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
		if result.Result == "verified" {
			event.NodePublicKey, event.PeerPublicKey = nodePublicKey, result.PublicKey
		}
		events = append(events, event)
	}
	if allVerified {
		loop.pendingUnderlay = false
	}
	loop.audit(context.WithoutCancel(ctx), events)
	if err != nil && ctx.Err() == nil {
		slog.Warn("endpoint recovery reconciliation failed", "network_id", loop.networkID, "error", err)
	}
	return true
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
	underlay, err := discovery.PrimaryUnderlay(ctx)
	if err != nil {
		return
	}
	if loop.underlay.Name != "" && (underlay.Name != loop.underlay.Name || !slices.Equal(underlay.Addresses, loop.underlay.Addresses)) {
		loop.pendingUnderlay = true
		loop.retries = 0
	}
	loop.underlay = underlay
	degraded := slices.ContainsFunc(snapshot.Peers, func(peer platform.PeerState) bool {
		return peer.PathHealth != nil && peer.PathHealth.State == "degraded"
	})
	if !loop.pendingUnderlay && !degraded {
		loop.retries = 0
	}
	if degraded && !loop.degraded {
		loop.retries = 0
	}
	loop.degraded = degraded
	if loop.retries >= recoveryRetryLimit && loop.pendingUnderlay && !loop.degraded {
		loop.pendingUnderlay = false
	}
	if (!loop.pendingUnderlay && !loop.degraded) || loop.retries >= recoveryRetryLimit || now.Before(loop.nextRefresh) {
		return
	}
	loop.retries++
	defer func() {
		loop.nextRefresh = time.Now().Add(recoveryCooldown + rand.N(15*time.Second))
	}()
	correlation := serviceapi.NewEventID()
	refresh, cancel := context.WithTimeout(serviceapi.WithSyncID(ctx, correlation), 14*time.Second)
	defer cancel()
	var mapped string
	var probeErr error
	activeSocket := false
	for _, server := range stunprobe.DefaultServers {
		address, currentErr := loop.runner.ProbeMappedAddress(refresh, server)
		if currentErr == nil {
			mapped = address.String()
			activeSocket = true
			probeErr = nil
			break
		}
		if errors.Is(currentErr, platform.ErrMappedEndpointProbeUnavailable) {
			probeErr = currentErr
			break
		}
		if refresh.Err() != nil {
			probeErr = refresh.Err()
			break
		}
		probeErr = currentErr
	}
	if mapped == "" {
		// Kernel backends cannot share their WireGuard socket with the agent.
		// Preserve the existing standalone probe until a backend-specific
		// same-port recovery path is available.
		standalone, standaloneErr := stunprobe.ProbeContext(refresh, 0, "")
		if standaloneErr != nil {
			probeErr = standaloneErr
		} else {
			mapped = standalone.MappedAddress
			probeErr = nil
		}
	}
	result := "stun_failed"
	err = probeErr
	if err == nil && mapped != "" {
		result = "registration_failed"
		source := "standalone_stun"
		if activeSocket {
			source = "wireguard_socket_stun"
		}
		candidate := &serviceapi.EndpointCandidate{Endpoint: mapped, Source: source, ObservedAt: time.Now().UTC()}
		if activeSocket {
			candidate.WireGuardEndpoint = mapped
		}
		err = registerManagedEndpoint(managedRegistrationOptions{ctx: refresh, client: loop.client, networkID: loop.networkID, nodeID: loop.nodeID, publicKey: snapshot.PublicKey, underlay: underlay, desired: loop.runner.Config(), candidate: candidate})
		if err == nil {
			result = "candidate_registered"
		}
	}
	loop.audit(ctx, []serviceapi.AuditEvent{{
		EventID: serviceapi.NewEventID(), Kind: "recovery_finished", OccurredAt: time.Now().UTC(), SyncID: correlation, Result: result,
	}})
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("endpoint candidate refresh failed", "network_id", loop.networkID, "error", err)
		}
		return
	}
	slog.Info("endpoint candidate registered", "network_id", loop.networkID, "result", "unverified")
}

func (loop *daemonRecovery) audit(ctx context.Context, events []serviceapi.AuditEvent) bool {
	return loop.auditBatch(ctx, events) == len(events)
}

func (loop *daemonRecovery) auditBatch(ctx context.Context, events []serviceapi.AuditEvent) int {
	record, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sent, err := loop.client.ReportAuditBatch(record, loop.networkID, loop.nodeID, events)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("endpoint audit report failed", "network_id", loop.networkID, "error", err)
		}
		return sent
	}
	return len(events)
}
