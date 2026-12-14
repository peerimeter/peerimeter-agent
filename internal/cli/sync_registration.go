package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/ifname"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

type managedRegistrationOptions struct {
	ctx                  context.Context
	client               *serviceapi.Client
	networkID            string
	nodeID               string
	publicKey            string
	underlay             discovery.Underlay
	desired              config.Config
	candidate            *serviceapi.EndpointCandidate
	revocationKeyFile    string
	hostsFileManaged     *bool
	keepAlive            *int
	backend              platform.Backend
	runtimeTelemetry     *managedRuntimeTelemetry
	authType             string
	cliDeviceID          string
	agentUpdateSupported bool
}

type managedRuntimeTelemetry struct {
	wireGuardEngine  string
	wireGuardBackend string
	stunSocket       string
	termuxAppVersion string
}

func currentManagedRuntimeTelemetry(backend platform.Backend) managedRuntimeTelemetry {
	description := platform.DescribeBackend(backend)
	return managedRuntimeTelemetry{
		wireGuardEngine: description.WireGuardEngine, wireGuardBackend: description.Name,
		stunSocket: description.STUNSocket, termuxAppVersion: termuxAppVersion(),
	}
}

func termuxAppVersion() string {
	version := strings.TrimSpace(os.Getenv("TERMUX_APP__VERSION_NAME"))
	if len(version) > 64 {
		return ""
	}
	for _, char := range version {
		if char < 0x20 || char > 0x7e {
			return ""
		}
	}
	return version
}

func refreshManagedRegistration(options managedRegistrationOptions) (serviceapi.RegisteredNode, error) {
	return registerManagedEndpoint(options)
}

func loadManagedRegistration(options managedRegistrationOptions) (registeredPeer, error) {
	ctx, client, networkID, nodeID, publicKey := options.ctx, options.client, options.networkID, options.nodeID, options.publicKey
	raw, err := client.GetNodeRegistration(ctx, networkID, nodeID)
	if errors.Is(err, serviceapi.ErrNodeRegistrationRouteUnavailable) {
		// Older service versions do not expose the node-scoped registration route.
		// Keep sync compatible until the service is upgraded.
		registeredNodes, listErr := client.PullNetworkPeers(ctx, networkID)
		if listErr != nil {
			return registeredPeer{}, fmt.Errorf("cannot read current node registration: %w", listErr)
		}
		var found bool
		raw, found = registeredNodes.Peers[nodeID]
		if !found {
			return registeredPeer{}, errors.New("node is not registered in the selected network; run join again")
		}
		err = nil
	}
	if err != nil {
		return registeredPeer{}, fmt.Errorf("cannot read current node registration: %w", err)
	}
	var previous registeredPeer
	if err := json.Unmarshal(raw, &previous); err != nil || previous.Version != 1 || previous.NodeID != nodeID || previous.TunnelAddress == "" {
		return registeredPeer{}, errors.New("service returned an invalid current node registration")
	}

	if previous.PublicKey != publicKey {
		return registeredPeer{}, errors.New("joined network key does not match the registered node; run join again")
	}
	address, err := netip.ParseAddr(previous.TunnelAddress)
	if err != nil || !address.Is4() {
		return registeredPeer{}, errors.New("service returned an invalid registered tunnel address")
	}
	return previous, nil
}

func registerManagedEndpoint(options managedRegistrationOptions) (serviceapi.RegisteredNode, error) {
	ctx, client, networkID, nodeID, publicKey, underlay, desired, candidate := options.ctx, options.client, options.networkID, options.nodeID, options.publicKey, options.underlay, options.desired, options.candidate
	previous, err := loadManagedRegistration(options)
	if err != nil {
		return serviceapi.RegisteredNode{}, err
	}
	if candidate != nil {
		endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
		if err != nil {
			return serviceapi.RegisteredNode{}, errors.New("STUN returned an invalid endpoint")
		}
		port := endpointCandidatePort(candidate, previous.PublicEndpoint, desired.Interface.ListenPort, underlay.Addresses)
		resolved := netip.AddrPortFrom(endpoint.Addr(), port).String()
		if candidate.WireGuardEndpoint == "" {
			candidate.Endpoint = resolved
		}
		candidate.WireGuardEndpoint = resolved
	}
	revocationKey := ""
	_, keyStatErr := os.Lstat(options.revocationKeyFile)
	if keyStatErr == nil {
		privateKey, err := revocation.LoadPrivateKey(options.revocationKeyFile)
		if err != nil {
			return serviceapi.RegisteredNode{}, fmt.Errorf("load self-unregistration key: %w", err)
		}
		revocationKey, err = revocation.PublicKey(privateKey)
		if err != nil {
			return serviceapi.RegisteredNode{}, err
		}
	} else if !errors.Is(keyStatErr, os.ErrNotExist) {
		return serviceapi.RegisteredNode{}, diagnostic.WithResource(errors.New("cannot inspect self-unregistration key"), options.revocationKeyFile, keyStatErr.Error())
	}
	keepAlive := effectiveKeepAlive(desired, options.keepAlive)
	ipv6Status := discovery.DetectIPv6Status(underlay.Name)
	authType := options.authType
	if authType == "" {
		authType = enrollmentTokenAuthType
	}
	telemetry := currentManagedRuntimeTelemetry(options.backend)
	if options.runtimeTelemetry != nil {
		telemetry = *options.runtimeTelemetry
	}
	var maintPrivKey, maintPubKey, maintInterfaceName, maintEndpoint string
	var maintListenPort int
	var maintActive *bool
	if maintenance.CheckPlatformSupport(runtime.GOOS, os.Getenv("TERMUX_APP__PACKAGE_NAME")) == nil && options.revocationKeyFile != "" {
		networkStateDir := filepath.Join(filepath.Dir(options.revocationKeyFile), networkID)
		legacyConf := filepath.Join(networkStateDir, "wg-maint.conf")
		if cfg, cfgErr := maintenance.LoadConfig(legacyConf); cfgErr == nil {
			tunnels := maintenance.NewTunnelManager()
			if status, stErr := tunnels.Status(ctx, cfg); stErr == nil && status.Active {
				if stopErr := tunnels.Stop(ctx, cfg); stopErr != nil {
					slog.Warn("could not stop the previous maintenance tunnel; it may still be active", "network_id", networkID, "interface", cfg.InterfaceName, "error", stopErr)
				} else {
					slog.Info("stopped legacy maintenance tunnel before rename", "network_id", networkID, "interface", cfg.InterfaceName)
				}
			}
			_ = os.Remove(legacyConf)
		}
		if priv, pub, keyErr := maintenance.EnsureLocalKeypair(filepath.Join(networkStateDir, "maintenance.key")); keyErr == nil {
			maintPrivKey, maintPubKey = priv, pub
			maintInterfaceName = strings.TrimSuffix(maintenance.DefaultConfigFileName, filepath.Ext(maintenance.DefaultConfigFileName))
			maintListenPort = desired.Interface.ListenPort + 1
			if maintListenPort <= 0 || maintListenPort > 65535 {
				maintListenPort = 51821
			}
		}
		if cfg, cfgErr := maintenance.LoadConfig(filepath.Join(networkStateDir, maintenance.DefaultConfigFileName)); cfgErr == nil {
			if cfg.ListenPort > 0 {
				maintListenPort = int(cfg.ListenPort)
			}
			if status, stErr := maintenance.NewTunnelManager().Status(ctx, cfg); stErr == nil {
				active := status.Active
				maintActive = &active
			}
		}
		if maintPubKey != "" {
			maintListenPort, maintEndpoint = resolveMaintenancePortAndEndpoint(ctx, maintListenPort, maintActive, candidate, previous)
		}
	}
	interfaceName := desired.Interface.Name
	if interfaceName == "" && options.revocationKeyFile != "" {
		baseStateDir := filepath.Dir(filepath.Dir(options.revocationKeyFile))
		for _, candidateDir := range []string{filepath.Join(baseStateDir, "networks", networkID), baseStateDir} {
			if chosenName, chosen, choiceErr := local.ReadInterfaceChoice(candidateDir, networkID); choiceErr == nil && chosen && chosenName != "" {
				interfaceName = chosenName
				break
			}
		}
	}
	if interfaceName == "" {
		if resolved, resolveErr := ifname.Resolve(networkID, desired.Network.Name, desired.Interface.Name); resolveErr == nil {
			interfaceName = resolved
		}
	}
	registrationPayload := serviceapi.NodeRegistration{
		Version: 1, AgentCLIVersion: Version, PublicKey: publicKey, RevocationKey: revocationKey, ListenPort: desired.Interface.ListenPort,
		PrimaryInterface: underlay.Name, InterfaceName: interfaceName, LocalAddresses: underlay.Addresses,
		PublicEndpoint: previous.PublicEndpoint, EndpointCandidate: candidate,
		OS:                       runtime.GOOS,
		Arch:                     runtime.GOARCH,
		AuthType:                 authType,
		CLIDeviceID:              options.cliDeviceID,
		AgentUpdateSupported:     options.agentUpdateSupported && managedAgentUpdateCapability(true),
		WireGuardEngine:          telemetry.wireGuardEngine,
		WireGuardBackend:         telemetry.wireGuardBackend,
		STUNSocket:               telemetry.stunSocket,
		TermuxAppVersion:         telemetry.termuxAppVersion,
		MTU:                      platform.EffectiveMTU(desired.Interface.MTU),
		KeepAlive:                &keepAlive,
		IPv6:                     &serviceapi.NodeIPv6Status{PrimaryInterface: ipv6Status.PrimaryInterface, Global: ipv6Status.Global},
		HostsFileManaged:         options.hostsFileManaged,
		MaintenancePublicKey:     maintPubKey,
		MaintenanceInterfaceName: maintInterfaceName,
		MaintenanceEndpoint:      maintEndpoint,
		MaintenanceListenPort:    maintListenPort,
		MaintenanceActive:        maintActive,
	}
	updated, err := client.RegisterNode(ctx, networkID, nodeID, registrationPayload)
	if err != nil {
		return serviceapi.RegisteredNode{}, fmt.Errorf("cannot refresh node registration: %w", err)
	}
	if maintPrivKey != "" && maintPubKey != "" {
		networkStateDir := filepath.Join(filepath.Dir(options.revocationKeyFile), networkID)
		newActive, syncErr := syncMaintenanceWGConfig(ctx, client, networkID, nodeID, networkStateDir, maintPrivKey, maintListenPort, desired.Interface.Address, underlay.Addresses)
		if syncErr != nil {
			return serviceapi.RegisteredNode{}, fmt.Errorf("cannot write maintenance configuration: %w", syncErr)
		}
		if newActive != nil && (maintActive == nil || *newActive != *maintActive) {
			registrationPayload.MaintenanceActive = newActive
			if refreshed, refreshErr := client.RegisterNode(ctx, networkID, nodeID, registrationPayload); refreshErr == nil {
				updated = refreshed
			}
		}
	}
	if candidate != nil {
		if updated.EndpointCandidate == nil {
			return serviceapi.RegisteredNode{}, errors.New("service omitted endpoint candidate")
		}
		if !updated.EndpointCandidate.ObservedAt.Equal(candidate.ObservedAt) {
			return serviceapi.RegisteredNode{}, errServiceRetainedCandidate
		}
	}
	return updated, nil
}

func syncMaintenanceWGConfig(ctx context.Context, client *serviceapi.Client, networkID, nodeID, configDir, privKey string, listenPort int, mainAddresses, underlayAddresses []string) (*bool, error) {
	maintCfg, err := client.GetMaintenanceConfig(ctx, networkID, nodeID)
	if err != nil {
		slog.Debug("support tunnel config fetch skipped", "network_id", networkID, "error", err)
		return nil, nil
	}
	if len(maintCfg.Peers) == 0 {
		slog.Debug("support tunnel has no peers configured", "network_id", networkID)
		return nil, nil
	}
	peers := make([]maintenance.WGQuickPeer, 0, len(maintCfg.Peers))
	for _, p := range maintCfg.Peers {
		endpoint := p.Endpoint
		peerPort := 51821
		if ap, apErr := netip.ParseAddrPort(p.Endpoint); apErr == nil && ap.Port() > 0 {
			peerPort = int(ap.Port())
		}
		if selected, ok := discovery.SelectEndpoint(underlayAddresses, p.LocalAddresses, peerPort, p.Endpoint); ok {
			endpoint = selected
		}
		peers = append(peers, maintenance.WGQuickPeer{
			PublicKey:           p.PublicKey,
			AllowedIPs:          p.AllowedIPs,
			Endpoint:            endpoint,
			PersistentKeepalive: p.PersistentKeepalive,
		})
	}
	var mainCIDRs []netip.Prefix
	for _, mainAddress := range mainAddresses {
		if p, err := netip.ParsePrefix(mainAddress); err == nil {
			mainCIDRs = append(mainCIDRs, p)
		} else if a, err := netip.ParseAddr(strings.Split(mainAddress, "/")[0]); err == nil {
			mainCIDRs = append(mainCIDRs, netip.PrefixFrom(a, 24))
		}
	}
	confPath := filepath.Join(configDir, maintenance.DefaultConfigFileName)
	previousConf, prevErr := os.ReadFile(confPath)
	if err := maintenance.WriteWGQuickConfig(
		confPath,
		privKey,
		maintCfg.TunnelAddress,
		listenPort,
		peers,
		maintenance.ValidationOptions{
			TargetOS:       runtime.GOOS,
			TermuxPackage:  os.Getenv("TERMUX_APP__PACKAGE_NAME"),
			MainAgentCIDRs: mainCIDRs,
		},
	); err != nil {
		return nil, err
	}
	newConf, newErr := os.ReadFile(confPath)
	confChanged := prevErr != nil || newErr != nil || !bytes.Equal(previousConf, newConf)
	if maintCfg.DesiredState == "running" || maintCfg.DesiredState == "stopped" {
		if cfg, loadErr := maintenance.LoadConfig(confPath); loadErr == nil {
			tunnels := maintenance.NewTunnelManager()
			status, stErr := tunnels.Status(ctx, cfg)
			currentActive := stErr == nil && status.Active
			if maintCfg.DesiredState == "running" && !currentActive {
				slog.Info("starting support tunnel", "network_id", networkID, "interface", cfg.InterfaceName)
				if startErr := tunnels.Start(ctx, cfg); startErr != nil {
					slog.Error("could not start the support tunnel; check its configuration and system network permissions", "network_id", networkID, "interface", cfg.InterfaceName, "error", startErr)
				} else {
					slog.Info("support tunnel started", "network_id", networkID, "interface", cfg.InterfaceName)
				}
			} else if maintCfg.DesiredState == "running" && currentActive && confChanged {
				slog.Info("reloading support tunnel after config change", "network_id", networkID, "interface", cfg.InterfaceName)
				stopped := false
				reloadErr := tunnels.Stop(ctx, cfg)
				if reloadErr == nil {
					stopped = true
					reloadErr = tunnels.Start(ctx, cfg)
				}
				if reloadErr != nil {
					slog.Error("could not reload the support tunnel; its current state may be unknown", "network_id", networkID, "interface", cfg.InterfaceName, "error", reloadErr)
					if prevErr == nil {
						_ = os.WriteFile(confPath, previousConf, 0o600)
						if stopped {
							if prevCfg, pErr := maintenance.LoadConfig(confPath); pErr == nil {
								_ = tunnels.Start(ctx, prevCfg)
							}
						}
					}
				} else {
					slog.Info("support tunnel reloaded", "network_id", networkID, "interface", cfg.InterfaceName)
				}
			} else if maintCfg.DesiredState == "stopped" && currentActive {
				slog.Info("stopping support tunnel", "network_id", networkID, "interface", cfg.InterfaceName)
				if stopErr := tunnels.Stop(ctx, cfg); stopErr != nil {
					slog.Error("could not stop the support tunnel; it may still be active", "network_id", networkID, "interface", cfg.InterfaceName, "error", stopErr)
				} else {
					slog.Info("support tunnel stopped", "network_id", networkID, "interface", cfg.InterfaceName)
				}
			}
			if afterStatus, afterErr := tunnels.Status(ctx, cfg); afterErr == nil {
				active := afterStatus.Active
				return &active, nil
			}
		} else {
			slog.Warn("could not load the support tunnel configuration; check that the file is valid and readable", "network_id", networkID, "path", confPath, "error", loadErr)
		}
	}
	return nil, nil
}

var errServiceRetainedCandidate = errors.New("service retained an earlier endpoint candidate")

func resolveMaintenancePortAndEndpoint(ctx context.Context, preferredPort int, maintActive *bool, candidate *serviceapi.EndpointCandidate, previous registeredPeer) (int, string) {
	if preferredPort <= 0 || preferredPort > 65535 {
		preferredPort = 51821
	}
	if maintActive == nil || !*maintActive {
		for _, port := range []int{preferredPort, 0} {
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			mapped, err := stunprobe.ProbeContext(probeCtx, port, "")
			cancel()
			if err != nil {
				continue
			}
			chosenPort := port
			if chosenPort == 0 {
				if localAP, lErr := netip.ParseAddrPort(mapped.LocalAddress); lErr == nil && localAP.Port() > 0 {
					chosenPort = int(localAP.Port())
				}
			}
			if chosenPort > 0 && mapped.MappedPort > 0 && mapped.MappedPort <= 65535 {
				if addr, parseErr := netip.ParseAddr(mapped.MappedIP); parseErr == nil {
					return chosenPort, netip.AddrPortFrom(addr, uint16(mapped.MappedPort)).String()
				}
			}
		}
	}
	if previous.MaintenanceEndpoint != "" {
		if prevAP, err := netip.ParseAddrPort(previous.MaintenanceEndpoint); err == nil && prevAP.Port() > 0 {
			if candidate != nil {
				if candAP, cErr := netip.ParseAddrPort(candidate.Endpoint); cErr == nil && candAP.Addr().IsValid() {
					return preferredPort, netip.AddrPortFrom(candAP.Addr(), prevAP.Port()).String()
				}
			}
			return preferredPort, prevAP.String()
		}
	}
	if candidate != nil {
		if candAP, err := netip.ParseAddrPort(candidate.Endpoint); err == nil && candAP.Addr().IsValid() {
			return preferredPort, netip.AddrPortFrom(candAP.Addr(), uint16(preferredPort)).String()
		}
	}
	if previous.EndpointCandidate != nil {
		if candAP, err := netip.ParseAddrPort(previous.EndpointCandidate.Endpoint); err == nil && candAP.Addr().IsValid() {
			return preferredPort, netip.AddrPortFrom(candAP.Addr(), uint16(preferredPort)).String()
		}
	}
	return preferredPort, ""
}

func effectiveKeepAlive(desired config.Config, override *int) int {
	if override != nil {
		return *override
	}
	if len(desired.Peers) > 0 {
		return desired.Peers[0].PersistentKeepaliveSeconds
	}
	return defaultPersistentKeepaliveSeconds
}

func endpointCandidatePort(candidate *serviceapi.EndpointCandidate, previous string, listenPort int, localAddresses []string) uint16 {
	if wireGuardEndpoint, err := netip.ParseAddrPort(candidate.WireGuardEndpoint); err == nil && wireGuardEndpoint.Port() > 0 {
		return wireGuardEndpoint.Port()
	}
	endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
	if err != nil {
		return uint16(listenPort)
	}
	if prior, err := netip.ParseAddrPort(previous); err == nil && !configuredAddress(localAddresses, endpoint.Addr()) {
		return prior.Port()
	}
	return uint16(listenPort)
}

func configuredAddress(prefixes []string, address netip.Addr) bool {
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Addr() == address {
			return true
		}
	}
	return false
}
