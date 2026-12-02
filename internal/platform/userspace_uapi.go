package platform

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"golang.zx2c4.com/wireguard/device"
)

func userspaceIPC(previous, next Desired) string {
	var output strings.Builder
	if previous.PrivateKey != next.PrivateKey {
		fmt.Fprintf(&output, "private_key=%x\n", next.PrivateKey)
	}
	if previous.Config.Interface.ListenPort != next.Config.Interface.ListenPort {
		fmt.Fprintf(&output, "listen_port=%d\n", next.Config.Interface.ListenPort)
	}
	oldPeers := make(map[string]config.Peer, len(previous.Config.Peers))
	wanted := make(map[string]bool, len(next.Config.Peers))
	for _, peer := range previous.Config.Peers {
		oldPeers[peer.PublicKey] = peer
	}
	for _, peer := range next.Config.Peers {
		wanted[peer.PublicKey] = true
	}
	for _, peer := range previous.Config.Peers {
		if !wanted[peer.PublicKey] {
			fmt.Fprintf(&output, "public_key=%s\nremove=true\n", publicKeyHex(peer.PublicKey))
		}
	}
	for _, peer := range next.Config.Peers {
		old, exists := oldPeers[peer.PublicKey]
		allowedChanged := !slices.Equal(old.AllowedIPs, peer.AllowedIPs)
		if exists && old.Endpoint == peer.Endpoint && old.PersistentKeepaliveSeconds == peer.PersistentKeepaliveSeconds && !allowedChanged {
			continue
		}
		fmt.Fprintf(&output, "public_key=%s\n", publicKeyHex(peer.PublicKey))
		if !exists || old.Endpoint != peer.Endpoint {
			fmt.Fprintf(&output, "endpoint=%s\n", peer.Endpoint)
		}
		if !exists || old.PersistentKeepaliveSeconds != peer.PersistentKeepaliveSeconds {
			fmt.Fprintf(&output, "persistent_keepalive_interval=%d\n", peer.PersistentKeepaliveSeconds)
		}
		if !exists || allowedChanged {
			output.WriteString("replace_allowed_ips=true\n")
			for _, prefix := range peer.AllowedIPs {
				fmt.Fprintf(&output, "allowed_ip=%s\n", prefix)
			}
		}
	}
	return output.String()
}

func userspaceFullIPC(desired Desired) string {
	var output strings.Builder
	fmt.Fprintf(&output, "private_key=%x\nlisten_port=%d\nreplace_peers=true\n", desired.PrivateKey, desired.Config.Interface.ListenPort)
	for _, peer := range desired.Config.Peers {
		fmt.Fprintf(&output, "public_key=%s\nendpoint=%s\nreplace_allowed_ips=true\n", publicKeyHex(peer.PublicKey), peer.Endpoint)
		fmt.Fprintf(&output, "persistent_keepalive_interval=%d\n", peer.PersistentKeepaliveSeconds)
		for _, prefix := range peer.AllowedIPs {
			fmt.Fprintf(&output, "allowed_ip=%s\n", prefix)
		}
	}
	return output.String()
}

func userspaceRollbackIPC(device *device.Device, previous, attempted Desired) (string, error) {
	rollback := cloneDesired(previous)
	portChanged := previous.Config.Interface.ListenPort != attempted.Config.Interface.ListenPort
	if portChanged {
		raw, err := device.IpcGet()
		if err != nil {
			return "", errors.New("cannot read active WireGuard listen port for rollback")
		}
		_, listenPort, err := userspacePublicInterface(raw)
		if err != nil {
			return "", err
		}
		rollback.Config.Interface.ListenPort = listenPort
	}
	return userspaceRollbackIPCMessage(attempted, rollback, portChanged), nil
}

func userspaceRollbackIPCMessage(attempted, rollback Desired, portChanged bool) string {
	rollbackIPC := userspaceIPC(attempted, rollback)
	if portChanged && rollback.Config.Interface.ListenPort == attempted.Config.Interface.ListenPort {
		rollbackIPC = "listen_port=" + strconv.Itoa(rollback.Config.Interface.ListenPort) + "\n" + rollbackIPC
	}
	return rollbackIPC
}

func userspacePublicState(raw string) ([]PeerState, error) {
	peers := []PeerState{}
	var peer *PeerState
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key == "public_key" {
			decoded, err := hex.DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return nil, errors.New("invalid public WireGuard state")
			}
			peers = append(peers, PeerState{PublicKey: base64.StdEncoding.EncodeToString(decoded)})
			peer = &peers[len(peers)-1]
		} else if peer != nil {
			if err := applyUserspacePeerField(peer, key, value); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].PublicKey < peers[j].PublicKey })
	return peers, nil
}

func applyUserspacePeerField(peer *PeerState, key, value string) error {
	switch key {
	case "allowed_ip":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return errors.New("invalid public WireGuard route state")
		}
		peer.AllowedIPs = append(peer.AllowedIPs, prefix.String())
	case "persistent_keepalive_interval":
		seconds, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return errors.New("invalid public WireGuard keepalive state")
		}
		peer.PersistentKeepaliveSeconds = int(seconds)
	case "endpoint":
		if _, err := netip.ParseAddrPort(value); err != nil {
			return errors.New("invalid public WireGuard endpoint state")
		}
		peer.Endpoint = value
	case "rx_bytes", "tx_bytes":
		count, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return errors.New("invalid WireGuard traffic counter")
		}
		if key == "rx_bytes" {
			peer.ReceivedBytes = count
		} else {
			peer.SentBytes = count
		}
	case "last_handshake_time_sec":
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seconds < 0 {
			return errors.New("invalid WireGuard handshake timestamp")
		}
		if seconds != 0 {
			peer.LastHandshake = time.Unix(seconds, 0)
		}
	case "last_handshake_time_nsec":
		nanoseconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || nanoseconds < 0 || nanoseconds >= int64(time.Second) {
			return errors.New("invalid WireGuard handshake timestamp")
		}
		if !peer.LastHandshake.IsZero() {
			peer.LastHandshake = peer.LastHandshake.Add(time.Duration(nanoseconds))
		}
	}
	return nil
}

func userspacePublicInterface(raw string) (string, int, error) {
	var publicKey string
	var listenPort int
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key == "public_key" {
			break
		}
		switch key {
		case "private_key":
			privateBytes, err := hex.DecodeString(value)
			if err != nil || len(privateBytes) != 32 {
				return "", 0, errors.New("invalid embedded interface key state")
			}
			privateKey, err := ecdh.X25519().NewPrivateKey(privateBytes)
			if err != nil {
				return "", 0, errors.New("invalid embedded interface key state")
			}
			publicKey = base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
		case "listen_port":
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return "", 0, errors.New("invalid embedded listen port state")
			}
			listenPort = int(port)
		}
	}
	return publicKey, listenPort, nil
}

func publicKeyHex(key string) string {
	decoded, _ := base64.StdEncoding.DecodeString(key)
	return hex.EncodeToString(decoded)
}
