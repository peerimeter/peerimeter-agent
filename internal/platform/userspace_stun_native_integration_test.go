//go:build linux || darwin || windows

package platform

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
)

const (
	nativeUserspaceSTUNTestEnv = "PEERIMETER_NATIVE_USERSPACE_STUN_TEST"
	stunMagicCookie            = 0x2112a442
	stunBindingRequest         = 0x0001
	stunBindingSuccess         = 0x0101
	stunXORMappedAddress       = 0x0020
)

func TestNativeUserspaceSessionProbesSTUNFromWireGuardPort(t *testing.T) {
	if os.Getenv(nativeUserspaceSTUNTestEnv) != "1" {
		t.Skipf("set %s=1 to run the privileged native userspace STUN integration test", nativeUserspaceSTUNTestEnv)
	}

	fixture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("start local STUN fixture: %v", err)
	}
	defer fixture.Close()

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test WireGuard key: %v", err)
	}
	var key [32]byte
	copy(key[:], privateKey.Bytes())
	listenPort, err := availableIntegrationUDPPort()
	if err != nil {
		t.Fatalf("reserve a WireGuard UDP port: %v", err)
	}

	configID, err := randomIntegrationID()
	if err != nil {
		t.Fatalf("generate unique native test network ID: %v", err)
	}
	desired := Desired{
		Config: config.Config{
			Version: 1,
			Mode:    "static",
			Network: config.Network{ID: configID, Name: "userspace-stun-ci"},
			Interface: config.Interface{
				PrivateKeyFile: "unused-test-key",
				Address:        []string{"198.18.255.1/32"},
				ListenPort:     listenPort,
			},
		},
		PrivateKey: key,
	}
	if runtime.GOOS == "linux" {
		desired.InterfaceName = "pmstun" + configID[len(configID)-6:]
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	session, err := startNativeUserspaceSession(ctx, &desired)
	if err != nil {
		t.Fatalf("start native userspace tunnel session: %v", err)
	}
	t.Cleanup(func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer closeCancel()
		if err := session.Close(closeCtx); err != nil {
			t.Errorf("close native userspace tunnel session: %v", err)
		}
	})

	snapshot, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatalf("read native userspace tunnel snapshot: %v", err)
	}
	if snapshot.ListenPort != desired.Config.Interface.ListenPort {
		t.Fatalf("native userspace listen port is %d, want %d", snapshot.ListenPort, desired.Config.Interface.ListenPort)
	}
	prober, ok := session.(MappedEndpointProber)
	if !ok {
		t.Fatalf("native %s userspace session does not expose active-socket STUN probing", runtime.GOOS)
	}

	observed := make(chan netip.AddrPort, 1)
	fixtureErrors := make(chan error, 1)
	go serveOneSTUNRequest(fixture, observed, fixtureErrors)
	mapped, err := prober.ProbeMappedAddress(ctx, fixture.LocalAddr().String())
	if err != nil {
		t.Fatalf("probe local STUN fixture through active userspace session: %v", err)
	}
	select {
	case source := <-observed:
		if source.Port() != uint16(desired.Config.Interface.ListenPort) {
			t.Fatalf("STUN fixture observed UDP source port %d, want WireGuard listen port %d", source.Port(), desired.Config.Interface.ListenPort)
		}
		if mapped != source {
			t.Fatalf("active session mapped endpoint is %s, fixture observed %s", mapped, source)
		}
	case err := <-fixtureErrors:
		t.Fatalf("local STUN fixture: %v", err)
	case <-ctx.Done():
		t.Fatal("local STUN fixture did not receive a request")
	}
}

func startNativeUserspaceSession(ctx context.Context, desired *Desired) (Session, error) {
	const maxBindAttempts = 3
	for attempt := 0; attempt < maxBindAttempts; attempt++ {
		session, err := Userspace().Start(ctx, *desired)
		if err == nil {
			return session, nil
		}
		if !isIntegrationAddressInUse(err) || attempt == maxBindAttempts-1 {
			return nil, err
		}
		port, err := availableIntegrationUDPPort()
		if err != nil {
			return nil, fmt.Errorf("select a replacement WireGuard UDP port after a bind collision: %w", err)
		}
		desired.Config.Interface.ListenPort = port
	}
	return nil, errors.New("native userspace tunnel did not start")
}

func availableIntegrationUDPPort() (int, error) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return 0, err
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func randomIntegrationID() (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("ci-%x", suffix), nil
}

func serveOneSTUNRequest(fixture *net.UDPConn, observed chan<- netip.AddrPort, fixtureErrors chan<- error) {
	request := make([]byte, 64)
	n, source, err := fixture.ReadFromUDPAddrPort(request)
	if err != nil {
		fixtureErrors <- err
		return
	}
	if n < 20 || binary.BigEndian.Uint16(request[:2]) != stunBindingRequest || binary.BigEndian.Uint32(request[4:8]) != stunMagicCookie {
		fixtureErrors <- errors.New("received an invalid STUN Binding request")
		return
	}
	var transaction [12]byte
	copy(transaction[:], request[8:20])
	response, err := stunBindingResponse(source, transaction)
	if err != nil {
		fixtureErrors <- err
		return
	}
	if _, err := fixture.WriteToUDPAddrPort(response, source); err != nil {
		fixtureErrors <- err
		return
	}
	observed <- source
}

func stunBindingResponse(source netip.AddrPort, transaction [12]byte) ([]byte, error) {
	if !source.Addr().Is4() {
		return nil, errors.New("local STUN fixture only supports IPv4")
	}
	response := make([]byte, 32)
	binary.BigEndian.PutUint16(response[:2], stunBindingSuccess)
	binary.BigEndian.PutUint16(response[2:4], 12)
	binary.BigEndian.PutUint32(response[4:8], stunMagicCookie)
	copy(response[8:20], transaction[:])
	binary.BigEndian.PutUint16(response[20:22], stunXORMappedAddress)
	binary.BigEndian.PutUint16(response[22:24], 8)
	response[25] = 1
	binary.BigEndian.PutUint16(response[26:28], source.Port()^uint16(stunMagicCookie>>16))
	address := source.Addr().As4()
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
	for index := range address {
		response[28+index] = address[index] ^ cookie[index]
	}
	return response, nil
}
