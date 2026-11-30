package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const nativeEndpointTest = "PEERIMETER_NATIVE_ENDPOINT_TEST"

func TestNativeLinuxEndpointRecovery(t *testing.T) {
	if os.Getenv(nativeEndpointTest) != "1" {
		t.Skip("native recovery requires Linux WireGuard and namespace privileges")
	}
	if role := os.Getenv(nativeEndpointTest + "_ROLE"); role != "" {
		runNativeRecoveryPeer(t, role)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	suffix := fmt.Sprint(os.Getpid())
	left, right := "pm-recovery-left-"+suffix, "pm-recovery-right-"+suffix
	leftLink, rightLink := "prl"+suffix, "prr"+suffix
	ip := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v\n%s", args, err, output)
		}
	}
	for _, namespace := range []string{left, right} {
		ip("netns", "add", namespace)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", namespace).Run() })
	}
	ip("link", "add", leftLink, "type", "veth", "peer", "name", rightLink)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", leftLink).Run() })
	for _, side := range []struct{ namespace, link, prefix string }{
		{left, leftLink, "192.0.2.1/24"}, {right, rightLink, "192.0.2.2/24"},
	} {
		ip("link", "set", side.link, "netns", side.namespace)
		ip("-n", side.namespace, "addr", "add", side.prefix, "dev", side.link)
		ip("-n", side.namespace, "link", "set", side.link, "up")
		ip("-n", side.namespace, "link", "set", "lo", "up")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := func(namespace, role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", namespace, binary, "-test.run", "^TestNativeLinuxEndpointRecovery$", "-test.v")
		cmd.Env = append(os.Environ(), nativeEndpointTest+"_ROLE="+role)
		return cmd
	}
	remote := child(right, "right")
	input, err := remote.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := remote.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	remote.Stderr = remote.Stdout
	if err := remote.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = input.Close()
		if err := remote.Wait(); err != nil {
			t.Errorf("receiver exited with error: %v", err)
		}
	}()
	scanner := bufio.NewScanner(output)
	ready := false
	for scanner.Scan() {
		if scanner.Text() == "recovery peer ready" {
			ready = true
			break
		}
		t.Log(scanner.Text())
	}
	if !ready {
		t.Fatalf("receiver did not start: %v", scanner.Err())
	}
	if output, err := child(left, "left").CombinedOutput(); err != nil {
		t.Fatalf("native recovery did not verify: %v\n%s", err, output)
	}
}

func runNativeRecoveryPeer(t *testing.T, role string) {
	leftKey, rightKey := wgtypes.Key{1, 2, 3}, wgtypes.Key{4, 5, 6}
	key, peerKey := leftKey, rightKey
	localAddress, peerAddress, endpoint := "10.216.254.1/32", "10.216.254.2/32", "192.0.2.99:51821"
	listen := 51820
	if role == "right" {
		key, peerKey = rightKey, leftKey
		localAddress, peerAddress, endpoint = peerAddress, localAddress, "192.0.2.1:51820"
		listen = 51821
	}
	desired := platform.Desired{InterfaceName: "pm-recovery", PrivateKey: key, Config: config.Config{
		Version: 1, Mode: "static", Network: config.Network{ID: "recovery-test", Name: "Recovery test"},
		Interface: config.Interface{Address: []string{localAddress}, ListenPort: listen, PrivateKeyFile: "test.key"},
		Peers:     []config.Peer{{Name: "remote", PublicKey: peerKey.PublicKey().String(), AllowedIPs: []string{peerAddress}, Endpoint: endpoint}},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	session, err := platform.Native().Start(ctx, desired)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if role == "right" {
		fmt.Println("recovery peer ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	stun := recoverySTUNFixture(t)
	candidate, err := stunprobe.ProbeContext(ctx, 0, stun)
	if err != nil || candidate.MappedPort != 42000 {
		t.Fatalf("local STUN fixture response = %+v, %v", candidate, err)
	}
	runner := &managedRunner{session: session, desired: desired, currentDesired: desired}
	target := net.JoinHostPort(candidate.MappedIP, "51821")
	results, err := runner.Recover(ctx, []RecoveryPeer{{Name: "remote", Endpoint: target, AttemptID: "native-recovery"}})
	if err != nil || results["remote"].Result != "verified" || results["remote"].Endpoint != target {
		t.Fatalf("recovery result = %+v, %v", results, err)
	}
}

func recoverySTUNFixture(t *testing.T) string {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		request := make([]byte, 20)
		n, source, err := server.ReadFromUDP(request)
		if err != nil || n != len(request) {
			return
		}
		response := make([]byte, 32)
		copy(response, request)
		binary.BigEndian.PutUint16(response[:2], 0x0101)
		binary.BigEndian.PutUint16(response[2:4], 12)
		binary.BigEndian.PutUint16(response[20:22], 0x0020)
		binary.BigEndian.PutUint16(response[22:24], 8)
		response[25] = 1
		binary.BigEndian.PutUint16(response[26:28], 42000^0x2112)
		for i, octet := range [4]byte{192, 0, 2, 2} {
			response[28+i] = octet ^ request[4+i]
		}
		_, _ = server.WriteToUDP(response, source)
	}()
	return server.LocalAddr().String()
}
