package stunbind

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestBindSharesRequestedPortForSTUNAndWireGuardTraffic(t *testing.T) {
	fixture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("start local STUN fixture: %v", err)
	}
	defer fixture.Close()
	fixtureAddress := fixture.LocalAddr().(*net.UDPAddr).AddrPort()

	requestedPort := availableUDP4Port(t)
	bind := New(nil)
	receivers, actualPort, err := bind.Open(requestedPort)
	if err != nil {
		t.Fatalf("open shared UDP bind on port %d: %v", requestedPort, err)
	}
	if actualPort != requestedPort {
		t.Fatalf("bind opened port %d, want requested port %d", actualPort, requestedPort)
	}

	packets := make(chan receivedWireGuardPacket, len(receivers))
	var receiverDone []chan struct{}
	defer func() {
		_ = bind.Close()
		for _, done := range receiverDone {
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("WireGuard receiver did not stop after Bind.Close")
			}
		}
	}()
	for _, receive := range receivers {
		done := make(chan struct{})
		receiverDone = append(receiverDone, done)
		go runReceiver(receive, packets, done)
	}

	type observedRequest struct {
		source      netip.AddrPort
		transaction [12]byte
		err         error
	}
	observed := make(chan observedRequest, 1)
	go func() {
		request := make([]byte, 64)
		n, source, readErr := fixture.ReadFromUDPAddrPort(request)
		if readErr != nil {
			observed <- observedRequest{err: readErr}
			return
		}
		if n < stunHeaderSize || binary.BigEndian.Uint16(request[:2]) != stunBindingRequest {
			observed <- observedRequest{err: errors.New("shared bind sent an invalid STUN Binding request")}
			return
		}
		var transaction [12]byte
		copy(transaction[:], request[8:20])
		response := bindingSuccessResponse(source, transaction)
		if _, writeErr := fixture.WriteToUDPAddrPort(response, source); writeErr != nil {
			observed <- observedRequest{err: writeErr}
			return
		}
		observed <- observedRequest{source: source, transaction: transaction}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	mapped, err := bind.ProbeMappedAddress(ctx, fixtureAddress.String())
	if err != nil {
		t.Fatalf("probe through shared WireGuard bind: %v", err)
	}
	request := <-observed
	if request.err != nil {
		t.Fatalf("local STUN fixture: %v", request.err)
	}
	if request.source.Port() != requestedPort {
		t.Fatalf("STUN source port is %d, want requested WireGuard port %d", request.source.Port(), requestedPort)
	}
	if mapped != request.source {
		t.Fatalf("mapped endpoint is %s, want fixture-observed source %s", mapped, request.source)
	}
	if mapped.Port() != requestedPort {
		t.Fatalf("mapped port is %d, want requested WireGuard port %d", mapped.Port(), requestedPort)
	}

	select {
	case packet := <-packets:
		t.Fatalf("STUN response escaped demultiplexing and reached WireGuard: %x from %s", packet.data, packet.endpoint)
	default:
	}

	wireGuardPacket := []byte{0x04, 0x00, 0x00, 0x00, 0x57, 0x47}
	if _, err := fixture.WriteToUDPAddrPort(wireGuardPacket, request.source); err != nil {
		t.Fatalf("send WireGuard-like datagram: %v", err)
	}
	select {
	case packet := <-packets:
		if string(packet.data) != string(wireGuardPacket) {
			t.Fatalf("received payload %x, want %x", packet.data, wireGuardPacket)
		}
		if packet.endpoint.DstToString() != fixtureAddress.String() {
			t.Fatalf("received endpoint %s, want %s", packet.endpoint.DstToString(), fixtureAddress)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WireGuard-like datagram was not delivered by ReceiveFunc")
	}
}

func TestWireGuardDeviceProbesSTUNFromConfiguredListenPort(t *testing.T) {
	fixture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("start local STUN fixture: %v", err)
	}
	defer fixture.Close()
	fixtureAddress := fixture.LocalAddr().(*net.UDPAddr).AddrPort()

	requestedPort := availableUDP4Port(t)
	bind := New(nil)
	tunDevice, _, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("192.0.2.2")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("create in-memory WireGuard TUN: %v", err)
	}
	wgDevice := device.NewDevice(tunDevice, bind, device.NewLogger(device.LogLevelSilent, ""))
	defer wgDevice.Close()
	if err := wgDevice.IpcSet("private_key=" + strings.Repeat("11", 32) + "\nlisten_port=" + strconv.Itoa(int(requestedPort)) + "\n"); err != nil {
		t.Fatalf("configure WireGuard device: %v", err)
	}
	if err := wgDevice.Up(); err != nil {
		t.Fatalf("start WireGuard device: %v", err)
	}

	type observedRequest struct {
		source netip.AddrPort
		err    error
	}
	observed := make(chan observedRequest, 1)
	go func() {
		request := make([]byte, 64)
		n, source, readErr := fixture.ReadFromUDPAddrPort(request)
		if readErr != nil {
			observed <- observedRequest{err: readErr}
			return
		}
		if n < stunHeaderSize || binary.BigEndian.Uint16(request[:2]) != stunBindingRequest {
			observed <- observedRequest{err: errors.New("WireGuard device bind sent an invalid STUN Binding request")}
			return
		}
		var transaction [12]byte
		copy(transaction[:], request[8:20])
		if _, writeErr := fixture.WriteToUDPAddrPort(bindingSuccessResponse(source, transaction), source); writeErr != nil {
			observed <- observedRequest{err: writeErr}
			return
		}
		observed <- observedRequest{source: source}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	mapped, err := bind.ProbeMappedAddress(ctx, fixtureAddress.String())
	if err != nil {
		t.Fatalf("probe through active WireGuard device bind: %v", err)
	}
	request := <-observed
	if request.err != nil {
		t.Fatalf("local STUN fixture: %v", request.err)
	}
	if request.source.Port() != requestedPort {
		t.Fatalf("device STUN source port is %d, want configured listen_port %d", request.source.Port(), requestedPort)
	}
	if mapped != request.source {
		t.Fatalf("mapped endpoint is %s, want fixture-observed source %s", mapped, request.source)
	}
	configuration, err := wgDevice.IpcGet()
	if err != nil {
		t.Fatalf("read WireGuard device configuration: %v", err)
	}
	if !strings.Contains(configuration, "listen_port="+strconv.Itoa(int(requestedPort))+"\n") {
		t.Fatalf("WireGuard device configuration does not report listen_port %d", requestedPort)
	}
}

type receivedWireGuardPacket struct {
	data     []byte
	endpoint conn.Endpoint
}

func runReceiver(receive conn.ReceiveFunc, packets chan<- receivedWireGuardPacket, done chan<- struct{}) {
	defer close(done)
	buffer := make([]byte, 65535)
	for {
		sizes := make([]int, 1)
		endpoints := make([]conn.Endpoint, 1)
		n, err := receive([][]byte{buffer}, sizes, endpoints)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			packets <- receivedWireGuardPacket{
				data:     append([]byte(nil), buffer[:sizes[i]]...),
				endpoint: endpoints[i],
			}
		}
	}
}

func availableUDP4Port(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("reserve a local UDP port: %v", err)
	}
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatalf("release reserved UDP port: %v", err)
	}
	return port
}

func bindingSuccessResponse(source netip.AddrPort, transaction [12]byte) []byte {
	response := make([]byte, stunHeaderSize+12)
	binary.BigEndian.PutUint16(response[:2], stunBindingSuccess)
	binary.BigEndian.PutUint16(response[2:4], 12)
	binary.BigEndian.PutUint32(response[4:8], stunMagicCookie)
	copy(response[8:20], transaction[:])
	binary.BigEndian.PutUint16(response[20:22], stunXORMappedAddress)
	binary.BigEndian.PutUint16(response[22:24], 8)
	response[25] = 1 // IPv4 address family.
	binary.BigEndian.PutUint16(response[26:28], source.Port()^uint16(stunMagicCookie>>16))
	address := source.Addr().As4()
	cookie := make([]byte, 4)
	binary.BigEndian.PutUint32(cookie, stunMagicCookie)
	for index := range address {
		response[28+index] = address[index] ^ cookie[index]
	}
	return response
}
