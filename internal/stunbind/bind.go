// Package stunbind adds STUN endpoint discovery to the UDP bind used by WireGuard.
package stunbind

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	stunMagicCookie      uint32 = 0x2112A442
	stunBindingRequest   uint16 = 0x0001
	stunBindingSuccess   uint16 = 0x0101
	stunXORMappedAddress uint16 = 0x0020
	stunHeaderSize              = 20
)

type SocketProtector func(fd uintptr) error

type Bind struct {
	mu        sync.RWMutex
	sockets   []*udpSocket
	localPort uint16
	protect   SocketProtector

	pendingMu sync.Mutex
	pending   map[[12]byte]pendingProbe
}

type udpSocket struct {
	conn *net.UDPConn
	ipv4 bool
	port uint16
}

type pendingProbe struct {
	server netip.AddrPort
	result chan probeResult
}

type probeResult struct {
	mapped netip.AddrPort
	err    error
}

type endpoint struct {
	address netip.AddrPort
}

func New(protect SocketProtector) *Bind {
	return &Bind{protect: protect}
}

func (bind *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if len(bind.sockets) != 0 {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	var sockets []*udpSocket
	actualPort := int(port)
	for _, network := range []string{"udp4", "udp6"} {
		local := &net.UDPAddr{Port: actualPort}
		socket, err := net.ListenUDP(network, local)
		if err != nil {
			if !isAddressFamilyUnavailable(err) {
				closeSockets(sockets)
				return nil, 0, fmt.Errorf("open %s WireGuard UDP socket: %w", network, err)
			}
			continue
		}
		port := socket.LocalAddr().(*net.UDPAddr).Port
		if actualPort == 0 {
			actualPort = port
		} else if port != actualPort {
			socket.Close()
			closeSockets(sockets)
			return nil, 0, errors.New("IPv4 and IPv6 WireGuard sockets bound different ports")
		}
		if bind.protect != nil {
			fd, err := socketDescriptor(socket)
			if err == nil {
				err = bind.protect(fd)
			}
			if err != nil {
				socket.Close()
				closeSockets(sockets)
				return nil, 0, fmt.Errorf("protect %s WireGuard UDP socket: %w", network, err)
			}
		}
		sockets = append(sockets, &udpSocket{conn: socket, ipv4: network == "udp4", port: uint16(port)})
	}
	if len(sockets) == 0 {
		return nil, 0, errors.New("cannot open an IPv4 or IPv6 WireGuard UDP socket")
	}
	bind.sockets = sockets
	bind.localPort = uint16(actualPort)
	if bind.pending == nil {
		bind.pending = make(map[[12]byte]pendingProbe)
	}
	receivers := make([]conn.ReceiveFunc, 0, len(sockets))
	for _, socket := range sockets {
		receivers = append(receivers, bind.receive(socket))
	}
	return receivers, bind.localPort, nil
}

func (bind *Bind) Close() error {
	bind.mu.Lock()
	sockets := bind.sockets
	bind.sockets = nil
	bind.localPort = 0
	bind.mu.Unlock()

	bind.pendingMu.Lock()
	for transaction, probe := range bind.pending {
		delete(bind.pending, transaction)
		probe.result <- probeResult{err: net.ErrClosed}
	}
	bind.pendingMu.Unlock()

	var failures []error
	for _, socket := range sockets {
		if err := socket.conn.Close(); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (bind *Bind) SetMark(mark uint32) error {
	if mark == 0 {
		return nil
	}
	return errors.New("socket marks are unsupported by the userspace WireGuard bind")
}

func (bind *Bind) Send(packets [][]byte, destination conn.Endpoint) error {
	peer, ok := destination.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	bind.mu.RLock()
	socket := bind.socketFor(peer.address.Addr())
	bind.mu.RUnlock()
	if socket == nil {
		return syscall.EAFNOSUPPORT
	}
	remote := net.UDPAddrFromAddrPort(peer.address)
	for _, packet := range packets {
		if _, err := socket.conn.WriteToUDP(packet, remote); err != nil {
			return err
		}
	}
	return nil
}

func (bind *Bind) ParseEndpoint(value string) (conn.Endpoint, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || !address.IsValid() || address.Port() == 0 {
		return nil, fmt.Errorf("invalid UDP endpoint %q", value)
	}
	return &endpoint{address: address}, nil
}

func (bind *Bind) BatchSize() int { return 1 }

func (bind *Bind) ProbeMappedAddress(ctx context.Context, server string) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse STUN server: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errors.New("STUN server has no valid UDP port")
	}
	addresses := make([]netip.Addr, 0, 2)
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = append(addresses, address)
	} else {
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("resolve STUN server: %w", err)
		}
	}
	sort.SliceStable(addresses, func(i, j int) bool { return addresses[i].Unmap().Is4() && !addresses[j].Unmap().Is4() })
	var failures []error
	for _, address := range addresses {
		address = address.Unmap()
		endpoint := netip.AddrPortFrom(address, uint16(port))
		if !endpoint.IsValid() {
			continue
		}
		mapped, probeErr := bind.probeMappedAddress(ctx, endpoint)
		if probeErr == nil {
			return mapped, nil
		}
		if ctx.Err() != nil {
			return netip.AddrPort{}, ctx.Err()
		}
		failures = append(failures, probeErr)
	}
	if len(failures) == 0 {
		return netip.AddrPort{}, errors.New("STUN server has no address family available on the WireGuard socket")
	}
	return netip.AddrPort{}, errors.Join(failures...)
}

func (bind *Bind) probeMappedAddress(ctx context.Context, address netip.AddrPort) (netip.AddrPort, error) {
	probeContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var transaction [12]byte
	if _, err := rand.Read(transaction[:]); err != nil {
		return netip.AddrPort{}, errors.New("create STUN transaction ID")
	}
	request := makeBindingRequest(transaction)
	result := make(chan probeResult, 1)
	bind.pendingMu.Lock()
	bind.pending[transaction] = pendingProbe{server: address, result: result}
	bind.pendingMu.Unlock()
	defer func() {
		bind.pendingMu.Lock()
		delete(bind.pending, transaction)
		bind.pendingMu.Unlock()
	}()
	if err := bind.Send([][]byte{request}, &endpoint{address: address}); err != nil {
		return netip.AddrPort{}, fmt.Errorf("send STUN request through WireGuard UDP socket: %w", err)
	}
	select {
	case response := <-result:
		return response.mapped, response.err
	case <-probeContext.Done():
		return netip.AddrPort{}, probeContext.Err()
	}
}

func (bind *Bind) receive(socket *udpSocket) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		if len(packets) == 0 || len(sizes) == 0 || len(endpoints) == 0 {
			return 0, errors.New("WireGuard receive buffers are empty")
		}
		for {
			n, source, err := socket.conn.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			if bind.deliverSTUN(packets[0][:n], source) {
				continue
			}
			sizes[0] = n
			endpoints[0] = &endpoint{address: source}
			return 1, nil
		}
	}
}

func (bind *Bind) deliverSTUN(packet []byte, source netip.AddrPort) bool {
	transaction, mapped, err := parseBindingResponse(packet)
	if err != nil {
		return false
	}
	bind.pendingMu.Lock()
	probe, ok := bind.pending[transaction]
	if ok && probe.server == source {
		delete(bind.pending, transaction)
		probe.result <- probeResult{mapped: mapped}
	}
	bind.pendingMu.Unlock()
	return ok && probe.server == source
}

func (bind *Bind) socketFor(address netip.Addr) *udpSocket {
	for _, socket := range bind.sockets {
		if socket.ipv4 == address.Unmap().Is4() {
			return socket
		}
	}
	return nil
}

func (address *endpoint) ClearSrc()           {}
func (address *endpoint) SrcToString() string { return "" }
func (address *endpoint) DstToString() string { return address.address.String() }
func (address *endpoint) DstToBytes() []byte {
	encoded, _ := address.address.MarshalBinary()
	return encoded
}
func (address *endpoint) DstIP() netip.Addr { return address.address.Addr() }
func (address *endpoint) SrcIP() netip.Addr { return netip.Addr{} }

func makeBindingRequest(transaction [12]byte) []byte {
	request := make([]byte, stunHeaderSize)
	binary.BigEndian.PutUint16(request[0:2], stunBindingRequest)
	binary.BigEndian.PutUint32(request[4:8], stunMagicCookie)
	copy(request[8:20], transaction[:])
	return request
}

func parseBindingResponse(packet []byte) ([12]byte, netip.AddrPort, error) {
	var transaction [12]byte
	if len(packet) < stunHeaderSize || binary.BigEndian.Uint16(packet[:2]) != stunBindingSuccess ||
		binary.BigEndian.Uint32(packet[4:8]) != stunMagicCookie {
		return transaction, netip.AddrPort{}, errors.New("not a STUN Binding success response")
	}
	copy(transaction[:], packet[8:20])
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if length%4 != 0 || length > len(packet)-stunHeaderSize {
		return transaction, netip.AddrPort{}, errors.New("malformed STUN response")
	}
	attributes := packet[stunHeaderSize : stunHeaderSize+length]
	for len(attributes) >= 4 {
		typ := binary.BigEndian.Uint16(attributes[:2])
		size := int(binary.BigEndian.Uint16(attributes[2:4]))
		padded := (size + 3) &^ 3
		if size > len(attributes)-4 || padded > len(attributes)-4 {
			return transaction, netip.AddrPort{}, errors.New("malformed STUN attribute")
		}
		value := attributes[4 : 4+size]
		if typ == stunXORMappedAddress {
			mapped, err := decodeXORMappedAddress(value, transaction)
			return transaction, mapped, err
		}
		attributes = attributes[4+padded:]
	}
	return transaction, netip.AddrPort{}, errors.New("STUN response has no XOR-MAPPED-ADDRESS")
}

func decodeXORMappedAddress(value []byte, transaction [12]byte) (netip.AddrPort, error) {
	if len(value) < 8 {
		return netip.AddrPort{}, errors.New("malformed STUN XOR-MAPPED-ADDRESS")
	}
	port := binary.BigEndian.Uint16(value[2:4]) ^ uint16(stunMagicCookie>>16)
	switch value[1] {
	case 1:
		if len(value) != 8 {
			return netip.AddrPort{}, errors.New("malformed IPv4 STUN address")
		}
		var bytes [4]byte
		binary.BigEndian.PutUint32(bytes[:], stunMagicCookie)
		for index := range bytes {
			bytes[index] ^= value[4+index]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(bytes), port), nil
	case 2:
		if len(value) != 20 {
			return netip.AddrPort{}, errors.New("malformed IPv6 STUN address")
		}
		var bytes [16]byte
		binary.BigEndian.PutUint32(bytes[:4], stunMagicCookie)
		copy(bytes[4:], transaction[:])
		for index := range bytes {
			bytes[index] ^= value[4+index]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(bytes), port), nil
	default:
		return netip.AddrPort{}, errors.New("unsupported STUN address family")
	}
}

func socketDescriptor(socket *net.UDPConn) (uintptr, error) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return 0, err
	}
	var descriptor uintptr
	if err := raw.Control(func(fd uintptr) { descriptor = fd }); err != nil {
		return 0, err
	}
	return descriptor, nil
}

func closeSockets(sockets []*udpSocket) {
	for _, socket := range sockets {
		_ = socket.conn.Close()
	}
}

func isAddressFamilyUnavailable(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

var _ conn.Bind = (*Bind)(nil)
var _ conn.Endpoint = (*endpoint)(nil)
var _ interface {
	ProbeMappedAddress(context.Context, string) (netip.AddrPort, error)
} = (*Bind)(nil)
