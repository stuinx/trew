package dns

import (
	"context"
	"errors"
	"net"
	"syscall"
)

func listenUDP(addr string) (net.PacketConn, error) {
	cfg := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var socketErr error
		err := raw.Control(func(fd uintptr) {
			socketErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
			ipv6Err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
			if !errors.Is(ipv6Err, syscall.ENOPROTOOPT) {
				socketErr = errors.Join(socketErr, ipv6Err)
			}
		})
		return errors.Join(err, socketErr)
	}}
	return cfg.ListenPacket(context.Background(), "udp", addr)
}

func readUDP(pc net.PacketConn, payload, control []byte) (int, net.Addr, []byte, error) {
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		n, peer, err := pc.ReadFrom(payload)
		return n, peer, nil, err
	}
	n, size, _, peer, err := conn.ReadMsgUDP(payload, control)
	if err != nil {
		return 0, nil, nil, err
	}
	messages, _ := syscall.ParseSocketControlMessage(control[:size])
	offset := 0
	for _, msg := range messages {
		length := syscall.CmsgSpace(len(msg.Data))
		switch {
		case msg.Header.Level == syscall.IPPROTO_IP && msg.Header.Type == syscall.IP_PKTINFO && len(msg.Data) == 12:
			// Use the received local address as the reply's source, including 127.0.0.53.
			clear(msg.Data[:4])
			return n, peer, control[offset : offset+length], nil
		case msg.Header.Level == syscall.IPPROTO_IPV6 && msg.Header.Type == syscall.IPV6_PKTINFO && len(msg.Data) == 20:
			return n, peer, control[offset : offset+length], nil
		}
		offset += length
	}
	return n, peer, nil, nil
}

func writeUDP(pc net.PacketConn, payload, control []byte, peer net.Addr) {
	if len(control) == 0 {
		_, _ = pc.WriteTo(payload, peer)
		return
	}
	_, _, _ = pc.(*net.UDPConn).WriteMsgUDP(payload, control, peer.(*net.UDPAddr))
}
