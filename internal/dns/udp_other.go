//go:build !linux

package dns

import "net"

func listenUDP(addr string) (net.PacketConn, error) { return net.ListenPacket("udp", addr) }

func readUDP(pc net.PacketConn, payload, _ []byte) (int, net.Addr, []byte, error) {
	n, peer, err := pc.ReadFrom(payload)
	return n, peer, nil, err
}

func writeUDP(pc net.PacketConn, payload, _ []byte, peer net.Addr) {
	_, _ = pc.WriteTo(payload, peer)
}
