package dns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestWildcardReplyUsesSystemdStubAddress(t *testing.T) {
	listener, err := listenUDP(":0")
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer("", 1)
	server.SwapAdBlock([]string{"ads.example"})
	done := make(chan error, 1)
	go func() { done <- server.serveUDP(listener) }()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})

	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.53"), Port: listener.LocalAddr().(*net.UDPAddr).Port}
	client, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(buildQueryPacket(413, "ads.example", 1)); err != nil {
		t.Fatal(err)
	}
	var reply [512]byte
	n, err := client.Read(reply[:])
	if err != nil {
		t.Fatalf("read DNS response from %s: %v", target, err)
	}
	if n < minHeaderSize || binary.BigEndian.Uint16(reply[:2]) != 413 || reply[3]&15 != 3 {
		t.Fatalf("unexpected DNS response: %x", reply[:n])
	}
}
