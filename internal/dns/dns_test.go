package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildQueryPacket(txid uint16, domain string, qtype uint16) []byte {
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	hdr[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	pkt = append(pkt, hdr...)
	for _, lbl := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if lbl == "" {
			continue
		}
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, []byte(lbl)...)
	}
	pkt = append(pkt, 0x00)
	trailer := make([]byte, 4)
	binary.BigEndian.PutUint16(trailer[0:2], qtype)
	binary.BigEndian.PutUint16(trailer[2:4], 1) // IN
	pkt = append(pkt, trailer...)
	return pkt
}

func TestParseQuestionAndCompressionBounds(t *testing.T) {
	q := buildQueryPacket(0xABCD, "Sub.A.Example.COM", 1)
	name, qtype, qend, err := ParseQuestion(q)
	if err != nil {
		t.Fatal(err)
	}
	if name != "sub.a.example.com" || qtype != 1 || qend != len(q) {
		t.Fatalf("unexpected ParseQuestion: name=%q qtype=%d qend=%d len=%d", name, qtype, qend, len(q))
	}

	// Self-referencing compression pointer loop must be rejected safely.
	bad := make([]byte, 18)
	binary.BigEndian.PutUint16(bad[4:6], 1)
	bad[12] = 0xC0
	bad[13] = 0x0C
	if _, _, _, err := ParseQuestion(bad); err == nil {
		t.Fatal("expected cyclic compression pointer to fail")
	}

	// Out-of-bounds compression pointer must be rejected.
	oob := make([]byte, 18)
	binary.BigEndian.PutUint16(oob[4:6], 1)
	oob[12] = 0xC0
	oob[13] = 0xFF
	if _, _, _, err := ParseQuestion(oob); err == nil {
		t.Fatal("expected out-of-bounds compression pointer to fail")
	}
}

func TestAdBlockAtomicHotSwapAndForwarding(t *testing.T) {
	srv := NewServer("127.0.0.1:5341", 5)
	srv.dial = func(network, _ string, _ time.Duration) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			n, err := s.Read(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] = 0x81 // QR=1, RD=1
			resp[3] = 0x80 // NOERROR
			_, _ = s.Write(resp)
		}()
		return c, nil
	}

	srv.SwapAdBlock([]string{
		"# comment",
		"domain:a.example.com",
		"full:b.example.com",
	})

	qBlocked := buildQueryPacket(0x4242, "sub.a.example.com", 1)
	resp, err := srv.HandleQuery(qBlocked, "192.168.1.50", "udp")
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x4242 {
		t.Fatalf("TXID not preserved: %x", resp[0:2])
	}
	if resp[3]&0x0F != 3 {
		t.Fatalf("expected NXDOMAIN (RCODE=3), got %d", resp[3]&0x0F)
	}

	// Hot-swap adblock to remove a.example.com
	srv.SwapAdBlock([]string{"b.example.com"})
	resp2, err := srv.HandleQuery(qBlocked, "192.168.1.50", "udp")
	if err != nil {
		t.Fatal(err)
	}
	if resp2[3]&0x0F != 0 {
		t.Fatalf("expected forwarded NOERROR after hot-swap, got RCODE=%d", resp2[3]&0x0F)
	}

	snap := srv.Stats.Snapshot()
	if snap.Total != 2 || snap.Blocked != 1 || snap.Forwarded != 1 || len(snap.Recent) != 2 {
		t.Fatalf("unexpected stats snapshot: %+v", snap)
	}
}

func TestRingStatsFixedCapacityAndConcurrency(t *testing.T) {
	srv := NewServer("127.0.0.1:5341", 5)
	srv.SwapAdBlock([]string{"a.example.com"})

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			q := buildQueryPacket(uint16(100+id), "a.example.com", 1)
			_, _ = srv.HandleQuery(q, "10.0.0.1", "udp")
		}(i)
	}
	wg.Wait()

	snap := srv.Stats.Snapshot()
	if snap.Total != 12 || snap.Blocked != 12 {
		t.Fatalf("expected 12 total/blocked, got %d/%d", snap.Total, snap.Blocked)
	}
	if len(snap.Recent) != 5 {
		t.Fatalf("expected ring buffer capped at 5, got %d", len(snap.Recent))
	}
}
