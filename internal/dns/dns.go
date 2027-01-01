// Package dns implements a thin :53 dual-stack DNS adblocker with atomic hot-swap and an in-memory ring stats buffer.
package dns

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultListenAddr   = ":53"
	DefaultUpstream     = "127.0.0.1:5341"
	DefaultRingCapacity = 500
	DefaultTimeout      = 5 * time.Second

	ActionBlocked   = "blocked"
	ActionForwarded = "forwarded"

	minHeaderSize = 12
	maxUDPBufSize = 4096
)

// QueryRecord captures a single DNS query in the in-memory ring buffer.
type QueryRecord struct {
	Timestamp time.Time     `json:"timestamp"`
	ClientIP  string        `json:"client_ip"`
	Domain    string        `json:"domain"`
	QType     uint16        `json:"qtype"`
	Action    string        `json:"action"`
	Duration  time.Duration `json:"duration_ns"`
}

// StatsSnapshot is a consistent point-in-time snapshot of query counters and recent records.
type StatsSnapshot struct {
	Total     uint64        `json:"total"`
	Blocked   uint64        `json:"blocked"`
	Forwarded uint64        `json:"forwarded"`
	Recent    []QueryRecord `json:"recent"`
}

// RingStats stores bounded in-memory query history without touching disk.
type RingStats struct {
	mu        sync.Mutex
	buf       []QueryRecord
	head      int
	count     int
	total     uint64
	blocked   uint64
	forwarded uint64
}

// NewRingStats creates a RingStats with the given fixed capacity.
func NewRingStats(capacity int) *RingStats {
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	return &RingStats{
		buf: make([]QueryRecord, capacity),
	}
}

// Record appends a query record, overwriting the oldest entry when full.
func (r *RingStats) Record(rec QueryRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total++
	if rec.Action == ActionBlocked {
		r.blocked++
	} else {
		r.forwarded++
	}
	r.buf[r.head] = rec
	r.head = (r.head + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
}

// Snapshot returns counters and recent records in chronological order.
func (r *RingStats) Snapshot() StatsSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	recent := make([]QueryRecord, r.count)
	start := (r.head - r.count + len(r.buf)) % len(r.buf)
	for i := 0; i < r.count; i++ {
		recent[i] = r.buf[(start+i)%len(r.buf)]
	}
	return StatsSnapshot{
		Total:     r.total,
		Blocked:   r.blocked,
		Forwarded: r.forwarded,
		Recent:    recent,
	}
}

// AdBlockSet is an immutable set of blocked domain suffixes and exact domains swapped atomically.
type AdBlockSet struct {
	exact  map[string]struct{}
	suffix map[string]struct{}
}

// NewAdBlockSet builds an immutable AdBlockSet from lines (plain domains, domain:..., full:..., # comments).
func NewAdBlockSet(lines []string) *AdBlockSet {
	s := &AdBlockSet{
		exact:  make(map[string]struct{}),
		suffix: make(map[string]struct{}),
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		lower := strings.ToLower(strings.TrimSuffix(line, "."))
		switch {
		case strings.HasPrefix(lower, "full:"):
			d := strings.TrimPrefix(lower, "full:")
			if d != "" {
				s.exact[d] = struct{}{}
			}
		case strings.HasPrefix(lower, "domain:"):
			d := strings.TrimPrefix(lower, "domain:")
			if d != "" {
				s.suffix[d] = struct{}{}
			}
		case strings.HasPrefix(lower, "regexp:"):
			// Skip regex entries in the thin :53 fast-path.
			continue
		default:
			s.suffix[lower] = struct{}{}
		}
	}
	return s
}

// Match reports whether domain is blocked by exact or parent-suffix match.
func (s *AdBlockSet) Match(domain string) bool {
	if s == nil || domain == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if _, ok := s.exact[d]; ok {
		return true
	}
	for {
		if _, ok := s.suffix[d]; ok {
			return true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 || idx+1 >= len(d) {
			break
		}
		d = d[idx+1:]
	}
	return false
}

// Server is the thin :53 DNS adblocker and forwarder.
type Server struct {
	Upstream string
	Timeout  time.Duration
	Stats    *RingStats

	adblock atomic.Pointer[AdBlockSet]
	dial    func(network, address string, timeout time.Duration) (net.Conn, error)
}

// NewServer constructs a DNS Server with an empty AdBlockSet and fixed-size ring stats.
func NewServer(upstream string, ringCap int) *Server {
	if strings.TrimSpace(upstream) == "" {
		upstream = DefaultUpstream
	}
	s := &Server{
		Upstream: upstream,
		Timeout:  DefaultTimeout,
		Stats:    NewRingStats(ringCap),
		dial:     net.DialTimeout,
	}
	s.adblock.Store(NewAdBlockSet(nil))
	return s
}

// SwapAdBlock atomically replaces the active adblock set in memory.
func (s *Server) SwapAdBlock(lines []string) {
	s.adblock.Store(NewAdBlockSet(lines))
}

// ReloadAdBlockFile reads a domain list file and atomically swaps it into memory.
func (s *Server) ReloadAdBlockFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return err
	}
	s.SwapAdBlock(lines)
	return nil
}

// ListenAndServe starts dual-stack UDP and TCP listeners on addr (default :53).
func ListenAndServe(addr, upstream, adlistPath string) error {
	return ListenAndServeWithStats(addr, upstream, adlistPath, "")
}

func ListenAndServeWithStats(addr, upstream, adlistPath, statsPath string) error {
	if strings.TrimSpace(addr) == "" {
		addr = DefaultListenAddr
	}
	srv := NewServer(upstream, DefaultRingCapacity)
	if strings.TrimSpace(adlistPath) != "" {
		if err := srv.ReloadAdBlockFile(adlistPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("load adlist %s: %w", adlistPath, err)
		}
	}

	udpConn, err := listenUDP(addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", addr, err)
	}
	defer udpConn.Close()

	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", addr, err)
	}
	defer tcpLn.Close()

	errCh := make(chan error, 3)
	if statsPath != "" {
		if err := os.Remove(statsPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: statsPath, Net: "unix"})
		if err != nil {
			return err
		}
		defer listener.Close()
		if err := os.Chmod(statsPath, 0o600); err != nil {
			return err
		}
		statsServer := &http.Server{ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(srv.Stats.Snapshot())
		})}
		defer statsServer.Close()
		go func() { errCh <- statsServer.Serve(listener) }()
	}
	go func() { errCh <- srv.serveUDP(udpConn) }()
	go func() { errCh <- srv.serveTCP(tcpLn) }()
	return <-errCh
}

func (s *Server) serveUDP(pc net.PacketConn) error {
	buf := make([]byte, maxUDPBufSize)
	control := make([]byte, 128)
	for {
		n, raddr, replyControl, err := readUDP(pc, buf, control)
		if err != nil {
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(query, replyControl []byte, peer net.Addr) {
			resp, err := s.HandleQuery(query, extractIP(peer), "udp")
			if err != nil {
				return
			}
			writeUDP(pc, resp, replyControl, peer)
		}(pkt, append([]byte(nil), replyControl...), raddr)
	}
}

func (s *Server) serveTCP(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(s.Timeout))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n < minHeaderSize || n > 65535 {
				return
			}
			query := make([]byte, n)
			if _, err := io.ReadFull(c, query); err != nil {
				return
			}
			resp, err := s.HandleQuery(query, extractIP(c.RemoteAddr()), "tcp")
			if err != nil || len(resp) > 65535 {
				return
			}
			frame := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
			copy(frame[2:], resp)
			_, _ = c.Write(frame)
		}(conn)
	}
}

// HandleQuery processes a single DNS wire query: blocks matching domains with NXDOMAIN or forwards upstream.
func (s *Server) HandleQuery(query []byte, clientIP, proto string) ([]byte, error) {
	start := time.Now()
	qname, qtype, qend, err := ParseQuestion(query)
	if err != nil {
		return nil, err
	}

	if s.adblock.Load().Match(qname) {
		resp, err := BuildNXDOMAIN(query, qend)
		if err != nil {
			return nil, err
		}
		s.Stats.Record(QueryRecord{
			Timestamp: start.UTC(),
			ClientIP:  clientIP,
			Domain:    qname,
			QType:     qtype,
			Action:    ActionBlocked,
			Duration:  time.Since(start),
		})
		return resp, nil
	}

	var resp []byte
	if proto == "tcp" {
		resp, err = s.forwardTCP(query)
	} else {
		resp, err = s.forwardUDP(query)
		if err == nil && len(resp) >= minHeaderSize && resp[2]&0x02 != 0 {
			resp, err = s.forwardTCP(query)
		}
	}
	if err != nil {
		return nil, err
	}
	s.Stats.Record(QueryRecord{
		Timestamp: start.UTC(),
		ClientIP:  clientIP,
		Domain:    qname,
		QType:     qtype,
		Action:    ActionForwarded,
		Duration:  time.Since(start),
	})
	return resp, nil
}

// ParseQuestion parses the first DNS question's QNAME, QTYPE, and end offset with compression pointer bounds checks.
func ParseQuestion(msg []byte) (qname string, qtype uint16, questionEnd int, err error) {
	if len(msg) < minHeaderSize {
		return "", 0, 0, errors.New("dns message shorter than 12-byte header")
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	if qdcount == 0 {
		return "", 0, 0, errors.New("dns message has no questions")
	}

	offset := minHeaderSize
	jumped := false
	endOffset := 0
	jumps := 0
	const maxJumps = 16
	var labels []string
	totalLen := 0

	for {
		if offset >= len(msg) {
			return "", 0, 0, errors.New("dns qname extends beyond packet")
		}
		b := msg[offset]
		if b == 0 {
			if !jumped {
				endOffset = offset + 1
			}
			break
		}
		if b&0xC0 == 0xC0 {
			if offset+1 >= len(msg) {
				return "", 0, 0, errors.New("truncated dns compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if ptr >= len(msg) || ptr == offset {
				return "", 0, 0, errors.New("invalid dns compression pointer")
			}
			if !jumped {
				endOffset = offset + 2
				jumped = true
			}
			jumps++
			if jumps > maxJumps {
				return "", 0, 0, errors.New("dns compression pointer loop detected")
			}
			offset = ptr
			continue
		}
		if b&0xC0 != 0 {
			return "", 0, 0, errors.New("invalid dns label type bits")
		}
		labelLen := int(b)
		offset++
		if offset+labelLen > len(msg) {
			return "", 0, 0, errors.New("dns label extends beyond packet")
		}
		totalLen += labelLen + 1
		if totalLen > 255 {
			return "", 0, 0, errors.New("dns qname exceeds 255 bytes")
		}
		labels = append(labels, strings.ToLower(string(msg[offset:offset+labelLen])))
		offset += labelLen
	}

	if endOffset+4 > len(msg) {
		return "", 0, 0, errors.New("truncated dns question trailer")
	}
	qtype = binary.BigEndian.Uint16(msg[endOffset : endOffset+2])
	return strings.Join(labels, "."), qtype, endOffset + 4, nil
}

// BuildNXDOMAIN constructs a valid RFC 1035 NXDOMAIN response preserving TXID and Question section.
func BuildNXDOMAIN(query []byte, questionEnd int) ([]byte, error) {
	if len(query) < minHeaderSize || questionEnd < minHeaderSize || questionEnd > len(query) {
		return nil, errors.New("invalid query bounds for NXDOMAIN")
	}
	resp := make([]byte, questionEnd)
	copy(resp[0:2], query[0:2])                // TXID
	resp[2] = 0x80 | (query[2] & 0x01)         // QR=1, preserve RD
	resp[3] = 0x80 | 0x03                      // RA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(resp[4:6], 1)   // QDCOUNT=1
	binary.BigEndian.PutUint16(resp[6:8], 0)   // ANCOUNT=0
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT=0
	copy(resp[12:questionEnd], query[12:questionEnd])
	return resp, nil
}

func (s *Server) forwardUDP(query []byte) ([]byte, error) {
	conn, err := s.dial("udp", s.Upstream, s.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxUDPBufSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *Server) forwardTCP(query []byte) ([]byte, error) {
	conn, err := s.dial("tcp", s.Upstream, s.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < minHeaderSize {
		return nil, errors.New("short tcp dns response")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func extractIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
