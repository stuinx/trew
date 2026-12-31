// Package doh implements a lightweight RFC 8484 DNS-over-HTTPS (/dq) server using only the Go standard library.
package doh

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultListenAddr = "127.0.0.1:8053"
	DefaultUpstream   = "127.0.0.1:5353"
	DefaultTimeout    = 10 * time.Second

	DNSMessageContentType = "application/dns-message"
	MaxMessageSize        = 4096
	minDNSHeaderSize      = 12
	maxUDPBufSize         = 4096
)

// Server handles RFC 8484 DoH queries at /dq and forwards them to an upstream DNS resolver.
type Server struct {
	Upstream string
	Timeout  time.Duration
	dial     func(network, address string, timeout time.Duration) (net.Conn, error)
}

// NewServer creates a DoH server targeting upstream with the given timeout.
func NewServer(upstream string, timeout time.Duration) *Server {
	if strings.TrimSpace(upstream) == "" {
		upstream = DefaultUpstream
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Server{
		Upstream: upstream,
		Timeout:  timeout,
		dial:     net.DialTimeout,
	}
}

// Handler returns an http.Handler serving /dq.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/dq", s.handleDQ)
	return mux
}

// ListenAndServe starts the built-in RFC 8484 DoH HTTP server.
func ListenAndServe(addr, upstream string) error {
	if strings.TrimSpace(addr) == "" {
		addr = DefaultListenAddr
	}
	srv := NewServer(upstream, DefaultTimeout)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: srv.Timeout,
		ReadTimeout:       srv.Timeout,
		WriteTimeout:      srv.Timeout + 2*time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return httpSrv.ListenAndServe()
}

func (s *Server) dialUpstream(network string) (net.Conn, error) {
	dialFn := s.dial
	if dialFn == nil {
		dialFn = net.DialTimeout
	}
	return dialFn(network, s.Upstream, s.Timeout)
}

func (s *Server) handleDQ(w http.ResponseWriter, r *http.Request) {
	var (
		query []byte
		err   error
	)
	switch r.Method {
	case http.MethodPost:
		ct := r.Header.Get("Content-Type")
		mediaType, _, parseErr := mime.ParseMediaType(ct)
		if parseErr != nil || !strings.EqualFold(mediaType, DNSMessageContentType) {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		limited := io.LimitReader(r.Body, MaxMessageSize+1)
		query, err = io.ReadAll(limited)
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(query) > MaxMessageSize {
			http.Error(w, "dns message too large", http.StatusBadRequest)
			return
		}

	case http.MethodGet:
		raw := strings.TrimSpace(r.URL.Query().Get("dns"))
		if raw == "" {
			http.Error(w, "missing dns query parameter", http.StatusBadRequest)
			return
		}
		if len(raw) > base64.RawURLEncoding.EncodedLen(MaxMessageSize)+4 {
			http.Error(w, "dns message too large", http.StatusBadRequest)
			return
		}
		query, err = decodeBase64URL(raw)
		if err != nil {
			http.Error(w, "invalid dns base64url encoding", http.StatusBadRequest)
			return
		}
		if len(query) > MaxMessageSize {
			http.Error(w, "dns message too large", http.StatusBadRequest)
			return
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if len(query) < minDNSHeaderSize {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}

	resp, err := s.exchange(query)
	if err != nil {
		http.Error(w, "upstream dns error", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", DNSMessageContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

func (s *Server) exchange(query []byte) ([]byte, error) {
	resp, err := s.exchangeUDP(query)
	if err != nil {
		return nil, err
	}
	if len(resp) < minDNSHeaderSize {
		return nil, errors.New("short dns response from upstream")
	}
	// Check TC (truncation) bit in byte 2 (0-indexed) of DNS header.
	if resp[2]&0x02 != 0 {
		return s.exchangeTCP(query)
	}
	return resp, nil
}

func (s *Server) exchangeUDP(query []byte) ([]byte, error) {
	conn, err := s.dialUpstream("udp")
	if err != nil {
		return nil, fmt.Errorf("dial udp %s: %w", s.Upstream, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return nil, err
	}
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

func (s *Server) exchangeTCP(query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dns query exceeds tcp framing limit")
	}
	conn, err := s.dialUpstream("tcp")
	if err != nil {
		return nil, fmt.Errorf("dial tcp %s: %w", s.Upstream, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return nil, err
	}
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
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < minDNSHeaderSize {
		return nil, errors.New("short tcp dns response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	if strings.ContainsRune(s, '=') {
		return base64.URLEncoding.DecodeString(s)
	}
	return base64.RawURLEncoding.DecodeString(s)
}
