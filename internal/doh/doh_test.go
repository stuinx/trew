package doh

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func makeDNSQuery(id uint16) []byte {
	msg := make([]byte, 16)
	binary.BigEndian.PutUint16(msg[0:2], id)
	msg[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(msg[4:6], 1)
	copy(msg[12:], []byte{0x01, 'a', 0x00, 0x00})
	return msg
}

func makeDNSResponse(query []byte, truncated bool, tag byte) []byte {
	resp := make([]byte, len(query)+4)
	copy(resp, query)
	resp[2] = 0x81 // QR=1, RD=1
	if truncated {
		resp[2] |= 0x02 // TC=1
	}
	resp[3] = 0x80 // RA=1
	resp[len(query)] = tag
	resp[len(query)+1] = 0xAA
	resp[len(query)+2] = 0xBB
	resp[len(query)+3] = 0xCC
	return resp
}

type mockEnv struct {
	handler http.Handler
	udpHits *atomic.Int32
	tcpHits *atomic.Int32
	cleanup func()
}

func (e *mockEnv) do(req *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Result()
}

// newMockEnv starts a real loopback UDP+TCP mock DNS server when permitted by the OS,
// and falls back to an in-memory net.Pipe() UDP+TCP mock when socket bind is sandboxed.
func newMockEnv(t *testing.T, forceTC bool) *mockEnv {
	t.Helper()
	udpCount := &atomic.Int32{}
	tcpCount := &atomic.Int32{}

	var (
		tcpLn   net.Listener
		udpConn *net.UDPConn
		err     error
	)
	for range 5 {
		tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			break
		}
		tcpAddr := tcpLn.Addr().(*net.TCPAddr)
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcpAddr.Port})
		if err == nil {
			break
		}
		_ = tcpLn.Close()
		tcpLn = nil
	}

	if err == nil && tcpLn != nil && udpConn != nil {
		go func() {
			buf := make([]byte, 4096)
			for {
				n, raddr, err := udpConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				udpCount.Add(1)
				resp := makeDNSResponse(buf[:n], forceTC, 'U')
				_, _ = udpConn.WriteToUDP(resp, raddr)
			}
		}()

		go func() {
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					serveMockTCPConn(c, tcpCount)
				}(conn)
			}
		}()

		srv := NewServer(tcpLn.Addr().String(), 2*time.Second)
		return &mockEnv{
			handler: srv.Handler(),
			udpHits: udpCount,
			tcpHits: tcpCount,
			cleanup: func() {
				_ = udpConn.Close()
				_ = tcpLn.Close()
			},
		}
	}

	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
		t.Fatalf("failed to bind loopback mock DNS: %v", err)
	}

	// Sandboxed fallback using full-duplex net.Pipe with identical UDP/TCP DNS wire framing.
	srv := NewServer("127.0.0.1:5353", 2*time.Second)
	srv.dial = func(network, _ string, _ time.Duration) (net.Conn, error) {
		client, server := net.Pipe()
		switch network {
		case "udp":
			go func() {
				defer server.Close()
				buf := make([]byte, 4096)
				n, err := server.Read(buf)
				if err != nil {
					return
				}
				udpCount.Add(1)
				_, _ = server.Write(makeDNSResponse(buf[:n], forceTC, 'U'))
			}()
		case "tcp":
			go func() {
				defer server.Close()
				serveMockTCPConn(server, tcpCount)
			}()
		default:
			_ = client.Close()
			_ = server.Close()
			return nil, errors.New("unsupported network " + network)
		}
		return client, nil
	}

	return &mockEnv{
		handler: srv.Handler(),
		udpHits: udpCount,
		tcpHits: tcpCount,
		cleanup: func() {},
	}
}

func serveMockTCPConn(c net.Conn, tcpCount *atomic.Int32) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	q := make([]byte, n)
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}
	tcpCount.Add(1)
	resp := makeDNSResponse(q, false, 'T')
	frame := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
	copy(frame[2:], resp)
	_, _ = c.Write(frame)
}

func TestDoHPostAndGet(t *testing.T) {
	env := newMockEnv(t, false)
	defer env.cleanup()

	q := makeDNSQuery(0x1234)

	// POST /dq
	req := httptest.NewRequest(http.MethodPost, "/dq", bytes.NewReader(q))
	req.Header.Set("Content-Type", DNSMessageContentType)
	resp := env.do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != DNSMessageContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, DNSMessageContentType)
	}
	if len(body) != len(q)+4 || body[len(q)] != 'U' {
		t.Fatalf("unexpected POST response body: %x", body)
	}

	// GET /dq?dns=<base64url without padding>
	rawB64 := base64.RawURLEncoding.EncodeToString(q)
	resp = env.do(httptest.NewRequest(http.MethodGet, "/dq?dns="+rawB64, nil))
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != len(q)+4 || body[len(q)] != 'U' {
		t.Fatalf("GET unpadded failed: status=%d body=%x", resp.StatusCode, body)
	}

	// GET /dq?dns=<base64url with padding>
	padB64 := base64.URLEncoding.EncodeToString(q)
	resp = env.do(httptest.NewRequest(http.MethodGet, "/dq?dns="+padB64, nil))
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != len(q)+4 || body[len(q)] != 'U' {
		t.Fatalf("GET padded failed: status=%d body=%x", resp.StatusCode, body)
	}

	if env.udpHits.Load() != 3 || env.tcpHits.Load() != 0 {
		t.Fatalf("hits mismatch: udp=%d tcp=%d, want 3/0", env.udpHits.Load(), env.tcpHits.Load())
	}
}

func TestDoHTruncatedFallsBackToTCP(t *testing.T) {
	env := newMockEnv(t, true)
	defer env.cleanup()

	q := makeDNSQuery(0x5678)
	req := httptest.NewRequest(http.MethodPost, "/dq", bytes.NewReader(q))
	req.Header.Set("Content-Type", DNSMessageContentType)
	resp := env.do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(body) != len(q)+4 || body[len(q)] != 'T' {
		t.Fatalf("expected TCP response tag 'T', got %x", body)
	}
	if env.udpHits.Load() != 1 || env.tcpHits.Load() != 1 {
		t.Fatalf("hits mismatch: udp=%d tcp=%d, want 1/1", env.udpHits.Load(), env.tcpHits.Load())
	}
}

func TestDoHInvalidRequests(t *testing.T) {
	env := newMockEnv(t, false)
	defer env.cleanup()

	// 405 Method Not Allowed
	resp := env.do(httptest.NewRequest(http.MethodPut, "/dq", nil))
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT status = %d, want 405", resp.StatusCode)
	}

	// 415 Unsupported Media Type
	req := httptest.NewRequest(http.MethodPost, "/dq", bytes.NewReader(makeDNSQuery(1)))
	req.Header.Set("Content-Type", "application/json")
	resp = env.do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong Content-Type status = %d, want 415", resp.StatusCode)
	}

	// 400 Oversized body (> 4096)
	oversized := bytes.Repeat([]byte{0x01}, MaxMessageSize+10)
	req = httptest.NewRequest(http.MethodPost, "/dq", bytes.NewReader(oversized))
	req.Header.Set("Content-Type", DNSMessageContentType)
	resp = env.do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized POST status = %d, want 400", resp.StatusCode)
	}

	// 400 Missing GET dns param
	resp = env.do(httptest.NewRequest(http.MethodGet, "/dq", nil))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing dns param status = %d, want 400", resp.StatusCode)
	}

	// 400 Short DNS message (< 12 bytes)
	shortB64 := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	resp = env.do(httptest.NewRequest(http.MethodGet, "/dq?dns="+shortB64, nil))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("short dns status = %d, want 400", resp.StatusCode)
	}
}
