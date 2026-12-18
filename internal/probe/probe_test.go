package probe

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/thejedi433/timeskew/internal/sntp"
)

// fakeServer listens on UDP and replies to SNTP requests. The handler
// receives the decoded request transmit timestamp and the server's own
// notion of receive time (serverOffset shifts it so the client sees a
// known offset). It returns response bytes; returning nil drops the
// datagram.
func startFake(t *testing.T, handler func(orig sntp.Timestamp, serverNow time.Time) []byte) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < sntp.PacketLen {
				continue
			}
			tx := sntp.Timestamp(binary.BigEndian.Uint64(buf[40:48]))
			resp := handler(tx, time.Now())
			if resp == nil {
				continue
			}
			_, _ = pc.WriteTo(resp, peer)
		}
	}()
	return pc.LocalAddr().String(), func() { pc.Close() }
}

func clockAt(t time.Time) func() time.Time { return func() time.Time { return t } }

// A frozen client clock and a server ahead by exactly 500ms must yield a
// positive 500ms-ish offset (true time = local + offset).
func TestQueryOffsetSign(t *testing.T) {
	t1 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	serverAhead := 500 * time.Millisecond
	delta := sntp.Timestamp(uint64(serverAhead) << 32 / uint64(time.Second))
	addr, stop := startFake(t, func(orig sntp.Timestamp, _ time.Time) []byte {
		rx := orig + delta
		return sntp.BuildResponse(orig, rx, rx, 2, "")
	})
	defer stop()

	res := Query(context.Background(), addr, 2*time.Second, clockAt(t1))
	if res.Err != "" {
		t.Fatalf("err: %v", res.Err)
	}
	if !res.OK {
		t.Fatal("not OK")
	}
	// serverAhead/2 per the (T2-T1+T3-T4)/2 estimator with equal spacing
	if res.Offset < 200*time.Millisecond || res.Offset > 800*time.Millisecond {
		t.Errorf("offset %v not ~500ms server-ahead", res.Offset)
	}
}

func TestQueryOriginateMismatch(t *testing.T) {
	addr, stop := startFake(t, func(orig sntp.Timestamp, _ time.Time) []byte {
		return sntp.BuildResponse(orig+1, orig, orig, 2, "")
	})
	defer stop()
	res := Query(context.Background(), addr, time.Second, time.Now)
	if res.Err != "originate timestamp mismatch" {
		t.Errorf("err = %q, want mismatch", res.Err)
	}
}

func TestQueryLeapNotSync(t *testing.T) {
	addr, stop := startFake(t, func(orig sntp.Timestamp, _ time.Time) []byte {
		b := sntp.BuildResponse(orig, orig, orig, 2, "")
		b[0] |= 3 << 6 // leap indicator = 3 (alarm condition)
		return b
	})
	defer stop()
	res := Query(context.Background(), addr, time.Second, time.Now)
	if res.OK || res.Err == "" {
		t.Errorf("leap-3 accepted: %+v", res)
	}
}

func TestQueryKissOfDeath(t *testing.T) {
	addr, stop := startFake(t, func(orig sntp.Timestamp, _ time.Time) []byte {
		return sntp.BuildResponse(orig, orig, orig, 0, "RATE")
	})
	defer stop()
	res := Query(context.Background(), addr, time.Second, time.Now)
	if res.KoD != "RATE" {
		t.Errorf("kod = %q want RATE", res.KoD)
	}
	if res.OK || res.Err == "" {
		t.Errorf("KOD reported as success: %+v", res)
	}
}

func TestQueryDroppedPacketTimesOut(t *testing.T) {
	addr, stop := startFake(t, func(sntp.Timestamp, time.Time) []byte { return nil })
	defer stop()
	res := Query(context.Background(), addr, 150*time.Millisecond, time.Now)
	if res.OK {
		t.Error("dropped packet returned OK")
	}
	if res.Err == "" {
		t.Error("dropped packet had no error")
	}
}

func TestQueryCancelledContext(t *testing.T) {
	addr, stop := startFake(t, func(orig sntp.Timestamp, _ time.Time) []byte {
		return sntp.BuildResponse(orig, orig, orig, 2, "")
	})
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := Query(ctx, addr, 2*time.Second, time.Now)
	if res.OK {
		t.Error("cancelled context returned OK")
	}
}

func TestQueryShortResponse(t *testing.T) {
	addr, stop := startFake(t, func(sntp.Timestamp, time.Time) []byte {
		return make([]byte, 20)
	})
	defer stop()
	res := Query(context.Background(), addr, 500*time.Millisecond, time.Now)
	if res.OK || res.Err == "" {
		t.Errorf("short response accepted: %+v", res)
	}
}

func TestServerSpec(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4":          "1.2.3.4:123",
		"pool.ntp.org":     "pool.ntp.org:123",
		"1.2.3.4:1230":     "1.2.3.4:1230",
		"[::1]:123":        "[::1]:123",
		"time.example.com": "time.example.com:123",
	}
	for in, want := range ok {
		got, err := ServerSpec(in)
		if err != nil || got != want {
			t.Errorf("ServerSpec(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ":123", "1.2.3.4:abc", "1.2.3.4:0", "1.2.3.4:70000", "bad host!", "..", "x y.com"} {
		if _, err := ServerSpec(bad); err == nil {
			t.Errorf("ServerSpec(%q) accepted", bad)
		}
	}
}

// validHostname: reject over-long input and empty.
func TestValidHostnameEdges(t *testing.T) {
	if validHostname("") {
		t.Error("empty hostname accepted")
	}
	long := make([]byte, 254)
	for i := range long {
		long[i] = 'a'
	}
	if validHostname(string(long)) {
		t.Error("254-char hostname accepted")
	}
}

// Query with a malformed server spec must fail at validation, before
// any socket is opened.
func TestQueryInvalidServer(t *testing.T) {
	res := Query(context.Background(), "!!bad!!", time.Second, time.Now)
	if res.OK || res.Err == "" {
		t.Errorf("invalid server accepted: %+v", res)
	}
}

// A full 48-byte payload that is not a valid SNTP reply (mode 7) must
// surface the Decode error, distinct from the exchange-level short-read
// path.
func TestQueryDecodeError(t *testing.T) {
	addr, stop := startFake(t, func(sntp.Timestamp, time.Time) []byte {
		b := make([]byte, sntp.PacketLen)
		b[0] = 0xFF // LI=3 VN=7 Mode=7: invalid mode for a response
		return b
	})
	defer stop()
	res := Query(context.Background(), addr, 500*time.Millisecond, time.Now)
	if res.OK || res.Err == "" {
		t.Errorf("invalid packet accepted: %+v", res)
	}
}

// validHostname: labels may not start or end with a hyphen (either end).
func TestValidHostnameHyphens(t *testing.T) {
	for _, bad := range []string{"-a.example.com", "a-.example.com", "example-.com"} {
		if validHostname(bad) {
			t.Errorf("validHostname(%q) = true, want false", bad)
		}
	}
	if !validHostname("a-b.example.com") {
		t.Error("interior hyphen rejected")
	}
}

// The socket deadline must clamp to the CONTEXT deadline when the ctx
// deadline is sooner than the -timeout flag: a dropping server must fail
// at ~the ctx deadline, not the longer socket timeout.
func TestExchangeCtxDeadlineClamp(t *testing.T) {
	addr, stop := startFake(t, func(sntp.Timestamp, time.Time) []byte { return nil })
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := Query(ctx, addr, 10*time.Second, time.Now)
	el := time.Since(start)
	if res.OK {
		t.Fatal("dropped-packet exchange returned OK")
	}
	if el > 3*time.Second {
		t.Errorf("took %v; ctx deadline did not clamp the 10s timeout", el)
	}
}
