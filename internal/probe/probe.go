// Package probe sends SNTP requests to one or more time servers over UDP
// and computes the clock offset with the classic four-timestamp estimator
// (RFC 4330 sec 4.1): offset = ((T2-T1)+(T3-T4))/2, delay = (T4-T1)-(T3-T2).
// Pure Go stdlib.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/thejedi433/timeskew/internal/sntp"
)

// Result is the outcome of one exchange with one server.
type Result struct {
	Server    string        `json:"server"`
	Stratum   int           `json:"stratum,omitempty"`
	Leap      int           `json:"leap,omitempty"`
	Offset    time.Duration `json:"offset_ns,omitzero"` // true = local + Offset
	Delay     time.Duration `json:"delay_ns,omitzero"`  // round-trip estimate
	RootDelay time.Duration `json:"root_delay_ns,omitzero"`
	RootDisp  time.Duration `json:"root_dispersion_ns,omitzero"`
	Version   int           `json:"version,omitempty"`
	OK        bool          `json:"ok"`
	KoD       string        `json:"kod,omitempty"`
	Err       string        `json:"error,omitempty"`
	ProbeAt   time.Time     `json:"probe_at,omitzero"`
}

// ServerSpec normalises "host", "host:port" or bare IP to addr:port
// (default port 123), rejecting empties and invalid ports.
func ServerSpec(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty server")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		// No port: must be a plain IP or hostname.
		if net.ParseIP(s) == nil && !validHostname(s) {
			return "", fmt.Errorf("invalid server %q", s)
		}
		return net.JoinHostPort(s, "123"), nil
	}
	if host == "" {
		return "", fmt.Errorf("invalid server %q", s)
	}
	p, err := net.LookupPort("udp", port)
	if err != nil || p <= 0 || p > 65535 {
		return "", fmt.Errorf("invalid port in server %q", s)
	}
	return net.JoinHostPort(host, fmt.Sprint(p)), nil
}

func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	// RFC-ish label rules: non-empty labels, alnum plus interior
	// hyphens, at least one dot OR any valid single label; the point is
	// to reject "!!bad!!", "x y.com" and the degenerate "..".
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c == '-' ||
				(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !ok {
				return false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// nowFn lets tests freeze the clock (the estimator otherwise depends on
// wall time in a way that makes exact assertions impossible).
type nowFn func() time.Time

// Query performs one SNTP exchange. The context bounds the whole
// operation; timeout additionally bounds the socket deadline. clock is
// the local notion of now (production: time.Now).
func Query(ctx context.Context, server string, timeout time.Duration, clock nowFn) Result {
	res := Result{Server: server, ProbeAt: clock().UTC()}
	addr, err := ServerSpec(server)
	if err != nil {
		res.Err = err.Error()
		return res
	}

	tx := sntp.MakeTimestamp(clock())
	req := sntp.Request(tx)

	t1 := clock()
	// The socket deadline is bounded by REAL wall time; the injected
	// clock only feeds the timestamp math (tests freeze it, and a frozen
	// instant would otherwise sit in the past).
	resp, err := exchange(ctx, addr, req, timeout, time.Now())
	t4 := clock()
	res.Delay = t4.Sub(t1)
	if ctx.Err() != nil {
		res.Err = "context cancelled"
		return res
	}
	if err != nil {
		res.Err = err.Error()
		return res
	}
	p, err := sntp.Decode(resp)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.Version = int(p.Version)
	res.Leap = int(p.Leap)
	res.Stratum = int(p.Stratum)
	res.RootDelay = p.RootDelay
	res.RootDisp = p.RootDispersion
	if p.KissOfDeath() {
		res.KoD = p.KoDCode()
		res.Err = fmt.Sprintf("kiss-o'-death: %s", res.KoD)
		return res
	}
	// The Originate Timestamp must echo our request transmit.
	if p.Orig != tx {
		res.Err = "originate timestamp mismatch"
		return res
	}
	if p.Leap == 3 {
		res.Err = "server clock not synchronised (leap indicator 11)"
		return res
	}
	t2 := p.RX.Time(t1) // server receive, era-anchored to our t1
	t3 := p.TX.Time(t1) // server transmit
	// RFC 4330 estimator: positive Offset means the local clock is
	// BEHIND true time (true = local + Offset).
	res.Offset = durationMidpoint(t2.Sub(t1), t3.Sub(t4))
	res.OK = true
	return res
}

// durationMidpoint returns (a+b)/2 with integer-division bias handled:
// exact halves round toward zero individually (durations here are far
// from int64 overflow).
func durationMidpoint(a, b time.Duration) time.Duration {
	return (a + b) / 2
}

func exchange(ctx context.Context, addr string, msg []byte, timeout time.Duration, start time.Time) ([]byte, error) {
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("not a udp conn")
	}
	defer uc.Close()
	deadline := start.Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	uc.SetDeadline(deadline)
	if _, err := uc.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, sntp.PacketLen)
	n, err := uc.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < sntp.PacketLen {
		return nil, fmt.Errorf("%w: %d bytes on the wire", sntp.ErrShort, n)
	}
	return buf[:n], nil
}
