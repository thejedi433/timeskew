package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/thejedi433/timeskew/internal/probe"
)

func ok(server string, off time.Duration) probe.Result {
	return probe.Result{Server: server, Offset: off, OK: true, Stratum: 2}
}

func fail(server string) probe.Result {
	return probe.Result{Server: server, Err: "timeout"}
}

func TestExitCode(t *testing.T) {
	cases := []struct {
		name              string
		results           []probe.Result
		warn, crit, agree time.Duration
		want              int
	}{
		{"all ok under warn", []probe.Result{ok("a", 5*time.Millisecond)}, 100 * time.Millisecond, time.Second, 50 * time.Millisecond, ExitOK},
		{"warn breach", []probe.Result{ok("a", 150*time.Millisecond)}, 100 * time.Millisecond, time.Second, 0, ExitWarn},
		{"negative breach", []probe.Result{ok("a", -150*time.Millisecond)}, 100 * time.Millisecond, time.Second, 0, ExitWarn},
		{"crit breach", []probe.Result{ok("a", 1500*time.Millisecond)}, 100 * time.Millisecond, time.Second, 0, ExitCrit},
		{"failure", []probe.Result{ok("a", 0), fail("b")}, 0, 0, 0, ExitCrit},
		{"disabled thresholds", []probe.Result{ok("a", time.Hour)}, 0, 0, 0, ExitOK},
		{"disagree", []probe.Result{ok("a", 0), ok("b", 100*time.Millisecond)}, 0, 0, 50 * time.Millisecond, ExitWarn},
		{"agree within bound", []probe.Result{ok("a", 0), ok("b", 40*time.Millisecond), ok("c", -40*time.Millisecond)}, 0, 0, 50 * time.Millisecond, ExitOK},
		{"single server agree noop", []probe.Result{ok("a", time.Second)}, 0, 0, 10 * time.Millisecond, ExitOK},
	}
	for _, c := range cases {
		if got := ExitCode(c.results, c.crit, c.warn, c.agree); got != c.want {
			t.Errorf("%s: ExitCode = %d want %d", c.name, got, c.want)
		}
	}
}

// crit takes precedence over a failure-free run; failure beats everything.
func TestExitCodeFailurePrecedence(t *testing.T) {
	got := ExitCode([]probe.Result{fail("a"), ok("b", time.Minute)}, time.Second, time.Second, 0)
	if got != ExitCrit {
		t.Errorf("failure precedence = %d, want crit", got)
	}
}

func TestAgreeWithFailuresIgnored(t *testing.T) {
	// failed servers have no offset; they must not poison agreement.
	if !Agree([]probe.Result{ok("a", 0), fail("b"), ok("c", 10*time.Millisecond)}, 50*time.Millisecond) {
		t.Error("failures poisoned agreement")
	}
}

func TestMedianEvenOdd(t *testing.T) {
	if m := median([]time.Duration{3, 1, 2}); m != 2 {
		t.Errorf("odd median %v", m)
	}
	// even count: average of the two middle values, truncated toward zero.
	if m := median([]time.Duration{4, 1, 2, 3}); m != 2 {
		t.Errorf("even median %v want 2", m)
	}
	if m := median(nil); m != 0 {
		t.Errorf("empty median %v want 0", m)
	}
}

type errWriter struct{ failAt int }

func (e *errWriter) Write(p []byte) (int, error) {
	e.failAt--
	if e.failAt < 0 {
		return 0, errors.New("boom")
	}
	return len(p), nil
}

func TestTableWrites(t *testing.T) {
	now := time.Now()
	var buf bytes.Buffer
	if err := Table(&buf, []probe.Result{
		ok("a.example", 1234567*time.Nanosecond),
		ok("b.example", -250*time.Millisecond),
		fail("c.example"),
	}, now); err != nil {
		t.Fatalf("table: %v", err)
	}
	s := buf.String()
	if !strings.Contains(s, "ERROR") || !strings.Contains(s, "median offset") {
		t.Errorf("table missing sections:\n%s", s)
	}
	if !strings.Contains(s, "1.234ms") {
		t.Errorf("table offset formatting wrong:\n%s", s)
	}
}

func TestTableNoResultsNoPanic(t *testing.T) {
	var buf bytes.Buffer
	if err := Table(&buf, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected empty output, got %q", buf.String())
	}
}

func TestTableWriterError(t *testing.T) {
	// fail on the first server line, and deeper: per-server loop with a
	// long result set spilling past the buffered writer is covered by the
	// failAt enumeration below.
	for i := 0; i < 3; i++ {
		e := &errWriter{failAt: i}
		if err := Table(e, []probe.Result{ok("a", 0), fail("b")}, time.Now()); err == nil {
			t.Errorf("failAt=%d: expected error", i)
		}
	}
}

func TestJSONAll(t *testing.T) {
	var buf bytes.Buffer
	if err := JSONAll(&buf, []probe.Result{ok("a", time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	var out []probe.Result
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(out) != 1 || out[0].Offset != time.Millisecond {
		t.Errorf("round trip: %+v", out)
	}
}

func TestJSONAllWriterError(t *testing.T) {
	if err := JSONAll(&errWriter{failAt: 0}, []probe.Result{ok("a", 0)}); err == nil {
		t.Error("expected error")
	}
}

func TestFmtDur(t *testing.T) {
	cases := map[time.Duration]string{
		0:                         "0s",
		1234567 * time.Nanosecond: "1.234ms",
		-250 * time.Millisecond:   "-250ms",
		2 * time.Second:           "2s",
		1500 * time.Microsecond:   "1.5ms",
	}
	for d, want := range cases {
		if got := fmtDur(d); got != want {
			t.Errorf("fmtDur(%v) = %q want %q", d, got, want)
		}
	}
}

// guard: io.Writer interface use compiles even if the tool evolves
var _ io.Writer = io.Discard
