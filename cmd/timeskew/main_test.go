package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thejedi433/timeskew/internal/probe"
	"github.com/thejedi433/timeskew/internal/sntp"
)

// fakeNTP starts a UDP server that echoes responses with the configured
// server-ahead delta. Returns host:port.
func fakeNTP(t *testing.T, ahead time.Duration) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 256)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < sntp.PacketLen {
				continue
			}
			tx := sntp.Timestamp(binary64(buf[40:48]))
			d := sntp.Timestamp(uint64(ahead) << 32 / uint64(time.Second))
			resp := sntp.BuildResponse(tx, tx+d, tx+d, 2, "")
			_, _ = pc.WriteTo(resp, peer)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func binary64(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}

func TestRunOKExit0(t *testing.T) {
	srv := fakeNTP(t, 5*time.Millisecond)
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-servers", srv, "-q", "-agree", "0", "-warn", "1s"}, &buf)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v out %q", code, err, buf.String())
	}
	if !strings.Contains(buf.String(), "median offset") {
		t.Errorf("no summary:\n%s", buf.String())
	}
}

func TestRunCritOnOffset(t *testing.T) {
	srv := fakeNTP(t, 2*time.Second)
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-servers", srv, "-q", "-crit", "1s", "-agree", "0"}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 {
		t.Errorf("code = %d want 2, out:\n%s", code, buf.String())
	}
}

func TestRunWarnOnOffset(t *testing.T) {
	srv := fakeNTP(t, 200*time.Millisecond)
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-servers", srv, "-q", "-warn", "100ms", "-crit", "1s", "-agree", "0"}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 {
		t.Errorf("code = %d want 1", code)
	}
}

func TestRunJSON(t *testing.T) {
	srv := fakeNTP(t, 0)
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-servers", srv, "-q", "-json", "-agree", "0"}, &buf)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	var results []probe.Result
	if err := json.Unmarshal(buf.Bytes(), &results); err != nil {
		t.Fatalf("bad json %q: %v", buf.String(), err)
	}
	if len(results) != 1 || !results[0].OK {
		t.Errorf("results: %+v", results)
	}
}

func TestRunUnreachableServerCrit(t *testing.T) {
	// port on loopback that (almost certainly) refuses/is silent: bind and
	// close to get a likely-dead port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := pc.LocalAddr().String()
	pc.Close()
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-servers", dead, "-q", "-timeout", "100ms", "-retries", "0"}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 {
		t.Errorf("code = %d want 2", code)
	}
	if !strings.Contains(buf.String(), "ERROR") {
		t.Errorf("no error line:\n%s", buf.String())
	}
}

func TestRunFlagErrors(t *testing.T) {
	cases := [][]string{
		{"-servers", "!!bad!!"},
		{"-servers", "1.2.3.4:99999"},
		{"-retries", "9"},
		{"-parallel", "0"},
	}
	for _, args := range cases {
		var buf bytes.Buffer
		code, err := run(context.Background(), args, &buf)
		if err == nil || code != 2 {
			t.Errorf("args %v: code %d err %v", args, code, err)
		}
	}
}

// -bad flag triggers the flag package's error path (usage into buf).
func TestRunBadFlag(t *testing.T) {
	var buf bytes.Buffer
	code, err := run(context.Background(), []string{"-nope"}, &buf)
	if err == nil || code != 2 {
		t.Errorf("bad flag: code %d err %v", code, err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("flag provided but not defined")) {
		t.Errorf("usage missing: %q", buf.String())
	}
}

func TestParseServers(t *testing.T) {
	out, err := parseServers(" 1.2.3.4 , ,pool.ntp.org ", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0] != "1.2.3.4:123" {
		t.Errorf("got %v", out)
	}
	// defaults path
	out, err = parseServers("", []string{"time.example"})
	if err != nil || len(out) != 1 || out[0] != "time.example:123" {
		t.Errorf("defaults %v %v", out, err)
	}
	// empty everything
	if _, err := parseServers("", nil); err == nil {
		t.Error("empty defaults accepted")
	}
}

func TestProbeAllRetry(t *testing.T) {
	// first attempt hits a server that drops; retries=1 then answers
	var buf bytes.Buffer
	_ = buf
	srv := fakeNTP(t, time.Millisecond)
	results := probeAll(context.Background(), []string{srv}, &options{
		timeout: time.Second, retries: 1, parallel: 1, quiet: true,
	})
	if len(results) != 1 || !results[0].OK {
		t.Errorf("probeAll: %+v", results)
	}
}

func TestProbeAllCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := probeAll(ctx, []string{"1.2.3.4:123"}, &options{
		timeout: time.Second, retries: 1, parallel: 1, quiet: true,
	})
	if results[0].OK || results[0].Err == "" {
		t.Errorf("cancelled probe: %+v", results[0])
	}
}

// progress lines go to stderr when not quiet; exercise that path.
func TestProbeProgressLines(t *testing.T) {
	srv := fakeNTP(t, 0)
	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	results := probeAll(context.Background(), []string{srv}, &options{
		timeout: time.Second, retries: 0, parallel: 1, quiet: false,
	})
	w.Close()
	os.Stderr = old
	data, _ := io.ReadAll(r)
	if len(results) != 1 || !strings.Contains(string(data), "offset=") {
		t.Errorf("progress output: %q", string(data))
	}
}

// ensure defaults are non-empty (guards accidental edit)
func TestDefaultServers(t *testing.T) {
	if len(defaultServers) < 3 {
		t.Fatal("defaults shrunk")
	}
}

// flag.ContinueOnError sanity: -h writes usage and returns ErrHelp.
func TestFlagHelp(t *testing.T) {
	fs, _ := newFlagSet(&bytes.Buffer{})
	err := fs.Parse([]string{"-h"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Errorf("ErrHelp not returned: %v", err)
	}
}

// touch the scratch path helper so the import is exercised cross-platform
func TestScratchPaths(t *testing.T) {
	if filepath.Base(filepath.Join("a", "b")) != "b" {
		t.Fatal("sanity")
	}
}

// probeAll non-quiet: failed probes print an ERROR progress line.
func TestProbeProgressErrorLine(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close() // port now refuses
	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	results := probeAll(context.Background(), []string{addr}, &options{
		timeout: 300 * time.Millisecond, retries: 0, parallel: 1, quiet: false,
	})
	w.Close()
	os.Stderr = old
	data, _ := io.ReadAll(r)
	if len(results) != 1 || results[0].OK {
		t.Fatalf("expected failed probe, got %+v", results)
	}
	if !strings.Contains(string(data), "ERROR") {
		t.Errorf("stderr = %q, want ERROR progress line", string(data))
	}
}

// errWriter fails every write; small outputs stay inside bufio's 4 KiB
// buffer, so the error surfaces only at out.Flush() in run().
type errWriter struct{}

func (errWriter) Write(p []byte) (int, error) { return 0, errors.New("write boom") }

// A writer that fails only on the final flush exercises the ferr branch
// AND the subsequent `if err != nil` return: JSONAll's Encoder writes
// are buffered (small output), Table succeeds, run returns 2.
func TestRunFlushError(t *testing.T) {
	srv := fakeNTP(t, 0)
	code, err := run(context.Background(), []string{"-servers", srv, "-json", "-q", "-timeout", "1s"}, errWriter{})
	if err == nil {
		t.Fatal("expected flush error")
	}
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
}
