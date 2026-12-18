// Command timeskew measures how far the local clock is from authoritative
// NTP servers and exits with a Nagios-style status code (0 in tolerance,
// 1 warning, 2 critical/failure), so cron alerts and CI pipelines can
// police clock drift — the silent failure that breaks TLS validation,
// log correlation, JWT/OAuth token checks, and cron itself. It probes
// several servers in parallel, reports the per-server offset (RFC 4330
// four-timestamp estimator) and a median, and flags server disagreement.
// Pure Go, stdlib only.
//
// Usage:
//
//	timeskew [-json] [-servers h[,h...]] [-timeout d] [-retries n]
//	         [-parallel n] [-warn d] [-crit d] [-agree d] [-q]
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/thejedi433/timeskew/internal/report"
)

// defaultServers is the public SNTP pool used when -servers is absent:
// vendor-operated, anycast-served, no single owner.
var defaultServers = []string{
	"pool.ntp.org", "time.google.com", "time.cloudflare.com",
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := run(ctx, os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "timeskew:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

// run parses args, probes, writes output, and returns the exit code.
func run(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	out := bufio.NewWriter(stdout)
	fs, opts := newFlagSet(out)
	if err := fs.Parse(args); err != nil {
		_ = out.Flush()
		return 2, err
	}
	servers, err := parseServers(opts.servers, defaultServers)
	if err != nil {
		_ = out.Flush()
		return 2, err
	}
	if opts.retries < 0 || opts.retries > 5 {
		_ = out.Flush()
		return 2, fmt.Errorf("-retries must be 0-5")
	}
	if opts.parallel < 1 || opts.parallel > 32 {
		_ = out.Flush()
		return 2, fmt.Errorf("-parallel must be 1-32")
	}

	results := probeAll(ctx, servers, opts)

	if opts.jsonMode {
		err = report.JSONAll(out, results)
	} else {
		err = report.Table(out, results, time.Now())
	}
	if ferr := out.Flush(); ferr != nil && err == nil {
		err = ferr
	}
	if err != nil {
		return 2, err
	}
	return report.ExitCode(results, opts.crit, opts.warn, opts.agree), nil
}

// parseServers turns the -servers list (or the defaults) into addr:port
// specs.
func parseServers(list string, defaults []string) ([]string, error) {
	var raw []string
	if list != "" {
		for _, s := range strings.Split(list, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				raw = append(raw, s)
			}
		}
	} else {
		raw = defaults
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("no servers configured")
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		addr, err := parseServer(s)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}
