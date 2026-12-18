package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/thejedi433/timeskew/internal/probe"
)

type options struct {
	servers  string
	timeout  time.Duration
	retries  int
	parallel int
	warn     time.Duration
	crit     time.Duration
	agree    time.Duration
	jsonMode bool
	quiet    bool
}

func newFlagSet(out io.Writer) (*flag.FlagSet, *options) {
	fs := flag.NewFlagSet("timeskew", flag.ContinueOnError)
	fs.SetOutput(out)
	o := &options{}
	fs.StringVar(&o.servers, "servers", "", "comma-separated NTP servers (default: pool.ntp.org,time.google.com,time.cloudflare.com)")
	fs.DurationVar(&o.timeout, "timeout", 5*time.Second, "per-exchange timeout")
	fs.DurationVar(&o.timeout, "t", 5*time.Second, "shorthand for -timeout")
	fs.IntVar(&o.retries, "retries", 2, "retry count on timeout/IO error (0-5)")
	fs.IntVar(&o.parallel, "parallel", 8, "concurrent probes (1-32)")
	fs.DurationVar(&o.warn, "warn", 100*time.Millisecond, "|offset| above this exits 1 (0 disables)")
	fs.DurationVar(&o.crit, "crit", 1*time.Second, "|offset| at or above this exits 2 (0 disables)")
	fs.DurationVar(&o.agree, "agree", 50*time.Millisecond, "server offsets must agree within this span or exit 1 (0 disables)")
	fs.BoolVar(&o.jsonMode, "json", false, "JSON output")
	fs.BoolVar(&o.quiet, "q", false, "suppress the per-server progress line on stderr")
	return fs, o
}

func parseServer(s string) (string, error) { return probe.ServerSpec(s) }

// probeAll probes every server with bounded parallelism, retrying
// transport failures. Progress goes to stderr unless quiet.
func probeAll(ctx context.Context, servers []string, opts *options) []probe.Result {
	results := make([]probe.Result, len(servers))
	sem := make(chan struct{}, opts.parallel)
	var wg sync.WaitGroup
	for i, s := range servers {
		if ctx.Err() != nil {
			results[i] = probe.Result{Server: s, Err: "cancelled before attempt"}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var r probe.Result
			for attempt := 0; attempt <= opts.retries; attempt++ {
				r = probe.Query(ctx, s, opts.timeout, time.Now)
				if r.OK || ctx.Err() != nil {
					break
				}
			}
			results[i] = r
			if !opts.quiet {
				if r.OK {
					fmt.Fprintf(os.Stderr, "%s offset=%s\n", s, r.Offset.Truncate(time.Microsecond))
				} else {
					fmt.Fprintf(os.Stderr, "%s ERROR (%s)\n", s, r.Err)
				}
			}
		}()
	}
	wg.Wait()
	return results
}
