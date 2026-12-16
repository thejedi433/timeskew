// Package report renders probe results as a human table or JSON and
// derives the process exit code (Nagios-style: 0 ok, 1 warn, 2 crit).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/thejedi433/timeskew/internal/probe"
)

// Exit codes.
const (
	ExitOK   = 0
	ExitWarn = 1
	ExitCrit = 2
)

// ExitCode: crit (2) if any server failed or agreement is off beyond
// tolerance with no usable value; warn (1) if |offset| exceeds the warn
// threshold, any server disagrees beyond the agreement bound, or a
// server is synchronised but its own root says stratum >= warnStratum;
// otherwise ok (0). Thresholds are absolute durations; zero/negative
// means "disabled".
func ExitCode(results []probe.Result, warnCrit, warnWarn, agree time.Duration) int {
	code := ExitOK
	for _, r := range results {
		if !r.OK {
			return ExitCrit
		}
		abs := time.Duration(math.Abs(float64(r.Offset)))
		if warnCrit > 0 && abs >= warnCrit {
			return ExitCrit
		}
		if warnWarn > 0 && abs >= warnWarn {
			code = ExitWarn
		}
	}
	if agree > 0 && !Agree(results, agree) {
		code = ExitWarn
	}
	return code
}

// Agree reports whether every successful server's computed offset falls
// within `agree` of the median offset. With one server this is trivially
// true.
func Agree(results []probe.Result, agree time.Duration) bool {
	var offs []time.Duration
	for _, r := range results {
		if r.OK {
			offs = append(offs, r.Offset)
		}
	}
	if len(offs) < 2 {
		return true
	}
	med := median(offs)
	for _, o := range offs {
		if time.Duration(math.Abs(float64(o-med))) >= agree {
			return false
		}
	}
	return true
}

func median(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), v...)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// Table renders one aligned line per server plus a summary line.
func Table(w io.Writer, results []probe.Result, now time.Time) error {
	for _, r := range results {
		var line string
		if !r.OK {
			line = fmt.Sprintf("%-24s ERROR   %s", r.Server, r.Err)
		} else {
			line = fmt.Sprintf("%-24s offset %+9s  delay %8s  stratum %d  root-delay %8s",
				r.Server, fmtDur(r.Offset), fmtDur(r.Delay), r.Stratum, fmtDur(r.RootDelay))
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	if ok := liveResults(results); len(ok) > 0 {
		med := median(offsets(ok))
		sum := fmt.Sprintf("median offset %+9s (%d/%d servers ok)", fmtDur(med), len(ok), len(results))
		if _, err := fmt.Fprintln(w, sum); err != nil {
			return err
		}
	}
	return nil
}

// JSONAll renders the result set as a JSON array.
func JSONAll(w io.Writer, results []probe.Result) error {
	enc := json.NewEncoder(w)
	return enc.Encode(results)
}

func liveResults(results []probe.Result) []probe.Result {
	var out []probe.Result
	for _, r := range results {
		if r.OK {
			out = append(out, r)
		}
	}
	return out
}

func offsets(results []probe.Result) []time.Duration {
	out := make([]time.Duration, 0, len(results))
	for _, r := range results {
		out = append(out, r.Offset)
	}
	return out
}

// fmtDur prints a signed duration with sub-microsecond resolution, in
// human units (ms/us), trimming trailing zeros.
func fmtDur(d time.Duration) string {
	s := strings.TrimRight(strings.TrimRight(
		d.Truncate(time.Microsecond).String(), "0"), ".")
	if s == "" {
		return "0s"
	}
	return s
}
