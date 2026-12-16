# timeskew

Clock-skew prober with Nagios-style exit codes, built for cron alerts and
CI pipelines: "is this machine's clock right, and do the NTP servers
agree?" — the silent failure that breaks TLS validation, log
correlation, JWT/OAuth acceptance windows, and cron itself. Pure Go,
stdlib only (`net`, `encoding/binary`). Cross-platform: Linux, macOS,
Windows.

## Install

```sh
go install github.com/thejedi433/timeskew/cmd/timeskew@latest
```

## Usage

```sh
timeskew                                   # three public servers, defaults
timeskew -servers ntp.internal.corp        # your own stratum-1/2
timeskew -warn 50ms -crit 500ms -json      # tighter budget, JSON
timeskew -servers a.ntp,b.ntp -agree 20ms  # cross-check two sources
timeskew -t 2s -retries 1                  # faster budget
timeskew -q                                # no stderr progress line
```

Default servers: `pool.ntp.org, time.google.com, time.cloudflare.com`.

Output is one line per server plus a median summary:

```
pool.ntp.org:123         offset  -1.039ms  delay  6.854ms  stratum 3  root-delay 241.226ms
time.google.com:123      offset  -3.696ms  delay 69.123ms  stratum 1  root-delay       0s
time.cloudflare.com:123  offset   5.402ms  delay 10.116ms  stratum 3  root-delay  65.429ms
median offset  -1.039ms (3/3 servers ok)
```

A positive offset means the local clock is **behind** true time
(`true = local + offset`), matching the RFC 4330 estimator
`θ = ((T2−T1)+(T3−T4))/2`.

## Exit codes

| code | meaning                                                        |
|------|----------------------------------------------------------------|
| 0    | all servers answered, \|offset\| under -warn, servers agree    |
| 1    | \|offset\| ≥ -warn (default 100ms), or server disagreement beyond -agree |
| 2    | any server failed (timeout, refused, Kiss-o'-Death, leap-3) or usage error |

Threshold flags: `-warn d`, `-crit d` (|offset| ≥ crit exits 2),
`-agree d` (all offsets must fall within this span of the median).
Set any to `0` to disable that check.

A cron alert is as simple as:

```cron
*/15 * * * * /usr/local/bin/timeskew -q >/dev/null 2>&1 || logger timeskew-alert
```

## What it checks per exchange

- **Origin Timestamp echo** — replies that do not mirror our transmit
  timestamp are rejected (spoof/mismatch guard; SNTP has no transaction
  ID, this is the standard check).
- **Leap indicator** — a server saying "alarm condition" (LI=3, its own
  clock unsynchronised) is treated as a failure, not a measurement.
- **Kiss-o'-Death** — stratum-0 replies surface the four-ASCII code
  (`RATE`, `DENY`, `AUTH`, ...) in the error.
- **2036 rollover** — NTP timestamps carry only 32-bit seconds; eras are
  resolved against the local clock per the RFC 4333 rule, so the tool
  stays correct through the Feb-2036 wrap (both directions).

## Notes

- UDP port 123 must be reachable; corporate firewalls sometimes block
  it. Use `-servers` against an internal NTP source there.
- One round trip per server (× retries); no kernel-level timestamping.
  Offsets are accurate to the ~RTT/2 level, which is plenty for alerting.
- No dependencies, no config files, no state — safe to drop into any
  image.

## Development

```sh
go test ./...            # hermetic: fake in-process NTP servers
go vet ./...
gofmt -l .
```
