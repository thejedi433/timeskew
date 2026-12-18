package sntp

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMakeTimestampRoundTrip(t *testing.T) {
	anchor := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, tm := range []time.Time{
		anchor,
		anchor.Add(500 * time.Millisecond),
		anchor.Add(-3 * time.Hour),
		time.Date(1999, 6, 1, 0, 0, 0, 0, time.UTC),
	} {
		ts := MakeTimestamp(tm)
		got := ts.Time(anchor)
		// Resolution is 2^-32 s; sub-nanosecond truncation is expected.
		if d := got.Sub(tm.Truncate(time.Nanosecond)); d > time.Second/1000 || d < -time.Second/1000 {
			t.Errorf("round trip %v -> %v drift %v", tm, got, d)
		}
	}
}

// The 2036 rollover is the whole point of the era logic: a timestamp whose
// seconds field looks "early" must resolve to the era nearest the anchor.
func TestEraRollover(t *testing.T) {
	// Just before the roll (Feb 2036) and just after, anchored at each side.
	before := time.Date(2036, 2, 7, 6, 0, 0, 0, time.UTC).Add(-time.Hour)
	after := time.Date(2036, 2, 7, 6, 0, 0, 0, time.UTC).Add(time.Hour)

	// A post-rollover instant, anchored after: must not slip back 68 years.
	ts := MakeTimestamp(after)
	if got := ts.Time(after); got.Sub(after).Abs() > time.Second {
		t.Errorf("after/after anchor: got %v want ~%v", got, after)
	}
	// And the same bytes, if a clock is wrongly set pre-rollover, still
	// resolve relative to that anchor to the nearest era.
	if got := ts.Time(before); got.Sub(before).Abs() > 69*time.Hour*24*365 {
		t.Errorf("resolution strayed >68y from anchor: got %v", got)
	}
	// Symmetric: pre-rollover instant anchored before.
	ts2 := MakeTimestamp(before)
	if got := ts2.Time(before); got.Sub(before).Abs() > time.Second {
		t.Errorf("before/before anchor: got %v want ~%v", got, before)
	}
}

// MakeTimestamp must keep only low 32 seconds bits (no era on the wire).
func TestMakeTimestampLowBitsOnly(t *testing.T) {
	tm := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ts := MakeTimestamp(tm)
	secs := uint64(ts >> 32)
	if secs >= 1<<32 {
		t.Fatalf("seconds field exceeds 32 bits: %d", secs)
	}
}

func TestDecodeShortAndEncode(t *testing.T) {
	cases := []time.Duration{
		0,
		time.Microsecond,
		3 * time.Millisecond,
		1550 * time.Millisecond,
		65534 * time.Second,
	}
	for _, want := range cases {
		enc := EncodeShort(want)
		got := decodeShort(enc)
		// short format has ~15 microsecond resolution.
		if d := got - want; d > 20*time.Microsecond || d < -20*time.Microsecond {
			t.Errorf("short round trip %v -> %v (delta %v)", want, got, d)
		}
	}
	// Saturation both directions.
	if got := decodeShort([]byte{0xff, 0xff, 0xff, 0xff}); got != 65535*time.Second {
		t.Errorf("max short did not saturate: %v", got)
	}
	if enc := EncodeShort(70000 * time.Second); binary.BigEndian.Uint32(enc) != 0xffffffff {
		t.Errorf("over-range encode did not saturate: %x", enc)
	}
	if enc := EncodeShort(-time.Second); binary.BigEndian.Uint32(enc) != 0 {
		t.Errorf("negative encode did not clamp to 0: %x", enc)
	}
}

func TestRequestHeader(t *testing.T) {
	tx := MakeTimestamp(time.Now())
	b := Request(tx)
	if len(b) != PacketLen {
		t.Fatalf("request length %d, want %d", len(b), PacketLen)
	}
	li := b[0] >> 6
	ver := (b[0] >> 3) & 7
	mode := b[0] & 7
	if li != 0 || ver != 4 || mode != 3 {
		t.Errorf("header LI/VN/Mode = %d/%d/%d, want 0/4/3 (client mode)", li, ver, mode)
	}
	if got := binary.BigEndian.Uint64(b[40:48]); got != uint64(tx) {
		t.Errorf("transmit timestamp not at 40:48")
	}
}

func TestDecodeErrors(t *testing.T) {
	if _, err := Decode(make([]byte, 47)); err == nil {
		t.Error("short packet: expected error")
	} else if err != ErrShort && !isWrapped(err, ErrShort) {
		t.Errorf("short packet err = %v, want ErrShort", err)
	}

	// mode not 4 or 5.
	b := BuildResponse(0, 0, 0, 2, "")
	b[0] = (b[0] & 0xf8) | 3 // mode 3 (client) — invalid for a response
	if _, err := Decode(b); !isWrapped(err, ErrMode) {
		t.Errorf("bad mode err = %v, want ErrMode", err)
	}

	// stratum > 15.
	b2 := BuildResponse(0, 0, 0, 2, "")
	b2[1] = 16
	if _, err := Decode(b2); !isWrapped(err, ErrStratumBad) {
		t.Errorf("bad stratum err = %v, want ErrStratumBad", err)
	}
}

func TestDecodeBroadcastModeAccepted(t *testing.T) {
	b := BuildResponse(0, 0, 0, 2, "")
	b[0] = (b[0] & 0xf8) | ModeBroadcast
	if _, err := Decode(b); err != nil {
		t.Errorf("broadcast mode rejected: %v", err)
	}
}

func TestDecodeHappyFields(t *testing.T) {
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	orig := MakeTimestamp(now)
	rx := MakeTimestamp(now.Add(10 * time.Millisecond))
	tx := MakeTimestamp(now.Add(20 * time.Millisecond))
	b := BuildResponse(orig, rx, tx, 3, "")
	// set known delay/dispersion
	copy(b[4:8], EncodeShort(2*time.Millisecond))
	copy(b[8:12], EncodeShort(4*time.Millisecond))
	p, err := Decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.Stratum != 3 || p.Version != 4 || p.Mode != 4 {
		t.Errorf("basic fields: %+v", p)
	}
	if p.Orig != orig || p.RX != rx || p.TX != tx {
		t.Errorf("timestamps mismatch")
	}
	if d := p.RootDelay - 2*time.Millisecond; d > 20*time.Microsecond || d < -20*time.Microsecond {
		t.Errorf("root delay %v", p.RootDelay)
	}
	if d := p.RootDispersion - 4*time.Millisecond; d > 20*time.Microsecond || d < -20*time.Microsecond {
		t.Errorf("root dispersion %v", p.RootDispersion)
	}
}

func TestKissOfDeath(t *testing.T) {
	b := BuildResponse(0, 0, 0, 0, "RATE")
	p, err := Decode(b)
	if err != nil {
		t.Fatalf("decode KOD: %v", err)
	}
	if !p.KissOfDeath() {
		t.Error("stratum 0 not flagged as KOD")
	}
	if p.KoDCode() != "RATE" {
		t.Errorf("KoD code = %q, want RATE", p.KoDCode())
	}
	// A non-ASCII RefID yields empty code.
	b2 := BuildResponse(0, 0, 0, 0, "")
	b2[12] = 0xff
	p2, _ := Decode(b2)
	if p2.KoDCode() != "" {
		t.Errorf("garbage code = %q, want empty", p2.KoDCode())
	}
}

func isWrapped(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// Upper-era wrap: a seconds field that sits just past +2^31 from the
// anchor must fold BACKWARD (previous era), the mirror of the 2036
// "early field" case above.
func TestEraUpperWrap(t *testing.T) {
	anchor := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	// raw seconds value 2^31+1 ahead of the anchor's NTP seconds,
	// truncated to the 32-bit wire field
	secs := uint32(uint64(anchor.Unix()+ntpEraOffset) + (1 << 31) + 1)
	ts := Timestamp(uint64(secs) << 32)
	got := ts.Time(anchor)
	// expected: anchor - (2^31 - 1) seconds (one less than half-range back)
	want := anchor.Add(-(time.Duration(1<<31-1) * time.Second))
	if d := got.Sub(want); d > time.Second/1000 || d < -time.Second/1000 {
		t.Errorf("upper wrap resolved to %v, want %v (drift %v)", got, want, d)
	}
}

// A KOD code with embedded NUL padding ("RA\0\0") yields the printable
// prefix — zero bytes are skipped, not rejected as unprintable.
func TestKoDCodeZeroPadding(t *testing.T) {
	p := &Packet{RefID: 0x5241_0000} // "RA\0\0"
	if got := p.KoDCode(); got != "RA" {
		t.Errorf("KoDCode = %q, want \"RA\"", got)
	}
	// all-zero RefID yields empty string, not unprintable rejection
	p2 := &Packet{RefID: 0}
	if got := p2.KoDCode(); got != "" {
		t.Errorf("zero RefID KoDCode = %q, want empty", got)
	}
}
