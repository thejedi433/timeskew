// Package sntp encodes and decodes RFC 4330 (SNTPv4) packets: the
// 48-byte wire format, NTP timestamps (era-rollover-aware conversion per
// the ±68-year rule), the short "16.16 fixed point seconds" delay and
// dispersion field, and Kiss-o'-Death codes. Pure Go stdlib.
package sntp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// PacketLen is the fixed on-wire size of an SNTP packet (RFC 4330 sec 4).
const PacketLen = 48

// ntpEraOffset is the number of seconds between the NTP epoch
// (1900-01-01T00:00:00Z) and the Unix epoch (1970-01-01T00:00:00Z).
const ntpEraOffset int64 = 2208988800

// Field values we send/accept.
const (
	liNone   = 0
	version  = 4
	modeServ = 4 // unicast server reply we accept as a response
	modeCli  = 3 // client request (RFC 4330: LI=0, VN=4, Mode=3)
	// RFC 4330: a broadcast server reply also carries mode 5.
	ModeBroadcast = 5
)

// Errors returned by Decode.
var (
	ErrShort      = errors.New("sntp: packet shorter than 48 bytes")
	ErrMode       = errors.New("sntp: response mode is not server or broadcast")
	ErrStratumBad = errors.New("sntp: stratum out of range")
)

// Timestamp is an NTP 64-bit timestamp: seconds since 1900-01-01 in the
// upper 32 bits (the field that rolls over in 2036), fractional seconds
// (units of 2^-32 s) in the lower 32.
type Timestamp uint64

// MakeTimestamp converts a wall-clock time to an NTP timestamp, keeping
// only the low 32 seconds bits (the wire format carries no era number —
// era resolution happens on decode against an anchor).
func MakeTimestamp(t time.Time) Timestamp {
	ntpSec := uint64(t.Unix()+ntpEraOffset) + (1 << 32)
	// the +2^32 keeps pre-1900 (negative) inputs in range; mod 2^32 below
	frac := uint64(t.Nanosecond()) << 32 / uint64(time.Second)
	return Timestamp(ntpSec%(1<<32)<<32 | frac)
}

// Time converts an NTP timestamp to UTC, resolving the rollover era
// against anchor: the result is the unique instant congruent to ts
// modulo 2^32 seconds that lies within [anchor-2^32s, anchor]. This is
// the RFC 4330/4333 era rule, keeping the tool correct across the 2036
// rollover in both directions.
func (ts Timestamp) Time(anchor time.Time) time.Time {
	anchorSec := anchor.Unix() + ntpEraOffset
	secs := int64(ts >> 32)
	// fold secs into [anchorSec-2^31, anchorSec+2^31)
	s := anchorSec - (anchorSec-secs)%(1<<32)
	if s > anchorSec+(1<<31) {
		s -= 1 << 32
	}
	if s < anchorSec-(1<<31) {
		s += 1 << 32
	}
	frac := uint64(ts & 0xffffffff)
	ns := int64(frac * uint64(time.Second) >> 32)
	return time.Unix(s-ntpEraOffset, ns).UTC()
}

// Packet is a decoded SNTP response.
type Packet struct {
	Leap           uint8 // top 2 bits of the LI/VN/Mode byte
	Version        uint8
	Mode           uint8
	Stratum        uint8
	Poll           int8 // log2 seconds between messages
	Precision      int8 // log2 seconds
	RootDelay      time.Duration
	RootDispersion time.Duration
	RefID          uint32
	Ref            Timestamp
	Orig           Timestamp // T1 echoed back from the client request
	RX             Timestamp // T2 server receive
	TX             Timestamp // T3 server transmit
}

// KissOfDeath reports whether this is a KOD packet (stratum 0).
func (p *Packet) KissOfDeath() bool { return p.Stratum == 0 }

// KoDCode returns the 4-ASCII code carried in the Reference Identifier
// field of a Kiss-o'-Death packet (RFC 4330 sec 7.3), or "" when the
// bytes are not printable ASCII.
func (p *Packet) KoDCode() string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], p.RefID)
	out := make([]byte, 0, 4)
	for i := 0; i < 4; i++ {
		if b[i] == 0 {
			continue
		}
		if b[i] < 0x20 || b[i] > 0x7e {
			return ""
		}
		out = append(out, b[i])
	}
	return string(out)
}

// Request builds a client SNTP packet (LI=0, VN=4, Mode=3) with the
// given transmit timestamp.
func Request(tx Timestamp) []byte {
	var b [PacketLen]byte
	b[0] = liNone<<6 | version<<3 | modeCli
	binary.BigEndian.PutUint64(b[40:48], uint64(tx))
	return b[:]
}

// Decode parses a response packet.
func Decode(b []byte) (*Packet, error) {
	if len(b) < PacketLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrShort, len(b))
	}
	p := &Packet{}
	p.Leap = b[0] >> 6
	p.Version = (b[0] >> 3) & 7
	p.Mode = b[0] & 7
	if p.Mode != modeServ && p.Mode != ModeBroadcast {
		return nil, fmt.Errorf("%w: mode %d", ErrMode, p.Mode)
	}
	p.Stratum = b[1]
	if p.Stratum > 15 {
		return nil, fmt.Errorf("%w: %d", ErrStratumBad, p.Stratum)
	}
	p.Poll = int8(b[2])
	p.Precision = int8(b[3])
	p.RootDelay = decodeShort(b[4:8])
	p.RootDispersion = decodeShort(b[8:12])
	p.RefID = binary.BigEndian.Uint32(b[12:16])
	p.Ref = Timestamp(binary.BigEndian.Uint64(b[16:24]))
	p.Orig = Timestamp(binary.BigEndian.Uint64(b[24:32]))
	p.RX = Timestamp(binary.BigEndian.Uint64(b[32:40]))
	p.TX = Timestamp(binary.BigEndian.Uint64(b[40:48]))
	return p, nil
}

// decodeShort converts the RFC 4330 "short" format (unsigned 16.16 fixed
// point seconds) to a Duration, saturating at 65535s — larger than any
// meaningful dispersion, and the encoding's own ceiling.
func decodeShort(b []byte) time.Duration {
	v := binary.BigEndian.Uint32(b)
	secs := v >> 16
	frac := v & 0xffff
	if secs >= 65535 {
		return 65535 * time.Second
	}
	return time.Duration(secs)*time.Second +
		time.Duration(uint64(frac)*uint64(time.Second)>>16)
}

// EncodeShort is the inverse of decodeShort (saturation included); used
// by fake servers in tests.
func EncodeShort(d time.Duration) []byte {
	if d < 0 {
		d = 0
	}
	if d >= 65535*time.Second {
		return []byte{0xff, 0xff, 0xff, 0xff}
	}
	secs := uint32(d / time.Second)
	frac := uint32(uint64(d%time.Second) << 16 / uint64(time.Second))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], secs<<16|frac)
	return b[:]
}

// BuildResponse assembles a server reply for the given timestamps; the
// production client never calls it — it exists for the test fake servers.
func BuildResponse(orig, rx, tx Timestamp, stratum uint8, kod string) []byte {
	var b [PacketLen]byte
	b[0] = liNone<<6 | version<<3 | modeServ
	b[1] = stratum
	b[2] = 6
	b[3] = 0xEC // precision -20 (log2 s), ~1 microsecond
	copy(b[4:8], EncodeShort(3*time.Millisecond))
	copy(b[8:12], EncodeShort(7*time.Millisecond))
	if kod != "" {
		// Kiss-o'-Death: stratum 0, code in the RefID field. The code
		// arrives via a validated CLI-free path in tests only.
		var c [4]byte
		copy(c[:], kod)
		b[12], b[13], b[14], b[15] = c[0], c[1], c[2], c[3]
	} else {
		b[12], b[13], b[14], b[15] = 98, 1, 5, 10
	}
	binary.BigEndian.PutUint64(b[24:32], uint64(orig))
	binary.BigEndian.PutUint64(b[32:40], uint64(rx))
	binary.BigEndian.PutUint64(b[40:48], uint64(tx))
	return b[:]
}
