package bittorrent

import "errors"

// Encrypted BitTorrent handshake (Marzban patch).
//
// With protocol encryption (MSE/PE, "Message Stream Encryption") a torrent
// client opens every peer connection with Ya + PadA: a 96-byte Diffie-Hellman
// public key followed by 0..512 random bytes, and then waits for the peer's
// Yb before sending anything else. So the first chunk is 96..608 bytes of
// uniformly random data with no protocol structure at all.
//
// That shape is not unique to BitTorrent (Shadowsocks, VMess, obfs4 or an
// MTProto proxy also start with random bytes), so a match is NOT a signature:
// it is reported under its own protocol name "p2p-obfs" (no routing rule
// matches it, no destination override) and only adds points per distinct peer
// in common/torrentguard/score.go. One proxy server is one address; a swarm
// is dozens of them.

// ObfsProtocol is the sniffed protocol name of a random-looking first chunk.
const ObfsProtocol = "p2p-obfs"

const (
	mseMinLen = 96
	mseMaxLen = 96 + 512
)

var errNotObfs = errors.New("not an obfuscated handshake")

// SniffObfuscated matches a first client chunk shaped like an MSE/PE
// handshake. It never asks for more data: a short chunk is answered
// definitively, so ordinary small first packets are not delayed.
func SniffObfuscated(b []byte) (*SniffHeader, error) {
	if len(b) < mseMinLen || len(b) > mseMaxLen || !looksRandom(b) {
		return nil, errNotObfs
	}
	return &SniffHeader{kind: "obfs", proto: ObfsProtocol}, nil
}

// looksRandom: as many distinct byte values as uniform random data of this
// length would have (expected 256*(1-(255/256)^n): 80.6 for 96 bytes, 233 for
// 608; the spread is ~3, the cut-off at 80% is far below it), no visible
// structure at the start (text, zero padding, length-prefixed records) and
// no long runs.
func looksRandom(b []byte) bool {
	var seen [256]bool
	distinct, zeros, printable := 0, 0, 0
	run, maxRun := 1, 1
	for i, c := range b {
		if !seen[c] {
			seen[c] = true
			distinct++
		}
		if c == 0 {
			zeros++
		}
		if c >= 0x20 && c < 0x7f {
			printable++
		}
		if i > 0 && c == b[i-1] {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 1
		}
	}
	n := len(b)
	if float64(distinct) < 0.8*expectedDistinct(n) {
		return false
	}
	// random: 1/256 zeros, 95/256 printable
	if zeros > n/32+4 || printable > n*6/10 {
		return false
	}
	if maxRun > 4 {
		return false
	}
	// known openings that may still look busy: a TLS record (4/65536 of
	// random chunks), SSH banner, HTTP/2 preface. SOCKS greetings are a few
	// bytes and a plaintext BitTorrent handshake is claimed by an earlier
	// sniffer, so no single-byte checks (each would miss 1/256 of handshakes).
	if b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0x03 {
		return false
	}
	if string(b[:4]) == "SSH-" || string(b[:4]) == "PRI " {
		return false
	}
	return true
}

func expectedDistinct(n int) float64 {
	p := 1.0
	for i := 0; i < n; i++ {
		p *= 255.0 / 256.0
	}
	return 256 * (1 - p)
}
