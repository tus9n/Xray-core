package bittorrent

import (
	"crypto/rand"
	"math/big"
	mrand "math/rand"
	"strings"
	"testing"
)

// MSE/PE prime (768 bit) and generator from the spec.
var mseP, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563", 16)

func mseHandshake(t *testing.T) []byte {
	xa := make([]byte, 20) // 160-bit private key
	if _, err := rand.Read(xa); err != nil {
		t.Fatal(err)
	}
	ya := new(big.Int).Exp(big.NewInt(2), new(big.Int).SetBytes(xa), mseP).Bytes()
	out := make([]byte, 96)
	copy(out[96-len(ya):], ya)
	pad := make([]byte, mrand.Intn(513))
	_, _ = rand.Read(pad)
	return append(out, pad...)
}

func TestSniffObfuscatedMSE(t *testing.T) {
	const n = 10000
	miss := 0
	for i := 0; i < n; i++ {
		if _, err := SniffObfuscated(mseHandshake(t)); err != nil {
			miss++
		}
	}
	t.Logf("MSE handshakes missed: %d of %d", miss, n)
	if miss > n/1000 {
		t.Fatalf("too many misses: %d of %d", miss, n)
	}
	h, _ := SniffObfuscated(mseHandshake(t))
	if h != nil && (h.Protocol() != ObfsProtocol || h.BTKind() != "obfs") {
		t.Fatalf("unexpected header %q/%q", h.Protocol(), h.BTKind())
	}
}

func TestSniffObfuscatedRejects(t *testing.T) {
	rnd := func(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
	tls := append([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01}, rnd(200)...)
	cases := map[string][]byte{
		"short random (95)": rnd(95),
		"long random (609)": rnd(609),
		"http":              []byte("GET /announce?info_hash=" + strings.Repeat("%AB", 40) + " HTTP/1.1\r\nHost: example.com\r\nUser-Agent: x\r\n\r\n"),
		"tls record":        tls,
		"ssh banner":        append([]byte("SSH-2.0-OpenSSH_9.6\r\n"), rnd(150)...),
		"zero padded":       append(rnd(40), make([]byte, 100)...),
		"socks5":            {0x05, 0x01, 0x00},
		"json":              []byte(`{"cmd":"login","user":"player_123456","token":"abcdefabcdefabcdefabcdef0123456789","ver":"1.2.3","platform":"android"}`),
		"hex token":         []byte(strings.Repeat("0123456789abcdef", 8)),
	}
	// a typical game frame: small header, mostly little-endian ints with zeros
	game := make([]byte, 160)
	for i := 0; i < len(game); i += 4 {
		game[i] = byte(mrand.Intn(256))
		game[i+1] = byte(mrand.Intn(4))
	}
	cases["game frame"] = game
	for name, b := range cases {
		if _, err := SniffObfuscated(b); err == nil {
			t.Errorf("%s: matched as obfuscated", name)
		}
	}
}
