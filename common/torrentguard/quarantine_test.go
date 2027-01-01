package torrentguard

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func gate(ctx context.Context, user, src string, isIP bool, port int, proto string, closer func()) bool {
	r, _ := QuarantineGate(ctx, user, src, isIP, port, proto, "", closer)
	return r
}

func resetQuarantine() {
	qMu.Lock()
	qStates = map[string]*quarState{}
	qMu.Unlock()
}

func TestQuarantine_SignatureKillsAndRefuses(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all","quarantine_min":30,"quarantine_hits":1,"quarantine_window_min":10}`)
	resetQuarantine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var peer, web atomic.Int32
	// encrypted peer: bare IP, high port, nothing sniffed — remembered
	if gate(ctx, "alice", "1.1.1.1", true, 51413, "", func() { peer.Add(1) }) {
		t.Fatal("no quarantine yet")
	}
	// web: never remembered, never refused
	if gate(ctx, "alice", "1.1.1.1", true, 443, "", func() { web.Add(1) }) {
		t.Fatal("443 must pass")
	}
	ReportSignature("alice", "1.1.1.1", "utp", "2.2.2.2:6881")
	if Quarantined("alice", "1.1.1.1") {
		t.Fatal("uTP alone must not quarantine")
	}
	ReportSignature("alice", "1.1.1.1", "dht", "3.3.3.3:6881")
	if !Quarantined("alice", "1.1.1.1") || peer.Load() != 1 || web.Load() != 0 {
		t.Fatalf("quarantine: q=%v peer=%d web=%d", Quarantined("alice", "1.1.1.1"), peer.Load(), web.Load())
	}
	if !gate(ctx, "alice", "1.1.1.1", true, 40000, "", nil) {
		t.Fatal("new peer connection must be refused")
	}
	for _, c := range []struct {
		isIP  bool
		port  int
		proto string
	}{{true, 443, ""}, {true, 53, ""}, {false, 40000, ""}, {true, 8443, "tls"}, {true, 3478, "quic"}} {
		if gate(ctx, "alice", "1.1.1.1", c.isIP, c.port, c.proto, nil) {
			t.Fatalf("must pass in quarantine: %+v", c)
		}
	}
	if gate(ctx, "alice", "9.9.9.9", true, 40000, "", nil) || gate(ctx, "bob", "1.1.1.1", true, 40000, "", nil) {
		t.Fatal("quarantine is per (user, source IP)")
	}
}

func TestQuarantine_HitsAndExempt(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all","quarantine_min":30,"quarantine_hits":2,"quarantine_window_min":10}`)
	resetQuarantine()
	ReportSignature("carol", "4.4.4.4", "handshake", "5.5.5.5:1")
	if Quarantined("carol", "4.4.4.4") {
		t.Fatal("needs 2 hits")
	}
	ReportSignature("carol", "4.4.4.4", "udp_tracker", "5.5.5.6:1")
	if !Quarantined("carol", "4.4.4.4") {
		t.Fatal("2 hits must quarantine")
	}
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all","quarantine_hits":2,"exempt_users":["carol"]}`)
	if Quarantined("carol", "4.4.4.4") {
		t.Fatal("exempt must lift quarantine")
	}
}

func TestQuarantine_OffAndForgotten(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle"}`)
	resetQuarantine()
	ReportSignature("dave", "6.6.6.6", "dht", "7.7.7.7:1")
	if Quarantined("dave", "6.6.6.6") || gate(context.Background(), "dave", "6.6.6.6", true, 40000, "", nil) {
		t.Fatal("quarantine off by default")
	}
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all"}`)
	ctx, cancel := context.WithCancel(context.Background())
	gate(ctx, "erin", "8.8.4.4", true, 40000, "", func() {})
	cancel()
	time.Sleep(50 * time.Millisecond)
	qMu.Lock()
	_, left := qStates[key("erin", "8.8.4.4")]
	qMu.Unlock()
	if left {
		t.Fatal("finished connection must be forgotten")
	}
}

type fakeConn struct{ closed atomic.Int32 }

func (c *fakeConn) Close() error { c.closed.Add(1); return nil }

func TestQuarantine_ClosesAttachedConn(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all"}`)
	resetQuarantine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, gctx := QuarantineGate(ctx, "frank", "1.2.3.4", true, 51413, "", "", nil)
	conn := &fakeConn{}
	AttachConn(gctx, conn)
	ReportSignature("frank", "1.2.3.4", "dht", "5.6.7.8:6881")
	if conn.closed.Load() != 1 {
		t.Fatal("dialed socket must be closed by quarantine")
	}
	late := &fakeConn{}
	AttachConn(gctx, late)
	if late.closed.Load() != 1 {
		t.Fatal("socket attached after quarantine must be closed at once")
	}
}

func TestQuarantine_RefusedLine(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all","quarantine_min":30}`)
	resetQuarantine()
	ReportSignature("gina", "1.2.3.5", "dht", "5.6.7.8:6881")
	ctx := context.Background()
	refuse := func(dest string) {
		if r, _ := QuarantineGate(ctx, "gina", "1.2.3.5", true, 40000, "", dest, nil); !r {
			t.Fatal("must be refused in quarantine")
		}
	}
	refuse("udp:9.9.9.1:40000")
	qMu.Lock()
	st := qStates[key("gina", "1.2.3.5")]
	if st.refused != 0 || st.rLast.IsZero() {
		qMu.Unlock()
		t.Fatalf("first refusal must be logged at once: refused=%d", st.refused)
	}
	qMu.Unlock()
	for _, d := range []string{"udp:9.9.9.2:40000", "udp:9.9.9.2:40000", "tcp:9.9.9.3:40000", "udp:9.9.9.4:1", "udp:9.9.9.5:1"} {
		refuse(d)
	}
	qMu.Lock()
	if st.refused != 5 || len(st.rPeers) != 4 || len(st.rSample) != refusedSample {
		t.Fatalf("pending: refused=%d peers=%d sample=%v", st.refused, len(st.rPeers), st.rSample)
	}
	st.until = time.Now().Add(90 * time.Second)
	line := takeRefused("gina", "1.2.3.5", st, time.Now())
	qMu.Unlock()
	want := "TORRENTGUARD_REFUSED user=gina src=1.2.3.5 refused=5 peers=4 left=89 sample=udp:9.9.9.2:40000,tcp:9.9.9.3:40000,udp:9.9.9.4:1"
	if line != want && line != strings.Replace(want, "left=89", "left=90", 1) {
		t.Fatalf("line:\n%s\nwant\n%s", line, want)
	}
	if st.refused != 0 || st.rPeers != nil || st.rSample != nil {
		t.Fatal("take must reset pending refusals")
	}
}

func TestQuarantine_TargetedMode(t *testing.T) {
	pushConfig(t, `{"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_min":30,"quarantine_hits":1,"quarantine_window_min":10,"quarantine_allow_ports":[53,80,443,853,5222]}`)
	resetQuarantine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var obfs, game, tport atomic.Int32
	// open before the quarantine: an encrypted swarm connection, a game, a torrent port
	gate(ctx, "dan", "1.1.1.1", true, 40000, "p2p-obfs", func() { obfs.Add(1) })
	gate(ctx, "dan", "1.1.1.1", true, 27015, "", func() { game.Add(1) })
	gate(ctx, "dan", "1.1.1.1", true, 6881, "", func() { tport.Add(1) })
	ReportSignature("dan", "1.1.1.1", "dht", "3.3.3.3:6881")
	if !Quarantined("dan", "1.1.1.1") {
		t.Fatal("must quarantine")
	}
	if obfs.Load() != 1 || tport.Load() != 1 || game.Load() != 0 {
		t.Fatalf("closed: obfs=%d torrent-port=%d game=%d", obfs.Load(), tport.Load(), game.Load())
	}
	for _, c := range []struct {
		port  int
		proto string
		want  bool
	}{
		{41234, "p2p-obfs", true},
		{41234, "bittorrent", true},
		{6889, "", true},
		{51413, "", true},
		{27015, "", false},        // game
		{50003, "", false},        // Discord voice
		{8801, "", false},         // Zoom
		{5222, "p2p-obfs", false}, // Telegram (allowed port even if it looks random)
		{443, "", false},
	} {
		if got := gate(ctx, "dan", "1.1.1.1", true, c.port, c.proto, nil); got != c.want {
			t.Fatalf("port %d proto %q: refused=%v want %v", c.port, c.proto, got, c.want)
		}
	}
}
