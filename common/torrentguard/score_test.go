package torrentguard

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

const scoreBase = `"enabled":true,"window_sec":20,"symmetry_ratio_min":0.8,"max_unique_ips_alert":60,"max_unique_ips_enforce":1000000,"action":"throttle","quarantine_enabled":true,"quarantine_mode":"all","quarantine_min":30,"quarantine_hits":1,"quarantine_window_min":10,"quarantine_allow_ports":[53,80,443,853]`

const scoreLists = `"score_tracker_domains":["lordtor.com","zal-2me.com","full:tracker.exact.org"],"score_tracker_patterns":["tracker","tracker#","retracker","announce","announce#","bt#","tr#"],"score_ignore_ports":[3478,5222,19302]`

func resetScore() {
	scMu.Lock()
	scStates = map[string]*scoreState{}
	scMu.Unlock()
	resetQuarantine()
}

func peerConn(user, src, ip string, port int, proto string) Conn {
	return Conn{Username: user, SourceIP: src, TCP: true, IP: ip, Port: port, Sniffed: true, Protocol: proto}
}

func TestScore_TrackerKinds(t *testing.T) {
	pushConfig(t, `{`+scoreBase+`,"score_enabled":true,`+scoreLists+`}`)
	s := scoreConfig()
	for domain, want := range map[string]string{
		"tr1.lordtor.com":      "tracker",
		"lordtor.com":          "tracker",
		"x.zal-2me.com":        "tracker",
		"tracker.exact.org":    "tracker",
		"a.tracker.exact.org":  "",
		"tracker.example.com":  "pattern",
		"tracker2.example.com": "pattern",
		"tr1.example.com":      "pattern",
		"tr.wikipedia.org":     "", // tr# needs digits
		"bt.example.com":       "",
		"bt3.example.com":      "pattern",
		"announce.example.net": "pattern",
		"tracker.com":          "", // the registrable domain itself is a site
		"trackers.example.com": "",
		"www.google.com":       "",
		"notlordtor.com":       "",
	} {
		if got := s.trackerKind(domain); got != want {
			t.Errorf("%s: got %q, want %q", domain, got, want)
		}
	}
}

func TestScore_SwarmQuarantines(t *testing.T) {
	pushConfig(t, `{`+scoreBase+`,"score_enabled":true,"score_threshold":100,`+scoreLists+`}`)
	resetScore()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cut atomic.Int32
	gate(ctx, "eve", "5.5.5.5", true, 40001, "", func() { cut.Add(1) }) // an open peer
	// two known trackers behind TLS: 100 — but each only once
	ObserveConn(Conn{Username: "eve", SourceIP: "5.5.5.5", TCP: true, Port: 443, Domain: "tr1.lordtor.com", Sniffed: true, Protocol: "tls"})
	ObserveConn(Conn{Username: "eve", SourceIP: "5.5.5.5", TCP: true, Port: 443, Domain: "tr1.lordtor.com", Sniffed: true, Protocol: "tls"})
	if Quarantined("eve", "5.5.5.5") {
		t.Fatal("one tracker (50) must not quarantine")
	}
	ObserveConn(Conn{Username: "eve", SourceIP: "5.5.5.5", TCP: true, Port: 443, Domain: "tr1.zal-2me.com", Sniffed: true, Protocol: "tls"})
	if !Quarantined("eve", "5.5.5.5") || cut.Load() != 1 {
		t.Fatalf("two trackers must quarantine: q=%v cut=%d", Quarantined("eve", "5.5.5.5"), cut.Load())
	}
	// encrypted peers of another pair: 12 each → 9 peers = 108
	for i := 1; i <= 8; i++ {
		ObserveConn(peerConn("eve", "6.6.6.6", fmt.Sprintf("77.0.0.%d", i), 50000+i, "p2p-obfs"))
	}
	if Quarantined("eve", "6.6.6.6") {
		t.Fatal("8 obfuscated peers (96) must not quarantine yet")
	}
	ObserveConn(peerConn("eve", "6.6.6.6", "77.0.0.9", 51413, "p2p-obfs"))
	if !Quarantined("eve", "6.6.6.6") {
		t.Fatal("9 obfuscated peers (108) must quarantine")
	}
}

func TestScore_InnocentTrafficStaysBelow(t *testing.T) {
	pushConfig(t, `{`+scoreBase+`,"score_enabled":true,"score_threshold":100,`+scoreLists+`}`)
	resetScore()
	u, src := "gamer", "7.7.7.7"
	// many analytics hosts called tracker.*: capped at 30
	for i := 0; i < 20; i++ {
		ObserveConn(Conn{Username: u, SourceIP: src, TCP: true, Port: 443, Domain: fmt.Sprintf("tracker.site%d.com", i), Sniffed: true, Protocol: "tls"})
	}
	// web, DNS, ignored ports, low ports, UDP game servers, TLS on high ports
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("10.1.0.%d", i)
		ObserveConn(peerConn(u, src, ip, 443, ""))
		ObserveConn(peerConn(u, src, ip, 22, ""))
		ObserveConn(peerConn(u, src, ip, 5222, ""))
		ObserveConn(peerConn(u, src, ip, 8443, "tls"))
		ObserveConn(Conn{Username: u, SourceIP: src, IP: ip, Port: 27015, Sniffed: true})
	}
	// a game reaching 40 of its servers on the same two ports
	for i := 0; i < 40; i++ {
		ObserveConn(peerConn(u, src, fmt.Sprintf("35.0.0.%d", i), 5521+i%2, "p2p-obfs"))
	}
	// a Shadowsocks server and a game server on high ports, reconnecting all the time
	for i := 0; i < 100; i++ {
		ObserveConn(peerConn(u, src, "20.0.0.1", 8388, "p2p-obfs"))
		ObserveConn(peerConn(u, src, "20.0.0.2", 9339, ""))
	}
	// unsniffed inbound: an unknown opening proves nothing
	for i := 0; i < 50; i++ {
		ObserveConn(Conn{Username: u, SourceIP: src, TCP: true, IP: fmt.Sprintf("30.0.0.%d", i), Port: 40000})
	}
	scMu.Lock()
	total, parts, _ := scStates[key(u, src)].sum(nowForTest(), scoreConfig())
	scMu.Unlock()
	if total >= 100 || Quarantined(u, src) {
		t.Fatalf("innocent traffic scored %d %v", total, parts)
	}
	t.Logf("innocent score %d %v", total, parts)
}

func TestScore_ObserveOnlyAndExempt(t *testing.T) {
	pushConfig(t, `{`+scoreBase+`,"score_enabled":true,"score_observe":true,"score_threshold":100,"exempt_users":["bridge_x"],`+scoreLists+`}`)
	resetScore()
	for i := 0; i < 30; i++ {
		ObserveConn(peerConn("obs", "8.8.4.4", fmt.Sprintf("78.0.0.%d", i), 40000+i, "p2p-obfs"))
		ObserveConn(peerConn("bridge_x", "8.8.4.4", fmt.Sprintf("78.0.0.%d", i), 40000+i, "p2p-obfs"))
	}
	if Quarantined("obs", "8.8.4.4") {
		t.Fatal("observe mode must not quarantine")
	}
	scMu.Lock()
	_, bridged := scStates[key("bridge_x", "8.8.4.4")]
	scMu.Unlock()
	if bridged {
		t.Fatal("exempt user must not be scored")
	}
}

func TestScore_Disabled(t *testing.T) {
	pushConfig(t, `{`+scoreBase+`,`+scoreLists+`}`)
	resetScore()
	for i := 0; i < 30; i++ {
		ObserveConn(peerConn("off", "1.2.3.4", fmt.Sprintf("79.0.0.%d", i), 40000+i, "p2p-obfs"))
	}
	if Quarantined("off", "1.2.3.4") || len(scStates) != 0 {
		t.Fatal("score disabled must do nothing")
	}
}

func nowForTest() time.Time { return time.Now() }
