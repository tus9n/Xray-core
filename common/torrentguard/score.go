package torrentguard

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// Torrent score (Marzban patch).
//
// Encrypted swarms show no signature: trackers sit behind TLS, peers talk
// MSE/PE, UDP may not go through the VPN at all. Each indirect sign alone
// can be innocent (a site called tracker.*, one Shadowsocks server, a game
// server on a high port), so none of them acts alone: every sign adds points
// to the (username, source IP) pair, counted once per distinct domain/peer
// within a sliding window, and only the sum decides.
//
//	tracker  — TLS/HTTP/QUIC to a known tracker domain (exact list from the panel)
//	pattern  — first label shaped like a tracker host (tracker, tr1, bt2,
//	           announce…); total capped so patterns alone never reach the
//	           threshold
//	obfs     — TCP to a bare IP on a high port opened with an MSE-shaped
//	           random chunk (common/protocol/bittorrent/obfs.go)
//	peer     — TCP to a bare IP on a high port with an unrecognised opening
//	utp      — uTP SYN to a bare IP (a weak signature on its own)
//
// A peer address counts once, at its heaviest kind. Ports below min_port,
// the quarantine allow-list (web, DNS) and ignore_ports (messengers, calls,
// known games) never count.
//
// Reaching threshold starts the same quarantine as a strong signature (or
// only logs it in observe mode) and logs
//
//	TORRENTGUARD_SCORE user=<u> src=<ip> score=<n> action=quarantine|observe|extend parts=tracker:2,obfs:9,peer:14 sample=a,b,c
//
// once when crossing, then at most once per scoreLogEvery while the pair stays
// at or above the threshold.

const (
	scoreLogEvery = 60 * time.Second
	scoreSample   = 6
	scoreMaxKeys  = 4096
)

type scoreCfg struct {
	on        bool
	observe   bool
	window    time.Duration
	threshold int

	wTracker, wPattern, patternCap, wObfs, wPeer, wUTP int

	minPort  int
	ignore   map[int]struct{}
	trackers map[string]struct{} // domain → match itself and subdomains
	full     map[string]struct{} // exact host only
	patterns []labelPattern
}

type labelPattern struct {
	base   string
	digits int // 0: none allowed, 1: optional, 2: required
}

var (
	sCfgMu  sync.RWMutex
	sCfgVal scoreCfg
)

func setScoreConfig(c remoteConfig) {
	s := scoreCfg{on: c.Enabled && c.ScoreEnabled, observe: c.ScoreObserve}
	s.window = time.Duration(c.ScoreWindowMin) * time.Minute
	if s.window <= 0 {
		s.window = 10 * time.Minute
	}
	s.threshold = c.ScoreThreshold
	if s.threshold <= 0 {
		s.threshold = 100
	}
	pick := func(v, def int) int {
		if v < 0 {
			return 0
		}
		if v == 0 {
			return def
		}
		return v
	}
	s.wTracker = pick(c.ScoreWeightTracker, 50)
	s.wPattern = pick(c.ScoreWeightPattern, 10)
	s.patternCap = pick(c.ScorePatternCap, 30)
	s.wObfs = pick(c.ScoreWeightObfs, 12)
	s.wPeer = pick(c.ScoreWeightPeer, 4)
	s.wUTP = pick(c.ScoreWeightUTP, 6)
	s.minPort = c.ScoreMinPort
	if s.minPort <= 0 {
		s.minPort = 1024
	}
	s.ignore = make(map[int]struct{}, len(c.ScoreIgnorePorts))
	for _, p := range c.ScoreIgnorePorts {
		s.ignore[p] = struct{}{}
	}
	s.trackers = map[string]struct{}{}
	s.full = map[string]struct{}{}
	for _, d := range c.ScoreTrackerDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		switch {
		case d == "":
		case strings.HasPrefix(d, "full:"):
			s.full[strings.TrimPrefix(d, "full:")] = struct{}{}
		case strings.HasPrefix(d, "domain:"):
			s.trackers[strings.TrimPrefix(d, "domain:")] = struct{}{}
		default:
			s.trackers[strings.TrimPrefix(d, ".")] = struct{}{}
		}
	}
	for _, p := range c.ScoreTrackerPatterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		lp := labelPattern{base: p}
		switch {
		case strings.HasSuffix(p, "#"):
			lp = labelPattern{base: strings.TrimSuffix(p, "#"), digits: 2}
		case strings.HasSuffix(p, "*"):
			lp = labelPattern{base: strings.TrimSuffix(p, "*"), digits: 1}
		}
		if lp.base != "" {
			s.patterns = append(s.patterns, lp)
		}
	}
	sCfgMu.Lock()
	sCfgVal = s
	sCfgMu.Unlock()
}

func scoreConfig() scoreCfg {
	sCfgMu.RLock()
	defer sCfgMu.RUnlock()
	return sCfgVal
}

// trackerDomain: exact (list) or pattern (shaped like a tracker host).
func (s *scoreCfg) trackerKind(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" {
		return ""
	}
	if _, ok := s.full[domain]; ok {
		return "tracker"
	}
	for d := domain; ; {
		if _, ok := s.trackers[d]; ok {
			return "tracker"
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	if len(s.patterns) == 0 || strings.Count(domain, ".") < 2 {
		// a registrable domain itself (tracker.com) is a site, not a host
		return ""
	}
	label := domain[:strings.IndexByte(domain, '.')]
	for _, p := range s.patterns {
		if matchLabel(label, p) {
			return "pattern"
		}
	}
	return ""
}

func matchLabel(label string, p labelPattern) bool {
	if !strings.HasPrefix(label, p.base) {
		return false
	}
	rest := label[len(p.base):]
	if rest == "" {
		return p.digits != 2
	}
	if p.digits == 0 {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type scoreState struct {
	keys    map[string]scoreHit // "t:domain" / "p:domain" / "ip" → hit
	lastLog time.Time
	above   bool
}

type scoreHit struct {
	kind string
	at   time.Time
	port int // peers: the remote port
}

var (
	scMu     sync.Mutex
	scStates = map[string]*scoreState{}
)

// Conn describes one new connection for ObserveConn: what the client asked
// for (before any sniffing override) and what the sniffers saw.
type Conn struct {
	Username, SourceIP string
	TCP                bool
	IP                 string // bare-IP target, "" when addressed by domain
	Port               int
	Domain             string // target or sniffed domain
	Sniffed            bool   // the inbound sniffs content (Protocol is meaningful)
	Protocol           string // sniffed protocol ("" = unrecognised)
	BTKind             string // signature kind for protocol "bittorrent"
}

const obfsProtocol = "p2p-obfs"

// ObserveConn adds the connection's signs to the pair's score.
func ObserveConn(c Conn) {
	if c.Username == "" {
		return
	}
	s := scoreConfig()
	if !s.on || isExempt(c.Username) || !Enabled() {
		return
	}
	var key, kind string
	if c.Domain != "" {
		switch s.trackerKind(c.Domain) {
		case "tracker":
			key, kind = "t:"+strings.ToLower(c.Domain), "tracker"
		case "pattern":
			key, kind = "p:"+strings.ToLower(c.Domain), "pattern"
		}
	}
	if kind == "" && c.Sniffed && c.IP != "" && c.Port >= s.minPort {
		if _, skip := s.ignore[c.Port]; skip {
			return
		}
		if _, skip := quarantineConfig().allow[c.Port]; skip {
			return
		}
		switch {
		case c.Protocol == "bittorrent" && c.BTKind == "utp":
			kind = "utp"
		case c.TCP && c.Protocol == obfsProtocol:
			kind = "obfs"
		case c.TCP && c.Protocol == "":
			kind = "peer"
		}
		if kind != "" {
			key = c.IP
		}
	}
	if kind == "" {
		return
	}
	addScore(c.Username, c.SourceIP, key, kind, c.Port, s)
}

func (s *scoreCfg) weight(kind string) int {
	switch kind {
	case "tracker":
		return s.wTracker
	case "pattern":
		return s.wPattern
	case "obfs":
		return s.wObfs
	case "peer":
		return s.wPeer
	case "utp":
		return s.wUTP
	}
	return 0
}

func addScore(username, sourceIP, hitKey, kind string, port int, s scoreCfg) {
	now := time.Now()
	k := key(username, sourceIP)

	scMu.Lock()
	st := scStates[k]
	if st == nil {
		st = &scoreState{keys: map[string]scoreHit{}}
		scStates[k] = st
	}
	prev, seen := st.keys[hitKey]
	if seen && now.Sub(prev.at) <= s.window && s.weight(prev.kind) >= s.weight(kind) {
		prev.at = now
		st.keys[hitKey] = prev
		scMu.Unlock()
		return
	}
	if !seen && len(st.keys) >= scoreMaxKeys {
		scMu.Unlock()
		return
	}
	st.keys[hitKey] = scoreHit{kind: kind, at: now, port: port}
	total, parts, samples := st.sum(now, s)
	if total < s.threshold {
		st.above = false
		scMu.Unlock()
		return
	}
	crossed := !st.above
	st.above = true
	if !crossed && now.Sub(st.lastLog) < scoreLogEvery {
		scMu.Unlock()
		return
	}
	st.lastLog = now
	scMu.Unlock()

	action := "observe"
	if !s.observe {
		action = scoreQuarantine(username, sourceIP, parts)
	}
	errors.LogWarning(context.Background(),
		"TORRENTGUARD_SCORE user=", username, " src=", sourceIP,
		" score=", strconv.Itoa(total), " threshold=", strconv.Itoa(s.threshold),
		" action=", action, " parts=", formatKinds(parts), " sample=", strings.Join(samples, ","))
}

// sum drops expired keys and adds up the rest; called under scMu.
//
// Peer kinds (obfs, peer, utp) count min(distinct addresses, distinct
// ports): every peer of a swarm listens on a port of its own choosing, while
// a game or an app reaches dozens of its servers on one and the same port.
func (st *scoreState) sum(now time.Time, s scoreCfg) (int, map[string]int, []string) {
	type kv struct {
		key string
		hit scoreHit
	}
	ips := map[string]int{}
	ports := map[string]map[int]struct{}{}
	var live []kv
	for key, h := range st.keys {
		if now.Sub(h.at) > s.window {
			delete(st.keys, key)
			continue
		}
		ips[h.kind]++
		if h.port > 0 {
			if ports[h.kind] == nil {
				ports[h.kind] = map[int]struct{}{}
			}
			ports[h.kind][h.port] = struct{}{}
		}
		live = append(live, kv{key, h})
	}
	parts := map[string]int{}
	for kind, n := range ips {
		if peerKind(kind) && len(ports[kind]) < n {
			n = len(ports[kind])
		}
		if n > 0 {
			parts[kind] = n
		}
	}
	pattern := parts["pattern"] * s.wPattern
	if pattern > s.patternCap {
		pattern = s.patternCap
	}
	total := pattern + parts["tracker"]*s.wTracker + parts["obfs"]*s.wObfs +
		parts["peer"]*s.wPeer + parts["utp"]*s.wUTP
	// evidence: trackers first, then the heaviest peers, newest first
	sort.Slice(live, func(i, j int) bool {
		wi, wj := s.weight(live[i].hit.kind), s.weight(live[j].hit.kind)
		if wi != wj {
			return wi > wj
		}
		return live[i].hit.at.After(live[j].hit.at)
	})
	var samples []string
	for _, e := range live {
		if len(samples) >= scoreSample {
			break
		}
		v := strings.TrimPrefix(strings.TrimPrefix(e.key, "t:"), "p:")
		if peerKind(e.hit.kind) {
			v += ":" + strconv.Itoa(e.hit.port)
		}
		samples = append(samples, v)
	}
	return total, parts, samples
}

func peerKind(kind string) bool {
	return kind == "obfs" || kind == "peer" || kind == "utp"
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// scoreSweeper drops pairs with nothing left in the window.
func scoreSweeper() {
	for range time.Tick(idleTTL) {
		now := time.Now()
		window := scoreConfig().window
		scMu.Lock()
		for k, st := range scStates {
			for key, h := range st.keys {
				if now.Sub(h.at) > window {
					delete(st.keys, key)
				}
			}
			if len(st.keys) == 0 {
				delete(scStates, k)
			}
		}
		scMu.Unlock()
	}
}

// clearScoreFor forgets the score of users that became exempt.
func clearScoreFor(exempt map[string]struct{}) {
	if len(exempt) == 0 {
		return
	}
	scMu.Lock()
	defer scMu.Unlock()
	for k := range scStates {
		user, _, _ := strings.Cut(k, "\x00")
		if _, ok := exempt[user]; ok {
			delete(scStates, k)
		}
	}
}
