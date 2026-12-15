package dispatcher

import (
	"context"
	"github.com/xtls/xray-core/common/speedlimit"
	"github.com/xtls/xray-core/common/torrentguard"
	"github.com/xtls/xray-core/common/userkill"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader // *pipe.Reader or *buf.TimeoutWrapperReader
	cache  buf.MultiBuffer
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		return err
	}
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	if p, ok := r.reader.(*pipe.Reader); ok {
		p.Interrupt()
	}
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm    outbound.Manager
	router routing.Router
	policy policy.Manager
	stats  stats.Manager
	fdns   dns.FakeDNSEngine
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DefaultDispatcher)
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, dc dns.Client) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				d.fdns = fdns
			})
			return d.Init(config.(*Config), om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(config *Config, om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	return nil
}

// Type implements common.HasType.
func (*DefaultDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

func (d *DefaultDispatcher) getLink(ctx context.Context) (*transport.Link, *transport.Link) {
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	if user != nil && len(user.Email) > 0 {
		p := d.policy.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				inboundLink.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  inboundLink.Writer,
				}
			}
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := d.stats.GetOrRegisterCounter(name); c != nil {
				outboundLink.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  outboundLink.Writer,
				}
			}
		}

		if p.Stats.UserOnline {
			trackOnlineIP(ctx, d.stats, user.Email, sessionInbound.Source.Address.String())
		}
	}

	// Marzban patch: torrentguard for non-freedom outbounds, activated in
	// routedDispatch — see common/torrentguard/deferred.go.
	if tg := torrentguard.DeferredFromContext(ctx); tg != nil {
		inboundLink.Writer = tg.Writer(inboundLink.Writer, true)
		outboundLink.Writer = tg.Writer(outboundLink.Writer, false)
	}

	return inboundLink, outboundLink
}

func WrapLink(ctx context.Context, policyManager policy.Manager, statsManager stats.Manager, link *transport.Link) *transport.Link {
	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	link.Reader = &buf.TimeoutWrapperReader{Reader: link.Reader}

	if user != nil && len(user.Email) > 0 {
		p := policyManager.ForLevel(user.Level)
		if p.Stats.UserUplink {
			name := "user>>>" + user.Email + ">>>traffic>>>uplink"
			if c, _ := statsManager.GetOrRegisterCounter(name); c != nil {
				link.Reader.(*buf.TimeoutWrapperReader).Counter = c
			}
		}
		if p.Stats.UserDownlink {
			name := "user>>>" + user.Email + ">>>traffic>>>downlink"
			if c, _ := statsManager.GetOrRegisterCounter(name); c != nil {
				link.Writer = &SizeStatWriter{
					Counter: c,
					Writer:  link.Writer,
				}
			}
		}
		if p.Stats.UserOnline {
			trackOnlineIP(ctx, statsManager, user.Email, sessionInbound.Source.Address.String())
		}
	}

	// Marzban patch: torrentguard for non-freedom outbounds, activated in
	// routedDispatch — see common/torrentguard/deferred.go. Upload is counted
	// through the reader's counter: the reader itself must stay a
	// *buf.TimeoutWrapperReader (type-asserted above and by the sniffer).
	if tg := torrentguard.DeferredFromContext(ctx); tg != nil {
		r := link.Reader.(*buf.TimeoutWrapperReader)
		r.Counter = tg.UplinkCounter(r.Counter)
		link.Writer = tg.Writer(link.Writer, false)
	}

	return link
}

// withTorrentGuard attaches a torrentguard.Deferred for the inbound user, if
// any (Marzban patch, see common/torrentguard/deferred.go).
func withTorrentGuard(ctx context.Context) context.Context {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil {
		return ctx
	}
	var sourceIP string
	if inbound.Source.IsValid() {
		sourceIP = inbound.Source.Address.String()
	}
	return torrentguard.ContextWithDeferred(ctx,
		torrentguard.NewDeferred(ctx, speedlimit.Username(inbound.User.Email), sourceIP))
}

// trackUserKill registers this stream of an authenticated user in
// common/userkill so the panel can tear it down when the user is blocked
// (Marzban patch). A user killed a moment ago is refused right here.
const btKindAttr = "marzban.bt_kind"

func setBTKind(content *session.Content, result SniffResult) {
	if k, ok := result.(interface{ BTKind() string }); ok && k.BTKind() != "" {
		content.SetAttribute(btKindAttr, k.BTKind())
	}
}

func trackUserKill(ctx context.Context, links ...*transport.Link) error {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return nil
	}
	closeAll := func() {
		if inbound.Conn != nil {
			inbound.Conn.Close()
		}
		for _, l := range links {
			common.Close(l.Writer)
			common.Interrupt(l.Writer)
			common.Interrupt(l.Reader)
		}
	}
	src := ""
	if inbound.Source.Address != nil {
		src = inbound.Source.Address.String()
	}
	if userkill.BlockedFrom(inbound.User.Email, src) {
		closeAll()
		return errors.New("user ", inbound.User.Email, " was removed, connection refused")
	}
	userkill.TrackFrom(ctx, inbound.User.Email, src, closeAll)
	return nil
}

// refuseQuarantined applies torrentguard.QuarantineGate to a connection about
// to be handed to handler. The target is the one the client asked for, before
// any sniffing override: peers are bare IPs, sites are domains or TLS/HTTP.
func refuseQuarantined(ctx context.Context, link *transport.Link, content *session.Content) (bool, context.Context) {
	// every outbound, freedom included (freedom is "untracked" only for the
	// fan-out counting, which it does itself)
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return false, ctx
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return false, ctx
	}
	target := outbounds[len(outbounds)-1].OriginalTarget
	if !target.IsValid() {
		return false, ctx
	}
	var src, protocol string
	if inbound.Source.IsValid() {
		src = inbound.Source.Address.String()
	}
	if content != nil {
		protocol = content.Protocol
	}
	closer := func() {
		common.Close(link.Writer)
		common.Interrupt(link.Writer)
		common.Interrupt(link.Reader)
	}
	return torrentguard.QuarantineGate(ctx, speedlimit.Username(inbound.User.Email), src,
		target.Address.Family().IsIP(), int(target.Port), protocol, target.String(), closer)
}

// observeTorrentScore hands one new connection to torrentguard.ObserveConn
// (Marzban patch): the target the client asked for, the sniffed domain and
// protocol.
func observeTorrentScore(ctx context.Context, ob *session.Outbound) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return
	}
	target := ob.OriginalTarget
	if !target.IsValid() {
		return
	}
	c := torrentguard.Conn{
		Username: speedlimit.Username(inbound.User.Email),
		TCP:      target.Network == net.Network_TCP,
		Port:     int(target.Port),
	}
	if inbound.Source.IsValid() {
		c.SourceIP = inbound.Source.Address.String()
	}
	if target.Address.Family().IsIP() {
		c.IP = target.Address.String()
	} else {
		c.Domain = target.Address.Domain()
	}
	if c.Domain == "" {
		for _, t := range []net.Destination{ob.RouteTarget, ob.Target} {
			if t.IsValid() && t.Address.Family().IsDomain() {
				c.Domain = t.Address.Domain()
				break
			}
		}
	}
	content := session.ContentFromContext(ctx)
	if content == nil || !content.SniffingRequest.Enabled || content.SniffingRequest.MetadataOnly {
		// nothing was sniffed: an unrecognised opening proves nothing
		if c.Domain == "" {
			return
		}
	} else {
		c.Sniffed = true
		c.Protocol = content.Protocol
		c.BTKind = content.Attribute(btKindAttr)
	}
	torrentguard.ObserveConn(c)
}

func trackOnlineIP(ctx context.Context, sm stats.Manager, email, ip string) {
	name := "user>>>" + email + ">>>online"
	if om, _ := sm.GetOrRegisterOnlineMap(name); om != nil {
		om.AddIP(ip)
		context.AfterFunc(ctx, func() { om.RemoveIP(ip) })
	}
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*transport.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}

	sniffingRequest := content.SniffingRequest
	ctx = withTorrentGuard(ctx)
	inbound, outbound := d.getLink(ctx)
	if err := trackUserKill(ctx, inbound, outbound); err != nil {
		return nil, err
	}
	if !sniffingRequest.Enabled {
		go d.routedDispatch(ctx, outbound, destination)
	} else {
		go func() {
			cReader := &cachedReader{
				reader: outbound.Reader.(*pipe.Reader),
			}
			outbound.Reader = cReader
			result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
			if err == nil {
				content.Protocol = result.Protocol()
				setBTKind(content, result)
			}
			if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
				domain := result.Domain()
				errors.LogInfo(ctx, "sniffed domain: ", domain)
				destination.Address = net.ParseAddress(domain)
				protocol := result.Protocol()
				if resComp, ok := result.(SnifferResultComposite); ok {
					protocol = resComp.ProtocolForDomainResult()
				}
				isFakeIP := false
				if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
					isFakeIP = true
				}
				if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
					ob.RouteTarget = destination
				} else {
					ob.Target = destination
				}
			}
			d.routedDispatch(ctx, outbound, destination)
		}()
	}
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	ctx = withTorrentGuard(ctx)
	outbound = WrapLink(ctx, d.policy, d.stats, outbound)
	if err := trackUserKill(ctx, outbound); err != nil {
		return err
	}
	sniffingRequest := content.SniffingRequest
	if !sniffingRequest.Enabled {
		d.routedDispatch(ctx, outbound, destination)
	} else {
		cReader := &cachedReader{
			reader: outbound.Reader.(buf.TimeoutReader),
		}
		outbound.Reader = cReader
		result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
			setBTKind(content, result)
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		d.routedDispatch(ctx, outbound, destination)
	}

	return nil
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(ctx)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *transport.Link, destination net.Destination) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var handler outbound.Handler

	routingLink := routing_session.AsRoutingContext(ctx)
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.GetOutboundTag()
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if route.GetRuleTag() == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.GetRuleTag(), "] so taking detour [", outTag, "] for [", destination, "]")
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			if err != common.ErrNoClue {
				errors.LogErrorInner(ctx, err, "failed to pick route for ", destination)
			}
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	ob.Tag = handler.Tag()
	if accessMessage := log.AccessMessageFromContext(ctx); accessMessage != nil {
		if tag := handler.Tag(); tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		// Marzban patch: routeOnly-сниффинг меняет только цель маршрутизации —
		// в журнал адрес соединения (часто IP), домен дописываем отдельно.
		if rt := ob.RouteTarget; rt.IsValid() && rt.Address != nil && rt.Address.Family().IsDomain() &&
			(ob.Target.Address == nil || rt.Address.String() != ob.Target.Address.String()) {
			accessMessage.Sniffed = rt.Address.Domain()
		}
		log.Record(accessMessage)
	}

	// Marzban patch: a BitTorrent signature (handshake, DHT, uTP, tracker)
	// is reported to the panel even when routing blackholes the connection —
	// the client then falls back to encrypted peers and the block alone would
	// stay invisible.
	if content := session.ContentFromContext(ctx); content != nil && content.Protocol == "bittorrent" {
		if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.User != nil && inbound.User.Email != "" {
			var src string
			if inbound.Source.IsValid() {
				src = inbound.Source.Address.String()
			}
			torrentguard.ReportSignature(speedlimit.Username(inbound.User.Email), src,
				content.Attribute(btKindAttr), destination.Address.String())
		}
	}

	// Marzban patch: torrent score — indirect signs of an encrypted swarm
	// (tracker domains behind TLS, MSE-shaped openings, fan-out to bare IPs
	// on high ports), see common/torrentguard/score.go. Before the quarantine
	// gate: refused connections are evidence too.
	observeTorrentScore(ctx, ob)

	// Marzban patch: torrent quarantine — a pair caught with a BitTorrent
	// signature gets no connections to bare IPs on non-web ports for a while
	// (encrypted peers), see common/torrentguard/quarantine.go.
	var refuse bool
	if refuse, ctx = refuseQuarantined(ctx, link, session.ContentFromContext(ctx)); refuse {
		errors.LogInfo(ctx, "torrentguard: refusing connection to ", destination, " (quarantine)")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	// Marzban patch: torrentguard for outbounds other than freedom (freedom
	// tracks itself) — e.g. a bridge entry node's VLESS relay. Destination is
	// what the client asked for (IP for P2P peers), before any sniffing
	// override; see common/torrentguard/deferred.go.
	if tg := torrentguard.DeferredFromContext(ctx); tg != nil {
		if u, ok := handler.(interface{ TorrentGuardUntracked() bool }); !ok || !u.TorrentGuardUntracked() {
			if tg.ShouldDrop() {
				errors.LogInfo(ctx, "torrentguard: refusing new connection to ", destination, " (enforced)")
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			dest := destination
			if ob.OriginalTarget.IsValid() {
				dest = ob.OriginalTarget
			}
			tg.Activate(dest.Address.String())
		}
	}

	handler.Dispatch(ctx, link)
}
