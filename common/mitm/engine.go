package mitm

import (
	"context"
	"crypto/tls"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

var _ adapter.MITMEngine = (*Engine)(nil)

// Engine 持有 CaptureState. 热路径只读 snapshot, 注册走 COW.
type Engine struct {
	ctx         context.Context
	logger      log.ContextLogger
	options     option.MITMOptions
	ca          *authority
	enabled     atomic.Bool
	access      sync.Mutex
	scopes      []storedScope
	filters     []adapter.MITMFilter
	subs        []chan adapter.MITMCaptureEvent
	diskState     *captureStateFile
	skipPersist   bool
	skips         map[skipPair]struct{}
	serverTLSBase *tls.Config
}

// storedScope 把 process_name 正则与 client_ip 前缀预编译进 Scope, 避免热路径重复解析.
type storedScope struct {
	pub            adapter.MITMScope
	nameRE         []*regexp.Regexp
	clientPrefixes []netip.Prefix
}

func NewEngine(ctx context.Context, logger log.ContextLogger, options option.MITMOptions) (*Engine, error) {
	ca, err := newAuthority(ctx, options)
	if err != nil {
		return nil, err
	}
	engine := &Engine{
		ctx:     ctx,
		logger:  logger,
		options: options,
		ca:      ca,
	}
	if options.DisablePersist {
		return engine, nil
	}
	// 为什么: Router.New 早于 Engine.Start, 进程 Scope 必须在 NewEngine 就能被 NeedFindProcess 看见.
	path, pathErr := engine.stateFile()
	if pathErr == nil {
		state, err := readStateFile(path)
		if err != nil {
			return nil, err
		}
		engine.diskState = state
	}
	return engine, nil
}

func (e *Engine) Name() string {
	return "mitm"
}

func (e *Engine) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := e.ca.ensure(); err != nil {
		return err
	}
	if !e.options.DisablePersist {
		if _, err := e.stateFile(); err != nil {
			return err
		}
	}
	// 为什么: sidecar 是跨 rebuild 的真源; 模板种子只在 sidecar 不存在时用一次, 订阅更新不得覆盖.
	e.skipPersist = true
	defer func() { e.skipPersist = false }()
	if e.diskState != nil {
		return e.applyState(*e.diskState)
	}
	for _, scope := range e.options.Scopes {
		err := e.AddScope(adapter.MITMScope{
			ID:           scope.ID,
			Domain:       scope.Domain,
			DomainSuffix: scope.DomainSuffix,
			ProcessName:  scope.ProcessName,
			ProcessID:    scope.ProcessID,
			ClientIP:     scope.ClientIP,
		})
		if err != nil {
			return err
		}
	}
	for _, filter := range e.options.Filters {
		var reqPatch *adapter.MITMHeaderPatch
		if filter.Request != nil {
			reqPatch = &adapter.MITMHeaderPatch{Set: filter.Request.Set, Remove: filter.Request.Remove}
		}
		var respPatch *adapter.MITMHeaderPatch
		if filter.Response != nil {
			respPatch = &adapter.MITMHeaderPatch{Set: filter.Response.Set, Remove: filter.Response.Remove}
		}
		err := e.AddFilter(adapter.MITMFilter{
			ID:       filter.ID,
			Type:     filter.Type,
			Priority: filter.Priority,
			When: adapter.MITMFilterWhen{
				Host:       filter.When.Host,
				PathPrefix: filter.When.PathPrefix,
				Method:     filter.When.Method,
				URLRegex:   filter.When.URLRegex,
			},
			Request:         reqPatch,
			Response:        respPatch,
			Status:          filter.Status,
			Target:          filter.Target,
			MockBody:        filter.MockBody,
			BodyPattern:     filter.BodyPattern,
			BodyReplacement: filter.BodyReplacement,
		})
		if err != nil {
			return err
		}
	}
	if e.options.Enabled {
		if err := e.SetEnabled(true); err != nil {
			return err
		}
	}
	e.skipPersist = false
	return e.persistNow()
}

func (e *Engine) Close() error {
	e.access.Lock()
	defer e.access.Unlock()
	for _, sub := range e.subs {
		close(sub)
	}
	e.subs = nil
	return nil
}

func (e *Engine) Enabled() bool {
	return e.enabled.Load()
}

func (e *Engine) SetEnabled(enabled bool) error {
	if enabled {
		if err := e.ca.ensure(); err != nil {
			return err
		}
		// 为什么: Scopes 为空时会捕获全部流量，开启解密时主动激活进程查找以充实抓包来源树。
		if router := service.FromContext[adapter.Router](e.ctx); router != nil {
			router.EnsureFindProcess()
		}
	}
	e.access.Lock()
	defer e.access.Unlock()
	prev := e.enabled.Load()
	e.enabled.Store(enabled)
	if err := e.writeLocked(); err != nil {
		e.enabled.Store(prev)
		return err
	}
	// 为什么: 开关 Capture 必须让 curl 恢复或重试 Client Leg, 粘性 Bypass 只活在这一轮抓包.
	e.skips = nil
	if !enabled {
		e.serverTLSBase = nil
	}
	return nil
}

func (e *Engine) CACertificatePEM() ([]byte, error) {
	if err := e.ca.ensure(); err != nil {
		return nil, err
	}
	return e.ca.certificatePEM(), nil
}

func (e *Engine) AddScope(scope adapter.MITMScope) error {
	if scope.ID == "" {
		return E.New("mitm scope id is required")
	}
	if len(scope.Domain) == 0 && len(scope.DomainSuffix) == 0 && len(scope.ProcessName) == 0 && len(scope.ProcessID) == 0 && len(scope.ClientIP) == 0 {
		return E.New("mitm scope matcher is required")
	}
	if err := rejectGlobalWildcard(scope.Domain, scope.DomainSuffix); err != nil {
		return err
	}
	if err := rejectZeroProcessID(scope.ProcessID); err != nil {
		return err
	}
	nameRE, err := compileProcessNameRE(scope.ProcessName)
	if err != nil {
		return err
	}
	clientPrefixes, err := parseClientIPs(scope.ClientIP)
	if err != nil {
		return err
	}
	// 为什么: 先开 searcher 再暴露 Scope, 避免中间几毫秒 lookup miss 漏拦.
	if hasProcessConstraint(scope) {
		if router := service.FromContext[adapter.Router](e.ctx); router != nil {
			router.EnsureFindProcess()
		}
	}
	e.access.Lock()
	defer e.access.Unlock()
	for _, item := range e.scopes {
		if item.pub.ID == scope.ID {
			return E.New("mitm scope already exists: ", scope.ID)
		}
	}
	prev := e.scopes
	e.scopes = append(append([]storedScope{}, e.scopes...), storedScope{
		pub:            scope,
		nameRE:         nameRE,
		clientPrefixes: clientPrefixes,
	})
	if err := e.writeLocked(); err != nil {
		e.scopes = prev
		return err
	}
	return nil
}

func (e *Engine) RemoveScope(id string) error {
	e.access.Lock()
	defer e.access.Unlock()
	for i, item := range e.scopes {
		if item.pub.ID == id {
			prev := e.scopes
			next := append([]storedScope{}, e.scopes[:i]...)
			e.scopes = append(next, e.scopes[i+1:]...)
			if err := e.writeLocked(); err != nil {
				e.scopes = prev
				return err
			}
			return nil
		}
	}
	return E.New("mitm scope not found: ", id)
}

func (e *Engine) Scopes() []adapter.MITMScope {
	e.access.Lock()
	defer e.access.Unlock()
	out := make([]adapter.MITMScope, 0, len(e.scopes))
	for _, item := range e.scopes {
		out = append(out, item.pub)
	}
	return out
}

func (e *Engine) AddFilter(filter adapter.MITMFilter) error {
	if filter.ID == "" {
		return E.New("mitm filter id is required")
	}
	if filter.When.URLRegex != "" {
		if _, err := regexp.Compile(filter.When.URLRegex); err != nil {
			return E.Cause(err, "invalid mitm filter url_regex")
		}
	}
	switch filter.Type {
	case "header", "block", "reject", "redirect", "mock":
	case "body":
		if filter.BodyPattern == "" {
			return E.New("mitm body rewrite requires body_pattern")
		}
		if _, err := regexp.Compile(filter.BodyPattern); err != nil {
			return E.Cause(err, "invalid mitm body_pattern")
		}
	default:
		return E.New("unknown mitm filter type: ", filter.Type)
	}
	e.access.Lock()
	defer e.access.Unlock()
	for _, item := range e.filters {
		if item.ID == filter.ID {
			return E.New("mitm filter already exists: ", filter.ID)
		}
	}
	prev := e.filters
	e.filters = append(append([]adapter.MITMFilter{}, e.filters...), filter)
	if err := e.writeLocked(); err != nil {
		e.filters = prev
		return err
	}
	return nil
}

func (e *Engine) RemoveFilter(id string) error {
	e.access.Lock()
	defer e.access.Unlock()
	for i, item := range e.filters {
		if item.ID == id {
			prev := e.filters
			next := append([]adapter.MITMFilter{}, e.filters[:i]...)
			e.filters = append(next, e.filters[i+1:]...)
			if err := e.writeLocked(); err != nil {
				e.filters = prev
				return err
			}
			return nil
		}
	}
	return E.New("mitm filter not found: ", id)
}

func (e *Engine) Filters() []adapter.MITMFilter {
	e.access.Lock()
	defer e.access.Unlock()
	return append([]adapter.MITMFilter{}, e.filters...)
}

func (e *Engine) Match(metadata *adapter.InboundContext) bool {
	if metadata == nil || !e.enabled.Load() {
		return false
	}
	host := metadata.Domain
	if host == "" {
		host = metadata.Destination.Fqdn
	}
	// 无 SNI/Fqdn 不能签 leaf, 进程与客户端 IP Scope 也不能按目标 IP 乱拆.
	if host == "" {
		return false
	}
	e.access.Lock()
	skipped := e.hasSkipLocked(*metadata, host)
	scopes := e.scopes
	e.access.Unlock()
	if skipped {
		return false
	}
	// 为什么: 未配置任何范围白名单时默认放行解密全部带 SNI/Fqdn 流量，降低抓包上手门槛；配置白名单后则收紧为白名单模式。
	if len(scopes) == 0 {
		return true
	}
	for _, scope := range scopes {
		if matchScope(scope, host, *metadata) {
			return true
		}
	}
	return false
}

func (e *Engine) NeedFindProcess() bool {
	if e.diskState != nil {
		for _, scope := range e.diskState.Scopes {
			if len(scope.ProcessName) > 0 || len(scope.ProcessID) > 0 {
				return true
			}
		}
	}
	for _, scope := range e.options.Scopes {
		if len(scope.ProcessName) > 0 || len(scope.ProcessID) > 0 {
			return true
		}
	}
	e.access.Lock()
	defer e.access.Unlock()
	for _, scope := range e.scopes {
		if hasProcessConstraint(scope.pub) {
			return true
		}
	}
	return false
}

func matchScope(scope storedScope, host string, metadata adapter.InboundContext) bool {
	return matchDomain(scope.pub, host) && matchProcess(scope, metadata.ProcessInfo) && matchClientIP(scope.clientPrefixes, metadata.Source.Addr)
}

func matchClientIP(prefixes []netip.Prefix, src netip.Addr) bool {
	if len(prefixes) == 0 {
		return true
	}
	if !src.IsValid() {
		return false
	}
	addr := src.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseClientIPs(items []string) ([]netip.Prefix, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(items))
	for i, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, E.New("mitm scope client_ip[", i, "] is empty")
		}
		if strings.Contains(trimmed, "/") {
			prefix, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, E.Cause(err, "mitm scope client_ip[", i, "]")
			}
			if prefix.Bits() == 0 {
				return nil, E.New("mitm scope client_ip[", i, "] global wildcard is forbidden")
			}
			out = append(out, netip.PrefixFrom(prefix.Masked().Addr().Unmap(), prefix.Bits()))
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, E.Cause(err, "mitm scope client_ip[", i, "]")
		}
		unmapped := addr.Unmap()
		out = append(out, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}
	return out, nil
}

func matchDomain(scope adapter.MITMScope, host string) bool {
	if len(scope.Domain) == 0 && len(scope.DomainSuffix) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, domain := range scope.Domain {
		if host == strings.ToLower(strings.TrimSuffix(domain, ".")) {
			return true
		}
	}
	for _, suffix := range scope.DomainSuffix {
		suf := strings.ToLower(strings.TrimSuffix(suffix, "."))
		if suf == "" {
			continue
		}
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

func matchProcess(scope storedScope, owner *adapter.ConnectionOwner) bool {
	if !hasProcessConstraint(scope.pub) {
		return true
	}
	if owner == nil {
		return false
	}
	if len(scope.nameRE) > 0 {
		if !matchOwnerNames(scope.nameRE, owner) {
			return false
		}
	}
	if len(scope.pub.ProcessID) > 0 {
		if owner.ProcessID == 0 || !containsPID(scope.pub.ProcessID, owner.ProcessID) {
			return false
		}
	}
	return true
}

func hasProcessConstraint(scope adapter.MITMScope) bool {
	return len(scope.ProcessName) > 0 || len(scope.ProcessID) > 0
}

func compileProcessNameRE(exprs []string) ([]*regexp.Regexp, error) {
	if len(exprs) == 0 {
		return nil, nil
	}
	out := make([]*regexp.Regexp, 0, len(exprs))
	for i, expr := range exprs {
		if expr == "" {
			return nil, E.New("mitm scope process_name[", i, "] is empty")
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, E.Cause(err, "mitm scope process_name[", i, "]")
		}
		out = append(out, re)
	}
	return out, nil
}

func matchAnyRE(list []*regexp.Regexp, value string) bool {
	for _, re := range list {
		if re.MatchString(value) {
			return true
		}
	}
	return false
}

func containsPID(list []uint32, value uint32) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (e *Engine) SubscribeCapture() (<-chan adapter.MITMCaptureEvent, func()) {
	ch := make(chan adapter.MITMCaptureEvent, 64)
	e.access.Lock()
	e.subs = append(e.subs, ch)
	e.access.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			e.access.Lock()
			defer e.access.Unlock()
			for i, item := range e.subs {
				if item == ch {
					e.subs = append(e.subs[:i], e.subs[i+1:]...)
					close(ch)
					return
				}
			}
		})
	}
	return ch, cancel
}

// publishCaptured 仅在 MITM 启用时向抓包订阅者发布请求事件，防止关闭 MITM 后已有 HTTP/2 / Keep-Alive 长连接继续写入抓包。
func (e *Engine) publishCaptured(event adapter.MITMCaptureEvent) {
	if !e.enabled.Load() {
		return
	}
	e.publish(event)
}

func (e *Engine) publish(event adapter.MITMCaptureEvent) {
	// 为什么: cancel/Close 会 close(ch), 拷贝后再 send 会和 close 竞态 panic.
	e.access.Lock()
	defer e.access.Unlock()
	for _, sub := range e.subs {
		select {
		case sub <- event:
		default:
		}
	}
}

func (e *Engine) snapshotFilters() []adapter.MITMFilter {
	if !e.enabled.Load() {
		return nil
	}
	e.access.Lock()
	defer e.access.Unlock()
	out := append([]adapter.MITMFilter{}, e.filters...)
	return out
}

func fillOwner(event *adapter.MITMCaptureEvent, owner *adapter.ConnectionOwner) {
	if owner == nil {
		return
	}
	switch {
	case owner.ProcessPath != "":
		event.ProcessPath = owner.ProcessPath
		event.ProcessName = filepath.Base(owner.ProcessPath)
	case owner.AndroidPackageName != "":
		event.ProcessName = owner.AndroidPackageName
	}
	event.ProcessID = owner.ProcessID
}

func matchOwnerNames(list []*regexp.Regexp, owner *adapter.ConnectionOwner) bool {
	for _, name := range ownerNames(owner) {
		if matchAnyRE(list, name) {
			return true
		}
	}
	return false
}

func ownerNames(owner *adapter.ConnectionOwner) []string {
	var names []string
	if owner.ProcessPath != "" {
		names = append(names, filepath.Base(owner.ProcessPath))
	}
	if owner.AndroidPackageName != "" {
		names = append(names, owner.AndroidPackageName)
	}
	return names
}

func rejectGlobalWildcard(domain []string, suffix []string) error {
	for i, item := range domain {
		if isGlobalWildcard(item) {
			return E.New("mitm scope domain[", i, "] wildcard is forbidden")
		}
	}
	for i, item := range suffix {
		if isGlobalWildcard(item) {
			return E.New("mitm scope domain_suffix[", i, "] wildcard is forbidden")
		}
	}
	return nil
}

func isGlobalWildcard(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "*" || host == "*.*"
}

func rejectZeroProcessID(ids []uint32) error {
	for i, pid := range ids {
		if pid == 0 {
			return E.New("mitm scope process_id[", i, "] is zero")
		}
	}
	return nil
}

func (e *Engine) PublishBypass(ctx context.Context, metadata adapter.InboundContext, reason string) {
	host := leafHint(metadata)
	e.logger.WarnContext(ctx, "mitm bypass ", reason, " host=", host)
	e.publish(captureEvent(metadata, adapter.MITMCaptureEvent{
		Complete:      true,
		Kind:          EventKindBypass,
		ErrorCategory: ErrCatBypass,
		Host:          host,
		Timestamp:     time.Now().UnixMilli(),
		Warning:       "mitm bypass: " + reason,
	}))
}

func captureEvent(metadata adapter.InboundContext, event adapter.MITMCaptureEvent) adapter.MITMCaptureEvent {
	fillOwner(&event, metadata.ProcessInfo)
	if event.ClientIP == "" {
		event.ClientIP = clientIPString(metadata)
	}
	return event
}

func clientIPString(metadata adapter.InboundContext) string {
	if !metadata.Source.Addr.IsValid() {
		return ""
	}
	return metadata.Source.Addr.Unmap().String()
}
