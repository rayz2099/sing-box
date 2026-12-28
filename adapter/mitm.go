package adapter

import (
	"context"
	"net"

	N "github.com/sagernet/sing/common/network"
)

// MITMEngine 是拆 Client Leg 的单例. 不是 Inbound, 也不改路由表.
type MITMEngine interface {
	LifecycleService
	Enabled() bool
	SetEnabled(enabled bool) error
	CACertificatePEM() ([]byte, error)

	AddScope(scope MITMScope) error
	RemoveScope(id string) error
	Scopes() []MITMScope

	AddFilter(filter MITMFilter) error
	RemoveFilter(id string) error
	Filters() []MITMFilter

	SkipMediaBody() bool
	SetSkipMediaBody(skip bool)
	ReplaceState(scopes []MITMScope, filters []MITMFilter, skipMediaBody bool, scopeRestricted bool) error

	// Match 只看能不能拆 Client Leg: Capture 开, 有 SNI/Fqdn, 命中 Scope (域名 ∩ 进程).
	// 协议门槛在 Router: 已知非 TLS 不进; 无 sniff 时 peek SNI 再 Match. QUIC 只 Bypass.
	Match(metadata *InboundContext) bool
	// NeedFindProcess 告诉 Router 进程谓词是否存在, 配置种子在 Engine.Start 前就能看见.
	NeedFindProcess() bool
	// PublishBypass 让 Capture WS 能看见 QUIC / 非 HTTP ALPN 这类 Bypass, 不只打 log.
	PublishBypass(ctx context.Context, metadata InboundContext, reason string)

	Intercept(
		ctx context.Context,
		conn net.Conn,
		metadata InboundContext,
		dialer N.Dialer,
		onClose N.CloseHandlerFunc,
	)

	SubscribeCapture() (<-chan MITMCaptureEvent, func())
}

// MITMScope 是运行时白名单. 域名、进程与客户端 IP 都空则非法 (会变成拦一切).
type MITMScope struct {
	ID           string   `json:"id"`
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	ProcessName  []string `json:"process_name,omitempty"` // 对 basename 的正则, 未锚定
	ProcessID    []uint32 `json:"process_id,omitempty"`
	ClientIP     []string `json:"client_ip,omitempty"` // 单 IP 或 CIDR
}

// MITMFilter 是解密后 HTTP 上的声明式拦截器.
type MITMFilter struct {
	ID              string           `json:"id"`
	Type            string           `json:"type"`
	Priority        int              `json:"priority,omitempty"`
	When            MITMFilterWhen   `json:"when,omitempty"`
	Request         *MITMHeaderPatch `json:"request,omitempty"`
	Response        *MITMHeaderPatch `json:"response,omitempty"`
	Status             int              `json:"status,omitempty"`
	Target             string           `json:"target,omitempty"`
	InsecureSkipVerify bool             `json:"insecure_skip_verify,omitempty"`
	MockBody           string           `json:"mock_body,omitempty"`
	BodyPattern     string           `json:"body_pattern,omitempty"`
	BodyReplacement string           `json:"body_replacement,omitempty"`
}

// MITMFilterWhen 收窄 Filter. 全空表示命中所有已拦截 Session.
type MITMFilterWhen struct {
	Host       []string `json:"host,omitempty"`
	PathPrefix []string `json:"path_prefix,omitempty"`
	Method     []string `json:"method,omitempty"`
	URLRegex   string   `json:"url_regex,omitempty"`
}

// MITMHeaderPatch 描述 header 增删改. Type=header 时使用.
type MITMHeaderPatch struct {
	Set    map[string]string `json:"set,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

// MITMCaptureEvent 是一条明文 HTTP 交换的可见切片. 不落盘.
type MITMCaptureEvent struct {
	SessionID             string              `json:"session_id"`
	RequestID             string              `json:"request_id,omitempty"`
	Complete              bool                `json:"complete,omitempty"`
	Kind                  string              `json:"kind,omitempty"`
	ErrorCategory         string              `json:"error_category,omitempty"`
	TLSVersion            string              `json:"tls_version,omitempty"`
	TLSResumed            bool                `json:"tls_resumed,omitempty"`
	EarlyDataSkipped      int64               `json:"early_data_skipped,omitempty"`
	WSState               string              `json:"ws_state,omitempty"`
	WSUpFrames            int64               `json:"ws_up_frames,omitempty"`
	WSDownFrames          int64               `json:"ws_down_frames,omitempty"`
	WSCloseCode           int                 `json:"ws_close_code,omitempty"`
	WSCloseReason         string              `json:"ws_close_reason,omitempty"`
	Host                  string              `json:"host"`
	Scheme                string              `json:"scheme,omitempty"`
	ClientIP              string              `json:"client_ip,omitempty"`
	ProcessName           string              `json:"process_name,omitempty"`
	ProcessPath           string              `json:"process_path,omitempty"`
	ProcessID             uint32              `json:"process_id,omitempty"`
	ALPN                  string              `json:"alpn,omitempty"`
	Method                string              `json:"method,omitempty"`
	Path                  string              `json:"path,omitempty"`
	Status                int                 `json:"status,omitempty"`
	RequestHeaders        map[string][]string `json:"request_headers,omitempty"`
	ResponseHeaders       map[string][]string `json:"response_headers,omitempty"`
	ResponseTrailers      map[string][]string `json:"response_trailers,omitempty"`
	RequestBody           []byte              `json:"request_body,omitempty"`
	ResponseBody          []byte              `json:"response_body,omitempty"`
	RequestBodySize       int64               `json:"request_body_size,omitempty"`
	ResponseBodySize      int64               `json:"response_body_size,omitempty"`
	RequestBodyTruncated  bool                `json:"request_body_truncated,omitempty"`
	ResponseBodyTruncated bool                `json:"response_body_truncated,omitempty"`
	DurationMs            int64               `json:"duration_ms,omitempty"`
	Timestamp             int64               `json:"timestamp,omitempty"`
	Warning               string              `json:"warning,omitempty"`
}
