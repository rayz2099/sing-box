package option

// MITMOptions 描述 Capture CA, 以及 sidecar 缺失时的 Scope/开关种子.
// 运行时 API 改 CaptureState, Engine 回写 state_path; 订阅 profile 不持有这份表.
type MITMOptions struct {
	Certificate     string      `json:"certificate,omitempty"`
	CertificatePath string      `json:"certificate_path,omitempty"`
	Key             string      `json:"key,omitempty"`
	KeyPath         string      `json:"key_path,omitempty"`
	StatePath       string      `json:"state_path,omitempty"`
	AutoGenerate    bool        `json:"auto_generate,omitempty"`
	Insecure        bool        `json:"insecure,omitempty"`
	Enabled         bool         `json:"enabled,omitempty"`
	MaxBodyBytes    int          `json:"max_body_bytes,omitempty"`
	SkipMediaBody   *bool        `json:"skip_media_body,omitempty"`
	ScopeRestricted bool         `json:"scope_restricted,omitempty"`
	DisablePersist  bool         `json:"disable_persist,omitempty"`
	Scopes          []MITMScope  `json:"scopes,omitempty"`
	Filters         []MITMFilter `json:"filters,omitempty"`
}

// MITMScope 是 sidecar 缺失时的白名单种子. 域名、进程与客户端 IP 都空则非法.
type MITMScope struct {
	ID           string   `json:"id,omitempty"`
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	ProcessName  []string `json:"process_name,omitempty"` // basename 正则, 未锚定
	ProcessID    []uint32 `json:"process_id,omitempty"`
	ClientIP     []string `json:"client_ip,omitempty"` // 单 IP 或 CIDR
}

// MITMFilter 是配置文件种子中的声明式 HTTP 重写/拦截规则.
type MITMFilter struct {
	ID              string           `json:"id,omitempty"`
	Type            string           `json:"type,omitempty"`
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

// MITMFilterWhen 定义重写/拦截规则的 URL、Host、PathPrefix 与 Method 条件.
type MITMFilterWhen struct {
	Host       []string `json:"host,omitempty"`
	PathPrefix []string `json:"path_prefix,omitempty"`
	Method     []string `json:"method,omitempty"`
	URLRegex   string   `json:"url_regex,omitempty"`
}

// MITMHeaderPatch 定义 Header 修改动作.
type MITMHeaderPatch struct {
	Set    map[string]string `json:"set,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}
