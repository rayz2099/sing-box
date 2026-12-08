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
	Enabled         bool        `json:"enabled,omitempty"`
	MaxBodyBytes    int         `json:"max_body_bytes,omitempty"`
	DisablePersist  bool        `json:"disable_persist,omitempty"`
	Scopes          []MITMScope `json:"scopes,omitempty"`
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
