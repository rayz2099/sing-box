package mitm

import (
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-box/adapter"
)

// skipPair 是 Client Leg 失败后的粘性 Bypass 键.
// 为什么: 本连接已发出 ServerHello, 不能再改成 Bypass; 后续同进程或同设备 IP 对同 host 必须放行, 否则会连续握手失败.
type skipPair struct {
	owner string
	host  string
}

func skipOwner(owner *adapter.ConnectionOwner) string {
	if owner == nil {
		return ""
	}
	if owner.ProcessPath != "" {
		return filepath.Base(owner.ProcessPath)
	}
	return owner.AndroidPackageName
}

func skipOwnerFromMeta(metadata adapter.InboundContext) string {
	if name := skipOwner(metadata.ProcessInfo); name != "" {
		return name
	}
	// 移动端经局域网接入时无 ProcessInfo，使用 ClientIP 隔离粘性跳过，避免连坐本机或其他设备。
	if ip := clientIPString(metadata); ip != "" {
		return "ip:" + ip
	}
	return ""
}

func skipHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func (e *Engine) markSkip(metadata adapter.InboundContext) {
	owner := skipOwnerFromMeta(metadata)
	if owner == "" {
		// 既无进程信息也无来源 IP 就标记会连坐所有来源, 宁可不粘.
		return
	}
	host := skipHost(leafHint(metadata))
	if host == "" {
		return
	}
	e.access.Lock()
	defer e.access.Unlock()
	if e.skips == nil {
		e.skips = make(map[skipPair]struct{})
	}
	e.skips[skipPair{owner: owner, host: host}] = struct{}{}
}

func (e *Engine) hasSkipLocked(metadata adapter.InboundContext, host string) bool {
	if len(e.skips) == 0 {
		return false
	}
	name := skipOwnerFromMeta(metadata)
	if name == "" {
		return false
	}
	_, ok := e.skips[skipPair{owner: name, host: skipHost(host)}]
	return ok
}
