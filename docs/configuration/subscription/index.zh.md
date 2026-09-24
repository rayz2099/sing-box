---
icon: material/cloud-sync
---

!!! question "radiance fork 新增"

# 订阅

内置订阅运行时: 多份完整 sing-box 配置 (与 `config.json` 同语义) **互斥切换**, 不做跨订阅规则合并.

### 结构

默认配置 home: `/usr/local/etc/sing-box/`.  
`listen` / `cache_dir` / `update_interval` / `active` 均可省略 (相对 meta 目录补齐; `active` 默认 `default`).

```json
{
  "active": "tun",
  "subscriptions": [
    {
      "tag": "default",
      "builtin": "default"
    },
    {
      "tag": "tun",
      "url": "https://file.linran.top/singbox/macos-tun.json",
      "path": "macos-tun.json"
    },
    {
      "tag": "local",
      "path": "/Users/linran/develop/sing-box/macos-tun.json"
    }
  ]
}
```

### 字段

| 键 | 格式 | 说明 |
|----|------|------|
| `listen` | string | 控制面 unix socket. 默认 `<meta_dir>/subscription.sock` |
| `active` | string | 当前激活的订阅 tag |
| `update_interval` | duration | 远端刷新间隔. 默认 `24h` |
| `cache_dir` | string | 缓存目录. 默认 `<meta_dir>/subscription-cache` |
| `download_detour` | string | 用**当前** profile 里的 outbound tag 拉更新; 空为 direct; tag 不存在则 fetch 失败 (不静默降级) |
| `subscriptions` | [订阅条目](#订阅条目) 数组 | profile 源 |

#### 订阅条目

| 键 | 格式 | 说明 |
|----|------|------|
| `tag` | string | 唯一标签 |
| `builtin` | string | 内置 profile 名, 目前仅 `default` |
| `url` | string | 远端完整 sing-box 配置 URL |
| `path` | string | 本地完整配置路径. 无 `url` 时是真源 (每次启动/`update` 重读); 有 `url` 时只作种子 (缺失则继续拉 `url`, 不覆盖已有文件) |
| `hash` | string | 可选 SHA-256 pin (`hex` 或 `sha256:` / `sha256-` 前缀). 设置后内容不可漂 |

`builtin` / `url` / `path` 至少一个.

### 取数顺序

`builtin` → **无 url 的 path (每次读文件)** → `cache` → `path` (缺失跳过) → `url` (冷启动 direct)

日常用 `tun` (url + cache). 本机 debug 另加一条无 `url` 的 `local`: 编排落盘后 `switch local` / `update local` 重读文件 rebuild, 不影响远端订阅.

### 启动

```bash
# 无参即默认 home: /usr/local/etc/sing-box/subscriptions.json
sing-box run --subscription
```

`-c` 语义不变, 仍直接跑完整配置.

### 控制

```bash
sing-box subscription status
sing-box subscription switch tun
sing-box subscription switch local
sing-box subscription switch default
sing-box subscription update
```

switch/update 打到 `listen` 对应的 unix socket. **不要**写成 `run --subscription ... status`.

### 推荐流程

1. `active` 日常用 `tun` (远端 url, cache 在 `<cache_dir>/tun.json`)
2. debug: `just il` 写 `local` 的 path, 再 `switch local`
3. 结束 debug: `switch tun` 回到远端 cache

### 行为说明

* 切换 = 同进程 teardown + rebuild 完整 Box
* 定时刷新: 有 `url` 拉远端 cache; 无 `url` 的 `path` 重读本地文件. 仅 active 内容变化才 rebuild
* 内置 `default` 是最小 direct profile, 保证无种子/无网时也能起控制器
* 远端 rule-set 初始化超过 `StartTimeout` (10s) 可能打出 `initialize rule-set take too much time to finish!`. 这是耗时告警, 拉取成功则启动继续, 不代表订阅控制器失败
