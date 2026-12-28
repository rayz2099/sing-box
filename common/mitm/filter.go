package mitm

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
)

type requestFilterResult struct {
	shortCircuit        bool
	status              int
	headers             http.Header
	body                []byte
	stripAcceptEncoding bool
	matchedForwardID    string
	forwardURL          string
	forwardInsecure     bool
	forwardExplicitHost string
	hasBodyRewrite      bool
}

// applyRequestFilters 在明文请求上执行 Rewrite / Filter 链（Header 修改、302/307 重定向、透明转发、本地 Mock 与请求拦截）。
// 为什么: block/reject/redirect/mock 必须在两段 TLS 之间短路返回, 禁止继续建连请求源站; body 重写需剥离 Accept-Encoding 以便明文正则替换.
func applyRequestFilters(
	filters []storedFilter,
	req *http.Request,
	scheme string,
) requestFilterResult {
	fullURL := requestFullURL(req, scheme)
	var out requestFilterResult

	for _, sf := range filters {
		filter := sf.pub
		if !matchStoredFilterWhen(sf, req.Host, req.Method, req.URL.RequestURI(), fullURL) {
			continue
		}
		switch filter.Type {
		case "block", "reject":
			status := filter.Status
			if status == 0 {
				status = http.StatusForbidden
			}
			out.shortCircuit = true
			out.status = status
			return out
		case "redirect":
			status := filter.Status
			if status != http.StatusTemporaryRedirect && status != http.StatusMovedPermanently {
				status = http.StatusFound
			}
			location := filter.Target
			if sf.urlRE != nil {
				location = sf.urlRE.ReplaceAllString(fullURL, filter.Target)
			}
			headers := make(http.Header)
			headers.Set("Location", location)
			headers.Set("Content-Length", "0")
			out.shortCircuit = true
			out.status = status
			out.headers = headers
			return out
		case "mock":
			status := filter.Status
			if status == 0 {
				status = http.StatusOK
			}
			headers := make(http.Header)
			if filter.Response != nil {
				applyHeaderPatch(headers, filter.Response)
			}
			body := []byte(filter.MockBody)
			headers.Set("Content-Length", strconv.Itoa(len(body)))
			out.shortCircuit = true
			out.status = status
			out.headers = headers
			out.body = body
			return out
		case "forward":
			// 第一条命中的 forward 规则完整决定 Target、Host、TLS 策略及其附属请求/响应头，防止多条规则混拼错乱。
			if out.matchedForwardID != "" {
				continue
			}
			target := filter.Target
			if sf.urlRE != nil {
				target = sf.urlRE.ReplaceAllString(fullURL, filter.Target)
			}
			out.matchedForwardID = filter.ID
			out.forwardURL = target
			out.forwardInsecure = filter.InsecureSkipVerify
			if filter.Request != nil {
				applyHeaderPatch(req.Header, filter.Request)
				for k, v := range filter.Request.Set {
					if strings.EqualFold(k, "Host") && strings.TrimSpace(v) != "" {
						out.forwardExplicitHost = strings.TrimSpace(v)
					}
				}
			}
		case "header":
			if filter.Request != nil {
				applyHeaderPatch(req.Header, filter.Request)
			}
		case "body":
			out.stripAcceptEncoding = true
			out.hasBodyRewrite = true
		}
	}
	return out
}

func applyResponseFilters(
	filters []storedFilter,
	req *http.Request,
	resp *http.Response,
	scheme string,
	maxBodyBytes int,
	matchedForwardID string,
) {
	fullURL := requestFullURL(req, scheme)
	for _, sf := range filters {
		filter := sf.pub
		if !matchStoredFilterWhen(sf, req.Host, req.Method, req.URL.RequestURI(), fullURL) {
			continue
		}
		switch filter.Type {
		case "forward":
			if filter.ID == matchedForwardID && filter.Response != nil {
				applyHeaderPatch(resp.Header, filter.Response)
			}
		case "header":
			if filter.Response != nil {
				applyHeaderPatch(resp.Header, filter.Response)
			}
		case "body":
			applyBodyRewrite(resp, sf.bodyRE, filter.BodyReplacement, maxBodyBytes)
		}
	}
}

func applyBodyRewrite(resp *http.Response, re *regexp.Regexp, replacement string, maxBodyBytes int) {
	if resp == nil || resp.Body == nil || re == nil {
		return
	}
	limit := int64(maxBodyBytes)
	if limit <= 0 {
		limit = defaultMaxBodyBytes
	}
	origBody := resp.Body
	raw, err := io.ReadAll(io.LimitReader(origBody, limit+1))
	if err != nil || int64(len(raw)) > limit {
		// 超限或读取失败时把已读前缀拼回原始流并保留全部响应头，严禁关闭原流造成响应截断。
		resp.Body = readCloserWrapper{
			Reader:  io.MultiReader(bytes.NewReader(raw), origBody),
			closeFn: origBody.Close,
		}
		return
	}
	_ = origBody.Close()

	plain := raw
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, gzErr := gzip.NewReader(bytes.NewReader(raw))
		if gzErr != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return
		}
		decoded, decErr := io.ReadAll(io.LimitReader(gz, limit+1))
		_ = gz.Close()
		if decErr != nil || int64(len(decoded)) > limit {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return
		}
		plain = decoded
	}

	rewritten := re.ReplaceAll(plain, []byte(replacement))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
	resp.ContentLength = int64(len(rewritten))
	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
}

func requestFullURL(req *http.Request, scheme string) string {
	s := scheme
	if s == "" {
		if req.URL != nil && req.URL.Scheme != "" {
			s = req.URL.Scheme
		} else {
			s = "https"
		}
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	reqPath := "/"
	if req.URL != nil {
		reqPath = req.URL.RequestURI()
	}
	return s + "://" + host + reqPath
}

func matchStoredFilterWhen(
	sf storedFilter,
	host string,
	method string,
	path string,
	fullURL string,
) bool {
	when := sf.pub.When
	if len(when.Host) > 0 && !containsHost(when.Host, host) {
		return false
	}
	if len(when.Method) > 0 && !containsFold(when.Method, method) {
		return false
	}
	if len(when.PathPrefix) > 0 {
		ok := false
		for _, prefix := range when.PathPrefix {
			if strings.HasPrefix(path, prefix) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if sf.urlRE != nil {
		target := fullURL
		if target == "" {
			target = "https://" + host + path
		}
		if !sf.urlRE.MatchString(target) {
			return false
		}
	}
	return true
}

func matchFilterWhen(
	when adapter.MITMFilterWhen,
	host string,
	method string,
	path string,
) bool {
	_, matched := matchFilterWhenURL(when, host, method, path, "")
	return matched
}

func matchFilterWhenURL(
	when adapter.MITMFilterWhen,
	host string,
	method string,
	path string,
	fullURL string,
) (*regexp.Regexp, bool) {
	if len(when.Host) > 0 && !containsHost(when.Host, host) {
		return nil, false
	}
	if len(when.Method) > 0 && !containsFold(when.Method, method) {
		return nil, false
	}
	if len(when.PathPrefix) > 0 {
		ok := false
		for _, prefix := range when.PathPrefix {
			if strings.HasPrefix(path, prefix) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, false
		}
	}
	if when.URLRegex != "" {
		re, err := regexp.Compile(when.URLRegex)
		if err != nil {
			return nil, false
		}
		target := fullURL
		if target == "" {
			target = "https://" + host + path
		}
		if !re.MatchString(target) {
			return nil, false
		}
		return re, true
	}
	return nil, true
}

func applyHeaderPatch(header http.Header, patch *adapter.MITMHeaderPatch) {
	for _, key := range patch.Remove {
		header.Del(key)
	}
	for key, value := range patch.Set {
		header.Set(key, value)
	}
}

func containsFold(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

func containsHost(list []string, value string) bool {
	host := hostName(value)
	for _, item := range list {
		if strings.EqualFold(hostName(item), host) {
			return true
		}
	}
	return false
}

func hostName(host string) string {
	name, _, err := net.SplitHostPort(host)
	if err == nil {
		return name
	}
	return host
}

var hopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
	"Proxy-Connection",
}

func stripHopHeaders(header http.Header) {
	for _, key := range hopHeaders {
		header.Del(key)
	}
}
