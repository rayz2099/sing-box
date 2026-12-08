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
}

// applyRequestFilters 在明文请求上执行 Rewrite / Filter 链（Header 修改、302/307 重定向、本地 Mock 与请求拦截）。
// 为什么: block/reject/redirect/mock 必须在两段 TLS 之间短路返回, 禁止继续建连请求源站; body 重写需剥离 Accept-Encoding 以便明文正则替换.
func applyRequestFilters(
	filters []adapter.MITMFilter,
	req *http.Request,
	scheme string,
) requestFilterResult {
	fullURL := requestFullURL(req, scheme)
	var out requestFilterResult

	for _, filter := range sortedFilters(filters) {
		urlRE, matched := matchFilterWhenURL(filter.When, req.Host, req.Method, req.URL.RequestURI(), fullURL)
		if !matched {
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
			if urlRE != nil {
				location = urlRE.ReplaceAllString(fullURL, filter.Target)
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
		case "header":
			if filter.Request != nil {
				applyHeaderPatch(req.Header, filter.Request)
			}
		case "body":
			out.stripAcceptEncoding = true
		}
	}
	return out
}

func applyResponseFilters(
	filters []adapter.MITMFilter,
	req *http.Request,
	resp *http.Response,
	scheme string,
	maxBodyBytes int,
) {
	fullURL := requestFullURL(req, scheme)
	for _, filter := range sortedFilters(filters) {
		_, matched := matchFilterWhenURL(filter.When, req.Host, req.Method, req.URL.RequestURI(), fullURL)
		if !matched {
			continue
		}
		switch filter.Type {
		case "header":
			if filter.Response != nil {
				applyHeaderPatch(resp.Header, filter.Response)
			}
		case "body":
			applyBodyRewrite(resp, filter.BodyPattern, filter.BodyReplacement, maxBodyBytes)
		}
	}
}

func applyBodyRewrite(resp *http.Response, pattern, replacement string, maxBodyBytes int) {
	if resp == nil || resp.Body == nil || pattern == "" {
		return
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return
	}
	limit := int64(maxBodyBytes)
	if limit <= 0 {
		limit = defaultMaxBodyBytes
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	_ = resp.Body.Close()
	if err != nil || int64(len(raw)) > limit {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}

	plain := raw
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if gz, gzErr := gzip.NewReader(bytes.NewReader(raw)); gzErr == nil {
			if decoded, decErr := io.ReadAll(io.LimitReader(gz, limit+1)); decErr == nil && int64(len(decoded)) <= limit {
				plain = decoded
			}
			_ = gz.Close()
		}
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

func sortedFilters(filters []adapter.MITMFilter) []adapter.MITMFilter {
	out := append([]adapter.MITMFilter{}, filters...)
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && out[j-1].Priority > out[j].Priority {
			out[j-1], out[j] = out[j], out[j-1]
			j--
		}
	}
	return out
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
