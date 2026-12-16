package codearts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SignRequest 为一次 CodeArts 上游请求生成完整的签名请求头。
//
// 对齐参考实现 internal/signing/signer.go：
//   - 签名器拥有 authorization / host / x-sdk-date / x-sdk-content-sha256 /
//     x-security-token，先生成/覆盖这些字段，再把全部非空请求头纳入签名；
//   - CanonicalURI 每一段单独 URL 编码，并强制补尾斜杠；
//   - CanonicalHeaders 每行 "k:v\n"，拼装 CanonicalRequest 时再补一个 "\n"，
//     因此 SignedHeaders 之前多出一个空行；
//   - 请求体按字节哈希，不重新编码。
//
// headers 中的键统一转为小写；返回的 map 可直接写入 HTTP 请求头。
func SignRequest(ak, sk, securityToken, method, rawURL string, body []byte, headers map[string]string) (map[string]string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(headers)+6)
	var presetDate string
	for k, v := range headers {
		lower := strings.ToLower(k)
		switch lower {
		case "x-sdk-date":
			presetDate = strings.TrimSpace(v)
			continue
		case "authorization", "host", "x-sdk-content-sha256", "x-security-token":
			continue
		}
		out[lower] = v
	}
	out["host"] = u.Host
	date := presetDate
	if date == "" {
		date = time.Now().UTC().Format(sdkDateFormat)
	}
	out["x-sdk-date"] = date
	bodyDigest := sha256Hex(body)
	out["x-sdk-content-sha256"] = bodyDigest
	if strings.TrimSpace(securityToken) != "" {
		out["x-security-token"] = securityToken
	}

	names := make([]string, 0, len(out))
	for k := range out {
		names = append(names, k)
	}
	sort.Strings(names)

	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k)
		ch.WriteByte(':')
		ch.WriteString(strings.TrimSpace(out[k]))
		ch.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI(u),
		canonicalQuery(u),
		ch.String(),
		signedHeaders,
		bodyDigest,
	}, "\n")
	stringToSign := strings.Join([]string{
		sdkSigningAlgorithm,
		date,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(sk))
	mac.Write([]byte(stringToSign))
	signature := hex.EncodeToString(mac.Sum(nil))
	out["Authorization"] = sdkSigningAlgorithm + " Access=" + ak + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature
	return out, nil
}

// canonicalURI 对齐参考实现：逐段 URL 编码、补前导斜杠并强制补尾斜杠。
func canonicalURI(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		// EscapedPath 已经转过一次，先解回原文再按 JS 规则重编码。
		if dec, err := url.PathUnescape(s); err == nil {
			segs[i] = jsURLEncode(dec)
		} else {
			segs[i] = jsURLEncode(s)
		}
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	if !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

// canonicalQuery 对齐参考实现：先编码再按 (key, value) 排序后拼接。
func canonicalQuery(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ""
	}
	type pair struct{ key, value string }
	var pairs []pair
	for k, vals := range q {
		for _, v := range vals {
			pairs = append(pairs, pair{jsURLEncode(k), jsURLEncode(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].value < pairs[j].value
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.key + "=" + p.value
	}
	return strings.Join(parts, "&")
}

// jsURLEncode 只保留 A-Za-z0-9-._~，其余字节编码为 %XX（大写十六进制）。
// 注意：不能直接用 Go 的 url.PathEscape —— 它会放过 $&+,:;=@ 等字符，导致签名不一致。
func jsURLEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0F])
	}
	return b.String()
}

// sha256Hex 返回字节串的 SHA-256 十六进制摘要。
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
