package codearts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Session 是一次 CodeArts 上游调用所需的凭据视图。
//
// 对应 CodeArts Agent 的登录态：
//   - STS 临时凭据：AccessKey / SecretKey / SecurityToken（约 2 小时有效）；
//   - IAM 永久 AK/SK：Permanent=true，AccessKey / SecretKey 永不过期，无 security token。
type Session struct {
	AccountLabel string
	// UID 是账号级稳定标识（sub2api 账号 ID / 名称），用于派生会话 ID 与 chat_id，
	// 保证同账号会话稳定、跨账号隔离。
	UID           string
	DomainID      string
	AccessKey     string
	SecretKey     string
	SecurityToken string
	ExpiresAt     time.Time
	Permanent     bool
}

// Valid 报告凭据是否可用于签名请求。
func (s *Session) Valid() bool {
	if s == nil || strings.TrimSpace(s.AccessKey) == "" || strings.TrimSpace(s.SecretKey) == "" {
		return false
	}
	if s.Permanent {
		return true
	}
	// 临时凭据带过期时间时按余量判断；缺时间按可用处理（上游会给出真实鉴权结果）。
	return s.ExpiresAt.IsZero() || time.Now().Before(s.ExpiresAt)
}

// accountID 返回会话派生所用的稳定账号标识。
func (s *Session) accountID() string {
	if s == nil {
		return ""
	}
	if v := strings.TrimSpace(s.UID); v != "" {
		return v
	}
	if v := strings.TrimSpace(s.AccountLabel); v != "" {
		return v
	}
	return strings.TrimSpace(s.AccessKey)
}

// OTSessionID 返回账号级 OT 会话 ID：sha256("codearts-ot-session:"+uid) 前 32 位 hex。
// 参考实现中 x-ot-session-id 与 user-session-id 共用该值。
func (s *Session) OTSessionID() string {
	uid := s.accountID()
	if uid == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("codearts-ot-session:" + uid))
	return hex.EncodeToString(sum[:])[:32]
}

// UpstreamSessionID 是 OTSessionID 的兼容别名。
func (s *Session) UpstreamSessionID() string { return s.OTSessionID() }

// DeriveChatID 按参考实现派生对话 ID：sha256("codearts|" + uid + "|" + 首条用户消息)
// 前 32 位 hex；无可用文本时退化为 16 字节随机 hex（32 位）。
//
// chat_id、prompt_cache_key、Chat-Id 头三处必须保持一致，且同账号同首问稳定复用，
// 否则会触发上游并发会话限制（如 TM.00001041）或跨账号缓存串扰。
func DeriveChatID(uid, firstUserText string) string {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return RandomHex(16)
	}
	sum := sha256.Sum256([]byte("codearts|" + uid + "|" + firstUserText))
	return hex.EncodeToString(sum[:])[:32]
}

// DeriveSessionID 由 chat_id 派生 Session-Id：sha256("codearts-session:"+chatID) 前 32 位 hex。
func DeriveSessionID(chatID string) string {
	sum := sha256.Sum256([]byte("codearts-session:" + chatID))
	return hex.EncodeToString(sum[:])[:32]
}

// BaseHeaders 返回非推理接口（模型目录等）的基础头，对齐参考实现 getSpec：
// 仅 Content-Type 与 X-Language，其余由签名器补充（x-sdk-date /
// x-sdk-content-sha256 / x-security-token / host）。
func BaseHeaders() map[string]string {
	return map[string]string{
		"content-type": "application/json",
		"x-language":   Language,
	}
}

// ChatHeaders 构造推理请求的完整指纹头（尚未签名）。
//
// 对齐参考实现 outlet.go：所有会话头在签名前写入，因此全部进入 SignedHeaders；
// 不写 User-Agent（由传输层以空值抑制 Go 默认 UA）。
func ChatHeaders(sess *Session, chatID, snapTraceID, otTraceID string) map[string]string {
	h := map[string]string{
		"content-type":    "application/json",
		"accept":          "text/event-stream",
		"accept-encoding": "identity",
		"x-language":      Language,
		"app-id":          AppID,
		"is_confidential": "false",
		"x-snap-traceid":  snapTraceID,
		"chat-id":         chatID,
		"session-id":      DeriveSessionID(chatID),
		"x-ot-trace-id":   otTraceID,
	}
	if sess != nil {
		if tok := strings.TrimSpace(sess.SecurityToken); tok != "" {
			h["x-auth-token"] = tok
		}
		if ot := sess.OTSessionID(); ot != "" {
			h["x-ot-session-id"] = ot
			h["user-session-id"] = ot
		}
	}
	return h
}

// RandomHex 返回 n 字节随机数据的十六进制串（长度为 2n）。
func RandomHex(n int) string {
	if n <= 0 {
		n = 8
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (uint(i%8) * 8))
		}
	}
	return hex.EncodeToString(b)
}

// FingerprintSnapshot 返回用于诊断 / 日志的指纹快照（去除随机追踪字段）。
func FingerprintSnapshot(sess *Session) map[string]string {
	snap := map[string]string{
		"app-id":          AppID,
		"x-language":      Language,
		"is_confidential": "false",
		"plugin-name":     PluginName,
		"plugin-version":  PluginVersion,
	}
	if sess != nil {
		snap["x-ot-session-id"] = sess.OTSessionID()
		if strings.TrimSpace(sess.SecurityToken) != "" {
			snap["has-security-token"] = "true"
		} else {
			snap["has-security-token"] = "false"
		}
	}
	return snap
}
