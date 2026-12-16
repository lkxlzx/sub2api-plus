package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codearts"
)

const (
	// codeartsSTSLifetime STS 临时凭据典型寿命（约 2 小时）。仅在账号缺少
	// updated_at 时作为退化依据参与提前刷新量的估算。
	codeartsSTSLifetime = 2 * time.Hour
	// codeartsRefreshLeadRatio 提前刷新比例：在凭据自身寿命的中点即刷新。
	codeartsRefreshLeadRatio = 0.5
	// codeartsRefreshLeadMin / Max 限幅，避免病态时间戳导致刷新过早或过晚。
	codeartsRefreshLeadMin = 15 * time.Minute
	codeartsRefreshLeadMax = 60 * time.Minute
	// codeartsForceRefreshTTL 是请求路径显式 401 触发的强制刷新标记存活时间，
	// 需长于分布式锁 TTL（默认 60s），保证锁竞争/重试窗口内标记仍然有效。
	codeartsForceRefreshTTL = 90 * time.Second
)

// CodeArtsTokenRefresher 实现 CodeArts（华为云码道）OAuth 账号的 STS 临时凭据续期。
//
// CodeArts 的 access_key/secret_key 是 STS 临时凭据，仅 ~2 小时有效；
// refresh_token（约 30 天）用于在 STS 过期前后换取新的临时凭据。
// 之前 refresh_token 只落盘不使用，网关一直拿过期 STS 去签名，上游
// 因此返回 401 "decrypt token fail"。本刷新器补齐这条续期链路。
type CodeArtsTokenRefresher struct {
	// forceMu / forceUntil 记录请求路径显式 401 触发的强制刷新标记。
	// 由于 rotating refresh_token 被重复消费会触发上游吊销整条 token
	// family，强制刷新绝不能绕过统一刷新 API 的锁——这里只提供"忽略提前
	// 刷新窗口"的信号，实际刷新仍统一走 OAuthRefreshAPI.RefreshIfNeeded。
	forceMu    sync.Mutex
	forceUntil map[int64]time.Time
}

// NewCodeArtsTokenRefresher 构造 CodeArts token 刷新器。
func NewCodeArtsTokenRefresher() *CodeArtsTokenRefresher {
	return &CodeArtsTokenRefresher{forceUntil: make(map[int64]time.Time)}
}

// MarkForceRefresh 标记某账号下一次 NeedsRefresh 必返回 true（用于 401 兜底）。
func (r *CodeArtsTokenRefresher) MarkForceRefresh(accountID int64) {
	if r == nil || accountID <= 0 {
		return
	}
	r.forceMu.Lock()
	defer r.forceMu.Unlock()
	if r.forceUntil == nil {
		r.forceUntil = make(map[int64]time.Time)
	}
	r.forceUntil[accountID] = time.Now().Add(codeartsForceRefreshTTL)
}

// isForceMarked 报告账号是否处于强制刷新窗口内（带惰性过期清理）。
func (r *CodeArtsTokenRefresher) isForceMarked(accountID int64) bool {
	if r == nil || accountID <= 0 {
		return false
	}
	r.forceMu.Lock()
	defer r.forceMu.Unlock()
	until, ok := r.forceUntil[accountID]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(r.forceUntil, accountID)
		return false
	}
	return true
}

// clearForceRefresh 清除强制刷新标记（刷新动作一旦真正开始即消费）。
func (r *CodeArtsTokenRefresher) clearForceRefresh(accountID int64) {
	if r == nil || accountID <= 0 {
		return
	}
	r.forceMu.Lock()
	delete(r.forceUntil, accountID)
	r.forceMu.Unlock()
}

// CacheKey 返回用于分布式锁的缓存键（复用账号级 key 即可）。
func (r *CodeArtsTokenRefresher) CacheKey(account *Account) string {
	if account == nil {
		return ""
	}
	return fmt.Sprintf("codearts:token:%d", account.ID)
}

// CanRefresh 仅处理 CodeArts 的 OAuth 账号，且必须持有 refresh_token。
func (r *CodeArtsTokenRefresher) CanRefresh(account *Account) bool {
	if account == nil || account.Platform != PlatformCodeArts || account.Type != AccountTypeOAuth {
		return false
	}
	return strings.TrimSpace(account.GetCredential("refresh_token")) != ""
}

// NeedsRefresh 依据 STS 过期时间判断是否需要续期：进入「提前刷新窗口」即刷新。
// 提前量按凭据自身寿命的中点估算（life = expiration - updated_at），
// 缺失 updated_at 时退化为 codeartsSTSLifetime。expires_at 无法解析时强制刷新
// （宁可多刷一次，也不能拿可能已过期的 STS 去签名）。
// 请求路径显式 401 触发的强制刷新标记会使本方法返回 true，从而在不绕过
// 统一刷新 API 锁的前提下完成一次强制续期。
func (r *CodeArtsTokenRefresher) NeedsRefresh(account *Account, _ time.Duration) bool {
	if !r.CanRefresh(account) {
		return false
	}
	if r.isForceMarked(account.ID) {
		return true
	}
	exp := codeartsCredentialTime(account, "expires_at")
	if exp == nil {
		return true
	}
	return time.Until(*exp) < codeartsRefreshLeadFor(account, exp)
}

// Refresh 调 STS 以 refresh_token 换取新凭据，返回合并后的完整 credentials。
// 进入本方法即消费掉请求路径的强制刷新标记。
func (r *CodeArtsTokenRefresher) Refresh(ctx context.Context, account *Account) (map[string]any, error) {
	if account == nil {
		return nil, errors.New("codearts account is nil")
	}
	r.clearForceRefresh(account.ID)
	jwk, err := codeartsJWKFromCredential(account)
	if err != nil {
		return nil, err
	}
	req := codearts.RefreshRequest{
		RefreshToken:     strings.TrimSpace(account.GetCredential("refresh_token")),
		RefreshExpiresAt: account.GetCredentialAsInt64("refresh_expires_at"),
		CodeVerifier:     strings.TrimSpace(account.GetCredential("code_verifier")),
		ClientID:         strings.TrimSpace(account.GetCredential("client_id")),
		DPoPPrivateKey:   jwk,
	}
	client, err := r.httpClient(ctx, account)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := codearts.RefreshOAuthToken(reqCtx, client.HTTP, req, time.Now())
	if err != nil {
		return nil, err
	}
	return buildCodeArtsRefreshedCredentials(account, info), nil
}

// httpClient 返回遵循账号出站代理的 HTTP 客户端（无代理时用默认客户端）。
func (r *CodeArtsTokenRefresher) httpClient(ctx context.Context, account *Account) (*codearts.Client, error) {
	proxyURL := ""
	if account != nil && account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}
	return codearts.NewClient(proxyURL)
}

// codeartsCredentialTime 解析账号凭据里的时间字段，优先用 CST/毫秒感知的
// codearts.ParseISO（兼容 RFC3339Nano 与无时区墙钟），失败再退回通用解析。
func codeartsCredentialTime(account *Account, key string) *time.Time {
	if account == nil {
		return nil
	}
	if raw := strings.TrimSpace(account.GetCredential(key)); raw != "" {
		if t, err := codearts.ParseISO(raw); err == nil {
			return &t
		}
	}
	return account.GetCredentialAsTime(key)
}

// codeartsRefreshLeadFor 计算提前刷新量：寿命中点，限幅 [15m, 60m]。
func codeartsRefreshLeadFor(account *Account, exp *time.Time) time.Duration {
	life := codeartsSTSLifetime
	if exp != nil {
		if updated := codeartsCredentialTime(account, "updated_at"); updated != nil && exp.After(*updated) {
			life = exp.Sub(*updated)
		}
	}
	lead := time.Duration(float64(life) * codeartsRefreshLeadRatio)
	if lead < codeartsRefreshLeadMin {
		lead = codeartsRefreshLeadMin
	}
	if lead > codeartsRefreshLeadMax {
		lead = codeartsRefreshLeadMax
	}
	return lead
}

// codeartsRefreshLead 计算提前刷新量（基于 expires_at）。
func codeartsRefreshLead(account *Account) time.Duration {
	return codeartsRefreshLeadFor(account, codeartsCredentialTime(account, "expires_at"))
}

// codeartsJWKFromCredential 从 credentials.dpop_private_key 还原 DPoP 私钥。
func codeartsJWKFromCredential(account *Account) (codearts.JWK, error) {
	raw, ok := account.Credentials["dpop_private_key"]
	if !ok || raw == nil {
		return codearts.JWK{}, errors.New("codearts account missing dpop_private_key (无法续期)")
	}
	var jwk codearts.JWK
	switch v := raw.(type) {
	case codearts.JWK:
		jwk = v
	case map[string]any:
		if s, _ := v["kty"].(string); s != "" {
			jwk.Kty = s
		}
		if s, _ := v["crv"].(string); s != "" {
			jwk.Crv = s
		}
		if s, _ := v["x"].(string); s != "" {
			jwk.X = s
		}
		if s, _ := v["y"].(string); s != "" {
			jwk.Y = s
		}
		if s, _ := v["d"].(string); s != "" {
			jwk.D = s
		}
	default:
		return codearts.JWK{}, errors.New("codearts dpop_private_key 类型无法识别")
	}
	if jwk.Kty == "" || jwk.D == "" {
		return codearts.JWK{}, errors.New("codearts dpop_private_key 不完整")
	}
	return jwk, nil
}

// buildCodeArtsRefreshedCredentials 组装刷新后的 credentials：
// 更新 STS AK/SK/token 与过期时间，轮换 refresh_token，保留其他字段。
func buildCodeArtsRefreshedCredentials(account *Account, info *codearts.OAuthTokenInfo) map[string]any {
	// expires_at 统一规范化为 RFC3339（秒级 UTC），保证通用 GetCredentialAsTime
	// 与其它链路都能解析；同时保留上游原始 expiration 串以便回溯。
	expiresAt := info.Expiration
	if t, err := codearts.ParseISO(info.Expiration); err == nil {
		expiresAt = t.UTC().Format(time.RFC3339)
	}
	newCreds := map[string]any{
		"access_key":     info.AccessKey,
		"secret_key":     info.SecretKey,
		"security_token": info.SecurityToken,
		"expires_at":     expiresAt,
		"expiration":     info.Expiration,
		"updated_at":     time.Now().UTC().Format(time.RFC3339),
	}
	if strings.TrimSpace(info.RefreshToken) != "" {
		newCreds["refresh_token"] = info.RefreshToken
	}
	if info.RefreshExpiresAt > 0 {
		newCreds["refresh_expires_at"] = info.RefreshExpiresAt
	}
	// 华为真实账号身份（principal_id / account_id / account_name 从 refresh_token 的
	// user_profile 反解）随刷新一并落盘，供 uid 优先取 user_id 派生稳定会话身份。
	if v := strings.TrimSpace(info.UserID); v != "" {
		newCreds["user_id"] = v
	}
	if v := strings.TrimSpace(info.UserName); v != "" {
		newCreds["user_name"] = v
	}
	if v := strings.TrimSpace(info.DomainID); v != "" {
		newCreds["domain_id"] = v
	}
	return MergeCredentials(account.Credentials, newCreds)
}
