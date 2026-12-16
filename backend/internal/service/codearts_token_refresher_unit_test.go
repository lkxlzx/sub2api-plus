//go:build unit

package service

import (
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codearts"
	"github.com/stretchr/testify/require"
)

func codeartsOAuthAccount(creds map[string]any) *Account {
	return &Account{
		ID:          1,
		Name:        "华为1",
		Platform:    PlatformCodeArts,
		Type:        AccountTypeOAuth,
		Credentials: creds,
	}
}

func TestCodeArtsRefresher_CanRefresh(t *testing.T) {
	r := NewCodeArtsTokenRefresher()

	// 有 refresh_token 的 OAuth 账号可刷新
	require.True(t, r.CanRefresh(codeartsOAuthAccount(map[string]any{
		"access_key": "ak", "secret_key": "sk", "refresh_token": "rt",
	})))
	// 无 refresh_token 不可刷新
	require.False(t, r.CanRefresh(codeartsOAuthAccount(map[string]any{
		"access_key": "ak", "secret_key": "sk",
	})))
	// 非 CodeArts 平台不可刷新
	other := codeartsOAuthAccount(map[string]any{"refresh_token": "rt"})
	other.Platform = PlatformOpenAI
	require.False(t, r.CanRefresh(other))
	// 非 OAuth 类型不可刷新
	apiKey := codeartsOAuthAccount(map[string]any{"refresh_token": "rt"})
	apiKey.Type = AccountTypeAPIKey
	require.False(t, r.CanRefresh(apiKey))
}

func TestCodeArtsRefresher_NeedsRefresh(t *testing.T) {
	r := NewCodeArtsTokenRefresher()
	rt := map[string]any{"access_key": "ak", "secret_key": "sk", "refresh_token": "rt"}

	// 已过期 → 需刷新
	expired := map[string]any{}
	for k, v := range rt {
		expired[k] = v
	}
	expired["expires_at"] = time.Now().Add(-5 * time.Minute).Format(time.RFC3339)
	require.True(t, r.NeedsRefresh(codeartsOAuthAccount(expired), 0))

	// 20 分钟到期、寿命 2h → lead≈60m，进入窗口需刷新
	soon := map[string]any{}
	for k, v := range rt {
		soon[k] = v
	}
	soon["expires_at"] = time.Now().Add(20 * time.Minute).Format(time.RFC3339)
	soon["updated_at"] = time.Now().Add(-100 * time.Minute).Format(time.RFC3339)
	require.True(t, r.NeedsRefresh(codeartsOAuthAccount(soon), 0))

	// 新鲜 2h 凭据 → 不刷新
	fresh := map[string]any{}
	for k, v := range rt {
		fresh[k] = v
	}
	fresh["expires_at"] = time.Now().Add(2 * time.Hour).Format(time.RFC3339)
	fresh["updated_at"] = time.Now().Format(time.RFC3339)
	require.False(t, r.NeedsRefresh(codeartsOAuthAccount(fresh), 0))

	// 缺 expires_at → 保守判定需刷新
	require.True(t, r.NeedsRefresh(codeartsOAuthAccount(rt), 0))
}

func TestCodeArtsRefreshLead(t *testing.T) {
	// 寿命 2h → lead 60m（限幅上限）
	acc := codeartsOAuthAccount(map[string]any{
		"expires_at": time.Now().Add(2 * time.Hour).Format(time.RFC3339),
		"updated_at": time.Now().Format(time.RFC3339),
	})
	require.Equal(t, codeartsRefreshLeadMax, codeartsRefreshLead(acc))

	// 寿命 20m → 中点 10m，被下限抬到 15m
	acc2 := codeartsOAuthAccount(map[string]any{
		"expires_at": time.Now().Add(10 * time.Minute).Format(time.RFC3339),
		"updated_at": time.Now().Add(-10 * time.Minute).Format(time.RFC3339),
	})
	require.Equal(t, codeartsRefreshLeadMin, codeartsRefreshLead(acc2))
}

func TestBuildCodeArtsRefreshedCredentials_RotatesAndPreserves(t *testing.T) {
	old := map[string]any{
		"access_key":       "ak-old",
		"secret_key":       "sk-old",
		"security_token":   "st-old",
		"expires_at":       "2026-12-15T11:28:48Z",
		"refresh_token":    "rt-old",
		"dpop_private_key": map[string]any{"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "d"},
		"model_mapping":    map[string]any{"glm-5.3": "glm-5.3"},
	}
	info := &codearts.OAuthTokenInfo{
		AccessKey: "ak-new", SecretKey: "sk-new", SecurityToken: "st-new",
		Expiration: "2026-12-16T02:36:10.812Z", RefreshToken: "rt-new", RefreshExpiresAt: 1800000000,
	}
	newCreds := buildCodeArtsRefreshedCredentials(codeartsOAuthAccount(old), info)
	require.Equal(t, "ak-new", newCreds["access_key"])
	require.Equal(t, "sk-new", newCreds["secret_key"])
	require.Equal(t, "st-new", newCreds["security_token"])
	// 带毫秒的 expiration 被规范化为秒级 RFC3339，且保留原始串
	require.Equal(t, "2026-12-16T02:36:10Z", newCreds["expires_at"])
	require.Equal(t, "2026-12-16T02:36:10.812Z", newCreds["expiration"])
	require.Equal(t, "rt-new", newCreds["refresh_token"])
	require.Equal(t, int64(1800000000), newCreds["refresh_expires_at"])
	// 未变更字段保留
	require.Equal(t, map[string]any{"glm-5.3": "glm-5.3"}, newCreds["model_mapping"])
	require.NotNil(t, newCreds["dpop_private_key"])
	require.NotEmpty(t, newCreds["updated_at"])
}

// TestCodeArtsRefresher_NeedsRefreshHandlesMillisExpiration 是"刷新循环"的回归护栏：
// 华为返回带毫秒的 expiration，通用 time.Parse(RFC3339) 会失败；必须用 CST/毫秒
// 感知解析，否则会误判"无过期时间"而每个请求都强制刷新。
func TestCodeArtsRefresher_NeedsRefreshHandlesMillisExpiration(t *testing.T) {
	r := NewCodeArtsTokenRefresher()
	base := map[string]any{"access_key": "ak", "secret_key": "sk", "refresh_token": "rt"}

	fresh := map[string]any{}
	for k, v := range base {
		fresh[k] = v
	}
	fresh["expires_at"] = time.Now().Add(110 * time.Minute).UTC().Format("2006-01-02T15:04:05.000Z07:00")
	fresh["updated_at"] = time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	require.False(t, r.NeedsRefresh(codeartsOAuthAccount(fresh), 0), "带毫秒的新鲜凭据不应反复刷新")
}
