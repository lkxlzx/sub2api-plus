//go:build unit

package codearts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestParseISOHandlesCSTWallClock 是 STS 自动续期的回归护栏：
// 无时区时间戳必须按 CST 解析，否则到期时间会晚 8 小时、ExpiresSoon 永不触发。
func TestParseISOHandlesCSTWallClock(t *testing.T) {
	got, err := ParseISO("2026-12-07 21:00:00")
	require.NoError(t, err)
	want := time.Date(2026, 12, 7, 21, 0, 0, 0, cst)
	require.True(t, got.Equal(want), "got %v want %v", got, want)
	_, off := got.Zone()
	require.Equal(t, 8*3600, off)

	day, err := ParseISO("2026-12-07")
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 12, 7, 0, 0, 0, 0, cst), day)

	// 带时区的 RFC3339 保持原有时刻，不得被重新按 CST 解释。
	z, err := ParseISO("2026-12-07T13:00:00Z")
	require.NoError(t, err)
	_, zoff := z.UTC().Zone()
	require.Equal(t, 0, zoff)
	require.Equal(t, 13, z.Hour())

	plus8, err := ParseISO("2026-12-07T13:00:00+08:00")
	require.NoError(t, err)
	require.True(t, plus8.Equal(z.Add(-8*time.Hour)))

	// 无时区带 T 的形态同样按 CST。
	noZoneT, err := ParseISO("2026-12-07T21:00:00")
	require.NoError(t, err)
	require.True(t, noZoneT.Equal(want))
}

// TestRefreshOAuthTokenRotates 验证 refresh 请求会带上 DPoP 头、解析新凭据、
// 并在上游未回转 refresh_token 时保留旧值。
func TestRefreshOAuthTokenRotates(t *testing.T) {
	newExp := time.Now().Add(2 * time.Hour)
	var gotGrant, gotRT, gotVerifier, gotDPoP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		gotGrant = r.Form.Get("grant_type")
		gotRT = r.Form.Get("refresh_token")
		gotVerifier = r.Form.Get("code_verifier")
		gotDPoP = r.Header.Get("DPoP")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"refresh_token": "rt-new",
			"credentials": map[string]any{
				"access_key_id":     "ak-new",
				"secret_access_key": "sk-new",
				"security_token":    "st-new",
				"expiration":        newExp.Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()

	// 将 STS 端点重定向到本地测试服务器。
	prev := tokenEndpoint
	tokenEndpoint = srv.URL
	defer func() { tokenEndpoint = prev }()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	info, err := RefreshOAuthToken(context.Background(), nil, RefreshRequest{
		RefreshToken:   "rt-old",
		CodeVerifier:   "verifier",
		ClientID:       ClientID,
		DPoPPrivateKey: key,
	}, time.Now())
	require.NoError(t, err)
	require.Equal(t, "refresh_token", gotGrant)
	require.Equal(t, "rt-old", gotRT)
	require.Equal(t, "verifier", gotVerifier)
	require.NotEmpty(t, gotDPoP)
	require.Equal(t, "ak-new", info.AccessKey)
	require.Equal(t, "sk-new", info.SecretKey)
	require.Equal(t, "st-new", info.SecurityToken)
	require.Equal(t, "rt-new", info.RefreshToken)
}

// TestRefreshOAuthTokenKeepsOldRefreshTokenWhenOmitted 上游未返回新 refresh_token
// 时必须沿用旧值，避免丢失续期能力。
func TestRefreshOAuthTokenKeepsOldRefreshTokenWhenOmitted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"credentials": map[string]any{
				"access_key_id":     "ak",
				"secret_access_key": "sk",
				"security_token":    "st",
				"expiration":        time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		})
	}))
	defer srv.Close()
	prev := tokenEndpoint
	tokenEndpoint = srv.URL
	defer func() { tokenEndpoint = prev }()

	key, err := generateDPoPKey()
	require.NoError(t, err)
	info, err := RefreshOAuthToken(context.Background(), srv.Client(), RefreshRequest{
		RefreshToken:     "rt-keep",
		RefreshExpiresAt: 1799918928,
		DPoPPrivateKey:   key,
	}, time.Now())
	require.NoError(t, err)
	require.Equal(t, "rt-keep", info.RefreshToken)
	require.Equal(t, int64(1799918928), info.RefreshExpiresAt)
}

// TestRefreshOAuthTokenRejectsEmpty 空 refresh_token 直接拒绝，不打网络。
func TestRefreshOAuthTokenRejectsEmpty(t *testing.T) {
	key, err := generateDPoPKey()
	require.NoError(t, err)
	_, err = RefreshOAuthToken(context.Background(), nil, RefreshRequest{DPoPPrivateKey: key}, time.Now())
	require.Error(t, err)
}

// TestParseUserProfileFromRefreshToken 验证从 refresh_token JWT 的 user_profile
// 反解华为身份：principal_id→UserID, account_id→DomainID, account_name→UserName。
// 使用合成 fixture（非真实凭据），手工拼装 JWT 结构。
func TestParseUserProfileFromRefreshToken(t *testing.T) {
	prof := map[string]any{
		"account_id":   "acct-0001",
		"account_name": "demo-user",
		"principal_id": "principal-0001",
		"principal_urn": "iam::acct-0001:user:demo-user",
	}
	profJSON, err := json.Marshal(prof)
	require.NoError(t, err)
	claims := map[string]any{
		"exp":          1799918928,
		"iat":          1797393378,
		"type":         "refreshToken",
		"user_profile": base64.StdEncoding.EncodeToString(profJSON),
	}
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	// 头部/签名内容无关紧要，解析只读中间段 payload。
	token := "eyJhbGciOiJSUzI1NiJ9." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + ".sig"

	p := parseUserProfileFromRefreshToken(token)
	require.NotNil(t, p)
	require.Equal(t, "principal-0001", p.PrincipalID)
	require.Equal(t, "acct-0001", p.AccountID)
	require.Equal(t, "demo-user", p.AccountName)

	// 非 JWT / 空串必须返回 nil，不得 panic。
	require.Nil(t, parseUserProfileFromRefreshToken("not-a-jwt"))
	require.Nil(t, parseUserProfileFromRefreshToken(""))
}
