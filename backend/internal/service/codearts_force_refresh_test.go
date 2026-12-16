//go:build unit

package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 强制刷新标记：请求路径 401 兜底通过在锁内让 NeedsRefresh 返回 true 实现，
// 绝不绕过 OAuthRefreshAPI 的锁去直接消费 rotating refresh_token。
func TestCodeArtsForceRefreshMarker(t *testing.T) {
	refresher := NewCodeArtsTokenRefresher()

	farExpiry := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	mk := func(id int64) *Account {
		return &Account{
			ID:       id,
			Platform: PlatformCodeArts,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"access_key":    "AK",
				"secret_key":    "SK",
				"refresh_token": "RT",
				"expires_at":    farExpiry,
			},
		}
	}
	acc := mk(1)
	other := mk(2)

	// STS 距过期尚远：默认不刷新。
	require.False(t, refresher.NeedsRefresh(acc, 0))

	// 命中强制刷新标记后必须刷新。
	refresher.MarkForceRefresh(acc.ID)
	require.True(t, refresher.NeedsRefresh(acc, 0))

	// 标记按账号隔离，不影响其它账号。
	require.False(t, refresher.NeedsRefresh(other, 0))

	// 消费标记（模拟刷新动作开始）后恢复默认判定。
	refresher.clearForceRefresh(acc.ID)
	require.False(t, refresher.NeedsRefresh(acc, 0))
}

// 过期凭据（expires_at 无法解析/已过期）始终判为需刷新。
func TestCodeArtsNeedsRefreshWhenExpired(t *testing.T) {
	refresher := NewCodeArtsTokenRefresher()
	acc := &Account{
		ID:       9,
		Platform: PlatformCodeArts,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"access_key":    "AK",
			"secret_key":    "SK",
			"refresh_token": "RT",
			"expires_at":    time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		},
	}
	require.True(t, refresher.NeedsRefresh(acc, 0))
}
