//go:build unit

package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// codeartsSessionForAccount 的 uid 派生优先级：
// 华为 user_id（凭据）→ sub2api 账号 ID → 账号名称。
func TestCodeArtsSessionUIDPreference(t *testing.T) {
	t.Run("prefers huawei user_id", func(t *testing.T) {
		acct := &Account{
			ID:   1001,
			Name: "hw-1",
			Credentials: map[string]any{
				"access_key": "AK",
				"secret_key": "SK",
				"user_id":    "hw-user-xyz",
			},
		}
		sess, err := codeartsSessionForAccount(acct)
		require.NoError(t, err)
		require.Equal(t, "hw-user-xyz", sess.UID)
	})

	t.Run("falls back to account id when user_id missing", func(t *testing.T) {
		acct := &Account{
			ID:   1001,
			Name: "hw-1",
			Credentials: map[string]any{
				"access_key": "AK",
				"secret_key": "SK",
			},
		}
		sess, err := codeartsSessionForAccount(acct)
		require.NoError(t, err)
		require.Equal(t, "1001", sess.UID)
	})

	t.Run("falls back to name when id invalid and user_id missing", func(t *testing.T) {
		acct := &Account{
			ID:   0,
			Name: "hw-1",
			Credentials: map[string]any{
				"access_key": "AK",
				"secret_key": "SK",
			},
		}
		sess, err := codeartsSessionForAccount(acct)
		require.NoError(t, err)
		require.Equal(t, "hw-1", sess.UID)
	})

	t.Run("same huawei user_id yields stable session id across duplicate accounts", func(t *testing.T) {
		base := map[string]any{
			"access_key": "AK",
			"secret_key": "SK",
			"user_id":    "hw-user-xyz",
		}
		a := &Account{ID: 1, Name: "dup-a", Credentials: base}
		b := &Account{ID: 2, Name: "dup-b", Credentials: base}
		sa, err := codeartsSessionForAccount(a)
		require.NoError(t, err)
		sb, err := codeartsSessionForAccount(b)
		require.NoError(t, err)
		require.Equal(t, sa.OTSessionID(), sb.OTSessionID(),
			"same huawei user across duplicate accounts must share the same stable session id")
	})
}
