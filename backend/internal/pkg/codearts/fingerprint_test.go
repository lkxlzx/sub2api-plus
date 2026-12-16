//go:build unit

package codearts

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func halfHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:32]
}

func TestOTSessionIDStablePerAccount(t *testing.T) {
	sess := &Session{UID: "1001"}
	want := halfHex("codearts-ot-session:1001")
	require.Equal(t, want, sess.OTSessionID())
	require.Equal(t, want, sess.UpstreamSessionID())
	require.Equal(t, want, sess.OTSessionID())

	other := &Session{UID: "1002"}
	require.NotEqual(t, want, other.OTSessionID())

	// 无 UID/AccountLabel/AccessKey 时返回空串
	require.Equal(t, "", (&Session{}).OTSessionID())

	// 退回 AccountLabel，再退回 AccessKey
	require.Equal(t, halfHex("codearts-ot-session:acc-name"), (&Session{AccountLabel: "acc-name"}).OTSessionID())
	require.Equal(t, halfHex("codearts-ot-session:ak-1"), (&Session{AccessKey: "ak-1"}).OTSessionID())
}

func TestDeriveChatAndSessionID(t *testing.T) {
	chat := DeriveChatID("1001", "hi")
	require.Len(t, chat, 32)
	require.Equal(t, halfHex("codearts|1001|hi"), chat)
	// 同账号同首问稳定，换账号或换首问变化
	require.Equal(t, chat, DeriveChatID("1001", "hi"))
	require.NotEqual(t, chat, DeriveChatID("1002", "hi"))
	require.NotEqual(t, chat, DeriveChatID("1001", "hello"))
	// 无 uid 退化为随机 32 位 hex
	require.Len(t, DeriveChatID("", "hi"), 32)

	require.Equal(t, halfHex("codearts-session:"+chat), DeriveSessionID(chat))
}

func TestChatHeadersMatchReference(t *testing.T) {
	sess := &Session{UID: "1001", AccessKey: "ak", SecretKey: "sk", SecurityToken: "STS-1"}
	chat := DeriveChatID("1001", "hi")
	h := ChatHeaders(sess, chat, "snap-id", "trace-id")

	require.Equal(t, "application/json", h["content-type"])
	require.Equal(t, "text/event-stream", h["accept"])
	require.Equal(t, "identity", h["accept-encoding"])
	require.Equal(t, "zh-cn", h["x-language"])
	require.Equal(t, "CodeAgent3.0", h["app-id"])
	require.Equal(t, "false", h["is_confidential"])
	require.Equal(t, "STS-1", h["x-auth-token"])
	require.Equal(t, "snap-id", h["x-snap-traceid"])
	require.Equal(t, chat, h["chat-id"])
	require.Equal(t, DeriveSessionID(chat), h["session-id"])
	require.Equal(t, halfHex("codearts-ot-session:1001"), h["x-ot-session-id"])
	require.Equal(t, h["x-ot-session-id"], h["user-session-id"])
	require.Equal(t, "trace-id", h["x-ot-trace-id"])

	// 旧版插件身份头不应再出现
	for _, k := range []string{"plugin-name", "plugin-version", "ide-name", "ide-version", "model-id", "model-name", "x-ot-client-type", "x-ot-function", "user-msg-id", "created-time"} {
		require.NotContains(t, h, k)
	}
	require.NotContains(t, h, "user-agent")

	// 无 security token（IAM 永久 AK/SK）时不发 x-auth-token
	iam := &Session{UID: "1001", AccessKey: "ak", SecretKey: "sk"}
	h2 := ChatHeaders(iam, chat, "s", "t")
	require.NotContains(t, h2, "x-auth-token")
}

func TestBaseHeaders(t *testing.T) {
	h := BaseHeaders()
	require.Equal(t, map[string]string{
		"content-type": "application/json",
		"x-language":   "zh-cn",
	}, h)
}

func TestSessionValid(t *testing.T) {
	require.False(t, (&Session{}).Valid())
	require.False(t, (&Session{AccessKey: "ak"}).Valid())
	require.True(t, (&Session{AccessKey: "ak", SecretKey: "sk"}).Valid())
	// 过期的 STS 临时凭据不可用
	require.False(t, (&Session{AccessKey: "ak", SecretKey: "sk", ExpiresAt: time.Now().Add(-time.Hour)}).Valid())
	require.True(t, (&Session{AccessKey: "ak", SecretKey: "sk", ExpiresAt: time.Now().Add(time.Hour)}).Valid())
	// 永久 AK/SK 永不过期
	require.True(t, (&Session{AccessKey: "ak", SecretKey: "sk", Permanent: true, ExpiresAt: time.Now().Add(-time.Hour)}).Valid())
}

func TestFingerprintSnapshot(t *testing.T) {
	snap := FingerprintSnapshot(&Session{UID: "1001", SecurityToken: "t"})
	require.Equal(t, "CodeAgent3.0", snap["app-id"])
	require.Equal(t, "snap_AIIDE", snap["plugin-name"])
	require.Equal(t, "5.2.0", snap["plugin-version"])
	require.Equal(t, "true", snap["has-security-token"])
	require.Equal(t, halfHex("codearts-ot-session:1001"), snap["x-ot-session-id"])
}
