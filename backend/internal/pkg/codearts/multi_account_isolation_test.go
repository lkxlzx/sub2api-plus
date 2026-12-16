//go:build unit

package codearts

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMultiAccountFingerprintIsolation 是多 CodeArts 账号风控隔离的回归护栏：
//   - 固定产品头（app-id / x-language / is_confidential）所有账号一致——这是
//     客户端产品身份，必须相同，不构成串号；
//   - 会话身份头（x-ot-session-id / user-session-id / chat-id / session-id）
//     必须按账号隔离，两个不同账号即便发同一句话也不能相同；
//   - x-auth-token 必须等于各自账号的 STS 凭据；
//   - x-snap-traceid / x-ot-trace-id 为单次请求随机，不携带账号身份。
func TestMultiAccountFingerprintIsolation(t *testing.T) {
	acctA := &Session{UID: "account-1", AccessKey: "AK-A", SecretKey: "SK-A", SecurityToken: "STS-A"}
	acctB := &Session{UID: "account-2", AccessKey: "AK-B", SecretKey: "SK-B", SecurityToken: "STS-B"}

	chatA := DeriveChatID(acctA.accountID(), "你好")
	chatB := DeriveChatID(acctB.accountID(), "你好")
	hA := ChatHeaders(acctA, chatA, "snap-A", "trace-A")
	hB := ChatHeaders(acctB, chatB, "snap-B", "trace-B")

	// 1) 固定产品头跨账号一致（客户端身份，不应因账号而异）
	for _, k := range []string{"app-id", "x-language", "is_confidential", "content-type", "accept", "accept-encoding"} {
		require.Equal(t, hA[k], hB[k], "product header %q should be identical across accounts", k)
	}
	require.Equal(t, "CodeAgent3.0", hA["app-id"])
	require.Equal(t, "zh-cn", hA["x-language"])
	require.Equal(t, "false", hA["is_confidential"])

	// 2) 会话身份头必须跨账号隔离
	require.NotEqual(t, hA["x-ot-session-id"], hB["x-ot-session-id"], "OT session id must be isolated per account")
	require.NotEqual(t, hA["user-session-id"], hB["user-session-id"])
	require.NotEqual(t, hA["chat-id"], hB["chat-id"], "chat id must be isolated per account")
	require.NotEqual(t, hA["session-id"], hB["session-id"])

	// 3) 各账号发各自凭据
	require.Equal(t, "STS-A", hA["x-auth-token"])
	require.Equal(t, "STS-B", hB["x-auth-token"])
	require.NotEqual(t, hA["x-auth-token"], hB["x-auth-token"])

	// 4) 同账号重复构造：会话头稳定（可复用），traceid 属于调用方输入
	hA2 := ChatHeaders(acctA, DeriveChatID("account-1", "你好"), "snap-A2", "trace-A2")
	require.Equal(t, hA["x-ot-session-id"], hA2["x-ot-session-id"], "same account keeps stable OT session")
	require.Equal(t, hA["chat-id"], hA2["chat-id"], "same account + same first message keeps stable chat id")
}

// TestMultiAccountChatIDNotCollideOnSamePrompt 两个不同账号对同一条提示词，
// chat_id / prompt_cache_key 必须不同（否则上游会把两个账号当成同一会话、缓存串扰）。
func TestMultiAccountChatIDNotCollideOnSamePrompt(t *testing.T) {
	const prompt = "帮我写一个快速排序"
	a := DeriveChatID("acc-A", prompt)
	b := DeriveChatID("acc-B", prompt)
	require.NotEqual(t, a, b)
	// 与 body 里的 chat_id / prompt_cache_key 同源的会话头也要不同
	require.NotEqual(t, DeriveSessionID(a), DeriveSessionID(b))
}

// TestMultiAccountNoCrossAccountBodyLeak 校验 prepareChat 产出的 body 中
// chat_id/prompt_cache_key 与账号绑定，不同账号同 prompt 得到不同 chat_id。
func TestMultiAccountBodyChatIDIsolated(t *testing.T) {
	c := &Client{}
	body := []byte(`{"model":"glm-5.3","messages":[{"role":"user","content":"hi"}]}`)

	sessA := &Session{UID: "account-1", AccessKey: "AK-A", SecretKey: "SK-A", SecurityToken: "STS-A"}
	sessB := &Session{UID: "account-2", AccessKey: "AK-B", SecretKey: "SK-B", SecurityToken: "STS-B"}

	rawA, hdrA, err := c.prepareChat(sessA, "glm-5.3", body)
	require.NoError(t, err)
	rawB, hdrB, err := c.prepareChat(sessB, "glm-5.3", body)
	require.NoError(t, err)

	var inA, inB map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rawA, &inA))
	require.NoError(t, json.Unmarshal(rawB, &inB))

	var chatA, cacheA, chatB, cacheB string
	require.NoError(t, json.Unmarshal(inA["chat_id"], &chatA))
	require.NoError(t, json.Unmarshal(inA["prompt_cache_key"], &cacheA))
	require.NoError(t, json.Unmarshal(inB["chat_id"], &chatB))
	require.NoError(t, json.Unmarshal(inB["prompt_cache_key"], &cacheB))

	// chat_id 与 prompt_cache_key 必须同值（否则上游会话/缓存不一致）
	require.Equal(t, chatA, cacheA)
	require.Equal(t, chatB, cacheB)
	// 跨账号必须不同
	require.NotEqual(t, chatA, chatB)

	// 头里的 chat-id 与 body 里的 chat_id 一致（三处同源：body、prompt_cache_key、header）
	require.Equal(t, chatA, hdrA["chat-id"])
	require.Equal(t, chatB, hdrB["chat-id"])
	require.NotEqual(t, hdrA["x-auth-token"], hdrB["x-auth-token"])
}
