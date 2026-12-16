//go:build unit

package codearts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// captureChatHeaders 通过真实签名发送链路（c.Do → SignRequest）把 Chat 请求
// 打到本地 echo server，返回服务端实际收到的请求头与 body。
func captureChatHeaders(t *testing.T, sess *Session, prompt string) (http.Header, []byte) {
	t.Helper()
	var got http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		buf := make([]byte, r.ContentLength)
		if r.ContentLength > 0 {
			_, _ = r.Body.Read(buf)
		}
		gotBody = buf
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()

	c, err := NewClient("")
	require.NoError(t, err)
	c.Hosts = []string{srv.URL}

	body := []byte(`{"messages":[{"role":"user","content":"` + prompt + `"}]}`)
	_, err = c.Chat(context.Background(), sess, "glm-5.3", body)
	require.NoError(t, err)
	return got, gotBody
}

// TestWireLevelMultiAccountHeaderIsolation 在真实出站请求上验证：
// 固定产品头跨账号一致；账号身份头（x-ot-session-id / user-session-id /
// chat-id / session-id / x-auth-token）跨账号隔离；签名头按各自 AK 生成。
func TestWireLevelMultiAccountHeaderIsolation(t *testing.T) {
	sessA := &Session{UID: "1001", AccessKey: "AKAAAA", SecretKey: "SKAAAA", SecurityToken: "STS-A"}
	sessB := &Session{UID: "1002", AccessKey: "AKBBBB", SecretKey: "SKBBBB", SecurityToken: "STS-B"}

	hA, bodyA := captureChatHeaders(t, sessA, "同一句话")
	hB, bodyB := captureChatHeaders(t, sessB, "同一句话")

	// 固定产品头跨账号完全一致（客户端身份，不随账号变化）
	for _, k := range []string{"App-Id", "X-Language", "Is_Confidential", "Accept-Encoding"} {
		require.Equal(t, hA.Get(k), hB.Get(k), "product header %q should match across accounts", k)
	}
	require.Equal(t, "CodeAgent3.0", hA.Get("App-Id"))

	// 账号身份头跨账号隔离
	require.NotEmpty(t, hA.Get("X-Ot-Session-Id"))
	require.NotEqual(t, hA.Get("X-Ot-Session-Id"), hB.Get("X-Ot-Session-Id"))
	require.NotEqual(t, hA.Get("User-Session-Id"), hB.Get("User-Session-Id"))
	require.NotEqual(t, hA.Get("Chat-Id"), hB.Get("Chat-Id"))
	require.NotEqual(t, hA.Get("Session-Id"), hB.Get("Session-Id"))

	// 各账号带各自 STS
	require.Equal(t, "STS-A", hA.Get("X-Auth-Token"))
	require.Equal(t, "STS-B", hB.Get("X-Auth-Token"))

	// 签名头按各自 AK 生成，必然不同，且都带授权头
	require.NotEqual(t, hA.Get("Authorization"), hB.Get("Authorization"))
	require.Contains(t, hA.Get("Authorization"), "AKAAAA")
	require.Contains(t, hB.Get("Authorization"), "AKBBBB")
	require.NotEmpty(t, hA.Get("X-Sdk-Date"))

	// body 中 chat_id / prompt_cache_key 也随账号不同（上游会话/缓存隔离）
	require.NotEqual(t, string(bodyA), string(bodyB))

	// 两个账号都不应发出浏览器 UA
	require.Empty(t, hA.Get("User-Agent"))
	require.Empty(t, hB.Get("User-Agent"))
}
