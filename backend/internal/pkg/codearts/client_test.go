//go:build unit

package codearts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/stretchr/testify/require"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	c, err := NewClient("")
	require.NoError(t, err)
	// 将请求导向测试 upstream（host=SnapHost 时走 Hosts 候选列表）
	c.Hosts = []string{ts.URL}
	return c, ts
}

func testSession() *Session {
	return &Session{
		AccountLabel: "codearts-test",
		UID:          "1001",
		DomainID:     "dom-1",
		AccessKey:    "AK-TEST",
		SecretKey:    "SK-TEST",
		ExpiresAt:    time.Now().Add(time.Hour),
	}
}

func TestChatStreamSendsFingerprintAndSignature(t *testing.T) {
	var gotHeaders http.Header
	var gotBody []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})

	body := []byte(`{"model":"glm-5.3","messages":[{"role":"user","content":"hi"}],"stream":false}`)
	var chunks [][]byte
	err := c.ChatStream(context.Background(), testSession(), "glm-5.3", body, func(payload []byte) error {
		chunks = append(chunks, append([]byte(nil), payload...))
		return nil
	})
	require.NoError(t, err)
	require.Len(t, chunks, 1)
	require.Contains(t, string(chunks[0]), `"chat.completion.chunk"`)

	// 请求体对齐参考实现：强制 stream/tool_stream，补 chat_id/prompt_cache_key
	var sent map[string]any
	require.NoError(t, json.Unmarshal(gotBody, &sent))
	chatID, _ := sent["chat_id"].(string)
	require.Len(t, chatID, 32)
	require.Equal(t, DeriveChatID("1001", "hi"), chatID)
	require.Equal(t, chatID, sent["prompt_cache_key"])
	require.Equal(t, true, sent["stream"])
	require.Equal(t, true, sent["tool_stream"])
	require.Equal(t, "glm-5.3", sent["model"])
	require.Len(t, sent["messages"], 1)

	// 指纹头
	require.Equal(t, "CodeAgent3.0", gotHeaders.Get("App-Id"))
	require.Equal(t, "false", gotHeaders.Get("Is_confidential"))
	require.Equal(t, "zh-cn", gotHeaders.Get("X-Language"))
	require.Equal(t, "text/event-stream", gotHeaders.Get("Accept"))
	require.Equal(t, "identity", gotHeaders.Get("Accept-Encoding"))
	require.Equal(t, "", gotHeaders.Get("User-Agent"))
	require.Len(t, gotHeaders.Get("X-Snap-Traceid"), 32)
	require.Equal(t, chatID, gotHeaders.Get("Chat-Id"))
	require.Equal(t, DeriveSessionID(chatID), gotHeaders.Get("Session-Id"))
	require.Equal(t, testSession().OTSessionID(), gotHeaders.Get("X-Ot-Session-Id"))
	require.Equal(t, testSession().OTSessionID(), gotHeaders.Get("User-Session-Id"))
	require.Len(t, gotHeaders.Get("X-Ot-Trace-Id"), 32)

	// 旧版插件身份头不应再发送
	require.Empty(t, gotHeaders.Get("Plugin-Name"))
	require.Empty(t, gotHeaders.Get("Plugin-Version"))
	require.Empty(t, gotHeaders.Get("X-Ot-Client-Type"))
	require.Empty(t, gotHeaders.Get("Model-Id"))
	require.Empty(t, gotHeaders.Get("Model-Name"))

	// 签名头：SDK-HMAC-SHA256，所有非空产品头进入 SignedHeaders
	auth := gotHeaders.Get("Authorization")
	require.True(t, strings.HasPrefix(auth, "SDK-HMAC-SHA256 Access=AK-TEST, SignedHeaders="), auth)
	require.Contains(t, auth, "Signature=")
	signedHeaders := strings.SplitN(strings.SplitN(auth, "SignedHeaders=", 2)[1], ", Signature=", 2)[0]
	const wantSigned = "accept;accept-encoding;app-id;chat-id;content-type;host;is_confidential;session-id;user-session-id;x-language;x-ot-session-id;x-ot-trace-id;x-sdk-content-sha256;x-sdk-date;x-snap-traceid"
	require.Equal(t, wantSigned, signedHeaders)
	require.NotEmpty(t, gotHeaders.Get("X-Sdk-Date"))
	require.Equal(t, sha256Hex(gotBody), gotHeaders.Get("X-Sdk-Content-Sha256"))
	require.Empty(t, gotHeaders.Get("X-Security-Token"))
}

func TestChatStreamIncludesSecurityTokenHeader(t *testing.T) {
	var gotHeaders http.Header
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})
	sess := testSession()
	sess.SecurityToken = "STS-ABC"
	err := c.ChatStream(context.Background(), sess, "glm-5.3", []byte(`{"model":"glm-5.3"}`), func([]byte) error { return nil })
	require.NoError(t, err)
	require.Equal(t, "STS-ABC", gotHeaders.Get("X-Security-Token"))
	require.Equal(t, "STS-ABC", gotHeaders.Get("X-Auth-Token"))
	auth := gotHeaders.Get("Authorization")
	signedHeaders := strings.SplitN(strings.SplitN(auth, "SignedHeaders=", 2)[1], ", Signature=", 2)[0]
	const wantSigned = "accept;accept-encoding;app-id;chat-id;content-type;host;is_confidential;session-id;user-session-id;x-auth-token;x-language;x-ot-session-id;x-ot-trace-id;x-sdk-content-sha256;x-sdk-date;x-security-token;x-snap-traceid"
	require.Equal(t, wantSigned, signedHeaders)
}

func TestChatAggregatesSSEToChatCompletion(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":123,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hel\",\"reasoning_content\":\"think \"},\"finish_reason\":null}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":123,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"{\\\"tz\\\":\"}}]},\"finish_reason\":null}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":123,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"UTC\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":123,\"model\":\"glm-5.3\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4,\"total_tokens\":7}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})

	raw, err := c.Chat(context.Background(), testSession(), "glm-5.3", []byte(`{"model":"glm-5.3","messages":[{"role":"user","content":"hi"}]}`))
	require.NoError(t, err)
	var resp apicompat.ChatCompletionsResponse
	require.NoError(t, json.Unmarshal(raw, &resp))
	require.Equal(t, "c1", resp.ID)
	require.Equal(t, "chat.completion", resp.Object)
	require.Equal(t, int64(123), resp.Created)
	require.Equal(t, "glm-5.3", resp.Model)
	require.Len(t, resp.Choices, 1)
	choice := resp.Choices[0]
	require.Equal(t, "tool_calls", choice.FinishReason)
	require.Equal(t, "assistant", choice.Message.Role)
	require.Equal(t, "think ", choice.Message.ReasoningContent)
	var content string
	require.NoError(t, json.Unmarshal(choice.Message.Content, &content))
	require.Equal(t, "Hello", content)
	require.Len(t, choice.Message.ToolCalls, 1)
	require.Equal(t, "call_1", choice.Message.ToolCalls[0].ID)
	require.Equal(t, "get_time", choice.Message.ToolCalls[0].Function.Name)
	require.Equal(t, `{"tz":"UTC"}`, choice.Message.ToolCalls[0].Function.Arguments)
	require.NotNil(t, resp.Usage)
	require.Equal(t, 7, resp.Usage.TotalTokens)
}

func TestChatDetectsBusinessErrorInHTTP200(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{"error_code":"InferHub.002002009.404","error_msg":"model not found"}`)
	})
	_, err := c.Chat(context.Background(), testSession(), "unknown-model", []byte(`{"model":"unknown-model"}`))
	require.Error(t, err)
	var upErr *UpstreamError
	require.ErrorAs(t, err, &upErr)
	require.Equal(t, http.StatusNotFound, upErr.Status)
	require.Equal(t, "InferHub.002002009.404", upErr.Code)
}

func TestChatStreamDetectsBusinessErrorFrame(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"error_code\":\"4005\",\"error_msg\":\"invalid parameter\"}\n\n")
	})
	err := c.ChatStream(context.Background(), testSession(), "glm-5.3", []byte(`{"model":"glm-5.3"}`), func([]byte) error { return nil })
	var upErr *UpstreamError
	require.ErrorAs(t, err, &upErr)
	require.Equal(t, http.StatusBadRequest, upErr.Status)
}

func TestChatHTTPErrorReturnsUpstreamError(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(w, `{"error":"rate limited"}`)
	})
	_, err := c.Chat(context.Background(), testSession(), "glm-5.3", []byte(`{"model":"glm-5.3"}`))
	var upErr *UpstreamError
	require.ErrorAs(t, err, &upErr)
	require.Equal(t, http.StatusTooManyRequests, upErr.Status)
}

func TestDoFallbackToBackupHostOnConnectionError(t *testing.T) {
	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{}`)
	}))
	defer ts.Close()

	c, err := NewClient("")
	require.NoError(t, err)
	// 第一个候选连接失败（关闭的端口），第二个候选可用
	c.Hosts = []string{"http://127.0.0.1:1", ts.URL}
	resp, err := c.Do(context.Background(), testSession(), http.MethodGet, SnapHost, "/test", nil, BaseHeaders())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	require.Equal(t, 1, hits)
}

func TestFetchBuiltinModels(t *testing.T) {
	var gotAgentType string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		gotAgentType = r.Header.Get("Agent-Type")
		_, _ = fmt.Fprint(w, `{"count":1,"builtinModels":[{"model_id":"glm-5.3","model_name":"GLM-5.3","enable":true,"credit":[{"ratio_display":"0.79x"}]}]}`)
	})
	models, err := c.FetchBuiltinModels(context.Background(), testSession())
	require.NoError(t, err)
	require.Equal(t, "PromptCenter", gotAgentType)
	require.Len(t, models, 1)
	require.Equal(t, "glm-5.3", models[0].ModelID)
	require.Equal(t, "0.79x", models[0].CreditRatio())
}

func TestProbe(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"hello"}}]}`)
	})
	text, err := c.Probe(context.Background(), testSession(), "glm-5.3")
	require.NoError(t, err)
	require.Equal(t, "hello", text)
}

func TestProbeReadsReasoningModelStreamWithoutTokenCap(t *testing.T) {
	var gotBody []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"p1\",\"object\":\"chat.completion.chunk\",\"model\":\"openpangu-2.1-pro\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\",\"reasoning_content\":\"thinking\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"id\":\"p1\",\"object\":\"chat.completion.chunk\",\"model\":\"openpangu-2.1-pro\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello!\"},\"finish_reason\":\"stop\"}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})
	text, err := c.Probe(context.Background(), testSession(), "openpangu-2.1-pro")
	require.NoError(t, err)
	require.Equal(t, "Hello!", text)
	// 推理模型会先消耗 reasoning tokens，探针不得再写死 max_tokens 截断正文。
	require.NotContains(t, string(gotBody), "max_tokens")
}

func TestStatusFromCode(t *testing.T) {
	require.Equal(t, http.StatusNotFound, statusFromCode("InferHub.002002009.404"))
	require.Equal(t, http.StatusTooManyRequests, statusFromCode("429"))
	require.Equal(t, http.StatusBadRequest, statusFromCode("4005"))
	require.Equal(t, http.StatusBadRequest, statusFromCode(""))
}
