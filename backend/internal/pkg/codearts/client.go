package codearts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyurl"
	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyutil"
)

// Client 是 CodeArts 上游 HTTP 客户端。
type Client struct {
	HTTP *http.Client
	// Hosts 可覆盖上游主机候选列表（默认 SnapHost + SnapHostBackup），测试用。
	Hosts []string
}

// NewClient 构造 CodeArts 上游客户端；proxyURL 非空时经代理出站。
func NewClient(proxyURL string) (*Client, error) {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	_, parsedProxy, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url: %w", err)
	}
	if parsedProxy != nil {
		if err := proxyutil.ConfigureTransportProxy(transport, parsedProxy); err != nil {
			return nil, fmt.Errorf("configure proxy: %w", err)
		}
	}
	return &Client{
		HTTP: &http.Client{Transport: transport},
	}, nil
}

func (c *Client) hosts() []string {
	if c != nil && len(c.Hosts) > 0 {
		return c.Hosts
	}
	return []string{SnapHost, SnapHostBackup}
}

// hostCandidates 返回主域名的备用候选；非 SnapHost 不做域名回退。
func (c *Client) hostCandidates(host string) []string {
	if host == SnapHost {
		return c.hosts()
	}
	return []string{host}
}

// UpstreamError 是上游返回的错误。
//
// Status 是业务语义上的 HTTP 状态码：若上游用 HTTP 200 + error_code 表达业务错误，
// Status 取自 error_code（如 InferHub.002002009.404 → 404）。
type UpstreamError struct {
	Status  int
	Code    string
	Message string
}

func (e *UpstreamError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("codearts upstream error (status=%d code=%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("codearts upstream error (status=%d): %s", e.Status, e.Message)
}

// RequestError 是传输层错误（连接失败、超时等），可触发换账号或重试。
type RequestError struct {
	Err error
}

func (e *RequestError) Error() string { return "codearts request failed: " + e.Err.Error() }
func (e *RequestError) Unwrap() error { return e.Err }

// Do 发送一次签名请求，主域名连接失败时自动回退到备用域名。
func (c *Client) Do(ctx context.Context, sess *Session, method, host, path string, body []byte, headers map[string]string) (*http.Response, error) {
	if sess == nil || strings.TrimSpace(sess.AccessKey) == "" || strings.TrimSpace(sess.SecretKey) == "" {
		return nil, errors.New("codearts 账号凭据缺失：需要 access_key 与 secret_key")
	}
	var lastErr error
	for _, h := range c.hostCandidates(host) {
		rawURL := strings.TrimRight(h, "/") + path
		signed, err := SignRequest(sess.AccessKey, sess.SecretKey, sess.SecurityToken, method, rawURL, body, headers)
		if err != nil {
			return nil, err
		}
		var rdr io.Reader
		if len(body) > 0 {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
		if err != nil {
			return nil, err
		}
		for k, v := range signed {
			req.Header.Set(k, v)
		}
		// 抑制 Go 默认的 "Go-http-client/1.1"：参考实现线上请求不带 User-Agent。
		req.Header.Set("User-Agent", "")
		if host == SnapHost {
			req.Host = mustHost(rawURL)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			lastErr = &RequestError{Err: err}
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = &RequestError{Err: errors.New("upstream unreachable")}
	}
	return nil, lastErr
}

func mustHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// prepareChat 对齐参考实现 outlet.Prepare：
//   - 强制 stream=true / tool_stream=true；
//   - 写入 chat_id 与 prompt_cache_key（同值，由 uid + 首条用户消息派生）；
//   - 生成会话指纹头（Chat-Id / Session-Id / X-Ot-Session-Id / User-Session-Id /
//     X-Ot-Trace-Id / X-Snap-Traceid / X-Auth-Token 等）。
func (c *Client) prepareChat(sess *Session, model string, body []byte) ([]byte, map[string]string, error) {
	if sess == nil {
		return nil, nil, errors.New("codearts 会话为空")
	}
	in := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &in); err != nil {
			return nil, nil, fmt.Errorf("codearts 请求体必须是 JSON 对象: %w", err)
		}
	}
	if strings.TrimSpace(model) == "" {
		model = DefaultModel
	}
	modelRaw, err := json.Marshal(model)
	if err != nil {
		return nil, nil, err
	}
	in["model"] = modelRaw
	firstUser := extractFirstUserText(in["messages"])
	chatID := DeriveChatID(sess.accountID(), firstUser)
	chatRaw, err := json.Marshal(chatID)
	if err != nil {
		return nil, nil, err
	}
	in["chat_id"] = chatRaw
	in["prompt_cache_key"] = chatRaw
	in["stream"] = json.RawMessage("true")
	in["tool_stream"] = json.RawMessage("true")
	prepared, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	headers := ChatHeaders(sess, chatID, RandomHex(16), RandomHex(16))
	return prepared, headers, nil
}

// extractFirstUserText 返回 messages 中首条 user 消息的纯文本，用于 chat_id 派生。
func extractFirstUserText(raw json.RawMessage) string {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return ""
	}
	var messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(raw, &messages); err != nil {
		return ""
	}
	for _, m := range messages {
		if !strings.EqualFold(strings.TrimSpace(m.Role), "user") {
			continue
		}
		if text := contentText(m.Content); text != "" {
			return text
		}
	}
	return ""
}

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var parts []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		return ""
	}
	var b strings.Builder
	for _, part := range parts {
		var kind, text string
		_ = json.Unmarshal(part["type"], &kind)
		if kind != "text" && kind != "input_text" {
			continue
		}
		if json.Unmarshal(part["text"], &text) == nil {
			b.WriteString(text)
		}
	}
	return b.String()
}

// Chat 发起推理请求，返回非流式 Chat Completions JSON 响应体。
//
// 对齐参考实现：上游请求固定 stream=true，因此这里把 SSE 分片聚合为
// 标准 chat.completion JSON；若上游直接返回 JSON 则原样透传。
func (c *Client) Chat(ctx context.Context, sess *Session, model string, body []byte) ([]byte, error) {
	prepared, headers, err := c.prepareChat(sess, model, body)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(ctx, sess, http.MethodPost, SnapHost, ChatPath, prepared, headers)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("read chat response: %w", err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &UpstreamError{Status: resp.StatusCode, Message: truncate(string(raw), 600)}
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/event-stream") || bytes.HasPrefix(bytes.TrimSpace(raw), []byte("data:")) {
		return aggregateChatSSE(raw, model)
	}
	if err := DetectBusinessError(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ChatStream 发起流式推理请求，逐片回调 SSE data 的纯 JSON 载荷。
//
// 回调返回非 nil 错误时立即中止读取并返回该错误。
func (c *Client) ChatStream(ctx context.Context, sess *Session, model string, body []byte, onChunk func([]byte) error) error {
	prepared, headers, err := c.prepareChat(sess, model, body)
	if err != nil {
		return err
	}
	resp, err := c.Do(ctx, sess, http.MethodPost, SnapHost, ChatPath, prepared, headers)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return &UpstreamError{Status: resp.StatusCode, Message: truncate(string(raw), 600)}
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		line := bytes.TrimRight(scanner.Bytes(), "\r")
		if len(line) == 0 || !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(line[len("data:"):])
		if len(payload) == 0 {
			continue
		}
		if bytes.Equal(payload, []byte("[DONE]")) {
			return nil
		}
		if msg, status, bad := IsUpstreamBusinessError(payload); bad {
			return &UpstreamError{Status: status, Message: msg, Code: codeFromPayload(payload)}
		}
		if err := onChunk(payload); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return &RequestError{Err: fmt.Errorf("scan chat stream: %w", err)}
	}
	return nil
}

// BuiltinModel 是上游返回的可用模型条目。
type BuiltinModel struct {
	ModelID        string       `json:"model_id"`
	ModelName      string       `json:"model_name"`
	ModelCategory  string       `json:"model_category"`
	ModelDesc      string       `json:"model_desc"`
	Enable         bool         `json:"enable"`
	DisplayEnabled bool         `json:"display_enabled"`
	SupportsImages bool         `json:"supports_images"`
	Credit         []CreditTier `json:"credit"`
}

// CreditTier 是模型的分段积分计费档位。
type CreditTier struct {
	Ratio        string `json:"ratio"`
	InputPrice   string `json:"input_price"`
	CachePrice   string `json:"cache_price"`
	OutputPrice  string `json:"output_price"`
	RatioDisplay string `json:"ratio_display"`
	Status       string `json:"status"`
}

// CreditRatio 返回首档积分倍率的展示值（如 "0.79x"），无计费信息时返回空串。
func (m BuiltinModel) CreditRatio() string {
	for _, c := range m.Credit {
		if c.RatioDisplay != "" {
			return c.RatioDisplay
		}
	}
	return ""
}

// FetchBuiltinModels 拉取上游内置模型清单（需要 Agent-Type: PromptCenter）。
func (c *Client) FetchBuiltinModels(ctx context.Context, sess *Session) ([]BuiltinModel, error) {
	h := BaseHeaders()
	h["Agent-Type"] = "PromptCenter"
	resp, err := c.Do(ctx, sess, http.MethodGet, SnapHost, BuiltinModelsPath, nil, h)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("read builtin models: %w", err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &UpstreamError{Status: resp.StatusCode, Message: truncate(string(raw), 300)}
	}
	if err := DetectBusinessError(raw); err != nil {
		return nil, err
	}
	var out struct {
		Count         int            `json:"count"`
		BuiltinModels []BuiltinModel `json:"builtinModels"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse builtin models: %w", err)
	}
	return out.BuiltinModels, nil
}

// ThinkingVariant 描述某模型支持的思考强度（reasoning_effort）档位与默认档位。
type ThinkingVariant struct {
	Strengths       []string `json:"strengths"`
	DefaultStrength string   `json:"default_strength"`
}

// FetchThinkingVariants 查询各模型支持的思考强度档位（POST /v1/model/thinking-variants，
// 需要 Agent-Type: PromptCenter）。返回 key 为 model_id 的映射；strengths 为空表示
// 该模型不支持思考强度调节。
func (c *Client) FetchThinkingVariants(ctx context.Context, sess *Session, modelNames []string) (map[string]ThinkingVariant, error) {
	if len(modelNames) == 0 {
		return map[string]ThinkingVariant{}, nil
	}
	payload, err := json.Marshal(map[string]any{"model_names": modelNames})
	if err != nil {
		return nil, err
	}
	h := BaseHeaders()
	h["Agent-Type"] = "PromptCenter"
	resp, err := c.Do(ctx, sess, http.MethodPost, SnapHost, ThinkingVariantsPath, payload, h)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &RequestError{Err: fmt.Errorf("read thinking variants: %w", err)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &UpstreamError{Status: resp.StatusCode, Message: truncate(string(raw), 300)}
	}
	if err := DetectBusinessError(raw); err != nil {
		return nil, err
	}
	var out struct {
		Variants map[string]ThinkingVariant `json:"variants"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse thinking variants: %w", err)
	}
	if out.Variants == nil {
		out.Variants = map[string]ThinkingVariant{}
	}
	return out.Variants, nil
}

// Probe 用最小请求探测凭据是否可用，返回上游原始响应文本。
func (c *Client) Probe(ctx context.Context, sess *Session, model string) (string, error) {
	if strings.TrimSpace(model) == "" {
		model = DefaultModel
	}
	// 不设 max_tokens：推理模型会先消耗 reasoning tokens，旧值 8 会在输出正文前被截断，
	// 导致测试连接返回空响应（如 openpangu-2.1-pro）。
	body, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
		"stream":   false,
	})
	if err != nil {
		return "", err
	}
	raw, err := c.Chat(ctx, sess, model, body)
	if err != nil {
		return "", err
	}
	var probe struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	_ = json.Unmarshal(raw, &probe)
	if len(probe.Choices) > 0 {
		text := strings.TrimSpace(probe.Choices[0].Message.Content)
		if text == "" {
			// 仅返回推理过程的模型也给测试方一个可见结果。
			text = strings.TrimSpace(probe.Choices[0].Message.ReasoningContent)
		}
		if text != "" {
			return truncate(text, 600), nil
		}
	}
	return truncate(string(raw), 300), nil
}

// DetectBusinessError 识别「HTTP 200 但业务失败」的响应（error_code 非空且无 choices）。
func DetectBusinessError(raw []byte) error {
	var probe struct {
		ErrorCode string          `json:"error_code"`
		ErrorMsg  string          `json:"error_msg"`
		Choices   json.RawMessage `json:"choices"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil
	}
	if probe.ErrorCode == "" {
		return nil
	}
	if len(probe.Choices) > 0 && string(bytes.TrimSpace(probe.Choices)) != "null" {
		return nil
	}
	msg := probe.ErrorMsg
	if msg == "" {
		msg = "上游返回业务错误"
	}
	return &UpstreamError{Status: statusFromCode(probe.ErrorCode), Code: probe.ErrorCode, Message: probe.ErrorCode + ": " + msg}
}

// IsUpstreamBusinessError 判断一个 SSE 分片是否为业务错误，返回业务状态码。
func IsUpstreamBusinessError(payload []byte) (msg string, status int, bad bool) {
	var probe struct {
		ErrorCode string `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return "", 0, false
	}
	if probe.ErrorCode == "" {
		return "", 0, false
	}
	msg = probe.ErrorMsg
	if msg == "" {
		msg = "上游返回业务错误 " + probe.ErrorCode
	}
	return msg, statusFromCode(probe.ErrorCode), true
}

func codeFromPayload(payload []byte) string {
	var probe struct {
		ErrorCode string `json:"error_code"`
	}
	_ = json.Unmarshal(payload, &probe)
	return probe.ErrorCode
}

// statusFromCode 从业务错误码提取 HTTP 状态码：
//   - 纯数字且为合法 4xx/5xx：直接使用；
//   - 复合码：取最后一段（InferHub.002002009.404 → 404）；
//   - 取不到时归为 400（业务错误属于客户端可修正问题）。
func statusFromCode(code string) int {
	code = strings.TrimSpace(code)
	if n, err := strconv.Atoi(code); err == nil && n >= 400 && n <= 599 {
		return n
	}
	if i := strings.LastIndex(code, "."); i >= 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(code[i+1:])); err == nil && n >= 400 && n <= 599 {
			return n
		}
	}
	return http.StatusBadRequest
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
