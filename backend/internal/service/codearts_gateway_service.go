package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/Wei-Shaw/sub2api/internal/pkg/codearts"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// CodeArtsGatewayService 处理 CodeArts（华为云码道）平台的 API 转发。
//
// CodeArts 与 Antigravity 同属反代接入：上游是 CodeArts Agent 桌面端的私有
// OpenAI 兼容推理通道（snap-access），每个请求必须携带插件身份指纹头并用
// AK/SK（+ 可选 STS security token）做 SDK-HMAC-SHA256 签名，见 internal/pkg/codearts。
type CodeArtsGatewayService struct {
	accountRepo    AccountRepository
	settingService *SettingService
	tokenRefresher *CodeArtsTokenRefresher
	refreshAPI     *OAuthRefreshAPI

	// thinkingVariantMu / thinkingVariantCache 缓存上游 /v1/model/thinking-variants
	// 返回的各模型思考强度档位（默认档位/可选档位），避免每请求都打上游。
	thinkingVariantMu    sync.Mutex
	thinkingVariantCache map[string]codeartsThinkingVariantEntry
}

// NewCodeArtsGatewayService 构造 CodeArts 网关服务。
func NewCodeArtsGatewayService(accountRepo AccountRepository, settingService *SettingService) *CodeArtsGatewayService {
	return &CodeArtsGatewayService{
		accountRepo:          accountRepo,
		settingService:       settingService,
		thinkingVariantCache: make(map[string]codeartsThinkingVariantEntry),
	}
}

// SetTokenRefresher 注入 STS 续期刷新器（用于按需/401 兜底续期）。
func (s *CodeArtsGatewayService) SetTokenRefresher(r *CodeArtsTokenRefresher) {
	s.tokenRefresher = r
}

// SetRefreshAPI 注入统一 OAuth 刷新 API。请求路径续期必须与其共用同一
// 进程内互斥锁 + 分布式锁 + DB 重读 + 竞态恢复链路，否则 rotating
// refresh_token 会被并发重复消费，触发上游吊销整条 token family。
func (s *CodeArtsGatewayService) SetRefreshAPI(api *OAuthRefreshAPI) {
	s.refreshAPI = api
}

// CodeArtsTestResult 是账号连接测试结果。
type CodeArtsTestResult struct {
	Text        string
	MappedModel string
}

// FetchModels 从 CodeArts 上游拉取内置模型目录（用于账号模型列表 / 模型映射）。
// 这是唯一权威的模型来源：模型 ID 一律以上游实时返回为准，代码中不保留任何
// 硬编码模型清单，确保下发给下游客户端的模型 ID 始终真实存在。
func (s *CodeArtsGatewayService) FetchModels(ctx context.Context, account *Account) ([]codearts.BuiltinModel, error) {
	sess, err := codeartsSessionForAccount(account)
	if err != nil {
		return nil, err
	}
	client, err := s.newCodeArtsClient(account)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return client.FetchBuiltinModels(reqCtx, sess)
}

// TestConnection 用一个最小推理请求验证 CodeArts 账号凭据与签名链路。
func (s *CodeArtsGatewayService) TestConnection(ctx context.Context, account *Account, modelID string) (*CodeArtsTestResult, error) {
	mappedModel := codeartsMappedModel(account, modelID)
	if mappedModel == "" {
		mappedModel = codearts.DefaultModel
	}

	// 按需续期：STS 临近/已过期时先刷新，避免拿死凭据去探测。
	s.ensureCodeArtsFresh(ctx, account, false)

	sess, err := codeartsSessionForAccount(account)
	if err != nil {
		return nil, err
	}
	client, err := s.newCodeArtsClient(account)
	if err != nil {
		return nil, err
	}
	text, err := client.Probe(ctx, sess, mappedModel)
	if err != nil {
		// 仅在鉴权失败（401/403）时兜底强制刷新重试一次；400 等业务错误
		// （如"无权调用该模型"）不是凭据问题，不应触发无谓的续期。
		status := codeartsErrorStatus(err)
		if (status == http.StatusUnauthorized || status == http.StatusForbidden) && s.ensureCodeArtsFresh(ctx, account, true) {
			if sess2, e2 := codeartsSessionForAccount(account); e2 == nil {
				if text2, e3 := client.Probe(ctx, sess2, mappedModel); e3 == nil {
					return &CodeArtsTestResult{Text: text2, MappedModel: mappedModel}, nil
				}
			}
		}
		return nil, err
	}
	return &CodeArtsTestResult{Text: text, MappedModel: mappedModel}, nil
}

// ensureCodeArtsFresh 在需要时用 refresh_token 续期账号 STS 凭据，成功落盘后
// 就地更新 account.Credentials。force=true 时无视到期窗口强制刷新（用于 401 兜底）。
// 返回是否发生了刷新。
//
// 关键：旋转型 refresh_token 只能被消费一次，重复消费会触发上游吊销整条 token
// family（表现为全部账号 invalid_grant）。因此请求路径的续期必须统一走
// OAuthRefreshAPI.RefreshIfNeeded（进程内互斥锁 + 分布式锁 + DB 重读 + 竞态恢复），
// 与后台刷新循环共用同一把锁，绝不在此直接调用 refresher.Refresh 绕锁。
func (s *CodeArtsGatewayService) ensureCodeArtsFresh(ctx context.Context, account *Account, force bool) bool {
	if s == nil || s.tokenRefresher == nil || account == nil {
		return false
	}
	if !s.tokenRefresher.CanRefresh(account) {
		return false
	}
	// 401 兜底：标记强制刷新窗口，使 NeedsRefresh 在锁内二次检查时必定放行，
	// 从而在不绕过锁的前提下完成一次强制续期。
	if force {
		s.tokenRefresher.MarkForceRefresh(account.ID)
	}
	// 无统一刷新 API 时退化为直接刷新（仅测试/极简装配路径）；生产必须注入。
	if s.refreshAPI == nil {
		if !s.tokenRefresher.NeedsRefresh(account, 0) {
			return false
		}
		newCreds, err := s.tokenRefresher.Refresh(ctx, account)
		if err != nil {
			slog.Warn("codearts_token_refresh_failed", "account_id", account.ID, "error", err.Error())
			return false
		}
		if err := persistAccountCredentials(ctx, s.accountRepo, account, newCreds); err != nil {
			slog.Warn("codearts_token_refresh_persist_failed", "account_id", account.ID, "error", err.Error())
			return false
		}
		slog.Info("codearts_token_refreshed", "account_id", account.ID)
		return true
	}
	// 旋转型 refresh_token 一旦被上游消费即不可逆：用脱离客户端取消的上下文
	// 执行「刷新 + 落盘」，避免客户端中途断开导致已轮换的新 token 丢失。
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	result, err := s.refreshAPI.RefreshIfNeeded(refreshCtx, account, s.tokenRefresher, 0)
	if err != nil {
		slog.Warn("codearts_token_refresh_failed", "account_id", account.ID, "error", err.Error())
		return false
	}
	if result == nil || !result.Refreshed || result.Account == nil {
		// 锁被其它 worker 持有 / 已被其它路径刷新 / 无需刷新。
		if result != nil && result.Account != nil {
			account.Credentials = result.Account.Credentials
		}
		return false
	}
	account.Credentials = result.Account.Credentials
	slog.Info("codearts_token_refreshed", "account_id", account.ID, "via", "refresh_api")
	return true
}

// codeartsSessionForAccount 从账号凭据构造 CodeArts 会话。
//
// 凭据键：access_key / secret_key / security_token（STS 临时凭据可缺省，
// 缺省即 IAM 永久 AK/SK）/ domain_id（可选，参与稳定会话 ID 推导）。
func codeartsSessionForAccount(account *Account) (*codearts.Session, error) {
	if account == nil {
		return nil, errors.New("codearts account is nil")
	}
	ak := strings.TrimSpace(account.GetCredential("access_key"))
	sk := strings.TrimSpace(account.GetCredential("secret_key"))
	if ak == "" || sk == "" {
		return nil, errors.New("codearts account missing access_key/secret_key credentials")
	}
	securityToken := strings.TrimSpace(account.GetCredential("security_token"))
	// uid 派生优先级：华为 user_id（上游真实账号标识）→ sub2api 账号 ID → 账号名称。
	// 优先使用上游 user_id，可让同一华为账号在多处重复添加时派生出稳定一致的
	// 会话身份（x-ot-session-id / user-session-id / chat-id），避免被上游视为多个设备。
	uid := strings.TrimSpace(account.GetCredential("user_id"))
	if uid == "" {
		if account.ID > 0 {
			uid = strconv.FormatInt(account.ID, 10)
		} else {
			uid = strings.TrimSpace(account.Name)
		}
	}
	sess := &codearts.Session{
		AccountLabel:  account.Name,
		UID:           uid,
		DomainID:      strings.TrimSpace(account.GetCredential("domain_id")),
		AccessKey:     ak,
		SecretKey:     sk,
		SecurityToken: securityToken,
	}
	if exp := account.GetCredentialAsTime("expires_at"); exp != nil {
		sess.ExpiresAt = *exp
	}
	// 不带 security token 的 AK/SK 视为 IAM 永久凭据（无过期约束）。
	sess.Permanent = securityToken == ""
	return sess, nil
}

// codeartsMappedModel 返回账号映射后的上游模型名；空映射原样透传。
func codeartsMappedModel(account *Account, requestedModel string) string {
	m := strings.TrimSpace(requestedModel)
	if account != nil {
		if mapped := strings.TrimSpace(account.GetMappedModel(m)); mapped != "" {
			return mapped
		}
	}
	return m
}

func (s *CodeArtsGatewayService) newCodeArtsClient(account *Account) (*codearts.Client, error) {
	proxyURL := ""
	if account != nil && account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}
	return codearts.NewClient(proxyURL)
}

// codeartsFailoverError 把上游错误映射为可触发换号 / 重试的失败错误。
// 不可 failover 的错误（如请求本身非法）返回 nil。
func codeartsFailoverError(err error) *UpstreamFailoverError {
	var upErr *codearts.UpstreamError
	if errors.As(err, &upErr) {
		switch upErr.Status {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout,
			http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
			http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return &UpstreamFailoverError{StatusCode: upErr.Status, ResponseBody: []byte(upErr.Error())}
		}
		return nil
	}
	var reqErr *codearts.RequestError
	if errors.As(err, &reqErr) {
		return &UpstreamFailoverError{StatusCode: http.StatusBadGateway, ResponseBody: []byte(reqErr.Error())}
	}
	return nil
}

func codeartsErrorStatus(err error) int {
	var upErr *codearts.UpstreamError
	if errors.As(err, &upErr) && upErr.Status >= 400 && upErr.Status <= 599 {
		return upErr.Status
	}
	return http.StatusBadGateway
}

// ---------- Anthropic Messages (/v1/messages) ----------

// Forward 转发 Anthropic Messages 协议请求：转换为 Chat Completions 发往 CodeArts，
// 响应再转换回 Anthropic 协议（流式 SSE 或非流式 JSON）。
func (s *CodeArtsGatewayService) Forward(ctx context.Context, c *gin.Context, account *Account, body []byte, isStickySession bool) (*ForwardResult, error) {
	startTime := time.Now()

	var req apicompat.AnthropicRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeAnthropicError(c, http.StatusBadRequest, "invalid_request_error", "Failed to parse request body")
		return nil, fmt.Errorf("parse anthropic request: %w", err)
	}
	originalModel := strings.TrimSpace(req.Model)
	if originalModel == "" {
		writeAnthropicError(c, http.StatusBadRequest, "invalid_request_error", "model is required")
		return nil, errors.New("codearts: model is required")
	}
	mappedModel := codeartsMappedModel(account, originalModel)
	if !account.IsModelSupported(originalModel) {
		writeAnthropicError(c, http.StatusForbidden, "permission_error", fmt.Sprintf("model %s not supported", originalModel))
		return nil, fmt.Errorf("codearts: model %s not supported", originalModel)
	}

	chatReq, err := apicompat.AnthropicToChatCompletionsRequest(&req)
	if err != nil {
		writeAnthropicError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
		return nil, err
	}
	clientStream := req.Stream
	chatReq.Model = mappedModel
	chatReq.Stream = clientStream
	if clientStream {
		chatReq.StreamOptions = &apicompat.ChatStreamOptions{IncludeUsage: true}
	}
	chatBody, err := json.Marshal(chatReq)
	if err != nil {
		return nil, fmt.Errorf("marshal chat completions request: %w", err)
	}

	// 按需续期：STS 临近/已过期时先刷新。
	s.ensureCodeArtsFresh(ctx, account, false)

	sess, err := codeartsSessionForAccount(account)
	if err != nil {
		writeAnthropicError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}
	client, err := s.newCodeArtsClient(account)
	if err != nil {
		writeAnthropicError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}

	if clientStream {
		return s.forwardAnthropicStream(ctx, c, client, sess, originalModel, mappedModel, chatBody, startTime)
	}
	return s.forwardAnthropicNonStream(ctx, c, client, sess, originalModel, mappedModel, chatBody, startTime)
}

func (s *CodeArtsGatewayService) forwardAnthropicNonStream(
	ctx context.Context,
	c *gin.Context,
	client *codearts.Client,
	sess *codearts.Session,
	originalModel, mappedModel string,
	chatBody []byte,
	startTime time.Time,
) (*ForwardResult, error) {
	raw, err := client.Chat(ctx, sess, mappedModel, chatBody)
	if err != nil {
		if fo := codeartsFailoverError(err); fo != nil {
			return nil, fo
		}
		writeAnthropicError(c, codeartsErrorStatus(err), "api_error", err.Error())
		return nil, err
	}
	var ccResp apicompat.ChatCompletionsResponse
	if err := json.Unmarshal(raw, &ccResp); err != nil {
		writeAnthropicError(c, http.StatusBadGateway, "upstream_error", "Invalid upstream response")
		return nil, fmt.Errorf("decode chat completions response: %w", err)
	}
	anthropicResp := apicompat.ChatCompletionsResponseToAnthropic(&ccResp, originalModel)
	usage := ClaudeUsage{}
	if ccResp.Usage != nil {
		usage.InputTokens = ccResp.Usage.PromptTokens
		usage.OutputTokens = ccResp.Usage.CompletionTokens
	}
	c.JSON(http.StatusOK, anthropicResp)
	return &ForwardResult{
		Usage:         usage,
		Model:         originalModel,
		UpstreamModel: mappedModel,
		Stream:        false,
		Duration:      time.Since(startTime),
	}, nil
}

func (s *CodeArtsGatewayService) forwardAnthropicStream(
	ctx context.Context,
	c *gin.Context,
	client *codearts.Client,
	sess *codearts.Session,
	originalModel, mappedModel string,
	chatBody []byte,
	startTime time.Time,
) (*ForwardResult, error) {
	state := apicompat.NewChatCompletionsToAnthropicStreamState(originalModel)
	streamStarted := false
	var firstTokenMs *int

	writeEvents := func(events []apicompat.AnthropicStreamEvent) error {
		for _, ev := range events {
			sse, err := apicompat.ResponsesAnthropicEventToSSE(ev)
			if err != nil {
				continue
			}
			if !streamStarted {
				writeCodeArtsSSEHeaders(c)
				c.Writer.WriteHeader(http.StatusOK)
				streamStarted = true
			}
			if _, err := fmt.Fprint(c.Writer, sse); err != nil {
				return err
			}
			if firstTokenMs == nil && ev.Type == "content_block_delta" {
				ms := int(time.Since(startTime).Milliseconds())
				firstTokenMs = &ms
			}
		}
		if streamStarted {
			c.Writer.Flush()
		}
		return nil
	}

	callErr := client.ChatStream(ctx, sess, mappedModel, chatBody, func(payload []byte) error {
		var chunk apicompat.ChatCompletionsChunk
		if err := json.Unmarshal(payload, &chunk); err != nil {
			return nil
		}
		return writeEvents(apicompat.ChatCompletionsChunkToAnthropicEvents(&chunk, state))
	})
	if callErr != nil {
		if !streamStarted {
			if fo := codeartsFailoverError(callErr); fo != nil {
				return nil, fo
			}
			writeAnthropicError(c, codeartsErrorStatus(callErr), "api_error", callErr.Error())
			return nil, callErr
		}
		// 流已开始写出，只能以 SSE error 帧终止。
		writeAnthropicError(c, http.StatusBadGateway, "upstream_error", callErr.Error())
		return nil, callErr
	}
	if err := writeEvents(apicompat.FinalizeChatCompletionsAnthropicStream(state)); err != nil {
		return nil, err
	}

	usage := ClaudeUsage{
		InputTokens:              state.InputTokens,
		OutputTokens:             state.OutputTokens,
		CacheReadInputTokens:     state.CacheReadInputTokens,
		CacheCreationInputTokens: state.CacheCreationInputTokens,
	}
	return &ForwardResult{
		Usage:         usage,
		Model:         originalModel,
		UpstreamModel: mappedModel,
		Stream:        true,
		Duration:      time.Since(startTime),
		FirstTokenMs:  firstTokenMs,
	}, nil
}

// ---------- OpenAI Chat Completions (/v1/chat/completions) ----------

// ForwardAsChatCompletions 透传 OpenAI Chat Completions 请求到 CodeArts
// （上游本身即 OpenAI 兼容协议，只需改写模型名并补齐签名 / 指纹头）。
func (s *CodeArtsGatewayService) ForwardAsChatCompletions(ctx context.Context, c *gin.Context, account *Account, body []byte, parsed *ParsedRequest) (*ForwardResult, error) {
	startTime := time.Now()

	var ccReq apicompat.ChatCompletionsRequest
	if err := json.Unmarshal(body, &ccReq); err != nil {
		writeChatCompletionsError(c, http.StatusBadRequest, "invalid_request_error", "Failed to parse request body")
		return nil, fmt.Errorf("parse chat completions request: %w", err)
	}
	originalModel := strings.TrimSpace(ccReq.Model)
	if originalModel == "" {
		writeChatCompletionsError(c, http.StatusBadRequest, "invalid_request_error", "model is required")
		return nil, errors.New("codearts: model is required")
	}
	mappedModel := codeartsMappedModel(account, originalModel)
	clientStream := ccReq.Stream
	forwardBody, err := sjson.SetBytes(body, "model", mappedModel)
	if err != nil {
		return nil, fmt.Errorf("rewrite model: %w", err)
	}

	// 按需续期：STS 临近/已过期时先刷新。
	s.ensureCodeArtsFresh(ctx, account, false)

	sess, err := codeartsSessionForAccount(account)
	if err != nil {
		writeChatCompletionsError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}
	client, err := s.newCodeArtsClient(account)
	if err != nil {
		writeChatCompletionsError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}
	// 推理强度：显式档位规范化为顶层 reasoning_effort；仅开思考开关时通过上游
	// /v1/model/thinking-variants API 取该模型的默认档位（不硬编码）。
	forwardBody, reasoningEffort := s.codeartsApplyReasoningEffort(ctx, account, sess, client, forwardBody, mappedModel)

	if clientStream {
		streamStarted := false
		var usage ClaudeUsage
		var firstTokenMs *int
		callErr := client.ChatStream(ctx, sess, mappedModel, forwardBody, func(payload []byte) error {
			if !streamStarted {
				writeCodeArtsSSEHeaders(c)
				c.Writer.WriteHeader(http.StatusOK)
				streamStarted = true
			}
			if usage.InputTokens == 0 && payloadHasUsage(payload) {
				usage = mergeCodeArtsCCUsage(usage, payload)
				if firstTokenMs == nil && payloadHasDelta(payload) {
					ms := int(time.Since(startTime).Milliseconds())
					firstTokenMs = &ms
				}
			} else if firstTokenMs == nil && payloadHasDelta(payload) {
				ms := int(time.Since(startTime).Milliseconds())
				firstTokenMs = &ms
			}
			if _, err := fmt.Fprintf(c.Writer, "data: %s\n\n", payload); err != nil {
				return err
			}
			c.Writer.Flush()
			return nil
		})
		if callErr != nil {
			if !streamStarted {
				if fo := codeartsFailoverError(callErr); fo != nil {
					return nil, fo
				}
				writeChatCompletionsError(c, codeartsErrorStatus(callErr), "api_error", callErr.Error())
				return nil, callErr
			}
			// 流已开始：写出协议终止错误帧。
			_, _ = fmt.Fprintf(c.Writer, "data: {\"error\":{\"type\":\"upstream_error\",\"message\":%q}}\n\n", callErr.Error())
			c.Writer.Flush()
			return nil, callErr
		}
		if streamStarted {
			_, _ = fmt.Fprint(c.Writer, "data: [DONE]\n\n")
			c.Writer.Flush()
		}
		return &ForwardResult{
			Usage:           usage,
			Model:           originalModel,
			UpstreamModel:   mappedModel,
			ReasoningEffort: reasoningEffort,
			Stream:          true,
			Duration:        time.Since(startTime),
			FirstTokenMs:    firstTokenMs,
		}, nil
	}

	raw, err := client.Chat(ctx, sess, mappedModel, forwardBody)
	if err != nil {
		if fo := codeartsFailoverError(err); fo != nil {
			return nil, fo
		}
		writeChatCompletionsError(c, codeartsErrorStatus(err), "api_error", err.Error())
		return nil, err
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
	usage := mergeCodeArtsCCUsage(ClaudeUsage{}, raw)
	return &ForwardResult{
		Usage:           usage,
		Model:           originalModel,
		UpstreamModel:   mappedModel,
		ReasoningEffort: reasoningEffort,
		Stream:          false,
		Duration:        time.Since(startTime),
	}, nil
}

// ---------- OpenAI Responses (/v1/responses) ----------

// ForwardAsResponses 把 Responses 协议请求转换为 Chat Completions 发往 CodeArts，
// 再转换回 Responses 协议。
func (s *CodeArtsGatewayService) ForwardAsResponses(ctx context.Context, c *gin.Context, account *Account, body []byte, parsed *ParsedRequest) (*ForwardResult, error) {
	startTime := time.Now()

	var responsesReq apicompat.ResponsesRequest
	if err := json.Unmarshal(body, &responsesReq); err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadRequest, "invalid_request_error", "Failed to parse request body")
		return nil, fmt.Errorf("parse responses request: %w", err)
	}
	originalModel := strings.TrimSpace(responsesReq.Model)
	if originalModel == "" {
		writeOpenAIResponsesFallbackError(c, http.StatusBadRequest, "invalid_request_error", "model is required")
		return nil, errors.New("codearts: model is required")
	}
	mappedModel := codeartsMappedModel(account, originalModel)
	effectiveTools, err := apicompat.EffectiveResponsesTools(&responsesReq)
	if err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
		return nil, err
	}
	customTools := apicompat.CustomToolNames(effectiveTools)
	functionTools := apicompat.FunctionToolNames(effectiveTools)
	toolSearch := apicompat.HasToolSearchTool(effectiveTools)
	namespaceTools := apicompat.NamespaceToolNames(effectiveTools)

	chatReq, err := apicompat.ResponsesToChatCompletionsRequest(&responsesReq)
	if err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
		return nil, fmt.Errorf("convert responses to chat completions: %w", err)
	}
	clientStream := responsesReq.Stream
	chatReq.Model = mappedModel
	chatReq.Stream = clientStream
	if clientStream {
		chatReq.StreamOptions = &apicompat.ChatStreamOptions{IncludeUsage: true}
	}
	chatBody, err := json.Marshal(chatReq)
	if err != nil {
		return nil, fmt.Errorf("marshal chat completions request: %w", err)
	}
	// 推理强度：Responses 的 reasoning.effort 已在转换时写入 chatReq.reasoning_effort，
	// 这里统一从转换后的 chat body 解析并补 thinking 开关的默认 effort。
	reasoningEffort := extractCCReasoningEffortFromBody(chatBody, mappedModel)
	reasoningEffort = ApplyThinkingEnabledFallback(reasoningEffort, chatBody, mappedModel)

	// 按需续期：STS 临近/已过期时先刷新。
	s.ensureCodeArtsFresh(ctx, account, false)

	sess, err := codeartsSessionForAccount(account)
	if err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}
	client, err := s.newCodeArtsClient(account)
	if err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadGateway, "api_error", err.Error())
		return nil, err
	}

	if clientStream {
		state := apicompat.NewChatCompletionsToResponsesStreamState(originalModel)
		state.CustomTools = customTools
		state.FunctionTools = functionTools
		state.ToolSearchDeclared = toolSearch
		state.NamespaceTools = namespaceTools
		streamStarted := false
		var firstTokenMs *int
		writeEvents := func(events []apicompat.ResponsesStreamEvent) error {
			for _, event := range events {
				sse, err := apicompat.ResponsesEventToSSE(event)
				if err != nil {
					continue
				}
				if !streamStarted {
					writeCodeArtsSSEHeaders(c)
					c.Writer.WriteHeader(http.StatusOK)
					streamStarted = true
				}
				if _, err := fmt.Fprint(c.Writer, sse); err != nil {
					return err
				}
			}
			if streamStarted {
				c.Writer.Flush()
			}
			return nil
		}
		callErr := client.ChatStream(ctx, sess, mappedModel, chatBody, func(payload []byte) error {
			var chunk apicompat.ChatCompletionsChunk
			if err := json.Unmarshal(payload, &chunk); err != nil {
				return nil
			}
			if firstTokenMs == nil && len(chunk.Choices) > 0 {
				ms := int(time.Since(startTime).Milliseconds())
				firstTokenMs = &ms
			}
			return writeEvents(apicompat.ChatCompletionsChunkToResponsesEvents(&chunk, state))
		})
		if callErr != nil {
			if !streamStarted {
				if fo := codeartsFailoverError(callErr); fo != nil {
					return nil, fo
				}
				writeOpenAIResponsesFallbackError(c, codeartsErrorStatus(callErr), "api_error", callErr.Error())
				return nil, callErr
			}
			writeOpenAIResponsesFallbackError(c, http.StatusBadGateway, "upstream_error", callErr.Error())
			return nil, callErr
		}
		if err := writeEvents(apicompat.FinalizeChatCompletionsResponsesStream(state)); err != nil {
			return nil, err
		}
		usage := ClaudeUsage{
			InputTokens:  state.Usage.InputTokens,
			OutputTokens: state.Usage.OutputTokens,
		}
		return &ForwardResult{
			Usage:           usage,
			Model:           originalModel,
			UpstreamModel:   mappedModel,
			ReasoningEffort: reasoningEffort,
			Stream:          true,
			Duration:        time.Since(startTime),
			FirstTokenMs:    firstTokenMs,
		}, nil
	}

	raw, err := client.Chat(ctx, sess, mappedModel, chatBody)
	if err != nil {
		if fo := codeartsFailoverError(err); fo != nil {
			return nil, fo
		}
		writeOpenAIResponsesFallbackError(c, codeartsErrorStatus(err), "api_error", err.Error())
		return nil, err
	}
	var ccResp apicompat.ChatCompletionsResponse
	if err := json.Unmarshal(raw, &ccResp); err != nil {
		writeOpenAIResponsesFallbackError(c, http.StatusBadGateway, "upstream_error", "Invalid upstream response")
		return nil, fmt.Errorf("decode chat completions response: %w", err)
	}
	responsesResp := apicompat.ChatCompletionsResponseToResponses(&ccResp, originalModel, customTools, functionTools, toolSearch, namespaceTools)
	c.JSON(http.StatusOK, responsesResp)
	usage := ClaudeUsage{}
	if ccResp.Usage != nil {
		usage.InputTokens = ccResp.Usage.PromptTokens
		usage.OutputTokens = ccResp.Usage.CompletionTokens
	}
	return &ForwardResult{
		Usage:           usage,
		Model:           originalModel,
		UpstreamModel:   mappedModel,
		ReasoningEffort: reasoningEffort,
		Stream:          false,
		Duration:        time.Since(startTime),
	}, nil
}

// ---------- helpers ----------

func writeCodeArtsSSEHeaders(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

func payloadHasUsage(payload []byte) bool {
	var probe struct {
		Usage json.RawMessage `json:"usage"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return false
	}
	return len(probe.Usage) > 0 && string(probe.Usage) != "null"
}

func payloadHasDelta(payload []byte) bool {
	var probe struct {
		Choices []struct {
			Delta json.RawMessage `json:"delta"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return false
	}
	return len(probe.Choices) > 0
}

// mergeCodeArtsCCUsage 从 OpenAI Chat Completions 分片或响应体中提取 usage。
func mergeCodeArtsCCUsage(base ClaudeUsage, payload []byte) ClaudeUsage {
	var probe struct {
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil || probe.Usage == nil {
		return base
	}
	if probe.Usage.PromptTokens > 0 {
		base.InputTokens = probe.Usage.PromptTokens
	}
	if probe.Usage.CompletionTokens > 0 {
		base.OutputTokens = probe.Usage.CompletionTokens
	}
	return base
}

// codeartsApplyReasoningEffort 把客户端常见的「思考强度」写法统一为 CodeArts 上游
// 唯一认识的顶层 reasoning_effort 字段（参考实现 outlet 白名单只透传 reasoning_effort，
// 不认 reasoning / thinking / enable_thinking）：
//   - reasoning_effort / reasoning.effort：显式档位，规范化后写回顶层 reasoning_effort；
//   - thinking.type=enabled/adaptive、enable_thinking=true、thinking_budget>0：未给显式
//     档位时，通过上游 /v1/model/thinking-variants 取该模型的默认档位（default_strength），
//     不做硬编码；上游声明模型不支持思考强度（strengths 为空）时原样透传、不注入；
//   - thinking.type=disabled、enable_thinking=false：写 reasoning_effort=none。
//
// 返回改写后的请求体与最终生效的强度值（nil 表示未指定档位）。
func (s *CodeArtsGatewayService) codeartsApplyReasoningEffort(
	ctx context.Context,
	account *Account,
	sess *codearts.Session,
	client *codearts.Client,
	body []byte,
	mappedModel string,
) ([]byte, *string) {
	// 1) 显式档位：规范化后写回顶层 reasoning_effort。
	if effort := extractCCReasoningEffortFromBody(body, mappedModel); effort != nil {
		return codeartsPatchReasoningEffort(body, *effort), effort
	}
	// 2) 显式关闭思考。
	if codeartsThinkingDisabled(body) {
		none := "none"
		return codeartsPatchReasoningEffort(body, none), &none
	}
	// 3) 仅开启思考开关、未给档位：用上游下发的该模型默认档位。
	if !codeartsThinkingEnabled(body) {
		return body, nil
	}
	if variant, ok := s.thinkingVariantForModel(ctx, account, sess, client, mappedModel); ok {
		strengths := make([]string, 0, len(variant.Strengths))
		for _, v := range variant.Strengths {
			if v = strings.TrimSpace(v); v != "" {
				strengths = append(strengths, v)
			}
		}
		if len(strengths) == 0 {
			// 上游明确该模型不支持思考强度档位：不注入 reasoning_effort。
			return body, nil
		}
		def := strings.TrimSpace(variant.DefaultStrength)
		if def == "" {
			def = strengths[0]
		}
		return codeartsPatchReasoningEffort(body, def), &def
	}
	// 4) 上游能力查询失败兜底：沿用通用默认档位逻辑（passback-required 模型 → high）。
	if effort := ApplyThinkingEnabledFallback(nil, body, mappedModel); effort != nil {
		return codeartsPatchReasoningEffort(body, *effort), effort
	}
	return body, nil
}

// codeartsPatchReasoningEffort 将顶层 reasoning_effort 改写为指定档位。
func codeartsPatchReasoningEffort(body []byte, effort string) []byte {
	if strings.TrimSpace(gjson.GetBytes(body, "reasoning_effort").String()) == effort {
		return body
	}
	updated, err := sjson.SetBytes(body, "reasoning_effort", effort)
	if err != nil {
		return body
	}
	return updated
}

const (
	// codeartsThinkingVariantTTL 模型思考强度能力缓存时间（上游模型目录变更不频繁）。
	codeartsThinkingVariantTTL = 30 * time.Minute
	// codeartsThinkingVariantMissTTL 查询失败/未命中时的短缓存，避免每请求重试打上游。
	codeartsThinkingVariantMissTTL = time.Minute
)

// codeartsThinkingVariantEntry 是 /v1/model/thinking-variants 单模型缓存项。
type codeartsThinkingVariantEntry struct {
	variant   codearts.ThinkingVariant
	found     bool
	expiresAt time.Time
}

// thinkingVariantForModel 取某模型的思考强度档位能力（带 TTL 缓存）。
// 上游不可达/查询失败返回 ok=false，调用方走兜底逻辑。
func (s *CodeArtsGatewayService) thinkingVariantForModel(
	ctx context.Context,
	account *Account,
	sess *codearts.Session,
	client *codearts.Client,
	model string,
) (codearts.ThinkingVariant, bool) {
	model = strings.TrimSpace(model)
	if s == nil || account == nil || sess == nil || client == nil || model == "" {
		return codearts.ThinkingVariant{}, false
	}
	key := strconv.FormatInt(account.ID, 10) + "|" + model
	now := time.Now()
	s.thinkingVariantMu.Lock()
	if e, ok := s.thinkingVariantCache[key]; ok && now.Before(e.expiresAt) {
		s.thinkingVariantMu.Unlock()
		return e.variant, e.found
	}
	s.thinkingVariantMu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	variants, err := client.FetchThinkingVariants(reqCtx, sess, []string{model})
	if err != nil {
		slog.Warn("codearts_thinking_variants_failed", "account_id", account.ID, "model", model, "error", err.Error())
		s.storeThinkingVariant(key, codearts.ThinkingVariant{}, false, codeartsThinkingVariantMissTTL)
		return codearts.ThinkingVariant{}, false
	}
	variant, ok := variants[model]
	if !ok {
		// 上游 key 可能大小写/空白不同，退化为大小写不敏感匹配。
		for k, v := range variants {
			if strings.EqualFold(strings.TrimSpace(k), model) {
				variant, ok = v, true
				break
			}
		}
	}
	ttl := codeartsThinkingVariantTTL
	if !ok {
		ttl = codeartsThinkingVariantMissTTL
	}
	s.storeThinkingVariant(key, variant, ok, ttl)
	return variant, ok
}

// storeThinkingVariant 写入思考强度能力缓存（惰性初始化 map）。
func (s *CodeArtsGatewayService) storeThinkingVariant(key string, variant codearts.ThinkingVariant, found bool, ttl time.Duration) {
	s.thinkingVariantMu.Lock()
	if s.thinkingVariantCache == nil {
		s.thinkingVariantCache = make(map[string]codeartsThinkingVariantEntry)
	}
	s.thinkingVariantCache[key] = codeartsThinkingVariantEntry{
		variant:   variant,
		found:     found,
		expiresAt: time.Now().Add(ttl),
	}
	s.thinkingVariantMu.Unlock()
}

// codeartsThinkingEnabled 判断 OpenAI 兼容请求体是否以「思考开关」形式启用了思考。
func codeartsThinkingEnabled(body []byte) bool {
	switch strings.ToLower(strings.TrimSpace(gjson.GetBytes(body, "thinking.type").String())) {
	case "enabled", "adaptive":
		return true
	}
	if v := gjson.GetBytes(body, "enable_thinking"); v.Exists() && v.Bool() {
		return true
	}
	if b := gjson.GetBytes(body, "thinking_budget"); b.Exists() && b.Int() > 0 {
		return true
	}
	return false
}

// codeartsThinkingDisabled 判断 OpenAI 兼容请求体是否显式关闭了思考。
func codeartsThinkingDisabled(body []byte) bool {
	if strings.EqualFold(strings.TrimSpace(gjson.GetBytes(body, "thinking.type").String()), "disabled") {
		return true
	}
	if v := gjson.GetBytes(body, "enable_thinking"); v.Exists() && v.Type != gjson.Null && !v.Bool() {
		return true
	}
	return false
}
