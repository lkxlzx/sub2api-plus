package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/codearts"
)

// CodeArtsOAuthService 管理 CodeArts（华为云码道）的 OAuth 授权会话：
// 生成带 PKCE + ticket 参数的授权链接，支持票据轮询与授权码交换两种完成方式。
type CodeArtsOAuthService struct {
	mu        sync.Mutex
	sessions  map[string]*codearts.OAuthSession
	proxyRepo ProxyRepository
}

// NewCodeArtsOAuthService 构造 CodeArts OAuth 服务。
func NewCodeArtsOAuthService(proxyRepo ProxyRepository) *CodeArtsOAuthService {
	return &CodeArtsOAuthService{
		sessions:  make(map[string]*codearts.OAuthSession),
		proxyRepo: proxyRepo,
	}
}

// CodeArtsAuthURLResult 是生成授权链接的结果。
type CodeArtsAuthURLResult struct {
	AuthURL   string `json:"auth_url"`
	SessionID string `json:"session_id"`
	State     string `json:"state"`
}

// CodeArtsExchangeCodeInput 是授权码兑换 / 票据轮询的输入。
type CodeArtsExchangeCodeInput struct {
	SessionID string
	State     string
	Code      string
	ProxyID   *int64
}

// CodeArtsPreviewModelsResult 是"用凭据预览真实模型"的结果。
type CodeArtsPreviewModelsResult struct {
	Models []string `json:"models"`
}

// PreviewModels 用尚未落库的凭据（OAuth 兑换结果或 AK/SK）直接探测上游真实
// 可用的模型目录，供建号弹窗把"真实模型 ID"写进 model_mapping 白名单。
//
// 这是"不硬编码模型、始终透传真实 ID"的关键：白名单来源是上游实时目录，而不是
// 任何静态清单，因此下游客户端拿到的模型 ID 恒为上游真实存在的 ID。
func (s *CodeArtsOAuthService) PreviewModels(ctx context.Context, creds *CodeArtsTokenInfo, proxyID *int64) (*CodeArtsPreviewModelsResult, error) {
	if creds == nil {
		return nil, errors.New("missing codearts credentials")
	}
	ak := strings.TrimSpace(creds.AccessKey)
	sk := strings.TrimSpace(creds.SecretKey)
	if ak == "" || sk == "" {
		return nil, errors.New("missing access_key/secret_key")
	}
	sess := &codearts.Session{
		AccountLabel:  "preview",
		UID:           strings.TrimSpace(creds.DomainID),
		DomainID:      strings.TrimSpace(creds.DomainID),
		AccessKey:     ak,
		SecretKey:     sk,
		SecurityToken: strings.TrimSpace(creds.SecurityToken),
		Permanent:     strings.TrimSpace(creds.SecurityToken) == "",
	}
	proxyURL := ""
	if proxyID != nil && s.proxyRepo != nil {
		if proxy, perr := s.proxyRepo.GetByID(ctx, *proxyID); perr == nil && proxy != nil {
			proxyURL = proxy.URL()
		}
	}
	client, err := codearts.NewClient(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("create codearts client: %w", err)
	}
	reqCtx, cancel := withOAuthTimeout(ctx)
	defer cancel()
	list, err := client.FetchBuiltinModels(reqCtx, sess)
	if err != nil {
		return nil, err
	}
	models := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, item := range list {
		id := strings.TrimSpace(item.ModelID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		models = append(models, id)
	}
	// 稳定排序，便于前端展示与测试断言。
	sort.Strings(models)
	return &CodeArtsPreviewModelsResult{Models: models}, nil
}

// CodeArtsTokenInfo 是 CodeArts OAuth 完成后返回的凭据信息。
// 字段直接落入账号 credentials，网关按 access_key/secret_key/security_token 使用。
type CodeArtsTokenInfo struct {
	Status           string        `json:"status,omitempty"` // "success" | "pending"
	AccessKey        string        `json:"access_key,omitempty"`
	SecretKey        string        `json:"secret_key,omitempty"`
	SecurityToken    string        `json:"security_token,omitempty"`
	ExpiresAt        string        `json:"expires_at,omitempty"`
	RefreshToken     string        `json:"refresh_token,omitempty"`
	RefreshExpiresAt int64         `json:"refresh_expires_at,omitempty"`
	UserID           string        `json:"user_id,omitempty"`
	UserName         string        `json:"user_name,omitempty"`
	DomainID         string        `json:"domain_id,omitempty"`
	CodeVerifier     string        `json:"code_verifier,omitempty"`
	ClientID         string        `json:"client_id,omitempty"`
	DPoPPrivateKey   *codearts.JWK `json:"dpop_private_key,omitempty"`
}

// GenerateAuthURL 生成 CodeArts OAuth 授权链接并缓存会话状态。
func (s *CodeArtsOAuthService) GenerateAuthURL(ctx context.Context, proxyID *int64) (*CodeArtsAuthURLResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	sess, authURL, err := codearts.NewOAuthSession(codearts.DefaultOAuthCallbackPort, time.Now())
	if err != nil {
		return nil, fmt.Errorf("生成 CodeArts 授权链接失败: %w", err)
	}
	sessionID := codearts.RandomHex(16)
	s.mu.Lock()
	now := time.Now()
	for id, old := range s.sessions {
		if now.After(old.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
	s.sessions[sessionID] = sess
	s.mu.Unlock()
	// proxyID 仅影响后续网络请求，不写入授权链接。
	_ = proxyID
	return &CodeArtsAuthURLResult{
		AuthURL:   authURL,
		SessionID: sessionID,
		State:     sess.State,
	}, nil
}

// ExchangeCode 用用户粘贴的授权码换取凭据；若原始 code 被拒，再尝试票据轮询。
func (s *CodeArtsOAuthService) ExchangeCode(ctx context.Context, input *CodeArtsExchangeCodeInput) (*CodeArtsTokenInfo, error) {
	if input == nil {
		return nil, errors.New("missing codearts oauth input")
	}
	sess, err := s.sessionFor(input.SessionID, input.State)
	if err != nil {
		return nil, err
	}
	client, err := s.httpClient(ctx, input.ProxyID)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := withOAuthTimeout(ctx)
	defer cancel()
	code := strings.TrimSpace(input.Code)
	if code == "" {
		return nil, errors.New("请输入授权码或等待浏览器授权完成")
	}
	info, exchangeErr := codearts.ExchangeOAuthCode(reqCtx, client, sess, code, time.Now())
	if info == nil {
		// 参考实现：原始 code 直换可能被上游拒绝，票据轮询是主路径。
		if polled, pending, pollErr := codearts.PollOAuthTicket(reqCtx, client, sess, time.Now()); pollErr == nil && !pending && polled != nil {
			info = polled
		} else if exchangeErr != nil {
			return nil, exchangeErr
		}
	}
	if info == nil {
		return nil, errors.New("授权未完成，请稍后重试或等待票据轮询")
	}
	s.deleteSession(input.SessionID)
	return toCodeArtsTokenInfo(info), nil
}

// PollOAuth 轮询登录票据 / 已粘贴的 code；pending 时返回 status=pending 而不报错。
func (s *CodeArtsOAuthService) PollOAuth(ctx context.Context, sessionID, state, code string, proxyID *int64) (*CodeArtsTokenInfo, error) {
	sess, err := s.sessionFor(sessionID, state)
	if err != nil {
		return nil, err
	}
	client, err := s.httpClient(ctx, proxyID)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := withOAuthTimeout(ctx)
	defer cancel()
	if trimmed := strings.TrimSpace(code); trimmed != "" {
		if info, exErr := codearts.ExchangeOAuthCode(reqCtx, client, sess, trimmed, time.Now()); exErr == nil && info != nil {
			s.deleteSession(sessionID)
			return toCodeArtsTokenInfo(info), nil
		}
	}
	info, pending, err := codearts.PollOAuthTicket(reqCtx, client, sess, time.Now())
	// 对齐参考实现：门票尚未被门户注册/授权前，上游会返回 400 或空凭据，
	// 一律按 pending 处理，等待浏览器完成授权后再轮询成功。
	if err != nil || pending || info == nil {
		if err != nil {
			slog.Warn("codearts_oauth_ticket_poll_pending", "error", err.Error())
		}
		return &CodeArtsTokenInfo{Status: "pending"}, nil
	}
	s.deleteSession(sessionID)
	return toCodeArtsTokenInfo(info), nil
}

func (s *CodeArtsOAuthService) sessionFor(sessionID, state string) (*codearts.OAuthSession, error) {
	sessionID = strings.TrimSpace(sessionID)
	state = strings.TrimSpace(state)
	if sessionID == "" || state == "" {
		return nil, errors.New("missing oauth session_id or state")
	}
	s.mu.Lock()
	sess := s.sessions[sessionID]
	s.mu.Unlock()
	if sess == nil {
		return nil, errors.New("OAuth 会话不存在或已过期，请重新生成授权链接")
	}
	if time.Now().After(sess.ExpiresAt) {
		s.deleteSession(sessionID)
		return nil, errors.New("OAuth 会话已过期，请重新生成授权链接")
	}
	if sess.State != state {
		return nil, errors.New("OAuth state 无效")
	}
	return sess, nil
}

func (s *CodeArtsOAuthService) deleteSession(sessionID string) {
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.mu.Unlock()
}

func (s *CodeArtsOAuthService) httpClient(ctx context.Context, proxyID *int64) (*http.Client, error) {
	proxyURL := ""
	if proxyID != nil && s.proxyRepo != nil {
		if proxy, err := s.proxyRepo.GetByID(ctx, *proxyID); err == nil && proxy != nil {
			proxyURL = proxy.URL()
		}
	}
	client, err := codearts.NewClient(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("create codearts oauth client: %w", err)
	}
	return client.HTTP, nil
}

func withOAuthTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, codearts.OAuthRequestTimeout)
}

func toCodeArtsTokenInfo(info *codearts.OAuthTokenInfo) *CodeArtsTokenInfo {
	if info == nil {
		return nil
	}
	out := &CodeArtsTokenInfo{
		Status:           "success",
		AccessKey:        info.AccessKey,
		SecretKey:        info.SecretKey,
		SecurityToken:    info.SecurityToken,
		ExpiresAt:        info.Expiration,
		RefreshToken:     info.RefreshToken,
		RefreshExpiresAt: info.RefreshExpiresAt,
		UserID:           info.UserID,
		UserName:         info.UserName,
		DomainID:         info.DomainID,
		CodeVerifier:     info.CodeVerifier,
		ClientID:         info.ClientID,
	}
	if info.DPoPPrivateKey.Kty != "" {
		jwk := info.DPoPPrivateKey
		out.DPoPPrivateKey = &jwk
	}
	return out
}
