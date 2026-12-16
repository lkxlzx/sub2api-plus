package admin

import (
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// CodeArtsOAuthHandler 处理 CodeArts（华为云码道）OAuth 授权流程。
type CodeArtsOAuthHandler struct {
	codeartsOAuthService *service.CodeArtsOAuthService
}

func NewCodeArtsOAuthHandler(codeartsOAuthService *service.CodeArtsOAuthService) *CodeArtsOAuthHandler {
	return &CodeArtsOAuthHandler{codeartsOAuthService: codeartsOAuthService}
}

type CodeArtsGenerateAuthURLRequest struct {
	ProxyID *int64 `json:"proxy_id"`
}

// GenerateAuthURL 生成 CodeArts 授权链接。
// POST /api/v1/admin/codearts/oauth/auth-url
func (h *CodeArtsOAuthHandler) GenerateAuthURL(c *gin.Context) {
	var req CodeArtsGenerateAuthURLRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "请求无效: "+err.Error())
		return
	}
	result, err := h.codeartsOAuthService.GenerateAuthURL(c.Request.Context(), req.ProxyID)
	if err != nil {
		response.InternalError(c, "生成授权链接失败: "+err.Error())
		return
	}
	response.Success(c, result)
}

type CodeArtsExchangeCodeRequest struct {
	SessionID string `json:"session_id" binding:"required"`
	State     string `json:"state" binding:"required"`
	Code      string `json:"code"`
	ProxyID   *int64 `json:"proxy_id"`
}

// ExchangeCode 用授权码换取 CodeArts STS 凭据；授权码为空时按票据轮询一次。
// POST /api/v1/admin/codearts/oauth/exchange-code
func (h *CodeArtsOAuthHandler) ExchangeCode(c *gin.Context) {
	var req CodeArtsExchangeCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "请求无效: "+err.Error())
		return
	}
	if req.Code == "" {
		info, err := h.codeartsOAuthService.PollOAuth(c.Request.Context(), req.SessionID, req.State, "", req.ProxyID)
		if err != nil {
			response.BadRequest(c, "授权状态查询失败: "+err.Error())
			return
		}
		response.Success(c, info)
		return
	}
	info, err := h.codeartsOAuthService.ExchangeCode(c.Request.Context(), &service.CodeArtsExchangeCodeInput{
		SessionID: req.SessionID,
		State:     req.State,
		Code:      req.Code,
		ProxyID:   req.ProxyID,
	})
	if err != nil {
		response.BadRequest(c, "Token 交换失败: "+err.Error())
		return
	}
	response.Success(c, info)
}

type CodeArtsPollOAuthRequest struct {
	SessionID string `json:"session_id" binding:"required"`
	State     string `json:"state" binding:"required"`
	Code      string `json:"code"`
	ProxyID   *int64 `json:"proxy_id"`
}

// PollOAuth 轮询 CodeArts 登录票据，返回 status=pending 或完整凭据。
// POST /api/v1/admin/codearts/oauth/poll
func (h *CodeArtsOAuthHandler) PollOAuth(c *gin.Context) {
	var req CodeArtsPollOAuthRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "请求无效: "+err.Error())
		return
	}
	info, err := h.codeartsOAuthService.PollOAuth(c.Request.Context(), req.SessionID, req.State, req.Code, req.ProxyID)
	if err != nil {
		response.BadRequest(c, "授权状态轮询失败: "+err.Error())
		return
	}
	response.Success(c, info)
}

type CodeArtsPreviewModelsRequest struct {
	AccessKey     string `json:"access_key"`
	SecretKey     string `json:"secret_key"`
	SecurityToken string `json:"security_token"`
	DomainID      string `json:"domain_id"`
	ProxyID       *int64 `json:"proxy_id"`
}

// PreviewModels 用尚未落库的凭据实时探测上游真实模型目录，供建号弹窗填充白名单。
// POST /api/v1/admin/codearts/oauth/preview-models
func (h *CodeArtsOAuthHandler) PreviewModels(c *gin.Context) {
	var req CodeArtsPreviewModelsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "请求无效: "+err.Error())
		return
	}
	creds := &service.CodeArtsTokenInfo{
		AccessKey:     req.AccessKey,
		SecretKey:     req.SecretKey,
		SecurityToken: req.SecurityToken,
		DomainID:      req.DomainID,
	}
	result, err := h.codeartsOAuthService.PreviewModels(c.Request.Context(), creds, req.ProxyID)
	if err != nil {
		response.BadRequest(c, "拉取上游真实模型失败: "+err.Error())
		return
	}
	response.Success(c, result)
}
