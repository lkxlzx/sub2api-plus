// Package codearts 复刻华为云码道 CodeArts 代码智能体（CodeArts Agent /
// snap_AIIDE 5.2.0）客户端的上游协议。
//
// 出站协议对齐 CLIProxyAPI-plugin-dev V5 的 CodeArts outlet：
//   - POST /api/v2/chat/completions，固定 stream=true、tool_stream=true，
//     请求体附带 chat_id 与 prompt_cache_key（两者同值）；
//   - 指纹头：App-Id: CodeAgent3.0、Is_confidential: false、X-Language: zh-cn、
//     X-Auth-Token: <security_token>、X-Snap-Traceid、Chat-Id、Session-Id、
//     X-Ot-Session-Id、User-Session-Id、X-Ot-Trace-Id；
//   - Accept-Encoding: identity、空 User-Agent，所有非空产品头全部进入
//     SDK-HMAC-SHA256 SignedHeaders，签名器补充 x-sdk-date、
//     x-sdk-content-sha256 与可选的 x-security-token。
package codearts

const (
	// SnapHost 是推理与业务 API 的主入口。
	SnapHost = "https://snap-access.cn-north-4.myhuaweicloud.com"
	// SnapHostBackup 是 .cn 后缀备用域名，与主域名等价。
	SnapHostBackup = "https://snap-access.cn-north-4.myhuaweicloud.cn"
	// IAMTokenURL 是 STS / IAM OAuth2 令牌端点（登录与续期）。
	IAMTokenURL = "https://sts.cn-north-4.myhuaweicloud.com/v1/oauth2/tokens"
	// ClientID 是 OAuth 客户端标识。
	ClientID = "codearts-agent"
	// ChatPath 是 CodeArts 的 Chat Completions 推理入口。
	ChatPath = "/api/v2/chat/completions"
	// BuiltinModelsPath 返回上游可用模型清单（需要 Agent-Type: PromptCenter）。
	BuiltinModelsPath = "/v1/model/builtin"
	// ThinkingVariantsPath 返回各模型支持的思考强度档位（POST，Agent-Type: PromptCenter）。
	ThinkingVariantsPath = "/v1/model/thinking-variants"

	// AppID 是客户端产品标识头 App-Id 的值。
	AppID = "CodeAgent3.0"
	// Language 是 X-Language 默认值。
	Language = "zh-cn"

	// 插件身份（OAuth / 业务接口使用，对齐参考实现 snap_AIIDE 5.2.0）。
	PluginName    = "snap_AIIDE"
	PluginVersion = "5.2.0"

	// DefaultModel 是未指定模型时的默认上游模型（通用文本模型）。
	DefaultModel = "glm-5.3"

	// sdkSigningAlgorithm / sdkDateFormat 是华为云 SDK-HMAC-SHA256 签名约定。
	sdkSigningAlgorithm = "SDK-HMAC-SHA256"
	sdkDateFormat       = "20060102T150405Z"
)
