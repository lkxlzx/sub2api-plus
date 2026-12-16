package codearts

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CodeArts OAuth 协议（对齐 CLIProxyAPI-plugin-dev V5 的 auth/protocol.go）：
//   - 授权入口：华为云 CodeArts 门户 /portal/authorize，PKCE 方法写作 "SHA-256"，
//     回调地址固定为 http://127.0.0.1:<port>/oauth/callback；
//   - 令牌交换：STS /v1/oauth2/tokens，表单携带 code + code_verifier，
//     并使用账号级 P-256 DPoP 私钥签发 ES256 proof；
//   - 主路径：轮询 snap-manager /v1/login/ticket 获取门户背后的 STS 凭据；
//   - 凭据返回：credentials{access_key_id,secret_access_key,security_token,expiration}
//     或 legacy credential{access,secret,securitytoken,expires_at}。
const (
	OAuthAuthorizationURL    = "https://codearts.huaweicloud.com/portal/authorize"
	OAuthTicketURL           = SnapHost + "/snap-manager/v1/login/ticket"
	OAuthRedirectPath        = "/oauth/callback"
	DefaultOAuthCallbackPort = 8788
	OAuthSessionTTL          = 5 * time.Minute
	OAuthRequestTimeout      = 30 * time.Second
	oauthMaxResponseBytes    = 1 << 20
)

// JWK 是 P-256 DPoP 私钥的 JWK 表示（会随账号凭据持久化，供后续刷新复用）。
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

// OAuthSession 是一次 CodeArts OAuth 登录的服务端状态（含一次性 PKCE 绑定与 ticket secret）。
type OAuthSession struct {
	State         string
	CodeVerifier  string
	CodeChallenge string
	RedirectURI   string
	TicketID      string
	Secret        string
	DPoPJWK       JWK
	ExpiresAt     time.Time
}

// OAuthTokenInfo 是换取/轮询得到的 CodeArts 凭据（含后续刷新所需的 DPoP 材料）。
type OAuthTokenInfo struct {
	AccessKey        string `json:"-"`
	SecretKey        string `json:"-"`
	SecurityToken    string `json:"-"`
	Expiration       string `json:"-"`
	RefreshToken     string `json:"-"`
	RefreshExpiresAt int64  `json:"-"`
	UserID           string `json:"-"`
	UserName         string `json:"-"`
	DomainID         string `json:"-"`
	CodeVerifier     string `json:"-"`
	ClientID         string `json:"-"`
	DPoPPrivateKey   JWK    `json:"-"`
}

// NewOAuthSession 生成 state / PKCE / DPoP 密钥 / ticket 参数并构造授权链接。
// port 为 0 时使用默认 8788；回调地址始终指向本机回环 /oauth/callback。
func NewOAuthSession(port int, now time.Time) (*OAuthSession, string, error) {
	if port <= 0 || port > 65535 {
		port = DefaultOAuthCallbackPort
	}
	if now.IsZero() {
		now = time.Now()
	}
	verifierBytes := make([]byte, 48)
	if _, err := rand.Read(verifierBytes); err != nil {
		return nil, "", err
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomHexString(16)
	ticketID := randomHexString(16)
	secret := randomHexString(16)
	jwk, err := generateDPoPKey()
	if err != nil {
		return nil, "", err
	}
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", port, OAuthRedirectPath)
	sess := &OAuthSession{
		State:         state,
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		RedirectURI:   redirectURI,
		TicketID:      ticketID,
		Secret:        secret,
		DPoPJWK:       jwk,
		ExpiresAt:     now.Add(OAuthSessionTTL),
	}
	q := url.Values{}
	q.Set("theme", "2")
	q.Set("locale", "zh-cn")
	q.Set("uri_scheme", ClientID)
	q.Set("client_id", ClientID)
	q.Set("port", strconv.Itoa(port))
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "SHA-256")
	q.Set("ticket_id", ticketID)
	q.Set("state", state)
	q.Set("plugin-name", PluginName)
	q.Set("plugin-version", PluginVersion)
	return sess, OAuthAuthorizationURL + "?" + q.Encode(), nil
}

func randomHexString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (uint(i%8) * 8))
		}
	}
	return hex.EncodeToString(b)
}

func generateDPoPKey() (JWK, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return JWK{}, fmt.Errorf("generate dpop key: %w", err)
	}
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   encodeJWKScalar(key.X),
		Y:   encodeJWKScalar(key.Y),
		D:   encodeJWKScalar(key.D),
	}, nil
}

func encodeJWKScalar(n *big.Int) string {
	return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32)))
}

func parseDPoPKey(j JWK) (*ecdsa.PrivateKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, errors.New("invalid dpop jwk")
	}
	decode := func(s string) ([]byte, error) {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil || len(raw) != 32 {
			return nil, errors.New("invalid dpop scalar")
		}
		return raw, nil
	}
	xb, err := decode(j.X)
	if err != nil {
		return nil, err
	}
	yb, err := decode(j.Y)
	if err != nil {
		return nil, err
	}
	db, err := decode(j.D)
	if err != nil {
		return nil, err
	}
	x, y, d := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb), new(big.Int).SetBytes(db)
	curve := elliptic.P256()
	if d.Sign() <= 0 || d.Cmp(curve.Params().N) >= 0 || !curve.IsOnCurve(x, y) {
		return nil, errors.New("invalid dpop key values")
	}
	wantX, wantY := curve.ScalarBaseMult(db)
	if wantX.Cmp(x) != 0 || wantY.Cmp(y) != 0 {
		return nil, errors.New("dpop key mismatch")
	}
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}, nil
}

// DPoPProof 为 token 端点的 POST 请求生成 ES256 DPoP proof。
func DPoPProof(jwk JWK, method, targetURL string, now time.Time) (string, error) {
	key, err := parseDPoPKey(jwk)
	if err != nil {
		return "", err
	}
	if now.IsZero() {
		now = time.Now()
	}
	header := map[string]any{
		"alg": "ES256",
		"typ": "dpop+jwt",
		"jwk": map[string]string{"kty": "EC", "crv": "P-256", "x": jwk.X, "y": jwk.Y},
	}
	claims := map[string]any{
		"htm": method,
		"htu": targetURL,
		"iat": now.Unix(),
		"jti": randomHexString(16),
	}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(unsigned))
	rn, sn, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	halfN := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	if sn.Cmp(halfN) > 0 {
		sn.Sub(key.Params().N, sn)
	}
	sig := make([]byte, 64)
	rn.FillBytes(sig[:32])
	sn.FillBytes(sig[32:])
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// PollOAuthTicket 轮询登录票据；尚未完成授权时返回 (nil, true, nil)。
func PollOAuthTicket(ctx context.Context, client *http.Client, sess *OAuthSession, now time.Time) (*OAuthTokenInfo, bool, error) {
	if sess == nil {
		return nil, false, errors.New("codearts oauth session nil")
	}
	if client == nil {
		client = &http.Client{Timeout: OAuthRequestTimeout}
	}
	if now.IsZero() {
		now = time.Now()
	}
	q := url.Values{}
	q.Set("ticket_id", sess.TicketID)
	q.Set("secret", sess.Secret)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OAuthTicketURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("plugin-name", PluginName)
	req.Header.Set("plugin-version", PluginVersion)
	req.Header.Set("User-Agent", "")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oauthMaxResponseBytes))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("codearts ticket poll HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
	}
	return ParseOAuthTokenResponse(raw, sess, now)
}

// ExchangeOAuthCode 用 PKCE 授权码在 STS 换取临时凭据（DPoP 签名）。
func ExchangeOAuthCode(ctx context.Context, client *http.Client, sess *OAuthSession, code string, now time.Time) (*OAuthTokenInfo, error) {
	if sess == nil {
		return nil, errors.New("codearts oauth session nil")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("codearts authorization code is empty")
	}
	if client == nil {
		client = &http.Client{Timeout: OAuthRequestTimeout}
	}
	if now.IsZero() {
		now = time.Now()
	}
	form := url.Values{}
	form.Set("client_id", ClientID)
	form.Set("code", code)
	form.Set("code_verifier", sess.CodeVerifier)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", sess.RedirectURI)
	proof, err := DPoPProof(sess.DPoPJWK, http.MethodPost, IAMTokenURL, now)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, IAMTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	req.Header.Set("User-Agent", "")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oauthMaxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("codearts token exchange HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
	}
	info, pending, err := ParseOAuthTokenResponse(raw, sess, now)
	if err != nil {
		return nil, err
	}
	if pending || info == nil {
		return nil, errors.New("codearts token response missing credentials")
	}
	return info, nil
}

// ParseOAuthTokenResponse 解析 ticket / token 响应；无凭据信封时返回 pending=true。
func ParseOAuthTokenResponse(raw []byte, sess *OAuthSession, now time.Time) (*OAuthTokenInfo, bool, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, false, errors.New("empty codearts oauth response")
	}
	var wire struct {
		Credentials  json.RawMessage `json:"credentials"`
		Credential   json.RawMessage `json:"credential"`
		RefreshToken *string         `json:"refresh_token"`
		Error        json.RawMessage `json:"error"`
		UserID       string          `json:"user_id"`
		UserName     string          `json:"user_name"`
		DomainID     string          `json:"domain_id"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, false, fmt.Errorf("invalid codearts oauth response: %w", err)
	}
	if len(wire.Error) > 0 && string(wire.Error) != "null" && string(wire.Error) != `""` {
		return nil, false, errors.New("codearts oauth rejected: " + truncate(string(wire.Error), 200))
	}
	if len(wire.Credentials) == 0 && len(wire.Credential) == 0 {
		return nil, true, nil
	}
	var creds struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SecurityToken   string `json:"security_token"`
		Expiration      string `json:"expiration"`
	}
	if len(wire.Credentials) > 0 && string(wire.Credentials) != "null" {
		if err := json.Unmarshal(wire.Credentials, &creds); err != nil {
			return nil, false, errors.New("invalid codearts credentials envelope")
		}
	}
	if creds.SecurityToken == "" && len(wire.Credential) > 0 && string(wire.Credential) != "null" {
		var legacy struct {
			Access        string `json:"access"`
			Secret        string `json:"secret"`
			SecurityToken string `json:"securitytoken"`
			ExpiresAt     string `json:"expires_at"`
		}
		if err := json.Unmarshal(wire.Credential, &legacy); err != nil {
			return nil, false, errors.New("invalid codearts credential envelope")
		}
		creds.AccessKeyID = legacy.Access
		creds.SecretAccessKey = legacy.Secret
		creds.SecurityToken = legacy.SecurityToken
		creds.Expiration = legacy.ExpiresAt
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" || creds.SecurityToken == "" {
		return nil, true, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if _, err := ParseISO(creds.Expiration); err != nil {
		return nil, false, errors.New("invalid codearts credential expiration")
	}
	info := &OAuthTokenInfo{
		AccessKey:     creds.AccessKeyID,
		SecretKey:     creds.SecretAccessKey,
		SecurityToken: creds.SecurityToken,
		Expiration:    creds.Expiration,
		UserID:        strings.TrimSpace(wire.UserID),
		UserName:      strings.TrimSpace(wire.UserName),
		DomainID:      strings.TrimSpace(wire.DomainID),
		ClientID:      ClientID,
	}
	if wire.RefreshToken != nil {
		info.RefreshToken = strings.TrimSpace(*wire.RefreshToken)
		if info.RefreshToken != "" {
			info.RefreshExpiresAt = jwtExpiry(info.RefreshToken)
			// 上游 STS 顶层不带身份字段；华为真实账号身份（principal_id /
			// account_id / account_name）编码在 refresh_token JWT 的
			// user_profile 里，这里反解回填，缺项时才覆盖顶层值。
			if p := parseUserProfileFromRefreshToken(info.RefreshToken); p != nil {
				if info.UserID == "" {
					info.UserID = p.PrincipalID
				}
				if info.UserName == "" {
					info.UserName = p.AccountName
				}
				if info.DomainID == "" {
					info.DomainID = p.AccountID
				}
			}
		}
	}
	if sess != nil {
		info.CodeVerifier = sess.CodeVerifier
		info.DPoPPrivateKey = sess.DPoPJWK
	}
	return info, false, nil
}

// CST 是华为云返回的无时区时间戳所使用的时区（Asia/Shanghai，UTC+8）。
// STS 的 expiration 常见两种形态：带 Z / +08:00 的 RFC3339，或裸墙钟
// "2006-01-02 15:04:05"。裸墙钟必须按 CST 解析，否则会被误当成 UTC、
// 到期时间晚 8 小时，ExpiresSoon 永不触发——这正是自动续期失效的根因之一。
var cst = time.FixedZone("CST", 8*3600)

// ParseISO 解析 CodeArts 的时间戳，兼容：
//   - RFC3339（带 Z 或 +08:00 偏移，保留其原有时刻）
//   - "2006-01-02T15:04:05"（无时区，按 CST）
//   - "2006-01-02 15:04:05"（无时区，按 CST）
//   - "2006-01-02"（日期，按 CST 零点）
func ParseISO(s string) (time.Time, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return time.Time{}, errors.New("empty time string")
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	} {
		if hasZone(layout) {
			if d, err := time.Parse(layout, t); err == nil {
				return d, nil
			}
			continue
		}
		if d, err := time.ParseInLocation(layout, t, cst); err == nil {
			return d, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized codearts time %q", s)
}

// hasZone 判断布局是否已内建时区信息（含 Z07:00 段），决定用 Parse 还是 ParseInLocation。
func hasZone(layout string) bool {
	return strings.Contains(layout, "Z07:00") || strings.Contains(layout, "Z0700")
}

// tokenEndpoint 是 STS 令牌端点，默认 IAMTokenURL；测试中可替换为本地服务器。
var tokenEndpoint = IAMTokenURL

// RefreshOAuthToken 用 refresh_token + 账号级 DPoP 私钥在 STS 换取新的临时凭据。
// CodeArts 的 refresh_token 是单次使用（rotating）：上游会同时返回新的
// refresh_token，调用方必须把新值一并写回，否则下一次刷新会复用已消费的
// token 而永远失败。
func RefreshOAuthToken(ctx context.Context, client *http.Client, req RefreshRequest, now time.Time) (*OAuthTokenInfo, error) {
	if strings.TrimSpace(req.RefreshToken) == "" {
		return nil, errors.New("codearts refresh_token is empty")
	}
	if req.DPoPPrivateKey.Kty == "" {
		return nil, errors.New("codearts dpop private key is empty")
	}
	if client == nil {
		client = &http.Client{Timeout: OAuthRequestTimeout}
	}
	if now.IsZero() {
		now = time.Now()
	}
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		clientID = ClientID
	}
	form := url.Values{}
	form.Set("client_id", clientID)
	if v := strings.TrimSpace(req.CodeVerifier); v != "" {
		form.Set("code_verifier", v)
	}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", req.RefreshToken)

	proof, err := DPoPProof(req.DPoPPrivateKey, http.MethodPost, tokenEndpoint, now)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Accept", "application/json")
	hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hreq.Header.Set("DPoP", proof)
	hreq.Header.Set("User-Agent", "")
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, oauthMaxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("codearts token refresh HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
	}
	sess := &OAuthSession{CodeVerifier: req.CodeVerifier, DPoPJWK: req.DPoPPrivateKey}
	info, pending, err := ParseOAuthTokenResponse(raw, sess, now)
	if err != nil {
		return nil, err
	}
	if pending || info == nil {
		return nil, errors.New("codearts refresh response missing credentials")
	}
	// rotating refresh_token：上游未回传时保留旧值，避免丢失续期能力。
	if strings.TrimSpace(info.RefreshToken) == "" {
		info.RefreshToken = req.RefreshToken
		info.RefreshExpiresAt = req.RefreshExpiresAt
	}
	return info, nil
}

// RefreshRequest 是执行 STS 续期所需的最小凭据集合。
type RefreshRequest struct {
	RefreshToken     string
	RefreshExpiresAt int64
	CodeVerifier     string
	ClientID         string
	DPoPPrivateKey   JWK
}

func jwtExpiry(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return 0
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp <= 0 {
		return 0
	}
	return claims.Exp
}

// codeartsUserProfile 是华为 refresh_token JWT 中 user_profile 字段反解后的身份信息。
// principal_id 即华为 IAM 用户 ID（用于派生会话身份，跨设备稳定）；
// account_id 是华为账号（domain）ID；account_name 是账号名。
type codeartsUserProfile struct {
	PrincipalID string
	AccountID   string
	AccountName string
}

// parseUserProfileFromRefreshToken 从 refresh_token JWT 的 user_profile（base64 JSON）中
// 提取华为真实账号身份。JWT 或内嵌字段缺失/无法解析时返回 nil。
func parseUserProfileFromRefreshToken(token string) *codeartsUserProfile {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims struct {
		UserProfile string `json:"user_profile"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	up := strings.TrimSpace(claims.UserProfile)
	if up == "" {
		return nil
	}
	profRaw, err := base64.StdEncoding.DecodeString(strings.TrimRight(up, "="))
	if err != nil {
		// user_profile 也可能是 URL-safe base64。
		profRaw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(up, "="))
		if err != nil {
			return nil
		}
	}
	var prof struct {
		PrincipalID string `json:"principal_id"`
		AccountID   string `json:"account_id"`
		AccountName string `json:"account_name"`
	}
	if json.Unmarshal(profRaw, &prof) != nil {
		return nil
	}
	if prof.PrincipalID == "" && prof.AccountID == "" && prof.AccountName == "" {
		return nil
	}
	return &codeartsUserProfile{
		PrincipalID: strings.TrimSpace(prof.PrincipalID),
		AccountID:   strings.TrimSpace(prof.AccountID),
		AccountName: strings.TrimSpace(prof.AccountName),
	}
}
