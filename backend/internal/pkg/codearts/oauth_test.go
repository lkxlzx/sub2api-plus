//go:build unit

package codearts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewOAuthSessionBuildsAuthorizationURL(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	sess, authURL, err := NewOAuthSession(8788, now)
	require.NoError(t, err)
	require.NotNil(t, sess)
	require.Equal(t, "http://127.0.0.1:8788/oauth/callback", sess.RedirectURI)
	require.Len(t, sess.State, 32)
	require.Len(t, sess.TicketID, 32)
	require.Len(t, sess.Secret, 32)
	require.True(t, sess.ExpiresAt.Equal(now.Add(OAuthSessionTTL)))
	require.GreaterOrEqual(t, len(sess.CodeVerifier), 43)
	sum := sha256.Sum256([]byte(sess.CodeVerifier))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), sess.CodeChallenge)

	u, err := url.Parse(authURL)
	require.NoError(t, err)
	require.Equal(t, "https://codearts.huaweicloud.com", u.Scheme+"://"+u.Host)
	require.Equal(t, "/portal/authorize", u.Path)
	q := u.Query()
	require.Equal(t, "2", q.Get("theme"))
	require.Equal(t, "zh-cn", q.Get("locale"))
	require.Equal(t, "codearts-agent", q.Get("client_id"))
	require.Equal(t, "codearts-agent", q.Get("uri_scheme"))
	require.Equal(t, "8788", q.Get("port"))
	require.Equal(t, "SHA-256", q.Get("code_challenge_method"))
	require.Equal(t, sess.CodeChallenge, q.Get("code_challenge"))
	require.Equal(t, sess.State, q.Get("state"))
	require.Equal(t, sess.TicketID, q.Get("ticket_id"))
	require.Equal(t, "snap_AIIDE", q.Get("plugin-name"))
	require.Equal(t, "5.2.0", q.Get("plugin-version"))

	// 默认端口与 DPoP 私钥可解析
	sessDefault, _, err := NewOAuthSession(0, now)
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:8788/oauth/callback", sessDefault.RedirectURI)
	_, err = parseDPoPKey(sessDefault.DPoPJWK)
	require.NoError(t, err)
}

func TestDPoPProofVerifies(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	sess, _, err := NewOAuthSession(0, now)
	require.NoError(t, err)
	proof, err := DPoPProof(sess.DPoPJWK, "POST", IAMTokenURL, now)
	require.NoError(t, err)
	parts := strings.Split(proof, ".")
	require.Len(t, parts, 3)

	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var header struct {
		Alg string            `json:"alg"`
		Typ string            `json:"typ"`
		JWK map[string]string `json:"jwk"`
	}
	require.NoError(t, json.Unmarshal(headerRaw, &header))
	require.Equal(t, "ES256", header.Alg)
	require.Equal(t, "dpop+jwt", header.Typ)
	require.Equal(t, "P-256", header.JWK["crv"])
	require.NotContains(t, header.JWK, "d")

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims struct {
		Htm string `json:"htm"`
		Htu string `json:"htu"`
		Iat int64  `json:"iat"`
		Jti string `json:"jti"`
	}
	require.NoError(t, json.Unmarshal(claimsRaw, &claims))
	require.Equal(t, "POST", claims.Htm)
	require.Equal(t, IAMTokenURL, claims.Htu)
	require.Equal(t, now.Unix(), claims.Iat)
	require.NotEmpty(t, claims.Jti)

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Len(t, sig, 64)
	key, err := parseDPoPKey(sess.DPoPJWK)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	require.True(t, ecdsa.Verify(&key.PublicKey, digest[:], r, s))
	_ = elliptic.P256()
}

func TestParseOAuthTokenResponse(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	sess := &OAuthSession{
		CodeVerifier: "verifier",
		DPoPJWK:      JWK{Kty: "EC", Crv: "P-256", X: "x", Y: "y", D: "d"},
	}

	modern := []byte(`{"credentials":{"access_key_id":"AK1","secret_access_key":"SK1","security_token":"STS1","expiration":"2026-12-15T12:00:00Z"},"refresh_token":"RT1","user_id":"u1","user_name":"name","domain_id":"dom1"}`)
	info, pending, err := ParseOAuthTokenResponse(modern, sess, now)
	require.NoError(t, err)
	require.False(t, pending)
	require.Equal(t, "AK1", info.AccessKey)
	require.Equal(t, "SK1", info.SecretKey)
	require.Equal(t, "STS1", info.SecurityToken)
	require.Equal(t, "2026-12-15T12:00:00Z", info.Expiration)
	require.Equal(t, "RT1", info.RefreshToken)
	require.Equal(t, "u1", info.UserID)
	require.Equal(t, "name", info.UserName)
	require.Equal(t, "dom1", info.DomainID)
	require.Equal(t, "verifier", info.CodeVerifier)
	require.Equal(t, ClientID, info.ClientID)
	require.Equal(t, sess.DPoPJWK, info.DPoPPrivateKey)

	legacy := []byte(`{"credential":{"access":"AK2","secret":"SK2","securitytoken":"STS2","expires_at":"2026-12-15T12:00:00Z"}}`)
	info, pending, err = ParseOAuthTokenResponse(legacy, sess, now)
	require.NoError(t, err)
	require.False(t, pending)
	require.Equal(t, "AK2", info.AccessKey)
	require.Equal(t, "STS2", info.SecurityToken)

	// 票据尚未完成：无 credentials / credential → pending
	_, pending, err = ParseOAuthTokenResponse([]byte(`{"status":"pending"}`), sess, now)
	require.NoError(t, err)
	require.True(t, pending)

	// 显式错误被拒绝
	_, _, err = ParseOAuthTokenResponse([]byte(`{"error":"invalid_grant"}`), sess, now)
	require.Error(t, err)
}
