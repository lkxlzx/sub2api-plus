//go:build unit

package codearts

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// 金标准向量：期望值由独立的 Python 实现按参考签名器语义计算
// （含 x-sdk-content-sha256，CanonicalHeaders 尾部双换行）。
func TestSignRequestGolden(t *testing.T) {
	const rawURL = "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions"
	body := []byte(`{"model":"glm-5.3","messages":[{"role":"user","content":"hi"}]}`)
	headers := map[string]string{
		"content-type": "application/json",
		"x-sdk-date":   "20261215T090000Z",
		"app-id":       "CodeAgent3.0",
	}
	out, err := SignRequest("AKEXAMPLE", "SKEXAMPLE", "STS-TOKEN-123", "POST", rawURL, body, headers)
	require.NoError(t, err)

	const wantAuth = "SDK-HMAC-SHA256 Access=AKEXAMPLE, SignedHeaders=app-id;content-type;host;x-sdk-content-sha256;x-sdk-date;x-security-token, Signature=626571dfdeb4358ad171f2101de8b65f1604706e487009a0791c3319a9b9732d"
	require.Equal(t, wantAuth, out["Authorization"])
	require.Equal(t, "snap-access.cn-north-4.myhuaweicloud.com", out["host"])
	require.Equal(t, "STS-TOKEN-123", out["x-security-token"])
	require.Equal(t, sha256Hex(body), out["x-sdk-content-sha256"])
	// 传入的基础头小写化保留
	require.Equal(t, "CodeAgent3.0", out["app-id"])
}

func TestSignRequestQuirks(t *testing.T) {
	u, err := url.Parse("https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions")
	require.NoError(t, err)
	// 坑 1：CanonicalURI 逐段编码并强制补尾斜杠
	require.Equal(t, "/api/v2/chat/completions/", canonicalURI(u))

	headers := map[string]string{"content-type": "application/json", "x-sdk-date": "20261215T090000Z"}
	out, err := SignRequest("AK", "SK", "", "POST", u.String(), []byte(`{}`), headers)
	require.NoError(t, err)
	require.NotContains(t, out, "x-security-token")
	require.Equal(t, sha256Hex([]byte(`{}`)), out["x-sdk-content-sha256"])

	// 参考签名器按请求体字节哈希（不区分方法）；GET 带 body 与空 body 签名不同
	outGet, err := SignRequest("AK", "SK", "", "GET", u.String(), []byte(`ignored-body`), headers)
	require.NoError(t, err)
	outGetEmpty, err := SignRequest("AK", "SK", "", "GET", u.String(), nil, headers)
	require.NoError(t, err)
	require.NotEqual(t, outGet["Authorization"], outGetEmpty["Authorization"])
}

func TestCanonicalQuerySortedAndEncoded(t *testing.T) {
	u, err := url.Parse("https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions?b=2&a=1&a=0&c=x y")
	require.NoError(t, err)
	require.Equal(t, "a=0&a=1&b=2&c=x%20y", canonicalQuery(u))

	u2, _ := url.Parse("https://h/x")
	require.Equal(t, "", canonicalQuery(u2))
}

func TestJsURLEncodeKeepsOnlyUnreserved(t *testing.T) {
	require.Equal(t, "aZ09-_.~", jsURLEncode("aZ09-_.~"))
	require.Equal(t, "%20%2F%24%26%2B%2C%3A%3B%3D%40", jsURLEncode(" /$&+,:;=@"))
	require.Equal(t, "%E4%B8%AD", jsURLEncode("中"))
	require.True(t, strings.HasPrefix(jsURLEncode("中"), "%E4%B8%AD"))
}
