package dbtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
)

// Fixture 是契约测试所需的最小数据集
type Fixture struct {
	Sources auth.Sources

	User          string // 已存在且启用的用户
	MissingUser   string // 不存在的用户
	Group         string // 已存在且启用的组
	DisabledGroup string // 已存在但停用的组
	MissingGroup  string // 不存在的组
	Profile       string // 组认证配置（JSON）
	ProviderName  string // 已配置的 Provider
}

// Suite 对契约的每个能力做统一断言（同一套断言跑在 fake 与过渡适配器上）
func Suite(t *testing.T, f Fixture) {
	t.Run("Users.Get_存在用户返回快照", func(t *testing.T) {
		ast := assert.New(t)
		u, err := f.Sources.Users.Get(f.User)
		ast.NoError(err)
		ast.Equal(f.User, u.Username, "用户名必须回填")
		ast.NotEmpty(u.Groups, "用户应带所属组")
	})

	t.Run("Users.Get_不存在用户报错", func(t *testing.T) {
		_, err := f.Sources.Users.Get(f.MissingUser)
		assert.Error(t, err, "不存在的用户必须报错")
	})

	t.Run("Groups.Enabled_启用组为真", func(t *testing.T) {
		ok, err := f.Sources.Groups.Enabled(f.Group)
		assert.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("Groups.Enabled_停用组为假", func(t *testing.T) {
		ok, err := f.Sources.Groups.Enabled(f.DisabledGroup)
		assert.NoError(t, err)
		assert.False(t, ok, "停用组必须返回 false")
	})

	t.Run("Groups.Enabled_不存在组报错", func(t *testing.T) {
		_, err := f.Sources.Groups.Enabled(f.MissingGroup)
		assert.Error(t, err, "不存在的组必须报错")
	})

	t.Run("Groups.AuthProfile_返回组配置", func(t *testing.T) {
		raw, err := f.Sources.Groups.AuthProfile(f.Group)
		assert.NoError(t, err)
		var profile auth.GroupAuthProfile
		assert.NoError(t, json.Unmarshal(raw, &profile))
		assert.NotEmpty(t, profile.Step, "认证配置应含步骤")
	})

	t.Run("Groups.SSOUseDefaultBrowser_已配置返回真", func(t *testing.T) {
		ok, err := f.Sources.Groups.SSOUseDefaultBrowser(f.Group, "wxwork")
		assert.NoError(t, err)
		assert.True(t, ok, "配置为默认浏览器的 SSO 必须返回 true")
	})

	t.Run("Providers.Config_存在返回配置", func(t *testing.T) {
		cfg, err := f.Sources.Providers.Config(f.ProviderName, "wxwork")
		assert.NoError(t, err)
		assert.NotNil(t, cfg)
	})

	t.Run("Providers.Config_不存在报错", func(t *testing.T) {
		_, err := f.Sources.Providers.Config("no-such-provider", "wxwork")
		assert.Error(t, err, "不存在的 Provider 必须报错")
	})

	t.Run("Certificates.Trusted_未登记证书不可信", func(t *testing.T) {
		assert.False(t, f.Sources.Certificates.Trusted(selfSigned(t), "device-1"))
	})
}

// 生成一张未登记的自签证书
func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "contract-cert"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成证书失败: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	return cert
}
