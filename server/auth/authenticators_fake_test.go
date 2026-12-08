package auth

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

func fakeAuthContext() *Context {
	return &Context{
		Sources: &Sources{
			Users:        &fakeUsers{users: map[string]LoginUser{}},
			Groups:       &fakeGroups{profiles: map[string]json.RawMessage{}, enabled: map[string]bool{}},
			Providers:    &fakeProviders{cfg: map[string]map[string]any{}},
			Certificates: &fakeCertificates{trusted: map[string]bool{}},
		},
	}
}

func TestFakeAuthenticatorLocal(t *testing.T) {
	hash, err := utils.PasswordHash("pass1234")
	require.NoError(t, err)
	ctx := fakeAuthContext()
	ctx.Sources.Users.(*fakeUsers).users["alice"] = LoginUser{
		Username: "alice", Status: 1, Groups: []string{"staff"}, PasswordHash: hash,
	}

	ctx.Conn.Username, ctx.Conn.Password, ctx.Conn.GroupName = "alice", "pass1234", "staff"
	result, err := (&LocalAuth{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPass, result)

	ctx.Conn.Password = "wrongpass"
	result, err = (&LocalAuth{}).Authenticate(ctx)
	assert.Error(t, err)
	assert.Equal(t, StepFail, result)
}

func TestFakeAuthenticatorOTPUserMissing(t *testing.T) {
	ctx := fakeAuthContext()
	ctx.Conn.Username = "nobody"
	result, err := NewOTPAuth(nil, nil, nil).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.ErrorContains(t, err, "未在本地数据库中找到")
}

func TestFakeAuthenticatorCert(t *testing.T) {
	ctx := fakeAuthContext()
	result, err := (&CertAuth{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.ErrorContains(t, err, "客户端未提供证书")

	cert := &x509.Certificate{Subject: pkix.Name{
		CommonName: "alice", OrganizationalUnit: []string{"staff"},
	}}
	ctx.Conn.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	ctx.Conn.GroupName = "staff"

	result, err = (&CertAuth{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.ErrorContains(t, err, "证书验证失败")

	ctx.Sources.Certificates.(*fakeCertificates).trusted["alice:"] = true
	limit := time.Now().Add(time.Hour)
	ctx.Sources.Users.(*fakeUsers).users["alice"] = LoginUser{
		Username: "alice", Nickname: "Alice", Status: 1, Groups: []string{"staff"}, LimitTime: &limit,
	}
	result, err = (&CertAuth{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPass, result)
	assert.Equal(t, "alice", ctx.Identity)
	require.NotNil(t, ctx.UserInfo)
	assert.Equal(t, "alice", ctx.UserInfo.Username)
	assert.Equal(t, "Alice", ctx.UserInfo.Nickname)
	assert.Equal(t, &limit, ctx.UserInfo.LimitTime)
	assert.Equal(t, "Alice", ctx.Conn.Nickname)
}

func TestFakeAuthenticatorSMSNoPhone(t *testing.T) {
	ctx := fakeAuthContext()
	ctx.Conn.Username = "alice"
	result, err := (&SmsAuth{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.ErrorContains(t, err, "未找到用户手机号")
}

func TestFakeAuthenticatorForcePwd(t *testing.T) {
	ctx := fakeAuthContext()
	result, err := (&ForcePwd{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.Error(t, err)

	ctx.SetUserInfo(&UserInfo{Type: "local"})
	result, err = (&ForcePwd{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPass, result)

	ctx.SetUserInfo(&UserInfo{Type: "local", ForcePwd: true})
	result, err = (&ForcePwd{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPending, result)
}

func TestFakeAuthenticatorAdmin(t *testing.T) {
	orig := *base.GetCfg()
	defer base.SetCfgForTest(&orig)
	hash, err := utils.PasswordHash("adminpass")
	require.NoError(t, err)
	base.SetCfgForTest(&base.ServerConfig{AdminUser: "root", AdminPass: hash})

	ctx := fakeAuthContext()
	ctx.Conn.Username, ctx.Conn.Password = "root", "adminpass"
	result, err := (&AdminAuth{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPass, result)

	ctx.Conn.Password = "wrong"
	result, err = (&AdminAuth{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.Error(t, err)
}

func TestFakeAuthenticatorRADIUSPending(t *testing.T) {
	ctx := fakeAuthContext()
	result, err := (&RADIUSAuth{}).Authenticate(ctx)
	require.NoError(t, err)
	assert.Equal(t, StepPending, result)
}

func TestFakeAuthenticatorLDAPEmptyCredentials(t *testing.T) {
	ctx := fakeAuthContext()
	result, err := (&LDAPAuth{}).Authenticate(ctx)
	assert.Equal(t, StepFail, result)
	assert.ErrorContains(t, err, "用户名或密码为空")
}

func TestFakeAuthenticatorSSOAuthenticated(t *testing.T) {
	cases := []struct {
		name string
		auth Authenticator
	}{
		{"wxwork", &WXWorkAuth{}},
		{"feishu", &FeishuAuth{}},
		{"dingtalk", &DingtalkAuth{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := fakeAuthContext()
			sso := ctx.GetSSO()
			sso.Type = tc.name
			sso.Authenticated = true
			sso.UserID = "sso-user"

			result, err := tc.auth.Authenticate(ctx)
			require.NoError(t, err)
			assert.Equal(t, StepPass, result)
			assert.Equal(t, "sso-user", ctx.Conn.Username)
		})
	}
}
