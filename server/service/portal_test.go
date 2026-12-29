package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/webvpn"
)

func TestLoadPortalUser(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)
	group := seedUserGroup(t, "portal-load")

	active := &dbdata.User{Username: "portal-active", Status: 1, Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(active))
	got, exists, err := testSvc.LoadPortalUser("portal-active")
	ast.NoError(err)
	ast.True(exists)
	ast.Equal("portal-active", got.Username)

	// 记录不存在不是错误：外部认证首登由 ResolvePortalUser 投影
	got, exists, err = testSvc.LoadPortalUser("portal-not-exist")
	ast.NoError(err)
	ast.False(exists)
	ast.Nil(got)

	expired := &dbdata.User{Username: "portal-expired", Status: 2, Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(expired))
	_, exists, err = testSvc.LoadPortalUser("portal-expired")
	ast.True(exists)
	ast.EqualError(err, "用户已过期")

	disabled := &dbdata.User{Username: "portal-disabled", Status: 0, Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(disabled))
	_, exists, err = testSvc.LoadPortalUser("portal-disabled")
	ast.True(exists)
	ast.EqualError(err, "用户不存在或已停用")
}

func TestPortalCandidateGroups(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	seedAuthGroup(t, "cand-local", auth.AuthMethodConfig{Type: "local"})
	seedAuthGroup(t, "cand-ldap", auth.AuthMethodConfig{Type: "ldap", Provider: "ldap-test"})
	seedAuthGroup(t, "cand-wxwork", auth.AuthMethodConfig{Type: "wxwork", Provider: "wxwork-test"})

	// 本地用户：只匹配含 local 的组
	local := &dbdata.User{Username: "cand-local-user", Type: "local", Groups: []string{"cand-local", "cand-ldap"}}
	gotLocal := testSvc.PortalCandidateGroups(local, true)
	ast.Contains(gotLocal, "cand-local")
	ast.NotContains(gotLocal, "cand-ldap")

	// ldap 用户：只匹配含 ldap 的组
	ldapUser := &dbdata.User{Username: "cand-ldap-user", Type: "ldap", Groups: []string{"cand-local", "cand-ldap"}}
	gotLdap := testSvc.PortalCandidateGroups(ldapUser, true)
	ast.Contains(gotLdap, "cand-ldap")
	ast.NotContains(gotLdap, "cand-local")

	// 用户不存在：候选组取全量，且只匹配 ldap/radius
	unknown := &dbdata.User{Username: "cand-unknown", Groups: nil}
	gotUnknown := testSvc.PortalCandidateGroups(unknown, false)
	ast.Contains(gotUnknown, "cand-ldap", "外部用户首登应匹配 ldap 组")
	ast.NotContains(gotUnknown, "cand-local")

	// 已落库的 SSO 外部用户：按实际认证类型匹配候选组
	ssoUser := &dbdata.User{Username: "cand-wxwork-user", Type: "wxwork", Groups: []string{"cand-wxwork", "cand-local"}}
	gotSSO := testSvc.PortalCandidateGroups(ssoUser, true)
	ast.Contains(gotSSO, "cand-wxwork")
	ast.NotContains(gotSSO, "cand-local")

	// 已存在但无归属组：仍按本地用户口径筛全量
	noGroups := &dbdata.User{Username: "cand-no-group", Type: "local"}
	gotNoGroups := testSvc.PortalCandidateGroups(noGroups, true)
	ast.Contains(gotNoGroups, "cand-local")
	ast.NotContains(gotNoGroups, "cand-ldap")
}

func TestResolvePortalUser(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)
	group := seedUserGroup(t, "portal-external")

	existing := &dbdata.User{Username: "existing", Status: 1, Type: "local"}
	got, err := testSvc.ResolvePortalUser("existing", "g", existing, true)
	ast.NoError(err)
	ast.Same(existing, got, "已存在用户应原样返回")

	got, err = testSvc.ResolvePortalUser("new-external", group, nil, false)
	ast.NoError(err)
	ast.Equal("external", got.Type)
	ast.Equal("new-external", got.Username)
	ast.Equal([]string{group}, got.Groups)
	ast.Equal(int8(1), got.Status)

	stored := &dbdata.User{}
	ast.NoError(dbtest.DB(t).Users.GetByUsername("new-external", stored), "外部用户首登应落库")
	again, exists, err := testSvc.LoadPortalUser("new-external")
	ast.NoError(err)
	ast.True(exists)
	ast.Equal("external", again.Type)
}

func TestResolvePortalUserKeepsAuthType(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)
	group := "portal-ldap-type"
	seedAuthGroup(t, group, auth.AuthMethodConfig{Type: "ldap", Provider: "ldap-test"})

	got, err := testSvc.ResolvePortalUser("ldap-external", group, nil, false)
	ast.NoError(err)
	ast.Equal("ldap", got.Type)

	again, exists, err := testSvc.LoadPortalUser("ldap-external")
	ast.NoError(err)
	ast.True(exists)
	ast.Equal("ldap", again.Type)
	ast.Contains(testSvc.PortalCandidateGroups(again, true), group)
}

func TestPortalAuthTypeLabels(t *testing.T) {
	ast := assert.New(t)

	raw := json.RawMessage(`{"step":[{"type":"local"},{"type":"otp"}]}`)
	ast.Equal([]string{"本地密码", "动态验证码"}, portalAuthTypeLabels(raw))

	// SSO 单独成组时可解析
	ast.Equal([]string{"企微"}, portalAuthTypeLabels(json.RawMessage(`{"step":[{"type":"wxwork"}]}`)))

	ast.Nil(portalAuthTypeLabels(json.RawMessage(`不是 JSON`)))
	ast.Nil(portalAuthTypeLabels(json.RawMessage(`{"step":[]}`)), "步骤为空属非法配置")
}

func TestPortalDnsList(t *testing.T) {
	ast := assert.New(t)
	ast.Equal([]string{"8.8.8.8", "1.1.1.1"},
		portalDnsList([]dbdata.ValData{{Val: "8.8.8.8"}, {Val: ""}, {Val: "1.1.1.1"}}))
	ast.Equal([]string{}, portalDnsList(nil))
}

func TestPortalPolicyInfo(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	ast.Nil(testSvc.PortalPolicyInfo(0), "policyId<=0 时无策略信息")
	ast.Nil(testSvc.PortalPolicyInfo(-1))

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "view-plcy", Status: 1, Bandwidth: 100, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	ast.Nil(dbtest.DB(t).Policies.SetPolicy(pt))

	info := testSvc.PortalPolicyInfo(pt.Id)
	ast.NotNil(info)
	ast.Equal("view-plcy", info["name"])
	ast.Equal(100, info["bandwidth"])
}

func TestPortalGroupsDetail(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "view-grp-plcy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	ast.Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	g := &dbdata.Group{
		Name: "view-group", Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}
	ast.Nil(dbtest.DB(t).Groups.SetGroup(g))

	details := testSvc.PortalGroupsDetail([]string{"view-group", "不存在"}, 0)
	ast.Len(details, 1, "不存在的组应被跳过")
	d := details[0]
	ast.Equal("view-group", d["name"])
	ast.Equal([]string{"本地密码"}, d["auth_types"])
	ast.NotNil(d["policy"], "用户未指定策略时应带上组策略")

	// 用户自带策略时不再挂组策略
	details2 := testSvc.PortalGroupsDetail([]string{"view-group"}, pt.Id)
	ast.Len(details2, 1)
	ast.Nil(details2[0]["policy"])
}

func TestPortalUserInfo(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "view-user-plcy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	ast.Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	ast.Nil(dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "view-user-group", Status: 1, PolicyId: pt.Id,
	}))
	u := &dbdata.User{
		Username: "view-user", Nickname: "昵称", Type: "local", Status: 1,
		Groups: []string{"view-user-group"},
	}
	ast.Nil(dbtest.DB(t).Users.SetUser(u))

	info := testSvc.PortalUserInfo(u, "https://vpn.example.com:8800")
	ast.Equal(u.Id, info["id"])
	ast.Equal("view-user", info["username"])
	ast.Equal("昵称", info["name"])
	ast.Equal("https://vpn.example.com:8800", info["server_addr"])
	ast.Equal(true, info["can_change_password"])
	ast.NotNil(info["groups_detail"])
	ast.NotNil(info["dashboard"])
}

func TestCheckLocalPassword(t *testing.T) {
	ast := assert.New(t)
	u := &dbdata.User{Username: "u", PinCode: "plain-pass"}
	ast.NoError(testSvc.VerifyLocalPassword(u, "plain-pass"))
	ast.Error(testSvc.VerifyLocalPassword(u, "wrong"))
	ast.Error(testSvc.VerifyLocalPassword(u, ""), "空密码应拒绝")
}

func TestIssuePortalToken(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	u := &dbdata.User{Id: 7, Username: "token-user", Type: "local", Groups: []string{"g1"}}
	token, err := testSvc.IssuePortalToken(u)
	ast.NoError(err)
	ast.NotEmpty(token)

	data, err := testTokens.Get(token)
	ast.NoError(err)
	ast.Equal("token-user", data["portal_user"])
	ast.Equal("local", data["portal_type"])
	ast.Equal(float64(7), data["portal_user_id"])

	// 令牌应已登记，改密/停用时可批量吊销
	n, err := testTokens.RevokeSubject("token-user")
	ast.NoError(err)
	ast.GreaterOrEqual(n, 1)
}

func TestIssueClientPortalTokenOutlivesRekey(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)
	u := &dbdata.User{Id: 8, Username: "client-token-user", Type: "local", Groups: []string{"g1"}}

	clientToken, err := testSvc.IssueClientPortalToken(u)
	ast.NoError(err)
	data, err := testTokens.Get(clientToken)
	ast.NoError(err)
	ast.Equal("client-token-user", data["portal_user"])
	exp, ok := data["exp"].(float64)
	ast.True(ok)
	ast.Greater(int64(exp)-time.Now().Unix(), int64(24*time.Hour/time.Second),
		"专属客户端令牌须长于 CSTP 重协商间隔")

	portalToken, err := testSvc.IssuePortalToken(u)
	ast.NoError(err)
	data, err = testTokens.Get(portalToken)
	ast.NoError(err)
	exp, ok = data["exp"].(float64)
	ast.True(ok)
	ast.LessOrEqual(int64(exp)-time.Now().Unix(), int64(portalTokenTTL/time.Second))
}

func TestPreparePortalLogin(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "precheck")
	u := &dbdata.User{Username: "precheck-user", Status: 1, Type: "local", Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(u))

	pre, err := testSvc.PreparePortalLogin("precheck-user")
	ast.NoError(err)
	ast.True(pre.UserExists)
	ast.Equal("precheck-user", pre.User.Username)
	ast.Contains(pre.Groups, group)

	// 不存在的用户给出空壳对象，供管道尝试外部认证
	pre, err = testSvc.PreparePortalLogin("precheck-unknown")
	ast.NoError(err)
	ast.False(pre.UserExists)
	ast.Equal("precheck-unknown", pre.User.Username)
	ast.NotNil(pre.User)
}

func TestPreparePortalLoginPropagatesStateError(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "precheck-err")
	expired := &dbdata.User{Username: "precheck-expired", Status: 2, Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(expired))

	pre, err := testSvc.PreparePortalLogin("precheck-expired")
	ast.Nil(pre)
	ast.EqualError(err, "用户已过期")
}

func TestLoginByWebAuthOrchestration(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "webauth-orchestration")
	user := &dbdata.User{Username: "webauth-user", Status: 1, Type: "local", Groups: []string{group}}
	ast.NoError(dbtest.DB(t).Users.SetUser(user))

	tokens := jwt.NewTokenManager(nil)
	resolver := webvpn.NewUserResolver(dbtest.DB(t).Users)
	svc := &Service{
		tokenManager: tokens,
		users:        dbdata.NewUsers(dbtest.DB(t)),
		authSessions: webvpn.NewAuthSessions(tokens, resolver),
	}

	base.UpdateCfg(func(cfg *base.ServerConfig) { cfg.WebVpnDomain = "vpn.example.com" })
	result, err := svc.LoginByWebAuth("webauth-user", group, "1.2.3.4")
	ast.NoError(err)
	ast.NotEmpty(result.PortalToken)
	ast.NotEmpty(result.WebVPNGrant)

	grantData, err := tokens.Get(result.WebVPNGrant)
	ast.NoError(err)
	ast.Equal("webauth-user", grantData["webvpn_grant_user"])
	ast.Equal("1.2.3.4", grantData["webvpn_grant_ip"])
	portalJTI, err := svc.tokenManager.JTI(result.PortalToken)
	ast.NoError(err)
	ast.Equal(portalJTI, grantData["webvpn_grant_jti"])

	portalData, err := svc.tokenManager.Get(result.PortalToken)
	ast.NoError(err)
	ast.Equal("webauth-user", portalData["portal_user"])
}

func TestResolveSSOUserProjectsAuthGroup(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "sso-user-projection")
	svc := &Service{users: dbtest.DB(t).Users}
	user, err := svc.ResolveSSOUser("sso-new-user", "wxwork", group)
	ast.NoError(err)
	ast.Equal("wxwork", user.Type)
	ast.Equal([]string{group}, user.Groups)

	active, err := svc.ActiveUserByUsername("missing-webauth-user")
	ast.Error(err)
	ast.Nil(active)
}
