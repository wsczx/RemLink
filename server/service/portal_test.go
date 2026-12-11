package service

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/session"
)

var testAuthSvc *auth.Service

func init() {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	session.SetPayloads(session.NewBufferPool())
	sources := &auth.Sources{
		Users:        &dbdata.AuthUsers{},
		Groups:       &dbdata.AuthGroups{},
		Providers:    &dbdata.AuthProviders{},
		Certificates: &dbdata.AuthCertificates{},
	}
	testAuthSvc = auth.NewService(sources)
	testSvc = New(testAuthSvc, nil, session.NewSessionManager(nil), testTokens, nil, nil)
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

func TestLoadPortalUser(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)
	group := seedUserGroup(t, "portal-load")

	active := &dbdata.User{Username: "portal-active", Status: 1, Groups: []string{group}}
	ast.NoError(dbdata.Users.SetUser(active))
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
	ast.NoError(dbdata.Users.SetUser(expired))
	_, exists, err = testSvc.LoadPortalUser("portal-expired")
	ast.True(exists)
	ast.EqualError(err, "用户已过期")

	disabled := &dbdata.User{Username: "portal-disabled", Status: 0, Groups: []string{group}}
	ast.NoError(dbdata.Users.SetUser(disabled))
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
	ast.NoError(dbdata.Users.GetByUsername("new-external", stored), "外部用户首登应落库")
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
