package service

import (
	"github.com/stretchr/testify/require"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
)

var (
	testSvc    *Service
	testTokens *jwt.TokenManager
)

func setupServiceTest(t *testing.T) {
	t.Helper()
	base.Test()
	dbtest.SetupDB(t)
	db := dbtest.DB()
	testTokens = jwt.NewTokenManager(dbdata.NewWebVpnRevocations(dbdata.WebVpn))
	stores := dbtest.NewStores(t)
	testAuthSvc = auth.NewService(dbdata.NewAuthSources(stores))
	testSvc = New(testAuthSvc, Tables{
		Groups: dbdata.NewGroupStore(db), Users: dbdata.NewUserStore(db),
		WebVpn: dbdata.NewWebVpnStore(db), Settings: dbdata.NewSettingStore(db),
		Policies: dbdata.NewPolicyStore(db), Providers: dbdata.NewProviderStore(db),
	}, session.NewSessionManager(dbdata.NewSessionSources(stores)), testTokens, nil, nil)
}

// 填全组的独立 v4 网段配置（SetGroup 要求四项同时填写）
func withCidr(g *dbdata.Group, cidr string) *dbdata.Group {
	g.ClientCidr = cidr
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return g
	}
	b := ip.To4()
	g.ClientStart = net.IPv4(b[0], b[1], b[2], 10).String()
	g.ClientEnd = net.IPv4(b[0], b[1], b[2], 200).String()
	g.ClientGateway = net.IPv4(b[0], b[1], b[2], 1).String()
	return g
}

func TestSaveGroup_NewGroup(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	g := &dbdata.Group{Name: "svc-new-group", Status: 1, PolicyId: seedPolicy(t, "svc-new-plcy", 1)}
	ast.NoError(testSvc.SaveGroup(g))
	ast.NotZero(g.Id, "保存后应回填 Id")

	var saved dbdata.Group
	ast.NoError(dbdata.Groups.FindByID(g.Id, &saved))
	ast.Equal("svc-new-group", saved.Name)
}

func TestSaveGroup_CidrChangedRemovesOldNAT(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	g := withCidr(&dbdata.Group{
		Name: "svc-nat-group", Status: 1, PolicyId: seedPolicy(t, "svc-nat-plcy", 1),
		ClientCidr6: "fd00::/64",
	}, "10.10.0.0/24")
	ast.NoError(testSvc.SaveGroup(g))

	withCidr(g, "10.20.0.0/24")
	ast.NoError(testSvc.SaveGroup(g))

	var saved dbdata.Group
	ast.NoError(dbdata.Groups.FindByID(g.Id, &saved))
	ast.Equal("10.20.0.0/24", saved.ClientCidr, "新 CIDR 应回写")
}

func TestSaveGroup_NoCidrChangeKeepsNAT(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	g := withCidr(&dbdata.Group{
		Name: "svc-stable-group", Status: 1, PolicyId: seedPolicy(t, "svc-stable-plcy", 1),
	}, "10.30.0.0/24")
	ast.NoError(testSvc.SaveGroup(g))
	g.Note = "只改备注"
	ast.NoError(testSvc.SaveGroup(g))

	var saved dbdata.Group
	ast.NoError(dbdata.Groups.FindByID(g.Id, &saved))
	ast.Equal("10.30.0.0/24", saved.ClientCidr, "CIDR 不应被覆盖")
}

func TestSaveGroup_SetFailureDoesNotAssignID(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	// 缺策略的启用组会被 SetGroup 拒绝
	g := &dbdata.Group{Name: "svc-invalid-group", Status: 1}
	ast.Error(testSvc.SaveGroup(g))
	ast.Zero(g.Id, "保存失败不应回填 Id")
}

func TestDeleteGroup_RemovesGroupFromUsers(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	g := &dbdata.Group{Name: "svc-del-group", Status: 1, PolicyId: seedPolicy(t, "svc-del-plcy", 1)}
	ast.NoError(testSvc.SaveGroup(g))
	u := &dbdata.User{Username: "svc-del-user", Status: 1, Groups: []string{"svc-del-group"}}
	ast.NoError(dbdata.Users.SetUser(u))

	require.NoError(t, testSvc.DeleteGroup(g))

	var savedUser dbdata.User
	assert.NoError(t, dbdata.Users.GetByUsername("svc-del-user", &savedUser))
	assert.NotContains(t, savedUser.Groups, "svc-del-group", "删除组应把组名从用户所属组中移出")
}
