package dbdata_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/session"
)

func TestSetPolicyErrorMessages(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)

	valid := func() *dbdata.Policy {
		return &dbdata.Policy{PolicyRules: session.PolicyRules{
			Name:         "policy-validate",
			Status:       1,
			ClientDns:    []dbdata.ValData{{Val: "8.8.8.8"}},
			RouteInclude: nil, // 默认路由
		}}
	}
	// 非默认路由，用于绕过「默认路由必须设 DNS」的前置检查
	splitRoute := func(p *dbdata.Policy) {
		p.RouteInclude = []dbdata.ValData{{Val: "10.0.0.0/8"}}
	}

	cases := []struct {
		name    string
		mutate  func(*dbdata.Policy)
		wantErr string
		exact   bool
	}{
		{"名称为空", func(p *dbdata.Policy) { p.Name = "" }, "策略名称不能为空", true},
		{"下行带宽为负", func(p *dbdata.Policy) { p.Bandwidth = -1 }, "下行带宽不能小于0", true},
		{"上行带宽为负", func(p *dbdata.Policy) { p.BandwidthUp = -1 }, "上行带宽不能小于0", true},
		{"流量配额为负", func(p *dbdata.Policy) { p.TrafficQuota = -1 }, "流量配额不能小于0", true},
		{"重置周期非法", func(p *dbdata.Policy) { p.TrafficReset = "bogus" }, "流量配额重置周期错误，可选: daily/weekly/monthly", true},
		{"包含路由格式错", func(p *dbdata.Policy) { p.RouteInclude = []dbdata.ValData{{Val: "not-a-cidr"}} }, "RouteInclude 错误", false},
		{"排除路由格式错", func(p *dbdata.Policy) { p.RouteExclude = []dbdata.ValData{{Val: "not-a-cidr"}} }, "RouteExclude 错误", false},
		{"ACL 网段格式错", func(p *dbdata.Policy) {
			p.LinkAcl = []dbdata.GroupLinkAcl{{Val: "not-a-cidr", Port: "80"}}
		}, "GroupLinkAcl 错误", false},
		{"ACL 端口格式错", func(p *dbdata.Policy) {
			p.LinkAcl = []dbdata.GroupLinkAcl{{Val: "192.168.1.0/24", Port: "abc"}}
		}, "格式错误", false},
		{"DNS IP 非法", func(p *dbdata.Policy) { p.ClientDns = []dbdata.ValData{{Val: "999.1.1.1"}} }, "DNS IP 错误", true},
		{"默认路由缺 DNS", func(p *dbdata.Policy) { p.ClientDns = nil }, "默认路由，必须设置一个DNS", true},
		{"包含排除域名并存", func(p *dbdata.Policy) {
			p.DsIncludeDomains, p.DsExcludeDomains = "a.com", "b.com"
		}, "包含/排除域名不能同时填写", true},
		{"默认路由设包含域名", func(p *dbdata.Policy) { p.DsIncludeDomains = "a.com" }, "不允许设置", false},
		{"FakeDNS 缺上游", func(p *dbdata.Policy) {
			splitRoute(p)
			p.ClientDns = nil
			p.EnableFakeDNS = true
		}, "必须配置 FakeDNS 上游 DNS", false},
		{"FakeDNS 上游格式错", func(p *dbdata.Policy) {
			p.EnableFakeDNS = true
			p.FakeDNSUpstream = "not-an-ip"
			p.FakeDNSInclude = "a.com"
		}, "FakeDNS 上游 DNS 格式错误（应为 IP[:port]）", true},
		{"FakeDNS 包含排除并存", func(p *dbdata.Policy) {
			p.EnableFakeDNS = true
			p.FakeDNSInclude, p.FakeDNSExclude = "a.com", "b.com"
		}, "FakeDNS 包含/排除域名不能同时填写", true},
		{"FakeDNS 域名都为空", func(p *dbdata.Policy) {
			p.EnableFakeDNS = true
			p.FakeDNSUpstream = "1.1.1.1"
		}, "必须至少填写", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ast := assert.New(t)
			p := valid()
			c.mutate(p)
			err := dbtest.DB(t).Policies.SetPolicy(p)
			if !ast.Error(err, "应被校验拒绝") {
				return
			}
			if c.exact {
				ast.Equal(c.wantErr, err.Error())
			} else {
				ast.Contains(err.Error(), c.wantErr)
			}
		})
	}
}

func TestSetPolicyNormalization(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	p := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "policy-norm", Status: 1, ClientDns: []dbdata.ValData{{Val: " 8.8.8.8 "}}, TrafficQuota: 100}}
	ast.NoError(dbtest.DB(t).Policies.SetPolicy(p))

	ast.Equal("monthly", p.TrafficReset, "配额>0 且周期为空时应补 monthly")
	if ast.Len(p.ClientDns, 1) {
		ast.Equal("8.8.8.8", p.ClientDns[0].Val, "DNS 应被 trim")
	}
	ast.False(p.UpdatedAt.IsZero(), "应写入更新时间")
}

func seedApplyPolicy(t *testing.T, name string, status int8) int {
	t.Helper()
	p := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: name, Status: status, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	if err := dbtest.DB(t).Policies.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	return p.Id
}

func seedApplyGroup(t *testing.T, name string, policyID int) *dbdata.Group {
	t.Helper()
	g := &dbdata.Group{Name: name, Status: 1, PolicyId: policyID}
	if err := dbtest.DB(t).Groups.SetGroup(g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPolicyGetByID(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	id := seedApplyPolicy(t, "apply-enabled", 1)
	p, err := dbtest.DB(t).Policies.GetByID(id)
	ast.NoError(err)
	ast.Equal("apply-enabled", p.Name)

	_, err = dbtest.DB(t).Policies.GetByID(999999)
	ast.ErrorIs(err, dbdata.ErrPolicyNotFound)
}

func TestGroupsSetPolicy(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	oldID := seedApplyPolicy(t, "assign-old", 1)
	newID := seedApplyPolicy(t, "assign-new", 1)
	g1 := seedApplyGroup(t, "assign-g1", oldID)
	g2 := seedApplyGroup(t, "assign-g2", oldID)

	n, err := dbtest.DB(t).Groups.SetPolicy([]int{g1.Id, g2.Id, 999999}, newID)
	ast.NoError(err)
	ast.Equal(2, n, "不存在的 ID 静默跳过，只计成功数")

	for _, id := range []int{g1.Id, g2.Id} {
		var g dbdata.Group
		ast.NoError(dbtest.Engine(t).Get("Id", id, &g))
		ast.Equal(newID, g.PolicyId)
	}
}

func TestUsersSetPolicy(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	oldID := seedApplyPolicy(t, "assign-u-old", 1)
	newID := seedApplyPolicy(t, "assign-u-new", 1)
	grp := seedApplyGroup(t, "assign-u-grp", oldID)
	u := &dbdata.User{Username: "assign-user", Status: 1, Groups: []string{grp.Name}, PolicyId: oldID}
	ast.NoError(dbtest.DB(t).Users.SetUser(u))

	n, err := dbtest.DB(t).Users.SetPolicy([]int{u.Id, 999999}, newID)
	ast.NoError(err)
	ast.Equal(1, n)

	var stored dbdata.User
	ast.NoError(dbtest.Engine(t).Get("Id", u.Id, &stored))
	ast.Equal(newID, stored.PolicyId)
}

func TestGroupsClearPolicy(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	targetID := seedApplyPolicy(t, "clear-target", 1)
	otherID := seedApplyPolicy(t, "clear-other", 1)
	mine := seedApplyGroup(t, "clear-mine", targetID)
	other := seedApplyGroup(t, "clear-other-group", otherID)

	n, err := dbtest.DB(t).Groups.ClearPolicy([]int{mine.Id, other.Id, 999999}, targetID)
	ast.NoError(err)
	ast.Equal(1, n, "只清除引用目标策略的组")

	var g1, g2 dbdata.Group
	ast.NoError(dbtest.Engine(t).Get("Id", mine.Id, &g1))
	ast.NoError(dbtest.Engine(t).Get("Id", other.Id, &g2))
	ast.Zero(g1.PolicyId)
	ast.Equal(otherID, g2.PolicyId, "引用其他策略的组不得误清")
}

func TestUsersClearPolicy(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)

	targetID := seedApplyPolicy(t, "clear-u-target", 1)
	otherID := seedApplyPolicy(t, "clear-u-other", 1)
	grp := seedApplyGroup(t, "clear-u-grp", targetID)
	mine := &dbdata.User{Username: "clear-u-mine", Status: 1, Groups: []string{grp.Name}, PolicyId: targetID}
	other := &dbdata.User{Username: "clear-u-other", Status: 1, Groups: []string{grp.Name}, PolicyId: otherID}
	ast.NoError(dbtest.DB(t).Users.SetUser(mine))
	ast.NoError(dbtest.DB(t).Users.SetUser(other))

	n, err := dbtest.DB(t).Users.ClearPolicy([]int{mine.Id, other.Id, 999999}, targetID)
	ast.NoError(err)
	ast.Equal(1, n)

	var u1, u2 dbdata.User
	ast.NoError(dbtest.Engine(t).Get("Id", mine.Id, &u1))
	ast.NoError(dbtest.Engine(t).Get("Id", other.Id, &u2))
	ast.Zero(u1.PolicyId)
	ast.Equal(otherID, u2.PolicyId, "引用其他策略的用户不得误清")
}
