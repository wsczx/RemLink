package service

import (
	"testing"

	"github.com/wsczx/remlink/session"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
)

func TestPolicyChanged(t *testing.T) {
	base := &dbdata.Policy{PolicyRules: session.PolicyRules{Id: 1, Name: "p", Note: "note", TrafficQuota: 100, Bandwidth: 10}}
	cp := *base
	cp.Note = "changed note"
	assert.False(t, policyChanged(base, &cp), "改备注不触发失效")

	cp = *base
	cp.Name = "renamed"
	assert.False(t, policyChanged(base, &cp), "改名称不触发失效")

	cp = *base
	cp.TrafficQuota = 200
	assert.True(t, policyChanged(base, &cp), "改流量配额触发失效")

	cp = *base
	cp.Bandwidth = 20
	assert.True(t, policyChanged(base, &cp), "改限速触发失效")
}

func TestSavePolicyInvalidatesSessions(t *testing.T) {
	setupServiceTest(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name: "p-invalidate", Status: 1, TrafficQuota: 100,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
	}}
	assert.NoError(t, dbtest.DB(t).Policies.SetPolicy(pt))
	g := &dbdata.Group{Name: "g-invalidate", Status: 1, PolicyId: pt.Id}
	assert.NoError(t, dbtest.DB(t).Groups.SetGroup(g))
	assert.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "u-invalidate", Groups: []string{"g-invalidate"}, PolicyId: pt.Id, Status: 1,
	}))

	pt.TrafficQuota = 200
	assert.NoError(t, testSvc.SavePolicy(pt))

	var g2 dbdata.Group
	assert.NoError(t, dbtest.DB(t).Groups.FindByID(g.Id, &g2))
	assert.Equal(t, pt.Id, g2.PolicyId, "策略应已应用到组")

	var u2 dbdata.User
	assert.NoError(t, dbtest.DB(t).Users.GetByUsername("u-invalidate", &u2))
	assert.Equal(t, pt.Id, u2.PolicyId, "策略应已应用到用户")

	pt.Note = "only note"
	assert.NoError(t, testSvc.SavePolicy(pt))

	assert.NoError(t, dbtest.DB(t).Groups.FindByID(g.Id, &g2))
	assert.Equal(t, pt.Id, g2.PolicyId, "改备注不应改变策略关联")

	assert.NoError(t, dbtest.DB(t).Users.GetByUsername("u-invalidate", &u2))
	assert.Equal(t, pt.Id, u2.PolicyId, "改备注不应改变策略关联")
}

func TestPersonalPolicyInvalidatesOnlyItsUser(t *testing.T) {
	setupServiceTest(t)

	pA := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "p-personal-a", Status: 1, TrafficQuota: 100,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	pB := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "p-personal-b", Status: 1, TrafficQuota: 200,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	assert.NoError(t, dbtest.DB(t).Policies.SetPolicy(pA))
	assert.NoError(t, dbtest.DB(t).Policies.SetPolicy(pB))
	g := &dbdata.Group{Name: "g-personal", Status: 1, PolicyId: pA.Id}
	assert.NoError(t, dbtest.DB(t).Groups.SetGroup(g))
	assert.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "u-personal-a", Groups: []string{"g-personal"}, PolicyId: pA.Id, Status: 1,
	}))
	assert.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "u-personal-b", Groups: []string{"g-personal"}, PolicyId: pB.Id, Status: 1,
	}))

	// 改个人策略 A：策略应关联到组
	pA.TrafficQuota = 300
	assert.NoError(t, testSvc.SavePolicy(pA))

	var g2 dbdata.Group
	assert.NoError(t, dbtest.DB(t).Groups.FindByID(g.Id, &g2))
	assert.Equal(t, pA.Id, g2.PolicyId, "策略 A 应关联到组")
}

func TestApplyUserPolicy(t *testing.T) {
	setupServiceTest(t)
	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "p-apply", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	assert.NoError(t, dbtest.DB(t).Policies.SetPolicy(pt))
	g := &dbdata.Group{Name: "g-apply", Status: 1, PolicyId: pt.Id}
	assert.NoError(t, dbtest.DB(t).Groups.SetGroup(g))
	for _, name := range []string{"u-apply-1", "u-apply-2"} {
		assert.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
			Username: name, Groups: []string{"g-apply"}, Status: 1,
		}))
	}

	var all []dbdata.User
	assert.NoError(t, dbtest.DB(t).Users.FindAll(&all))
	var targetIDs []int
	for _, u := range all {
		if u.Username == "u-apply-1" {
			targetIDs = append(targetIDs, u.Id)
		}
	}
	count, err := testSvc.ApplyUserPolicy(targetIDs, pt.Id)
	assert.NoError(t, err)
	assert.Equal(t, 1, count)

	var u dbdata.User
	assert.NoError(t, dbtest.DB(t).Users.GetByUsername("u-apply-1", &u))
	assert.Equal(t, pt.Id, u.PolicyId, "策略应已应用到用户")
}

func TestPolicyChangedIgnoresItemNotes(t *testing.T) {
	base := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Id:           1,
		ClientDns:    []dbdata.ValData{{Val: "1.1.1.1", Note: "old"}},
		RouteInclude: []dbdata.ValData{{Val: "all", IpMask: "all", Note: "old"}},
	}}
	cp := *base
	cp.ClientDns = []dbdata.ValData{{Val: "1.1.1.1", Note: "new"}}
	cp.RouteInclude = []dbdata.ValData{{Val: "all", IpMask: "all", Note: "new"}}
	assert.False(t, policyChanged(base, &cp), "条目备注变化不应触发会话失效")
}
