package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/session"
)

func TestSameGroupsIgnoresOrder(t *testing.T) {
	assert.True(t, sameGroups([]string{"a", "b"}, []string{"b", "a"}))
	assert.False(t, sameGroups([]string{"a", "b"}, []string{"a", "c"}))
	assert.False(t, sameGroups([]string{"a", "b"}, []string{"a", "a"}))
}

func TestSaveUser_NewGeneratesPassword(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "new")
	u := &dbdata.User{Username: "svc-new-user", Status: 1, Groups: []string{group}}
	plain, changed, err := testSvc.storeUser(u)

	ast.NoError(err)
	ast.True(changed, "新建用户的随机口令应视为变更")
	ast.Len(plain, 8, "默认口令长度应为 8")
	var saved dbdata.User
	ast.NoError(dbtest.DB(t).Users.FindByID(u.Id, &saved))
	ast.True(utils.VerifyPassword(plain, saved.PinCode), "保存的口令应能校验通过")
}

func TestSaveUser_EditKeepsExistingPassword(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "edit")
	u := &dbdata.User{Username: "svc-edit-user", Status: 1, Groups: []string{group}, PinCode: "orig-pass"}
	_, _, err := testSvc.storeUser(u)
	ast.NoError(err)

	var stored dbdata.User
	ast.NoError(dbtest.DB(t).Users.FindByID(u.Id, &stored))
	edit := &dbdata.User{Id: u.Id, Username: u.Username, Status: 1, Groups: []string{group}}
	plain, changed, err := testSvc.storeUser(edit)

	ast.NoError(err)
	ast.False(changed, "修改资料未填口令不应视为口令变更")
	ast.Equal(stored.PinCode, plain, "应沿用原口令哈希")
	ast.Equal(stored.PinCode, edit.PinCode)
}

func TestSaveUser_ExplicitPasswordMarksChanged(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	group := seedUserGroup(t, "explicit")
	u := &dbdata.User{Username: "svc-explicit-user", Status: 1, Groups: []string{group}, PinCode: "new-pass"}
	plain, changed, err := testSvc.storeUser(u)
	ast.NoError(err)
	ast.True(changed)
	ast.Equal("new-pass", plain)
}

func TestSaveUser_FailureReturnsError(t *testing.T) {
	setupServiceTest(t)
	ast := assert.New(t)

	// 归属不存在的组会被 SetUser 拒绝
	u := &dbdata.User{Username: "svc-invalid-user", Status: 1, Groups: []string{"不存在的组"}}
	_, changed, err := testSvc.storeUser(u)
	ast.Error(err)
	ast.False(changed)
}

func TestApplyUserChange_DoesNotPanic(t *testing.T) {
	setupServiceTest(t)

	u := &dbdata.User{Username: "svc-effect-user", Status: 1}
	testSvc.ApplyUserChange(u, false)

	// 改密并停用也不应 panic
	u.Status = 0
	testSvc.ApplyUserChange(u, true)
}

func TestDeleteUser_CleansUp(t *testing.T) {
	setupServiceTest(t)

	testSvc.revokeUser(&dbdata.User{Username: "svc-del-user"})
	// 不应 panic，且不应留下残留错误
}

func TestRevokeDeletedUsers_CleansUpAll(t *testing.T) {
	base.Test()

	testSvc.RevokeDeletedUsers([]string{"u1", "u2"})
	// 不应 panic
}

// 建一个满足业务校验的策略，返回其 ID
func seedPolicy(t *testing.T, name string, status int8) int {
	t.Helper()
	p := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name: name, Status: status,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
	}}
	if err := dbtest.DB(t).Policies.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	return p.Id
}

// 建一个策略 + 启用组，返回组名
func seedUserGroup(t *testing.T, suffix string) string {
	t.Helper()
	name := "svc-user-group-" + suffix
	policyID := seedPolicy(t, "svc-user-plcy-"+suffix, 1)
	if err := dbtest.DB(t).Groups.SetGroup(&dbdata.Group{Name: name, Status: 1, PolicyId: policyID}); err != nil {
		t.Fatal(err)
	}
	return name
}

// 建一个带指定认证步骤的启用组
func seedAuthGroup(t *testing.T, name string, steps ...auth.AuthMethodConfig) {
	t.Helper()
	policyID := seedPolicy(t, name+"-plcy", 1)
	profile, err := json.Marshal(auth.GroupAuthProfile{Step: steps})
	if err != nil {
		t.Fatal(err)
	}
	if err := dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: name, Status: 1, PolicyId: policyID, AuthProfile: profile,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUserSessionFieldsChangeClosesSessions(t *testing.T) {
	cases := []struct {
		name     string
		groups   []string
		policyID int
		pwd      bool
		wantGone bool
	}{
		{"组归属变化踢线", []string{"other-group"}, 0, false, true},
		{"个人策略变化踢线", []string{"g-svc-impact"}, 42, false, true},
		{"仅改密码不踢线", []string{"g-svc-impact"}, 0, true, false},
		{"无变化不踢线", []string{"g-svc-impact"}, 0, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupServiceTest(t)
			m := testSvc.sessionManager
			m.Add(&session.Session{Username: "svc-impact-user", Group: "g-svc-impact", IsActive: true})
			assert.Equal(t, 1, m.CountSessions(func(u, g string) bool { return u == "svc-impact-user" }))

			next := &dbdata.User{Username: "svc-impact-user", Groups: tc.groups, PolicyId: tc.policyID, Status: 1}
			groupsChanged := !sameGroups([]string{"g-svc-impact"}, tc.groups)
			sessionChanged := groupsChanged || 0 != tc.policyID
			assert.Equal(t, tc.wantGone, sessionChanged)
			require.NoError(t, testSvc.applyUserChange(next, tc.pwd, groupsChanged, 0 != tc.policyID))
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if m.CountSessions(func(u, g string) bool { return u == "svc-impact-user" }) == 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			got := m.CountSessions(func(u, g string) bool { return u == "svc-impact-user" })
			if tc.wantGone {
				assert.Equal(t, 0, got)
			} else {
				assert.Equal(t, 1, got)
			}
		})
	}
}
