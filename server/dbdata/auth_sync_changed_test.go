package dbdata

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/session"
)

// 验证外部同步返回被新增/更新的用户名，供上层失效缓存
func TestSyncUsersReturnsChanged(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	p := &Policy{PolicyRules: session.PolicyRules{Name: "sync-changed-policy", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}}}
	require.NoError(t, testDB(t).Policies.SetPolicy(p))
	g := &Group{Name: "sync-changed-group", Status: 1, PolicyId: p.Id}
	require.NoError(t, testDB(t).Groups.SetGroup(g))
	remote := map[string]RemoteUser{
		"sync-user-a": {ID: "sync-user-a", Name: "用户A"},
		"sync-user-b": {ID: "sync-user-b", Name: "用户B"},
	}

	changed, err := syncUsers(testDB(t).Users, g, "wxwork", "企微", remote, true, nil, false)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"sync-user-a", "sync-user-b"}, changed, "新增用户应出现在变更列表")

	// 再次同步：更新用户，仍应返回变更列表
	remote["sync-user-a"] = RemoteUser{ID: "sync-user-a", Name: "用户A改名"}
	changed, err = syncUsers(testDB(t).Users, g, "wxwork", "企微", remote, true, nil, false)
	require.NoError(t, err)
	assert.Contains(t, changed, "sync-user-a", "更新用户应出现在变更列表")

	// 移除用户：失联用户应出现在变更列表
	delete(remote, "sync-user-b")
	changed, err = syncUsers(testDB(t).Users, g, "wxwork", "企微", remote, true, nil, false)
	require.NoError(t, err)
	assert.Contains(t, changed, "sync-user-b", "失联用户应出现在变更列表")
}

// 不需要 OTP 的用户，字段无变化时不应反复生成 secret 并进入 changed
func TestSyncUsersNoOTPNoSpuriousChange(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	p := &Policy{PolicyRules: session.PolicyRules{Name: "sync-no-otp-policy", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}}}
	require.NoError(t, testDB(t).Policies.SetPolicy(p))
	g := &Group{Name: "sync-no-otp-group", Status: 1, PolicyId: p.Id}
	require.NoError(t, testDB(t).Groups.SetGroup(g))
	remote := map[string]RemoteUser{
		"no-otp-user": {ID: "no-otp-user", Name: "无OTP用户"},
	}

	changed, err := syncUsers(testDB(t).Users, g, "wxwork", "企微", remote, false, nil, false)
	require.NoError(t, err)
	assert.Contains(t, changed, "no-otp-user", "首次同步应新增用户")

	// 手动清空 secret，模拟"不需要 OTP 的用户没有 secret"的合法状态
	u := &User{}
	require.NoError(t, testDB(t).Users.GetByUsername("no-otp-user", u))
	u.OtpSecret = ""
	require.NoError(t, testDB(t).Users.Save(u))

	changed, err = syncUsers(testDB(t).Users, g, "wxwork", "企微", remote, false, nil, false)
	require.NoError(t, err)
	assert.Empty(t, changed, "不需要 OTP 的用户即使 secret 为空，也不应重新生成并产生变更")
}

// 单组 panic 不影响其他组的同步
func TestSyncSourceUsersPanicIsolatedPerGroup(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	p := &Policy{PolicyRules: session.PolicyRules{Name: "panic-isolation-policy", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}}}
	require.NoError(t, testDB(t).Policies.SetPolicy(p))
	profile := json.RawMessage(`{"step":[{"type":"wxwork","provider":"dummy"}]}`)
	require.NoError(t, testDB(t).Groups.SetGroup(&Group{
		Name: "panic-group", Status: 1, PolicyId: p.Id, AuthProfile: profile,
	}))
	require.NoError(t, testDB(t).Groups.SetGroup(&Group{
		Name: "normal-group", Status: 1, PolicyId: p.Id, AuthProfile: profile,
	}))

	src := syncSource{
		authType: "wxwork",
		name:     "企微",
		resolve: func(g *Group) (bool, func(*Group) ([]string, error), error) {
			if g.Name == "panic-group" {
				panic("构造的同步 panic")
			}
			return true, func(*Group) ([]string, error) {
				return []string{"normal-user"}, nil
			}, nil
		},
	}

	changed := syncSourceUsers(testDB(t), src)
	assert.Contains(t, changed, "normal-user", "panic 组不应阻断后续组同步")
}
