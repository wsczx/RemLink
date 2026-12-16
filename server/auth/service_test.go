package auth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// 测试用数据源：全部为内存 fake，不碰 Engine
func testServiceSources(users map[string]LoginUser, groups map[string]json.RawMessage, disabled ...string) *Sources {
	enabled := map[string]bool{}
	for name := range groups {
		enabled[name] = true
	}
	for _, name := range disabled {
		enabled[name] = false
	}
	return buildSources(
		&fakeUsers{users: users},
		&fakeGroups{profiles: groups, enabled: enabled},
		nil,
		nil,
	)
}

// 注册一个恒通过的桩认证器
func registerStub(name string) {
	if Registry.IsRegistered(name) {
		return
	}
	n := name
	registerTestAuthenticator(n, func() Authenticator { return &stubAuth{name: n} })
}

type stubAuth struct {
	NopChallenger
	name string
}

func (a *stubAuth) Name() string { return a.name }

func (a *stubAuth) Authenticate(*Context) (StepResult, error) {
	return StepPass, nil
}

func TestServiceAuthenticate_PassesForGroupWithoutLocalRecord(t *testing.T) {
	registerStub("test_noop_group")

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"group-b": json.RawMessage(`{"step":[{"type":"test_noop_group"}]}`)},
	))

	result := svc.Authenticate(svc.NewContext(&ConnInfo{Username: "external-user", Password: "testpass123", GroupName: "group-b"}))
	assert.Equal(t, StepPass, result.Result)
	assert.NoError(t, result.Err)
}

func TestServiceAuthenticate_DisabledGroup(t *testing.T) {
	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"disabled_group": json.RawMessage(`{"step":[{"type":"local"}]}`)},
		"disabled_group",
	))

	result := svc.Authenticate(svc.NewContext(&ConnInfo{Username: "testuser", Password: "testpass123", GroupName: "disabled_group"}))
	assert.Equal(t, StepFail, result.Result)
	assert.NotNil(t, result.Err)
	assert.Contains(t, result.Err.Error(), "已禁用")
}

func TestServiceCertAutoAuth_DisabledGroup(t *testing.T) {
	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"disabled_cert_group": json.RawMessage(`{"step":[{"type":"cert"}]}`)},
		"disabled_cert_group",
	))

	assert.False(t, svc.CertAutoAuth("disabled_cert_group"))
}

func TestServiceSSOType(t *testing.T) {
	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"sso-group": json.RawMessage(`{"step":[{"type":"wxwork"}]}`)},
	))

	assert.Equal(t, "wxwork", svc.SSOType("sso-group"))
	assert.Equal(t, "", svc.SSOType("missing-group"))
}

// 恢复时复核用户状态：已禁用即拒绝
func TestServiceReloadAndCheckUser(t *testing.T) {
	registerStub("test_resume_group")

	svc := NewService(testServiceSources(
		map[string]LoginUser{"resumecheck": {Status: 1, Nickname: "u", Groups: []string{"default"}}},
		map[string]json.RawMessage{"default": json.RawMessage(`{"step":[{"type":"test_resume_group"}]}`)},
	))

	ctx := &Context{Conn: ConnInfo{Username: "resumecheck", GroupName: "default"}}
	assert.NoError(t, svc.reloadAndCheckUser(ctx))
	assert.NotNil(t, ctx.UserInfo, "应刷新 UserInfo")

	ctxNoRec := &Context{Conn: ConnInfo{Username: "never-synced", GroupName: "default"}}
	assert.NoError(t, svc.reloadAndCheckUser(ctxNoRec), "未同步的三方用户应放行")

	assert.NoError(t, svc.reloadAndCheckUser(&Context{}), "用户名为空应跳过")

	disabled := NewService(testServiceSources(
		map[string]LoginUser{"resumecheck": {Status: 2}},
		map[string]json.RawMessage{"default": json.RawMessage(`{"step":[{"type":"test_resume_group"}]}`)},
	))
	err := disabled.reloadAndCheckUser(&Context{Conn: ConnInfo{Username: "resumecheck"}})
	assert.Error(t, err, "停用用户必须被拒绝")
	assert.Contains(t, err.Error(), "禁用")

	past := time.Now().AddDate(-1, 0, 0)
	expired := NewService(testServiceSources(
		map[string]LoginUser{"resumecheck": {Status: 1, LimitTime: &past}},
		map[string]json.RawMessage{"default": json.RawMessage(`{"step":[{"type":"test_resume_group"}]}`)},
	))
	err = expired.reloadAndCheckUser(&Context{Conn: ConnInfo{Username: "resumecheck"}})
	assert.Error(t, err, "过期用户必须被拒绝")
	assert.Contains(t, err.Error(), "过期")
}

func TestServiceChallengeSemantics(t *testing.T) {
	svc := NewService(testServiceSources(map[string]LoginUser{}, map[string]json.RawMessage{}))
	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "g"})

	assert.False(t, svc.HasPendingChallenge(ctx), "新会话不应被视为断点恢复")

	ctx.SetChallengeStep("otp")
	assert.True(t, svc.HasPendingChallenge(ctx), "写入挂起步骤后应视为断点恢复")
}
