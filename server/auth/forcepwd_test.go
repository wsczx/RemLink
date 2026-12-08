package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestForcePwdLoadsUserInfoWhenMissing(t *testing.T) {
	ctx := fakeAuthContext()
	ctx.Sources.Users.(*fakeUsers).users["alice"] = LoginUser{Username: "alice", Status: 1, Type: "local", ForcePwd: true}
	ctx.Conn.Username = "alice"

	result, err := (&ForcePwd{}).Authenticate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, StepPending, result)
	assert.NotNil(t, ctx.UserInfo)
	assert.True(t, ctx.UserInfo.ForcePwd)
}

func TestForcePwdBypassesExternalUser(t *testing.T) {
	ctx := fakeAuthContext()
	ctx.SetUserInfo(&UserInfo{Username: "alice", Type: "ldap", ForcePwd: true})
	result, err := (&ForcePwd{}).Authenticate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, StepPass, result, "外部认证用户密码不在本地，强制改密应透明放行")
}

func TestForcePwdBypassesWhenNotRequired(t *testing.T) {
	ctx := fakeAuthContext()
	ctx.SetUserInfo(&UserInfo{Username: "alice", Type: "local", ForcePwd: false})
	result, err := (&ForcePwd{}).Authenticate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, StepPass, result)
}

func TestForcePwdChallengeWithoutContext(t *testing.T) {
	assert.Nil(t, (&ForcePwd{}).Challenge())
}

func TestForcePwdChallengeCarriesUsername(t *testing.T) {
	f := &ForcePwd{}
	ctx := fakeAuthContext()
	ctx.Conn.Username = "alice"
	_, _ = f.Authenticate(ctx)
	ch := f.Challenge()
	assert.NotNil(t, ch)
	assert.Equal(t, "alice", ch.Data["username"])
}

func TestInsertForcePwdAfterLocal(t *testing.T) {
	p := &Pipeline{Steps: []Authenticator{&LocalAuth{}, &OTPAuth{}}}
	p.insertForcePwd()
	assert.Len(t, p.Steps, 3)
	assert.Equal(t, "local", p.Steps[0].Name())
	assert.Equal(t, "forcepwd", p.Steps[1].Name())
	assert.Equal(t, "otp", p.Steps[2].Name())
}

func TestInsertForcePwdWithoutLocal(t *testing.T) {
	p := &Pipeline{Steps: []Authenticator{&RADIUSAuth{}}}
	p.insertForcePwd()
	assert.Len(t, p.Steps, 1, "无 local 步骤时不应插入")
}
