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
