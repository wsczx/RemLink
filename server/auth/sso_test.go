package auth

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSSOAuthAllowUsersAndDepartment(t *testing.T) {
	newCtx := func(code string) *Context {
		return &Context{SSO: &SSOState{Code: code}}
	}
	sso := &SSOAuth{
		nickname: "测试",
		ssoType:  "test",
		getUser:  func(string) (string, string, error) { return "alice", "Alice", nil },
		checkDept: func(string, []string) (bool, error) {
			return false, nil
		},
		checkBlocked: func(user string, blocked []string) error {
			for _, v := range blocked {
				if v == user {
					return errors.New("blocked")
				}
			}
			return nil
		},
		parseDepts:        func() []string { return []string{"dept"} },
		parseAllowedUsers: func() []string { return []string{"alice"} },
		parseBlocked:      func() []string { return nil },
	}

	ctx := newCtx("code")
	result, err := sso.Authenticate(ctx)
	assert.NoError(t, err)
	assert.Equal(t, StepPass, result)
	assert.Equal(t, "alice", ctx.Conn.Username)

	sso.parseAllowedUsers = func() []string { return nil }
	result, err = sso.Authenticate(newCtx("code"))
	assert.Error(t, err)
	assert.Equal(t, StepFail, result)
}
