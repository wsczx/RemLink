package auth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/pkg/utils"
)

func newLocalTestSources() *Sources {
	now := time.Now()
	expired := now.Add(-time.Hour)
	hash, err := utils.PasswordHash("password123")
	if err != nil {
		panic(err)
	}
	return &Sources{
		Users: &fakeUsers{users: map[string]LoginUser{
			"alice": {
				Username:     "alice",
				Status:       1,
				Type:         "local",
				PasswordHash: hash,
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
			"bob": {
				Username:     "bob",
				Status:       1,
				Type:         "local",
				PasswordHash: hash,
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
			"disabled": {
				Username:     "disabled",
				Status:       0,
				Type:         "local",
				PasswordHash: hash,
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
			"expired": {
				Username:     "expired",
				Status:       1,
				Type:         "local",
				PasswordHash: hash,
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    &expired,
			},
			"ldapuser": {
				Username:     "ldapuser",
				Status:       1,
				Type:         "ldap",
				PasswordHash: hash,
				Groups:       []string{"g1"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
			"wronggroup": {
				Username:     "wronggroup",
				Status:       1,
				Type:         "local",
				PasswordHash: hash,
				Groups:       []string{"g2"},
				OTPKey:       "",
				DisableOtp:   false,
				LimitTime:    nil,
			},
		}},
		Groups: &fakeGroups{
			profiles: map[string]json.RawMessage{
				"g1": json.RawMessage(`{"step":[{"type":"local"}]}`),
				"g2": json.RawMessage(`{"step":[{"type":"local"}]}`),
			},
			enabled: map[string]bool{"g1": true, "g2": true},
		},
		Providers:    &fakeProviders{cfg: map[string]map[string]any{}},
		Certificates: &fakeCertificates{trusted: map[string]bool{}},
	}
}

func TestLocalAuth_Name(t *testing.T) {
	assert.Equal(t, "local", (&LocalAuth{}).Name())
}

func TestLocalAuth_EmptyCredentials(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "", Password: "", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
}

func TestLocalAuth_ShortPassword(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "alice", Password: "12345", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
}

func TestLocalAuth_UserNotFound(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "nonexistent", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "用户名或密码错误")
}

func TestLocalAuth_DisabledUser(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "disabled", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
}

func TestLocalAuth_ExpiredUser(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "expired", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "用户已过期")
}

func TestLocalAuth_LDAPUserRejected(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "ldapuser", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "LDAP 用户不能使用本地认证")
}

func TestLocalAuth_WrongGroup(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "wronggroup", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "用户组错误")
}

func TestLocalAuth_PlainPasswordMatch(t *testing.T) {
	hash, err := utils.PasswordHash("password123")
	require.NoError(t, err)
	src := newLocalTestSources()
	u := src.Users.(*fakeUsers).users["alice"]
	u.PasswordHash = hash
	src.Users.(*fakeUsers).users["alice"] = u

	a := &LocalAuth{}
	ctx := &Context{
		Sources: src,
		Conn:    ConnInfo{Username: "alice", Password: "password123", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepPass, r)
	assert.NoError(t, err)
	assert.NotNil(t, ctx.UserInfo)
	assert.Equal(t, "alice", ctx.UserInfo.Username)
}

func TestLocalAuth_PasswordMismatch(t *testing.T) {
	a := &LocalAuth{}
	ctx := &Context{
		Sources: newLocalTestSources(),
		Conn:    ConnInfo{Username: "alice", Password: "wrongpassword", GroupName: "g1"},
	}
	r, err := a.Authenticate(ctx)
	assert.Equal(t, StepFail, r)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "用户名或密码错误")
}
