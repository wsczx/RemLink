package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
)

type testUserCache struct {
	invalidated []string
}

func (c *testUserCache) Invalidate(username string) {
	c.invalidated = append(c.invalidated, username)
}

func TestApplyUserChangeInvalidatesCache(t *testing.T) {
	ast := assert.New(t)
	cache := &testUserCache{}
	svc := &Service{userCache: cache, sessionManager: session.NewSessionManager(nil), tokenManager: jwt.NewTokenManager(nil)}

	svc.ApplyUserChange(&dbdata.User{Username: "alice", Status: 1}, true)
	ast.Equal([]string{"alice"}, cache.invalidated)
}

func TestDeleteUserInvalidatesCache(t *testing.T) {
	ast := assert.New(t)
	cache := &testUserCache{}
	svc := &Service{userCache: cache, tokenManager: jwt.NewTokenManager(nil), sessionManager: session.NewSessionManager(nil)}

	svc.revokeUser(&dbdata.User{Username: "alice"})
	ast.Contains(cache.invalidated, "alice")
}
