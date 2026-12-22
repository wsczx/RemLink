package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/webvpn"
)

func seedCachedUser(t *testing.T, group string) *webvpn.UserResolver {
	t.Helper()
	db := dbtest.DB(t)
	if err := db.Users.SetUser(&dbdata.User{Username: "alice", Nickname: "旧名", Groups: []string{group}, Status: 1}); err != nil {
		t.Fatal(err)
	}
	cache := webvpn.NewUserResolver(db.Users)
	if got := cache.Cached("alice"); got == nil || got.Nickname != "旧名" {
		t.Fatal("缓存应命中旧名")
	}
	var u dbdata.User
	if err := db.Users.GetByUsername("alice", &u); err != nil {
		t.Fatal(err)
	}
	u.Nickname = "新名"
	if err := db.Users.Save(&u); err != nil {
		t.Fatal(err)
	}
	return cache
}

func TestApplyUserChangeInvalidatesCache(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)
	group := seedUserGroup(t, "cache-apply")
	cache := seedCachedUser(t, group)
	ast.Equal("旧名", cache.Cached("alice").Nickname, "失效前应命中缓存")

	svc := &Service{userResolver: cache, sessionManager: session.NewSessionManager(nil), tokenManager: jwt.NewTokenManager(nil)}
	svc.ApplyUserChange(&dbdata.User{Username: "alice", Status: 1}, true)
	ast.Equal("新名", cache.Cached("alice").Nickname)
}

func TestDeleteUserInvalidatesCache(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)
	ast := assert.New(t)
	group := seedUserGroup(t, "cache-delete")
	cache := seedCachedUser(t, group)

	svc := &Service{userResolver: cache, tokenManager: jwt.NewTokenManager(nil), sessionManager: session.NewSessionManager(nil)}
	svc.revokeUser(&dbdata.User{Username: "alice"})
	ast.Equal("新名", cache.Cached("alice").Nickname)
}
