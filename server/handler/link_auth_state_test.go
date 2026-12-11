package handler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
)

func TestAuthSessionStateTransitions(t *testing.T) {
	svc := auth.NewService(nil)

	pending := newSSOPendingSession("pending", &auth.Context{})
	pending.beginSSO(svc, &auth.SSORequest{Type: "wxwork", From: "web_auth"})
	assert.Equal(t, auth.StateSSOPending, pending.Ctx.State())

	info, ok := svc.SSOPending(pending.Ctx)
	assert.True(t, ok)
	assert.Equal(t, "wxwork", info.Type)

	assert.True(t, pending.finishSSO(svc, &auth.SSOIdentity{UserID: "user", Type: "wxwork"}))
	assert.Equal(t, auth.StateSSODone, pending.Ctx.State())
	assert.True(t, pending.canRedeemSSO())

	assert.True(t, pending.Ctx.Transition(auth.StateSSOForcePwd))
	assert.True(t, pending.canRedeemSSO())
	assert.True(t, pending.Ctx.Transition(auth.StateSSODone))

	_, _, _, ok = svc.WebAuthDone(pending.Ctx)
	assert.False(t, ok)

	web := newPipelineSession("web", &auth.Context{Conn: auth.ConnInfo{GroupName: "group"}}, &dbdata.UserActLog{})
	assert.False(t, web.canRedeemSSO())
	assert.False(t, web.Ctx.Transition(auth.StateSSODone))
	assert.True(t, web.finishWebAuth(svc, &auth.WebAuthIdentity{Username: "webuser", Nickname: "nick"}))
	assert.Equal(t, auth.StateWebAuthDone, web.Ctx.State())
	assert.True(t, web.canRedeemSSO())

	username, nickname, group, ok := svc.WebAuthDone(web.Ctx)
	assert.True(t, ok)
	assert.Equal(t, "webuser", username)
	assert.Equal(t, "nick", nickname)
	assert.Equal(t, "group", group)
}

func TestAuthSessionForcePwdPipelineCanRedeemSSO(t *testing.T) {
	session := newPipelineSession("force", &auth.Context{Conn: auth.ConnInfo{Username: "local"}}, nil)
	assert.False(t, session.canRedeemSSO())
	assert.True(t, session.Ctx.Transition(auth.StateForcePwd))
	assert.True(t, session.canRedeemSSO())
	assert.True(t, session.Ctx.Transition(auth.StatePipeline))
	assert.False(t, session.canRedeemSSO())
}

func TestAuthSessionSaveKeepsAbsoluteTTL(t *testing.T) {
	m := NewAuthSessionManager()
	m.Save("session", &AuthSession{Ctx: &auth.Context{}})
	created := m.sessions["session"].CreatedAt
	assert.False(t, created.IsZero())

	m.Save("session", &AuthSession{Ctx: &auth.Context{}})
	assert.Equal(t, created, m.sessions["session"].CreatedAt)
}

func TestAuthSessionSSOIdentityDoesNotChangePipelineKind(t *testing.T) {
	svc := auth.NewService(nil)
	session := newPipelineSession("pipeline", &auth.Context{}, nil)

	assert.True(t, session.acceptSSO(svc, &auth.SSOIdentity{UserID: "user", Type: "wxwork"}))
	assert.Equal(t, auth.StatePipeline, session.Ctx.State())
	assert.False(t, session.canRedeemSSO())
}
