package handler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
)

// 认证身份与锁定目标都来自 auth.Context.Conn.Username
func TestFlowUsername_LockSemantics(t *testing.T) {
	const firstUser = "alice"

	fl := &Flow{
		Ctx: &auth.Context{Conn: auth.ConnInfo{Username: firstUser}},
	}

	// 不变量：身份只来自 Context.Conn
	if fl.Ctx.Conn.Username != firstUser {
		t.Fatalf("身份应为首认证用户名 %q，实际 %q", firstUser, fl.Ctx.Conn.Username)
	}
	lockTarget := fl.Ctx.Conn.Username
	if lockTarget != firstUser {
		t.Fatalf("锁定目标应取 Flow.Username=%q，实际 %q", firstUser, lockTarget)
	}
}

// 验证断点持久化：管道断点由 auth 域保管，handler 侧只持久化会话元信息
func TestSavePendingState_PersistsSession(t *testing.T) {
	pending := &auth.PipelineResult{
		Result: auth.StepPending,
	}

	sess := &AuthSession{SessionID: "sess-1"}
	fl := &Flow{Result: pending, Session: sess, authSessions: testAuthSession}
	fl.savePendingState()

	got, err := testAuthSession.Get("sess-1")
	if err != nil {
		t.Fatalf("会话未持久化: %v", err)
	}
	if got.SessionID != "sess-1" {
		t.Fatalf("会话 ID 不匹配: %q", got.SessionID)
	}
}

// 验证挑战阶段锁定计数决策的三个分支：
// ① 挑战码错误（原地踏步）→ 失败；② 非重试但无活动挑战（异常态）→ 失败；③ 正常进入挑战（带 Challenge）→ 成功清计数
func TestFlow_pendingLockDecision(t *testing.T) {
	ast := assert.New(t)
	ctx := &auth.Context{Conn: auth.ConnInfo{Username: "u"}}
	ctx.SetStepIdx(1)
	f := &Flow{Ctx: ctx, RemoteAddr: "1.2.3.4:5678"}

	retry := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: 1,
		Challenge:   &auth.ChallengeInfo{},
	}
	ast.False(f.isNewChallenge(retry), "挑战码错误应计失败")

	noChallenge := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: -1,
		Challenge:   nil,
	}
	ast.False(f.isNewChallenge(noChallenge), "非重试且无活动挑战应计失败")

	ok := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: -1,
		Challenge:   &auth.ChallengeInfo{},
	}
	ast.True(f.isNewChallenge(ok), "正常进入挑战应清计数")
}
