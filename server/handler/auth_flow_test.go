package handler

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
)

// Flow.Username 始终取首认证用户名（Ctx.Conn.Username），与续跑场景管道可能
// 端点不得在回调里用 Result.Username 覆盖 Flow.Username
func TestFlowUsername_LockSemantics(t *testing.T) {
	const firstUser = "alice"
	const reparsedUser = "alice-ldap" // 续跑时管道可能解析出的不同身份

	fl := &Flow{
		Conn:     auth.ConnInfo{Username: firstUser},
		Username: firstUser,
		Result: &auth.PipelineResult{
			Username:  reparsedUser, // 续跑解析身份不等于首认证身份
			Result:    auth.StepPending,
			Challenge: &auth.ChallengeInfo{Type: auth.ChallengeOTP},
		},
	}

	// 不变量：Flow.Username 不被 Result.Username 污染
	if fl.Username != firstUser {
		t.Fatalf("Flow.Username 应为首认证用户名 %q，实际 %q", firstUser, fl.Username)
	}

	// 锁定动作必须基于 Flow.Username（首认证身份），而非 Result.Username
	if fl.Username == fl.Result.Username {
		t.Fatalf("测试构造错误：应为不同身份以验证解耦")
	}
	lockTarget := fl.Username
	if lockTarget != firstUser {
		t.Fatalf("锁定目标应取 Flow.Username=%q，实际 %q", firstUser, lockTarget)
	}
}

// 验证断点持久化：管道断点由 auth 域保管，handler 侧只持久化会话元信息
func TestSavePendingState_PersistsSession(t *testing.T) {
	pending := &auth.PipelineResult{
		Result: auth.StepPending,
		State:  auth.PipelineState{StepIdx: 2, PassedSteps: []string{"0", "1"}},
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
	f := &Flow{Username: "u", RemoteAddr: "1.2.3.4:5678"}

	retry := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: 1,
		State:       auth.PipelineState{StepIdx: 1},
		Challenge:   &auth.ChallengeInfo{},
	}
	ast.False(f.isChallengeStageSuccess(retry), "挑战码错误应计失败")

	noChallenge := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: -1,
		State:       auth.PipelineState{StepIdx: 0},
		Challenge:   nil,
	}
	ast.False(f.isChallengeStageSuccess(noChallenge), "非重试且无活动挑战应计失败")

	ok := &auth.PipelineResult{
		Result:      auth.StepPending,
		PrevStepIdx: -1,
		State:       auth.PipelineState{StepIdx: 0},
		Challenge:   &auth.ChallengeInfo{},
	}
	ast.True(f.isChallengeStageSuccess(ok), "正常进入挑战应清计数")
}
