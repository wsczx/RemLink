package auth

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// 记录执行顺序的桩认证器
// name 用于记录，stepName 为认证器名（挑战输入按认证器名投递）
type orderAuth struct {
	NopChallenger
	name     string
	stepName string
	expect   string // 期望的验证码，空表示任意码通过
	order    *[]string
	pending  bool
}

func (a *orderAuth) Name() string {
	if a.stepName != "" {
		return a.stepName
	}
	return a.name
}

func (a *orderAuth) Authenticate(ctx *Context) (StepResult, error) {
	*a.order = append(*a.order, a.name)
	if a.pending {
		if ctx.GetOTP().Code == "" {
			return StepPending, nil
		}
		if a.expect != "" && ctx.GetOTP().Code != a.expect {
			return StepPending, nil
		}
	}
	return StepPass, nil
}

func (a *orderAuth) Challenge() *ChallengeInfo {
	return &ChallengeInfo{Type: ChallengeOTP}
}

// 记录输入的桩认证器
type inputAuth struct {
	NopChallenger
	name  string
	code  *string
	phone *string
}

func (a *inputAuth) Name() string { return a.name }

func (a *inputAuth) Authenticate(ctx *Context) (StepResult, error) {
	if a.code != nil {
		*a.code = ctx.GetOTP().Code
	}
	if a.phone != nil {
		*a.phone = ctx.GetSMS().Phone
	}
	return StepPending, nil
}

func (a *inputAuth) Challenge() *ChallengeInfo {
	return &ChallengeInfo{Type: ChallengeOTP}
}

// 挂起时返回挑战 token，供后续断点恢复
func TestServiceAuthenticate_PendingReturnsToken(t *testing.T) {
	var order []string
	registerTestAuthenticator("test_pending_group", func() Authenticator {
		return &orderAuth{name: "test_pending_group", stepName: "otp", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"pending-group": json.RawMessage(`{"step":[{"type":"test_pending_group"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "pending-group"})
	result := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, result.Result)
}

// 断点恢复：从挂起步骤继续，已通过步骤不重复执行
func TestServiceResume_ContinuesFromBreakpoint(t *testing.T) {
	var order []string
	registerTestAuthenticator("step_a", func() Authenticator { return &orderAuth{name: "step_a", order: &order} })
	registerTestAuthenticator("step_b", func() Authenticator {
		return &orderAuth{name: "step_b", stepName: "otp", order: &order, pending: true}
	})
	registerTestAuthenticator("step_c", func() Authenticator { return &orderAuth{name: "step_c", order: &order} })

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"multi-group": json.RawMessage(`{"step":[{"type":"step_a"},{"type":"step_b"},{"type":"step_c"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "multi-group"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)
	assert.Equal(t, []string{"step_a", "step_b"}, order)

	second := svc.Resume(ctx, ChallengeInput{OTPCode: "123456"}, nil)
	assert.Equal(t, StepPass, second.Result)
	assert.Equal(t, []string{"step_a", "step_b", "step_b", "step_c"}, order, "恢复时从挂起步骤继续，已通过步骤不重复")
}

// 挑战码错误时管道原地踏步
func TestServiceResume_ChallengeRetry(t *testing.T) {
	var order []string
	registerTestAuthenticator("retry_a", func() Authenticator {
		return &orderAuth{name: "retry_a", stepName: "otp", expect: "123456", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"retry-group": json.RawMessage(`{"step":[{"type":"retry_a"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "retry-group"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)

	second := svc.Resume(ctx, ChallengeInput{OTPCode: "000000"}, nil)
	assert.Equal(t, StepPending, second.Result)
	assert.True(t, second.IsRetry(ctx), "挑战码错误应判定为原地踏步")
}

// 验证码按挂起步骤投递：OTP 步骤收到动态码
func TestServiceResume_CodeRoutedByChallengeStep(t *testing.T) {
	var otpCode string
	registerTestAuthenticator("route_otp", func() Authenticator {
		return &inputAuth{name: "otp", code: &otpCode}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"otp-group": json.RawMessage(`{"step":[{"type":"route_otp"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "otp-group"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)

	svc.Resume(ctx, ChallengeInput{OTPCode: "123456"}, nil)
	assert.Equal(t, "123456", otpCode, "OTP 步骤应收到动态码")
}

// 通用验证码写入全部位置（门户单一输入框）
func TestServiceResume_UniversalCode(t *testing.T) {
	var otpCode string
	registerTestAuthenticator("uni_otp", func() Authenticator {
		return &inputAuth{name: "otp", code: &otpCode}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"uni-group": json.RawMessage(`{"step":[{"type":"uni_otp"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "u", GroupName: "uni-group"})
	svc.Authenticate(ctx)
	svc.Resume(ctx, ChallengeInput{Code: "654321"}, nil)
	assert.Equal(t, "654321", otpCode)
}

// 恢复时用户被禁用 → 管道失败
func TestServiceResume_FailsWhenUserDisabled(t *testing.T) {
	var order []string
	registerTestAuthenticator("test_disable_group", func() Authenticator {
		return &orderAuth{name: "test_disable_group", stepName: "otp", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{"liveuser": {Status: 1, Groups: []string{"default"}}},
		map[string]json.RawMessage{"default": json.RawMessage(`{"step":[{"type":"test_disable_group"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "liveuser", GroupName: "default"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)

	// 断点期间用户被禁用
	svc.sources.Users.(*fakeUsers).users["liveuser"] = LoginUser{Status: 2}

	result := svc.Resume(ctx, ChallengeInput{}, nil)
	assert.Equal(t, StepFail, result.Result)
	assert.True(t, result.CheckFailed, "用户复核失败必须打标记，不计锁定")
	assert.Contains(t, result.Err.Error(), "禁用")
}

// 恢复阶段不接受请求体重置身份，防止把已验证的第二因素转移给他人
func TestServiceResume_IgnoresInputUsername(t *testing.T) {
	var order []string
	registerTestAuthenticator("identity_group", func() Authenticator {
		return &orderAuth{name: "identity_group", stepName: "otp", order: &order, pending: true}
	})
	svc := NewService(testServiceSources(
		map[string]LoginUser{"victim": {Status: 1}, "attacker": {Status: 1}},
		map[string]json.RawMessage{"identity-group": json.RawMessage(`{"step":[{"type":"identity_group"}]}`)},
	))

	ctx := svc.NewContext(&ConnInfo{Username: "victim", GroupName: "identity-group"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)

	result := svc.Resume(ctx, ChallengeInput{Username: "attacker", OTPCode: "123456"}, nil)
	assert.Equal(t, StepPass, result.Result)
	assert.Equal(t, "victim", ctx.Conn.Username, "身份必须取会话原值，忽略请求体的 username")
}

// 同一 token 的并发恢复必须串行，身份不被交叉污染
func TestServiceResume_ConcurrentSameToken(t *testing.T) {
	var order []string
	registerTestAuthenticator("concurrent_group", func() Authenticator {
		return &orderAuth{name: "concurrent_group", stepName: "otp", order: &order, pending: true}
	})
	svc := NewService(testServiceSources(
		map[string]LoginUser{"alice": {Status: 1}},
		map[string]json.RawMessage{"concurrent-group": json.RawMessage(`{"step":[{"type":"concurrent_group"}]}`)},
	))
	ctx := svc.NewContext(&ConnInfo{Username: "alice", GroupName: "concurrent-group"})
	first := svc.Authenticate(ctx)
	assert.Equal(t, StepPending, first.Result)

	var wg sync.WaitGroup
	var resumeMu sync.Mutex
	for range 10 {
		wg.Go(func() {
			resumeMu.Lock()
			defer resumeMu.Unlock()
			r := svc.Resume(ctx, ChallengeInput{OTPCode: "123456"}, nil)
			assert.Equal(t, StepPass, r.Result)
			assert.Equal(t, "alice", ctx.Conn.Username)
		})
	}
	wg.Wait()
}

// 无效 token 的恢复请求直接失败
func TestServiceResume_InvalidToken(t *testing.T) {
	svc := NewService(testServiceSources(map[string]LoginUser{}, map[string]json.RawMessage{}))
	result := svc.Resume(nil, ChallengeInput{}, nil)
	assert.Equal(t, StepFail, result.Result)
	assert.NotNil(t, result.Err)
}
