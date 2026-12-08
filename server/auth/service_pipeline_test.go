package auth

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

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
	Registry.Register("test_pending_group", func() Authenticator {
		return &orderAuth{name: "test_pending_group", stepName: "otp", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"pending-group": json.RawMessage(`{"step":[{"type":"test_pending_group"}]}`)},
	))

	result := svc.Authenticate("", &ConnInfo{Username: "u", GroupName: "pending-group"})
	assert.Equal(t, StepPending, result.Result)
	assert.NotEmpty(t, result.Token, "挂起时应返回挑战 token")
	assert.True(t, svc.HasChallenge(result.Token))
}

// 断点恢复：从挂起步骤继续，已通过步骤不重复执行
func TestServiceResume_ContinuesFromBreakpoint(t *testing.T) {
	var order []string
	Registry.Register("step_a", func() Authenticator { return &orderAuth{name: "step_a", order: &order} })
	Registry.Register("step_b", func() Authenticator {
		return &orderAuth{name: "step_b", stepName: "otp", order: &order, pending: true}
	})
	Registry.Register("step_c", func() Authenticator { return &orderAuth{name: "step_c", order: &order} })

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"multi-group": json.RawMessage(`{"step":[{"type":"step_a"},{"type":"step_b"},{"type":"step_c"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "u", GroupName: "multi-group"})
	assert.Equal(t, StepPending, first.Result)
	assert.Equal(t, []string{"step_a", "step_b"}, order)

	second := svc.Resume(first.Token, ChallengeInput{OTPCode: "123456"}, nil)
	assert.Equal(t, StepPass, second.Result)
	assert.Equal(t, []string{"step_a", "step_b", "step_b", "step_c"}, order, "恢复时从挂起步骤继续，已通过步骤不重复")
}

// 挑战码错误时管道原地踏步
func TestServiceResume_ChallengeRetry(t *testing.T) {
	var order []string
	Registry.Register("retry_a", func() Authenticator {
		return &orderAuth{name: "retry_a", stepName: "otp", expect: "123456", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"retry-group": json.RawMessage(`{"step":[{"type":"retry_a"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "u", GroupName: "retry-group"})
	assert.Equal(t, StepPending, first.Result)

	second := svc.Resume(first.Token, ChallengeInput{OTPCode: "000000"}, nil)
	assert.Equal(t, StepPending, second.Result)
	assert.True(t, second.IsChallengeRetry(), "挑战码错误应判定为原地踏步")
}

// 验证码按挂起步骤投递：OTP 步骤收到动态码
func TestServiceResume_CodeRoutedByChallengeStep(t *testing.T) {
	var otpCode string
	Registry.Register("route_otp", func() Authenticator {
		return &inputAuth{name: "otp", code: &otpCode}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"otp-group": json.RawMessage(`{"step":[{"type":"route_otp"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "u", GroupName: "otp-group"})
	assert.Equal(t, StepPending, first.Result)

	svc.Resume(first.Token, ChallengeInput{OTPCode: "123456"}, nil)
	assert.Equal(t, "123456", otpCode, "OTP 步骤应收到动态码")
}

// 通用验证码写入全部位置（门户单一输入框）
func TestServiceResume_UniversalCode(t *testing.T) {
	var otpCode string
	Registry.Register("uni_otp", func() Authenticator {
		return &inputAuth{name: "otp", code: &otpCode}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{},
		map[string]json.RawMessage{"uni-group": json.RawMessage(`{"step":[{"type":"uni_otp"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "u", GroupName: "uni-group"})
	svc.Resume(first.Token, ChallengeInput{Code: "654321"}, nil)
	assert.Equal(t, "654321", otpCode)
}

// 恢复时用户被禁用 → 管道失败
func TestServiceResume_FailsWhenUserDisabled(t *testing.T) {
	var order []string
	Registry.Register("test_disable_group", func() Authenticator {
		return &orderAuth{name: "test_disable_group", stepName: "otp", order: &order, pending: true}
	})

	svc := NewService(testServiceSources(
		map[string]LoginUser{"liveuser": {Status: 1, Groups: []string{"default"}}},
		map[string]json.RawMessage{"default": json.RawMessage(`{"step":[{"type":"test_disable_group"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "liveuser", GroupName: "default"})
	assert.Equal(t, StepPending, first.Result)

	// 断点期间用户被禁用
	svc.sources.Users.(*fakeUsers).users["liveuser"] = LoginUser{Status: 2}

	result := svc.Resume(first.Token, ChallengeInput{}, nil)
	assert.Equal(t, StepFail, result.Result)
	assert.True(t, result.CheckFailed, "用户复核失败必须打标记，不计锁定")
	assert.Contains(t, result.Err.Error(), "禁用")
}

// 恢复阶段不接受请求体重置身份，防止把已验证的第二因素转移给他人
func TestServiceResume_IgnoresInputUsername(t *testing.T) {
	var order []string
	Registry.Register("identity_group", func() Authenticator {
		return &orderAuth{name: "identity_group", stepName: "otp", order: &order, pending: true}
	})
	svc := NewService(testServiceSources(
		map[string]LoginUser{"victim": {Status: 1}, "attacker": {Status: 1}},
		map[string]json.RawMessage{"identity-group": json.RawMessage(`{"step":[{"type":"identity_group"}]}`)},
	))

	first := svc.Authenticate("", &ConnInfo{Username: "victim", GroupName: "identity-group"})
	assert.Equal(t, StepPending, first.Result)

	result := svc.Resume(first.Token, ChallengeInput{Username: "attacker", OTPCode: "123456"}, nil)
	assert.Equal(t, StepPass, result.Result)
	assert.Equal(t, "victim", result.Username, "身份必须取会话原值，忽略请求体的 username")
}

// 同一 token 的并发恢复必须串行，身份不被交叉污染
func TestServiceResume_ConcurrentSameToken(t *testing.T) {
	var order []string
	Registry.Register("concurrent_group", func() Authenticator {
		return &orderAuth{name: "concurrent_group", stepName: "otp", order: &order, pending: true}
	})
	svc := NewService(testServiceSources(
		map[string]LoginUser{"alice": {Status: 1}},
		map[string]json.RawMessage{"concurrent-group": json.RawMessage(`{"step":[{"type":"concurrent_group"}]}`)},
	))
	first := svc.Authenticate("", &ConnInfo{Username: "alice", GroupName: "concurrent-group"})
	assert.Equal(t, StepPending, first.Result)

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := svc.Resume(first.Token, ChallengeInput{OTPCode: "123456"}, nil)
			assert.Equal(t, StepPass, r.Result)
			assert.Equal(t, "alice", r.Username)
		}()
	}
	wg.Wait()
}

// 无效 token 的恢复请求直接失败
func TestServiceResume_InvalidToken(t *testing.T) {
	svc := NewService(testServiceSources(map[string]LoginUser{}, map[string]json.RawMessage{}))
	result := svc.Resume("no-such-token", ChallengeInput{}, nil)
	assert.Equal(t, StepFail, result.Result)
	assert.NotNil(t, result.Err)
}

// 挑战上下文过期后不再可恢复
func TestChallengeStore_Expired(t *testing.T) {
	store := NewChallengeStore(-time.Second)
	store.Save("t1", &Context{Conn: ConnInfo{Username: "u"}})
	_, ok := store.Get("t1")
	assert.False(t, ok, "过期条目应被清除")
}
