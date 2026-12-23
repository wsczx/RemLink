package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/xlzd/gotp"
)

type mockOTPLimiter struct {
	allowed bool
	wait    int
}

func (m *mockOTPLimiter) SendAllowed(username, remoteAddr string) (bool, int) {
	return m.allowed, m.wait
}

func (m *mockOTPLimiter) Reset(username string) {}

type mockOTPChecker struct {
	result bool
}

func (m *mockOTPChecker) CheckOtp(name, otp, secret string) bool {
	return m.result
}

func TestOTPLimiter_SendAllowed(t *testing.T) {
	l := &otpLimiterImpl{
		next:  make(map[string]time.Time),
		ipWin: make(map[string]*ipOtpWindow),
	}
	ok, wait := l.SendAllowed("alice", "127.0.0.1")
	assert.True(t, ok)
	assert.Equal(t, 0, wait)
	// 同一用户立即再次发送应被限流
	ok2, wait2 := l.SendAllowed("alice", "127.0.0.1")
	assert.False(t, ok2)
	assert.Greater(t, wait2, 0)
	// 释放冷却窗口后应立即允许重试
	l.Reset("alice")
	ok3, _ := l.SendAllowed("alice", "127.0.0.1")
	assert.True(t, ok3)
}

func TestOTPLimiter_IPWindow(t *testing.T) {
	l := &otpLimiterImpl{
		next:  make(map[string]time.Time),
		ipWin: make(map[string]*ipOtpWindow),
	}
	// 同一 IP 连续发送多个不同用户，超过窗口上限应限流
	for i := range otpIPMaxPerWindow {
		ok, _ := l.SendAllowed("user"+string(rune('0'+i)), "10.0.0.1")
		assert.True(t, ok)
	}
	ok, _ := l.SendAllowed("overflow", "10.0.0.1")
	assert.False(t, ok)
}

func TestOTPChecker_Valid(t *testing.T) {
	secret := gotp.RandomSecret(16)
	nowCode := gotp.NewDefaultTOTP(secret).Now()
	c := newOTPChecker()
	assert.True(t, c.CheckOtp("alice", nowCode, secret))
}

func TestOTPChecker_ReplayBlocked(t *testing.T) {
	secret := gotp.RandomSecret(16)
	nowCode := gotp.NewDefaultTOTP(secret).Now()
	c := newOTPChecker()
	assert.True(t, c.CheckOtp("alice", nowCode, secret))
	// 同一码不能重复使用
	assert.False(t, c.CheckOtp("alice", nowCode, secret))
}

func TestOTPChecker_WrongCode(t *testing.T) {
	secret := gotp.RandomSecret(16)
	c := newOTPChecker()
	assert.False(t, c.CheckOtp("alice", "000000", secret))
}

func TestOTPChecker_TimeTolerance(t *testing.T) {
	secret := gotp.RandomSecret(16)
	nowCode := gotp.NewDefaultTOTP(secret).Now()
	c := newOTPChecker()
	assert.True(t, c.CheckOtp("alice", nowCode, secret))
}

func TestOTPReplayBlockedAcrossInstances(t *testing.T) {
	secret := gotp.RandomSecret(16)
	nowCode := gotp.NewDefaultTOTP(secret).Now()
	a1 := NewOTPAuth(nil, nil, nil)
	a2 := NewOTPAuth(nil, nil, nil)
	assert.True(t, a1.checker.CheckOtp("cross-user", nowCode, secret))
	assert.False(t, a2.checker.CheckOtp("cross-user", nowCode, secret), "不同认证器实例须共享防重放状态")
}

func TestNewOTPAuth_Defaults(t *testing.T) {
	a := NewOTPAuth(nil, nil, nil)
	assert.NotNil(t, a.limiter)
	assert.NotNil(t, a.checker)
	assert.NotNil(t, a.sender)
	assert.Equal(t, "otp", a.Name())
}

func TestOTPAuth_InjectMocks(t *testing.T) {
	// 构造注入，不需要任何全局 setter，测试间互不污染
	a := NewOTPAuth(
		&mockOTPLimiter{allowed: false, wait: 30},
		&mockOTPChecker{result: true},
		nil,
	)
	ok, wait := a.limiter.SendAllowed("alice", "127.0.0.1")
	assert.False(t, ok)
	assert.Equal(t, 30, wait)
	assert.True(t, a.checker.CheckOtp("alice", "anything", "secret"))
}

func TestOTPChecker_TimeWindow(t *testing.T) {
	secret := gotp.RandomSecret(16)
	totp := gotp.NewDefaultTOTP(secret)
	c := newOTPChecker()
	now := time.Now().Unix()

	for _, offset := range []int64{0, -30, 30, -60, 60} {
		assert.True(t, c.CheckOtp(fmt.Sprintf("offset-%d", offset), totp.At(now+offset), secret), "offset=%d", offset)
	}
	assert.False(t, c.CheckOtp("offset-90", totp.At(now-90), secret))
	assert.False(t, c.CheckOtp("offset-90-plus", totp.At(now+90), secret))
}

func TestOTPLimiter_ResendAfterWindow(t *testing.T) {
	l := &otpLimiterImpl{
		next:  map[string]time.Time{"window-user": time.Now().Add(-time.Second)},
		ipWin: map[string]*ipOtpWindow{},
	}
	ok, wait := l.SendAllowed("window-user", "10.0.0.9")
	assert.True(t, ok)
	assert.Equal(t, 0, wait)
}
