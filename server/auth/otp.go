package auth

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/notify"
	"github.com/xlzd/gotp"
)

// 来源 IP 在一个时间窗口内的发送计数
type ipOtpWindow struct {
	count int
	reset time.Time
}

type OTPLimiter interface {
	SendAllowed(username, remoteAddr string) (allowed bool, waitSeconds int)
}

type otpLimiterImpl struct {
	mu    sync.Mutex
	next  map[string]time.Time    // username → 下次允许发送时间
	ipWin map[string]*ipOtpWindow // 来源IP → 发送计数窗口
}

func (l *otpLimiterImpl) SendAllowed(username, remoteAddr string) (bool, int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.next[username]; ok && now.Before(t) {
		return false, int(time.Until(t).Seconds())
	}
	if remoteAddr != "" {
		ip := remoteAddr
		if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
			ip = h
		}
		if w, ok := l.ipWin[ip]; !ok || now.After(w.reset) {
			l.ipWin[ip] = &ipOtpWindow{count: 1, reset: now.Add(otpIPWindow)}
		} else if w.count >= otpIPMaxPerWindow {
			return false, 0
		} else {
			w.count++
		}
	}
	l.next[username] = now.Add(otpResendLimit)
	return true, 0
}

// 限流状态进程级共享：同一用户/IP 的发送频率不按认证器实例隔离
var defaultLimiter = &otpLimiterImpl{
	next:  make(map[string]time.Time),
	ipWin: make(map[string]*ipOtpWindow),
}

type OTPChecker interface {
	CheckOtp(name, otp, secret string) bool
}

// 防重放状态随实例生命周期，惰性清理
type otpCheckerImpl struct {
	mu          sync.Mutex
	used        map[string]time.Time
	lastCleanup time.Time
}

func newOTPChecker() *otpCheckerImpl {
	return &otpCheckerImpl{used: make(map[string]time.Time), lastCleanup: time.Now()}
}

// 防重放状态须跨认证器实例共享，否则每次建管道都重置导致重放放行
var defaultChecker = newOTPChecker()

func (c *otpCheckerImpl) CheckOtp(name, otp, secret string) bool {
	key := fmt.Sprintf("%s:%s", name, otp)

	c.mu.Lock()
	defer c.mu.Unlock()

	if now := time.Now(); now.Sub(c.lastCleanup) > 10*time.Minute {
		expire := now.Add(-120 * time.Second)
		for k, v := range c.used {
			if v.Before(expire) {
				delete(c.used, k)
			}
		}
		c.lastCleanup = now
	}
	if _, ok := c.used[key]; ok {
		return false
	}

	totp := gotp.NewDefaultTOTP(secret)
	now := time.Now().Unix()
	// 前后 ±60 秒容错：覆盖 -60, -30, 0, +30, +60
	verify := totp.Verify(otp, now) ||
		totp.Verify(otp, now-30) || totp.Verify(otp, now+30) ||
		totp.Verify(otp, now-60) || totp.Verify(otp, now+60)
	if verify {
		c.used[key] = time.Now()
	}
	return verify
}

const (
	otpResendLimit    = 60 * time.Second // 同一用户重发间隔
	otpIPWindow       = 1 * time.Minute  // 来源 IP 发送计数窗口
	otpIPMaxPerWindow = 5                // 窗口内单 IP 最多发送条数（防批量轰炸多用户）
)

type OTPAuth struct {
	NopChallenger
	limiter OTPLimiter
	checker OTPChecker
	sender  OTPSender
}

// 构造认证器，nil 依赖使用默认实现
func NewOTPAuth(l OTPLimiter, c OTPChecker, s OTPSender) *OTPAuth {
	if l == nil {
		l = defaultLimiter
	}
	if c == nil {
		c = defaultChecker
	}
	if s == nil {
		s = defaultOTPSender{}
	}
	return &OTPAuth{limiter: l, checker: c, sender: s}
}

func (a *OTPAuth) Name() string { return "otp" }

func (a *OTPAuth) Authenticate(ctx *Context) (StepResult, error) {
	// 确保用户信息已加载：首步非 local 时由 Authenticate 预加载，否则在此通过 usersGet 加载一次
	if ctx.UserInfoLoaded() == nil {
		u, err := ctx.Sources.Users.Get(ctx.Conn.Username)
		if err != nil {
			base.Warn("OTP验证失败：用户不在本地库中:", ctx.Conn.Username)
			return StepFail, fmt.Errorf("用户 %s 未在本地数据库中找到，无法进行 OTP 验证，请先将该用户同步到本地并开启 OTP 动态验证", ctx.Conn.Username)
		}
		ctx.SetUserInfo(&UserInfo{
			Username:   ctx.Conn.Username,
			Nickname:   u.Nickname,
			Type:       u.Type,
			Groups:     u.Groups,
			OtpSecret:  u.OTPKey,
			DisableOtp: u.DisableOtp,
			LimitTime:  u.LimitTime,
			Phone:      u.Phone,
			Email:      u.Email,
			ForcePwd:   u.ForcePwd,
		})
	}
	ub := ctx.UserInfoLoaded()
	if ub == nil {
		base.Warn("OTP验证失败：用户不在本地库中:", ctx.Conn.Username)
		return StepFail, fmt.Errorf("用户 %s 未在本地数据库中找到，无法进行 OTP 验证，请先将该用户同步到本地并开启 OTP 动态验证", ctx.Conn.Username)
	}
	otpSecret := ub.OtpSecret
	disabled := ub.DisableOtp

	base.Debug("OTP验证开始: user=", ctx.Conn.Username, "secret_len=", len(otpSecret), "disabled=", disabled)

	if disabled {
		base.Warn("OTP被用户级 DisableOtp 跳过（组要求 OTP 但用户已禁用）: user=", ctx.Conn.Username, "group=", ctx.Conn.GroupName)
		return StepPass, nil
	}
	if otpSecret == "" {
		base.Warn("OTP验证失败：未配置密钥 user=", ctx.Conn.Username)
		return StepFail, fmt.Errorf("用户 %s 未启用 OTP 动态验证，请联系管理员", ctx.Conn.Username)
	}

	otp := ctx.OTP
	// 独立窗口模式
	code := ""
	sent := false
	if otp != nil {
		code = otp.Code
		sent = otp.Sent
	}
	base.Debug("OTP独立窗口模式: user=", ctx.Conn.Username, "code_len=", len(code), "send_otp=", base.GetCfg().SendOtp)
	if code == "" {
		if base.GetCfg().SendOtp && !sent {
			if ok, wait := a.limiter.SendAllowed(ctx.Conn.Username, ctx.Conn.RemoteAddr); !ok {
				if wait > 0 {
					base.Warn("OTP验证码发送过于频繁，用户:", ctx.Conn.Username, "需等待", wait, "秒")
				} else {
					base.Warn("OTP验证码发送被来源IP限流，用户:", ctx.Conn.Username)
				}
			} else {
				base.Info("OTP首次请求，发送验证码到:", ctx.Conn.Username)
				if err := a.sender.SendOTP(ub); err != nil {
					base.Error("发送 OTP 失败:", err)
				} else {
					ctx.GetOTP().Sent = true
				}
			}
		}
		return StepPending, nil
	}

	if !a.checker.CheckOtp(ub.Username, code, otpSecret) {
		// 保留会话允许重试，锁定计数由上层 LockManager 处理
		ctx.GetOTP().Code = "" // 清除旧码，等待用户重新输入
		base.Warn("OTP验证失败：动态码错误 user=", ctx.Conn.Username)
		return StepPending, nil
	}

	base.Info("OTP验证成功: user=", ctx.Conn.Username)
	return StepPass, nil
}

func (a *OTPAuth) Challenge() *ChallengeInfo {
	return &ChallengeInfo{
		Type:     ChallengeOTP,
		Template: "otp",
		Data:     map[string]any{},
	}
}

type OTPSender interface {
	SendOTP(info *UserInfo) error
}

type defaultOTPSender struct{}

func (defaultOTPSender) SendOTP(info *UserInfo) error {
	if info == nil {
		return fmt.Errorf("用户信息为空")
	}
	otpSecret, phone, email := info.OtpSecret, info.Phone, info.Email
	if otpSecret == "" {
		return fmt.Errorf("用户未启用 OTP")
	}
	otp := gotp.NewDefaultTOTP(otpSecret).Now()
	switch base.GetCfg().SendOtpType {
	case "mail":
		if email == "" {
			return fmt.Errorf("用户邮箱为空")
		}
		return notify.SendEmail(notify.Message{
			Subject: base.GetCfg().Issuer,
			To:      email,
			Body:    fmt.Sprintf("您的 OTP 验证码是: %s，有效期60秒", otp),
		})
	case "phone":
		if phone == "" {
			return fmt.Errorf("用户手机号为空")
		}
		return notify.SendSms(notify.Message{
			To:     phone,
			Params: map[string]string{"1": otp, "2": "1"},
		})
	default:
		return fmt.Errorf("未知的发送方式: %s", base.GetCfg().SendOtpType)
	}
}
