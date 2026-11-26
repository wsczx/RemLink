package auth

import (
	"fmt"
	"slices"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

type LocalAuth struct {
	NopChallenger
}

func (a *LocalAuth) Name() string { return "local" }

func (a *LocalAuth) Authenticate(ctx *Context) (StepResult, error) {
	if ctx.Conn.Username == "" || len(ctx.Conn.Password) < 6 {
		return StepFail, fmt.Errorf("用户名或密码格式错误")
	}

	u, err := ctx.Sources.Users.Get(ctx.Conn.Username)
	if err != nil {
		// 防用户枚举：用户名不存在与密码错误返回一致的文案
		base.Debug("local auth account invalid:", ctx.Conn.Username)
		return StepFail, fmt.Errorf("用户名或密码错误")
	}
	if u.Status != 1 {
		return StepFail, fmt.Errorf("用户名或密码错误")
	}

	// 将用户信息写入 ctx.UserInfo，供后续步骤（otp 等）共享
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
	ctx.Conn.Nickname = u.Nickname

	// 先校验密码，再校验组/类型等配置项：避免在校验密码前按组归属泄露用户名是否存在
	if !utils.VerifyPassword(ctx.Conn.Password, u.PasswordHash) {
		return StepFail, fmt.Errorf("用户名或密码错误")
	}

	// 实时检查过期时间
	if utils.IsExpired(u.LimitTime) {
		return StepFail, fmt.Errorf("用户已过期")
	}

	if u.Type == "ldap" {
		return StepFail, fmt.Errorf("LDAP 用户不能使用本地认证")
	}

	if !slices.Contains(u.Groups, ctx.Conn.GroupName) {
		return StepFail, fmt.Errorf("用户组错误")
	}

	return StepPass, nil
}
