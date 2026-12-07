package auth

import "fmt"

// 在管道首个 local 步骤之后插入强制改密步骤
func InsertForcePwd(p *Pipeline) {
	for i, step := range p.Steps {
		if step.Name() == "local" {
			factory, ok := Registry.GetFactory("forcepwd")
			if !ok {
				return
			}
			inst := factory()
			p.Steps = append(p.Steps[:i+1], append([]Authenticator{inst}, p.Steps[i+1:]...)...)
			return
		}
	}
}

type ForcePwd struct {
	ctx *Context
}

func (f *ForcePwd) Name() string { return "forcepwd" }

func (f *ForcePwd) Authenticate(ctx *Context) (StepResult, error) {
	f.ctx = ctx
	if ctx.UserInfo == nil {
		if ctx.Sources != nil && ctx.Sources.Users != nil && ctx.Conn.Username != "" {
			if u, err := ctx.Sources.Users.Get(ctx.Conn.Username); err == nil {
				ctx.SetUserInfo(loginUserToAuthInfo(ctx.Conn.Username, &u))
			}
		}
	}
	if ctx.UserInfo == nil {
		return StepFail, fmt.Errorf("查询用户失败")
	}
	// 仅本地用户参与强制改密；外部认证用户密码在外部系统，透明放行
	if ctx.UserInfo.Type != "" && ctx.UserInfo.Type != "local" {
		return StepPass, nil
	}
	if !ctx.UserInfo.ForcePwd {
		return StepPass, nil
	}
	return StepPending, nil
}

func (f *ForcePwd) Challenge() *ChallengeInfo {
	if f.ctx == nil {
		return nil
	}
	return &ChallengeInfo{
		Type: ChallengeForcePwd,
		Data: map[string]any{"username": f.ctx.Conn.Username},
	}
}
