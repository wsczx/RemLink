package auth

import "fmt"

type FeishuAuth struct {
	FeishuConfig
}

func (a *FeishuAuth) Name() string { return "feishu" }

func (a *FeishuAuth) Authenticate(ctx *Context) (StepResult, error) {
	// config_feishu.go 中的 GetFeishuUser 返回 (userID, name, error)，直接使用
	sso := &SSOAuth{
		nickname:          "飞书",
		ssoType:           "feishu",
		useDefaultBrowser: a.UseDefaultBrowser,
		getUser:           a.GetFeishuUser,
		checkDept:         func(userID string, depts []string) (bool, error) { return true, nil },
		checkBlocked: func(userID string, blocked []string) error {
			if len(blocked) > 0 {
				return fmt.Errorf("用户在被拒绝的用户ID列表中")
			}
			return nil
		},
		parseDepts:        func() []string { return nil },
		parseAllowedUsers: func() []string { return nil },
		parseBlocked:      func() []string { return nil },
	}
	return sso.Authenticate(ctx)
}

func (a *FeishuAuth) Challenge() *ChallengeInfo {
	sso := &SSOAuth{
		ssoType:           "feishu",
		useDefaultBrowser: a.UseDefaultBrowser,
	}
	return sso.Challenge()
}
