package auth

import "fmt"

type DingtalkAuth struct {
	DingtalkConfig
}

func (a *DingtalkAuth) Name() string { return "dingtalk" }

func (a *DingtalkAuth) Authenticate(ctx *Context) (StepResult, error) {
	// config_dingtalk.go 中的 GetDingtalkUser 返回 (userID, nick, accessToken, error)，
	// 这里包装成 SSOAuth 期望的 (userID, name, error) 签名
	getUser := func(code string) (userID, name string, err error) {
		uid, nick, _, err := a.GetDingtalkUser(code)
		return uid, nick, err
	}
	sso := &SSOAuth{
		nickname:          "钉钉",
		ssoType:           "dingtalk",
		useDefaultBrowser: a.UseDefaultBrowser,
		getUser:           getUser,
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

func (a *DingtalkAuth) Challenge() *ChallengeInfo {
	sso := &SSOAuth{
		ssoType:           "dingtalk",
		useDefaultBrowser: a.UseDefaultBrowser,
	}
	return sso.Challenge()
}
