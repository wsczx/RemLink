package auth

type DingtalkAuth struct {
	DingtalkConfig
}

func (a *DingtalkAuth) Name() string { return "dingtalk" }

func (a *DingtalkAuth) Authenticate(ctx *Context) (StepResult, error) {
	// config_dingtalk.go 中的 GetUser 返回 (userID, nick, accessToken, error)，
	// 这里包装成 SSOAuth 期望的 (userID, name, error) 签名
	var contactToken string
	getUser := func(code string) (userID, name string, err error) {
		uid, nick, token, err := a.GetUser(code)
		contactToken = token
		return uid, nick, err
	}
	sso := &SSOAuth{
		nickname:          "钉钉",
		ssoType:           "dingtalk",
		useDefaultBrowser: a.UseDefaultBrowser,
		getUser:           getUser,
		checkDept: func(userID string, depts []string) (bool, error) {
			return a.CheckUserDepartment(contactToken, userID, depts)
		},
		checkBlocked: func(userID string, blocked []string) error {
			return a.CheckUserID(userID, blocked)
		},
		parseDepts:        a.ParseDepartments,
		parseAllowedUsers: a.ParseAllowedUserIDs,
		parseBlocked:      a.ParseBlockedUserIDs,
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
