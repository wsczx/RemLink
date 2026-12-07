package auth

type FeishuAuth struct {
	FeishuConfig
}

func (a *FeishuAuth) Name() string { return "feishu" }

func (a *FeishuAuth) Authenticate(ctx *Context) (StepResult, error) {
	// config_feishu.go 中的 GetUser 返回 (userID, name, error)，直接使用
	sso := &SSOAuth{
		nickname:          "飞书",
		ssoType:           "feishu",
		useDefaultBrowser: a.UseDefaultBrowser,
		getUser:           a.GetUser,
		checkDept: func(userID string, depts []string) (bool, error) {
			token, err := a.GetAppAccessToken()
			if err != nil {
				return false, err
			}
			return a.CheckUserDepartment(token, userID, depts)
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

func (a *FeishuAuth) Challenge() *ChallengeInfo {
	sso := &SSOAuth{
		ssoType:           "feishu",
		useDefaultBrowser: a.UseDefaultBrowser,
	}
	return sso.Challenge()
}
