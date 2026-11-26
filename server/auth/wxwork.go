package auth

import "fmt"

type WXWorkAuth struct {
	WXWorkConfig
}

func (a *WXWorkAuth) Name() string { return "wxwork" }

func (a *WXWorkAuth) Authenticate(ctx *Context) (StepResult, error) {
	sso := &SSOAuth{
		nickname:          "企业微信",
		ssoType:           "wxwork",
		useDefaultBrowser: a.UseDefaultBrowser,
		getUser:           a.GetWeworkUser,
		checkDept: func(userID string, depts []string) (bool, error) {
			ids, err := intsFromStrs(depts)
			if err != nil {
				return false, err
			}
			return a.CheckUserDepartment(userID, ids)
		},
		checkBlocked: func(userID string, blocked []string) error {
			if len(blocked) > 0 && a.CheckUserID(userID, blocked) {
				return fmt.Errorf("用户在被拒绝的用户ID列表中")
			}
			return nil
		},
		parseDepts:        func() []string { return intsToStrs(a.ParseDepartments()) },
		parseAllowedUsers: a.ParseAllowedUserIDs,
		parseBlocked:      a.ParseBlockedUserIDs,
	}
	return sso.Authenticate(ctx)
}

func (a *WXWorkAuth) Challenge() *ChallengeInfo {
	sso := &SSOAuth{
		ssoType:           "wxwork",
		useDefaultBrowser: a.UseDefaultBrowser,
	}
	return sso.Challenge()
}
