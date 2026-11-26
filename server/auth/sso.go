package auth

import (
	"fmt"
	"slices"
	"strconv"
)

// SSOAuth 是钉钉/飞书/企微三个 SSO provider 共用的认证状态机
type SSOAuth struct {
	nickname          string
	ssoType           string
	useDefaultBrowser bool
	getUser           func(code string) (userID, name string, err error)
	checkDept         func(userID string, depts []string) (bool, error)
	checkBlocked      func(userID string, blocked []string) error
	parseDepts        func() []string
	parseAllowedUsers func() []string
	parseBlocked      func() []string
}

func (a *SSOAuth) Name() string { return a.ssoType }

func (a *SSOAuth) Authenticate(ctx *Context) (StepResult, error) {
	if sso := ctx.SSO; sso != nil {
		if sso.Authenticated && sso.UserID != "" {
			ctx.Conn.Username = sso.UserID
			ctx.SetInfo("用户通过" + a.nickname + "认证登录")
			return StepPass, nil
		}
		if sso.Code != "" {
			userID, name, err := a.getUser(sso.Code)
			if err != nil {
				return StepFail, fmt.Errorf("%s认证失败: %w", a.nickname, err)
			}
			// 黑名单优先级最高：即使命中白名单也拒绝
			if err := a.checkBlocked(userID, a.parseBlocked()); err != nil {
				return StepFail, err
			}
			// 白名单模式：允许的用户 ∪ 允许的部门，任一命中即通过；两者都为空则不限制
			allowedUsers := a.parseAllowedUsers()
			depts := a.parseDepts()
			if len(allowedUsers) > 0 && slices.Contains(allowedUsers, userID) {
				// 在允许的用户名单中，直接放行，跳过部门查询
			} else if len(depts) > 0 {
				ok, err := a.checkDept(userID, depts)
				if err != nil {
					return StepFail, fmt.Errorf("验证部门失败: %w", err)
				}
				if !ok {
					return StepFail, fmt.Errorf("用户不在允许的部门或用户范围内")
				}
			} else if len(allowedUsers) > 0 {
				return StepFail, fmt.Errorf("用户不在允许的用户范围内")
			}
			ctx.Conn.Username = userID
			ctx.Conn.Nickname = name
			ctx.SetInfo("用户通过" + a.nickname + "认证登录")
			return StepPass, nil
		}
	}
	ctx.SetInfo("需要通过" + a.nickname + " SSO 认证")
	return StepPending, nil
}

func (a *SSOAuth) Challenge() *ChallengeInfo {
	return &ChallengeInfo{
		Type:     ChallengeSSO,
		Template: "saml",
		Data: map[string]any{
			"sso_type":            a.ssoType,
			"use_default_browser": a.useDefaultBrowser,
		},
	}
}

// 将整型部门 ID 列表转为字符串，统一部门名单类型
func intsToStrs(ids []int) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.Itoa(id)
	}
	return out
}

// 将字符串部门 ID 列表解析为整型，供企微 API 使用
func intsFromStrs(ss []string) ([]int, error) {
	out := make([]int, len(ss))
	for i, s := range ss {
		v, err := strconv.Atoi(s)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}
