package auth

// 身份校验在回调完成，本认证器只认已认证的 SSO 会话
type OIDCAuth struct {
	OIDCConfig
}

func (a *OIDCAuth) Name() string { return "oidc" }

func (a *OIDCAuth) Authenticate(ctx *Context) (StepResult, error) {
	if sso := ctx.SSO; sso != nil && sso.UserID != "" {
		ctx.Conn.Username = sso.UserID
		ctx.SetInfo("用户通过 OIDC 认证登录")
		return StepPass, nil
	}
	ctx.SetInfo("需要通过 OIDC 单点登录认证")
	return StepPending, nil
}

func (a *OIDCAuth) Challenge() *ChallengeInfo {
	return &ChallengeInfo{
		Type:     ChallengeSSO,
		Template: "saml",
		Data: map[string]any{
			"sso_type": "oidc",
		},
	}
}
