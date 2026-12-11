package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

func (p *PortalService) FinishSSOLogin(w http.ResponseWriter, r *http.Request, pending *AuthSession, ssoType, username string) bool {
	return p.ssoLogin(w, r, pending, ssoType, username)
}

func (p *PortalService) ssoLogin(w http.ResponseWriter, r *http.Request, pending *AuthSession, ssoType, username string) bool {
	if pending == nil {
		return false
	}
	ssoInfo, found := p.authSvc.SSOPending(pending.Ctx)
	if !found || ssoInfo.From != "portal" {
		return false
	}
	if pending.SessionID != "" {
		defer p.authSessions.Delete(pending.SessionID)
	}
	user, err := p.svc.ResolveSSOUser(username, ssoType, ssoInfo.Group)
	if err != nil {
		SAMLError(w, err)
		return true
	}
	group := ssoInfo.Group
	conn := auth.ConnInfo{
		Username:   username,
		GroupName:  group,
		RemoteAddr: r.RemoteAddr,
		UserAgent:  r.UserAgent(),
	}
	ctx := p.authSvc.NewContext(&conn)
	result := p.authSvc.AuthenticateSSO(ctx, &auth.SSOIdentity{UserID: username, Type: ssoType})
	switch result.Result {
	case auth.StepPass:
		_ = p.issueLoginResponse(w, r, user, result.Info)
		// 子域名第三方登录：认证成功后回跳原 WebVPN 子域名；否则回门户首页
		// redirect 只允许本站注册域（.WebVpnDomain 后缀）内的 https URL，杜绝开放重定向
		if rp := ssoInfo.Redirect; isSafeRedirect(rp) {
			http.Redirect(w, r, rp, http.StatusFound)
		} else {
			http.Redirect(w, r, "/ui/#/portal", http.StatusFound)
		}
	case auth.StepPending:
		sessionID := p.saveChallengeSession(ctx)
		http.Redirect(w, r, "/ui/#/portal?session_id="+url.QueryEscape(sessionID)+"&challenge=otp", http.StatusFound)
	default:
		if result.Err != nil {
			SAMLError(w, result.Err)
		} else {
			SAMLError(w, fmt.Errorf("第三方登录失败"))
		}
	}
	return true
}

// 校验 SSO 登录成功后的回跳地址是否安全：
// 必须是 https，且 host 与 WebVpnDomain 主域相同或是其子域（如 app.wv.example.com），
// 防止第三方登录回调被用于开放重定向
func isSafeRedirect(u string) bool {
	if u == "" {
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	if parsed.Scheme != "https" {
		return false
	}
	domain := base.GetCfg().WebVpnDomain
	if domain == "" {
		return false
	}
	host := stripPort(parsed.Host)
	base2 := stripPort(domain)
	if host == "" || base2 == "" {
		return false
	}
	return host == base2 || strings.HasSuffix(host, "."+base2)
}
