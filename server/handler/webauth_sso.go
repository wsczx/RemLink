package handler

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

func ssoError(w http.ResponseWriter, label string, err error) {
	base.Error(label, ": ", err)
	detail := err.Error()
	if i := strings.Index(detail, "access_token="); i >= 0 {
		rest := detail[i+len("access_token="):]
		end := strings.IndexAny(rest, "&\" ")
		if end < 0 {
			end = len(rest)
		}
		detail = detail[:i] + "access_token=***" + detail[i+len("access_token=")+end:]
	}
	detail = strings.ReplaceAll(detail, "\n", " ")
	if len(detail) > 200 {
		detail = detail[:200]
	}
	http.Error(w, "获取用户信息失败: "+detail, http.StatusInternalServerError)
}

// 为 WebAuth 流程构建 SSO OAuth 跳转 URL
// 生成子会话（ssoState）关联回当前 WebAuth 会话，回调到 /web-auth/sso-callback
func (s *WebAuthService) BuildSSOURL(r *http.Request, ssoType, groupName, webAuthState string) string {

	ssoState := GenerateSessionID()
	conn := auth.ConnInfo{GroupName: groupName, RemoteAddr: r.RemoteAddr}
	pending := newSSOPendingSession(ssoState, s.authSvc.NewContext(&conn))
	pending.beginSSO(s.authSvc, &auth.SSORequest{Type: ssoType, From: "web_auth"})
	s.sessions.Save(ssoState, pending)

	redirectUri := fmt.Sprintf("%s/web-auth/sso-callback?web_state=%s&sso_state=%s",
		getServerAddr(r), webAuthState, ssoState)

	authURL, codeVerifier, nonce, err := s.sso.BuildAuthURL(r.Context(), ssoType, groupName, redirectUri, ssoState)
	if err != nil {
		base.Error("生成 SSO 授权地址失败:", err)
		return ""
	}
	if (codeVerifier != "" || nonce != "") && pending.Ctx.SSO != nil {
		pending.Ctx.SSO.CodeVerifier = codeVerifier
		pending.Ctx.SSO.Nonce = nonce
		s.sessions.Save(ssoState, pending)
	}
	return authURL
}

// SSO OAuth 回调端点：企微/飞书扫码授权后回调到此
// 将认证结果写入 WebAuth 会话 SSO 状态，然后 302 回到 SPA 继续管道
func (s *WebAuthService) SSOCallback(w http.ResponseWriter, r *http.Request) {
	webState := r.URL.Query().Get("web_state")
	ssoState := r.URL.Query().Get("sso_state")

	if webState == "" || ssoState == "" {
		base.Error("WebAuth SSO 回调缺少参数")
		http.Error(w, "缺少认证参数", http.StatusBadRequest)
		return
	}

	pending, err := s.sessions.Get(ssoState)
	if err != nil {
		base.Error("WebAuth SSO 非法 state")
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}

	ssoInfo, found := s.authSvc.SSOPending(pending.Ctx)
	if pending.Ctx == nil || pending.Ctx.State() != auth.StateSSOPending || !found || ssoInfo.From != "web_auth" {
		base.Error("WebAuth SSO state 类型非法")
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}

	if ip := ssoInfo.ClientIP; ip != "" {
		want, _, _ := net.SplitHostPort(ip)
		got, _, _ := net.SplitHostPort(r.RemoteAddr)
		if want != "" && got != "" && want != got {
			base.Error("WebAuth SSO state 来源 IP 不匹配:", want, got)
			s.sessions.Delete(ssoState)
			http.Error(w, "认证会话来源异常", http.StatusForbidden)
			return
		}
	}

	ssoType := ssoInfo.Type
	code := r.URL.Query().Get("code")

	var username, nickname string
	if ssoType == "oidc" {
		cfg, err := s.svc.OidcConfig(ssoInfo.Group)
		if err != nil {
			s.sessions.Delete(ssoState)
			ssoError(w, "获取 OIDC 配置失败", err)
			return
		}
		redirectURI := fmt.Sprintf("%s/web-auth/sso-callback?web_state=%s&sso_state=%s",
			getServerAddr(r), webState, ssoState)
		if cfg.RedirectURL != "" {
			redirectURI = cfg.RedirectURL
		}
		verifier, nonce := "", ""
		if pending.Ctx.SSO != nil {
			verifier = pending.Ctx.SSO.CodeVerifier
			nonce = pending.Ctx.SSO.Nonce
		}
		username, err = oidcExchangeUser(r.Context(), &cfg.OIDCConfig, redirectURI, code, verifier, nonce)
		if err != nil {
			s.sessions.Delete(ssoState)
			ssoError(w, "WebAuth OIDC 认证失败", err)
			return
		}
	} else {
		cb, err := s.sso.resolveCallback(ssoType, ssoInfo.Group)
		if err != nil {
			s.sessions.Delete(ssoState)
			ssoError(w, "WebAuth SSO 回调配置解析失败 ssoType="+ssoType+" group="+ssoInfo.Group, err)
			return
		}
		username, nickname, err = cb.getUser(code)
		if err != nil {
			s.sessions.Delete(ssoState)
			ssoError(w, "WebAuth SSO 获取用户信息失败 ssoType="+ssoType+" group="+ssoInfo.Group, err)
			return
		}
		if err := ssoAuthorize(cb, username); err != nil {
			base.Error("WebAuth SSO 访问控制拒绝:", username, err)
			s.sessions.Delete(ssoState)
			http.Error(w, "用户未通过访问控制校验", http.StatusForbidden)
			return
		}
	}
	if username == "" {
		s.sessions.Delete(ssoState)
		base.Error("WebAuth SSO 回调未返回用户标识: ssoType=", ssoType, " group=", ssoInfo.Group)
		http.Error(w, "获取用户信息失败: 第三方未返回用户标识", http.StatusInternalServerError)
		return
	}

	webPending, werr := s.sessions.Get(webState)
	if werr != nil || webPending == nil ||
		webPending.Ctx.State() != auth.StatePipeline ||
		webPending.Ctx.Conn.GroupName != ssoInfo.Group {
		base.Error("WebAuth SSO 回调目标会话非法（疑似跨组冒用）: webState=", webState)
		s.sessions.Delete(ssoState)
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}

	if !webPending.acceptSSO(s.authSvc, &auth.SSOIdentity{UserID: username, Type: ssoType}) {
		base.Error("WebAuth SSO 回调目标会话已过期: webState=", webState)
		s.sessions.Delete(ssoState)
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}
	webPending.Ctx.SetUsername(username)
	if nickname != "" {
		webPending.Ctx.SetNickname(nickname)
	}
	if webPending.UserActLog != nil {
		webPending.UserActLog.Username = username
	}
	s.sessions.Save(webState, webPending)

	s.sessions.Delete(ssoState)

	redirectURL := fmt.Sprintf("/ui/#/web-auth/continue?state=%s", webState)
	http.Redirect(w, r, redirectURL, http.StatusFound)
}
