package handler

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/webvpn"
)

// 执行首次认证（Authenticate）分发
func (s *WebAuthService) Dispatch(w http.ResponseWriter, r *http.Request,
	state string, pending *AuthSession, input auth.ChallengeInput) {
	if input.Phone != "" {
		s.authSvc.SetSMSPhone(pending.Ctx, input.Phone)
	}
	flow := s.newFlow(state, pending)
	flow.Run(w, r)
}

// 从已保存会话恢复管道（Resume）分发
func (s *WebAuthService) ResumeDispatch(w http.ResponseWriter, r *http.Request,
	state string, pending *AuthSession, input auth.ChallengeInput) {
	flow := s.newFlow(state, pending)
	flow.Resume(w, r, input)
}

// 处理管道 StepPending 结果，渲染为 WebAuth JSON
func (s *WebAuthService) Challenge(w http.ResponseWriter, r *http.Request,
	state string, pending *AuthSession, flow *Flow) {

	result := flow.Result

	flow.savePendingState()

	challenge := result.Challenge
	if challenge == nil {

		view := BuildChallengeView(flow.Ctx, result, result.IsRetry(flow.Ctx))
		view.Groups = s.svc.GroupNames()
		resp := view.ToWebAuthJSON()
		if base.GetCfg().EnableWebAuthGroupFilter && pending.Ctx.Conn.Username != "" {
			resp["username"] = pending.Ctx.Conn.Username
		}
		s.WriteJSON(w, http.StatusOK, resp)
		return
	}

	if challenge.Type == auth.ChallengeSSO {

		if isMobileDevice(r) && !allowMobileSSO(r) {
			s.WriteError(w, "手机端不支持SSO扫码认证，请使用其他认证方式")
			return
		}
		ssoURL := s.BuildSSOURL(r, ssoTypeOf(challenge), flow.Ctx.Conn.GroupName, state)
		s.WriteJSON(w, http.StatusOK, map[string]any{
			"status":       "sso",
			"sso_type":     ssoTypeOf(challenge),
			"redirect_url": ssoURL,
		})
		return
	}

	view := BuildChallengeView(flow.Ctx, result, result.IsRetry(flow.Ctx))
	view.Groups = s.svc.GroupNames()
	s.WriteJSON(w, http.StatusOK, view.ToWebAuthJSON())
}

// 认证通过后落定 WebAuth 状态并签发门户会话，OnPass 与移动端深链分支共用
func (s *WebAuthService) finishWebAuthLogin(state string, pending *AuthSession,
	result *auth.PipelineResult, r *http.Request) (*service.WebAuthLogin, error) {

	username := pending.Ctx.Conn.Username
	groupName := pending.Ctx.Conn.GroupName
	if pending.UserActLog != nil {
		pending.UserActLog.Username = username
		pending.UserActLog.GroupName = groupName
		pending.UserActLog.Info = result.Info
		if pending.UserActLog.Info == "" {
			pending.UserActLog.Info = "WebAuth 认证成功"
		}
		pending.UserActLog.Status = dbdata.UserAuthSuccess
		s.audit.Record(*pending.UserActLog, pending.Ctx.Conn.UserAgent)
	}

	if !pending.finishWebAuth(s.authSvc, &auth.WebAuthIdentity{Username: username, Nickname: pending.Ctx.Conn.Nickname}) {
		base.Error("WebAuth 认证会话状态异常（挑战上下文缺失），state:", state[:min(16, len(state))])
		return nil, errors.New("认证会话状态异常")
	}
	s.sessions.Save(state, pending)

	login, err := s.svc.LoginByWebAuth(username, groupName, webvpn.ClientIP(r))
	if err != nil {
		base.Error("WebAuth 登录编排失败:", err)
		return nil, errors.New("认证会话状态异常")
	}
	return login, nil
}

// 保存认证完成标记并签发门户会话
func (s *WebAuthService) OnPass(w http.ResponseWriter, r *http.Request,
	state string, pending *AuthSession, result *auth.PipelineResult) {

	if pending == nil || pending.Ctx == nil {
		base.Error("WebAuth 认证会话状态异常：缺少 Context, state:", state)
		s.WriteError(w, "认证会话状态异常")
		return
	}

	login, err := s.finishWebAuthLogin(state, pending, result, r)
	if err != nil {
		s.WriteError(w, "认证会话状态异常")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     portalCookieName,
		Value:    login.PortalToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   utils.IsTLS(r),
		SameSite: http.SameSiteLaxMode,
	})
	webVPNGrant := login.WebVPNGrant
	if webVPNGrant != "" {
		s.webvpn.SetGrantCookie(w, r, webVPNGrant)
	}

	resp := map[string]any{
		"status":       "done",
		"complete_url": fmt.Sprintf("/web-auth/complete?state=%s", url.QueryEscape(state)),
		"portal_url":   "/ui/#/portal",
		"success":      true,
	}
	if webVPNGrant != "" {
		resp["webvpn_grant"] = webVPNGrant
	}
	s.WriteJSON(w, http.StatusOK, resp)
}

// SSO 回调后恢复管道
func (s *WebAuthService) Continue(w http.ResponseWriter, r *http.Request) {
	pending, state, ok := s.Pending(w, r)
	if !ok {
		return
	}
	if pending.Ctx == nil {
		s.sessions.Delete(state)
		s.WriteError(w, "认证会话已过期")
		return
	}

	username := pending.Ctx.Conn.Username
	if username != "" && !s.locks.Check(username, r.RemoteAddr) {
		s.audit.RecordFail(func() auth.ConnInfo {
			c := pending.Ctx.Conn
			c.Username = username
			c.RemoteAddr = r.RemoteAddr
			return c
		}(), "[WebAuth]账号已被锁定，请稍后重试")
		s.WriteError(w, "账号已被锁定，请稍后重试")
		return
	}

	_, _, certTLS := s.RecoverCert(state)

	s.ResumeDispatch(w, r, state, pending, auth.ChallengeInput{
		Username:   username,
		RemoteAddr: r.RemoteAddr,
		TLS:        certTLS,
	})
}

// 设置 acSamlv2Token Cookie，302 到 SAML 完成端点
func (s *WebAuthService) Complete(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "缺少认证参数", http.StatusBadRequest)
		return
	}

	if _, err := s.sessions.Get(state); err != nil {
		base.Error("[WebAuth-5:complete] 会话不存在: state=", state)
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}
	_, _, _, completed := s.authSvc.WebAuthDone(authContextForState(s.sessions, state))
	if !completed {
		base.Error("[WebAuth-5:complete] 认证尚未完成: state=", state)
		http.Error(w, "认证尚未完成", http.StatusBadRequest)
		return
	}

	encodeState := base64.StdEncoding.EncodeToString([]byte(state))
	SetCookie(w, "acSamlv2Token", encodeState, 0)

	http.Redirect(w, r, "/+CSCOE+/saml_ac_login.html", http.StatusFound)
}
