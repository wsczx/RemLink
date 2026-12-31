package handler

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

type wxWorkCodeRequest struct {
	State    string `json:"state"`
	WebState string `json:"web_state"`
	Code     string `json:"code"`
}

func (s *WebAuthService) WXWorkCodeCallback(w http.ResponseWriter, r *http.Request) {
	var req wxWorkCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
		req.State == "" || req.WebState == "" || req.Code == "" {
		http.Error(w, "缺少认证参数", http.StatusBadRequest)
		return
	}

	pending, err := s.sessions.Get(req.State)
	if err != nil || pending == nil || pending.Ctx == nil || pending.Ctx.State() != auth.StateSSOPending {
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}
	ssoInfo, found := s.authSvc.SSOPending(pending.Ctx)
	if !found || ssoInfo.From != "web_auth" || ssoInfo.Type != "wxwork" {
		http.Error(w, "认证会话类型非法", http.StatusBadRequest)
		return
	}
	if ip := ssoInfo.ClientIP; ip != "" {
		want, _, _ := net.SplitHostPort(ip)
		got, _, _ := net.SplitHostPort(r.RemoteAddr)
		if want != "" && got != "" && want != got {
			s.sessions.Delete(req.State)
			http.Error(w, "认证会话来源异常", http.StatusForbidden)
			return
		}
	}
	if redirect := ssoInfo.Redirect; redirect != "" {
		parsed, perr := url.Parse(redirect)
		if perr != nil || parsed.Query().Get("web_state") != req.WebState {
			http.Error(w, "认证会话参数不匹配", http.StatusBadRequest)
			return
		}
	}

	cb, err := s.sso.resolveCallback("wxwork", ssoInfo.Group)
	if err != nil {
		s.sessions.Delete(req.State)
		ssoError(w, "WebAuth 企微回调配置解析失败", err)
		return
	}
	username, nickname, err := cb.getUser(req.Code)
	if err != nil {
		s.sessions.Delete(req.State)
		ssoError(w, "WebAuth 企微获取用户信息失败", err)
		return
	}
	if err := ssoAuthorize(cb, username); err != nil {
		base.Error("WebAuth 企微访问控制拒绝:", username, err)
		s.sessions.Delete(req.State)
		http.Error(w, "用户未通过访问控制校验", http.StatusForbidden)
		return
	}
	webPending, werr := s.sessions.Get(req.WebState)
	if werr != nil || webPending == nil || webPending.Ctx == nil ||
		webPending.Ctx.State() != auth.StatePipeline ||
		webPending.Ctx.Conn.GroupName != ssoInfo.Group {
		http.Error(w, "认证会话已过期", http.StatusBadRequest)
		return
	}
	ua := webPending.Ctx.Conn.UserAgent
	if !utils.IsRemLink(ua) || !isMobileUA(ua) {
		http.Error(w, "仅支持 RemLink 客户端", http.StatusForbidden)
		return
	}
	s.completeWebAuthSSO(w, r, req.State, req.WebState, ssoInfo, username, nickname, true)
}
