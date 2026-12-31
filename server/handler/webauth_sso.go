package handler

import (
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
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
	redirectUri := fmt.Sprintf("%s/web-auth/sso-callback?web_state=%s&sso_state=%s",
		getServerAddr(r), webAuthState, ssoState)
	pending.beginSSO(s.authSvc, &auth.SSORequest{Type: ssoType, From: "web_auth", Redirect: redirectUri})
	s.sessions.Save(ssoState, pending)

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
	return s.mobileAppSSOURL(r, ssoType, groupName, webAuthState, ssoState, authURL)
}

// RemLink 手机端把标准 OAuth 授权页包装成对应厂商客户端跳转，避免系统浏览器扫码
func (s *WebAuthService) mobileAppSSOURL(r *http.Request, ssoType, groupName, webAuthState, ssoState, authURL string) string {
	if !isMobileDevice(r) || !utils.IsRemLink(r.UserAgent()) {
		return authURL
	}
	switch ssoType {
	case "feishu":
		return "https://applink.feishu.cn/client/web_url/open?mode=window&url=" + url.QueryEscape(authURL)
	case "dingtalk":
		return "https://applink.dingtalk.com/page/link?url=" + url.QueryEscape(authURL) + "&target=fullScreen"
	case "wxwork":
		if s.svc == nil {
			return authURL
		}
		cfg, err := s.svc.WeworkConfig(groupName)
		if err != nil || cfg.Sch == "" {
			base.Warn("企微移动端未配置应用 Schema，回退浏览器扫码 group=", groupName)
			return authURL
		}
		q := url.Values{}
		q.Set("appid", cfg.CorpID)
		q.Set("agentid", cfg.AgentID)
		q.Set("sch", cfg.Sch)
		q.Set("state", ssoState)
		q.Set("web_state", webAuthState)
		q.Set("callback", getServerAddr(r)+"/web-auth/sso/android-code")
		return "remlink-sso://wxwork?" + q.Encode()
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
	s.completeWebAuthSSO(w, r, ssoState, webState, ssoInfo, username, nickname, false)
}

func (s *WebAuthService) completeWebAuthSSO(w http.ResponseWriter, r *http.Request,
	ssoState, webState string, ssoInfo *auth.SSOInfo, username, nickname string, jsonReply bool) {
	if username == "" {
		s.sessions.Delete(ssoState)
		base.Error("WebAuth SSO 回调未返回用户标识: ssoType=", ssoInfo.Type, " group=", ssoInfo.Group)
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

	if !webPending.acceptSSO(s.authSvc, &auth.SSOIdentity{UserID: username, Type: ssoInfo.Type}) {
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
	if isMobileDevice(r) && utils.IsRemLink(webPending.Ctx.Conn.UserAgent) {
		ok, err := s.resumeSSOPipeline(webState, webPending, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if ok {
			deepLink := fmt.Sprintf("remlink://sso?token=%s", url.QueryEscape(webState))
			if jsonReply {
				s.WriteJSON(w, http.StatusOK, map[string]any{"redirect": deepLink})
				return
			}
			if isSSOClientWebView(r) {
				// 厂商 webview 可能拦自定义 scheme；且回调地址带一次性 code，
				// 用户「右上角在浏览器中打开」重复访问会报已过期，统一 302 到稳定中转页
				http.Redirect(w, r, "/web-auth/sso/return?state="+url.QueryEscape(webState), http.StatusFound)
				return
			}
			redirectURL = deepLink
		}
		// ok=false：SSO 后还有 OTP 等挑战，交回 SPA 在 webview 内继续
	}
	if jsonReply {
		s.WriteJSON(w, http.StatusOK, map[string]any{"redirect": redirectURL})
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// SSO 回调后恢复管道并落定结果（与 SPA Continue 同语义）
// ok=true 认证已完成可发深链；err 非空时携带面向用户的失败原因直接结束请求；
// ok=false 且无 err 表示还有后续挑战，交回 SPA 在 webview 内继续
func (s *WebAuthService) resumeSSOPipeline(webState string, pending *AuthSession, r *http.Request) (bool, error) {
	username := pending.Ctx.Conn.Username
	if username != "" && !s.locks.Check(username, r.RemoteAddr) {
		base.Error("[WebAuth]账号已被锁定:", username)
		return false, errors.New("账号已被锁定，请稍后重试")
	}

	flow := &Flow{
		Ctx:          pending.Ctx,
		Source:       "WebAuth",
		Session:      pending,
		locks:        s.locks,
		authSessions: s.sessions,
		authSvc:      s.authSvc,
		audit:        s.audit,
		Callbacks: FlowCallbacks{
			OnPass: func(fl *Flow, w http.ResponseWriter, r *http.Request) {
				if _, err := s.finishWebAuthLogin(webState, pending, fl.Result, r); err != nil {
					base.Error("WebAuth 认证完成失败:", err)
				}
			},
		},
	}
	_, _, certTLS := s.RecoverCert(webState)
	// 无响应写出：OnPass 回调只落定状态，挑战/失败由调用方按返回值处理
	flow.Resume(nil, r, auth.ChallengeInput{
		Username:   username,
		RemoteAddr: r.RemoteAddr,
		TLS:        certTLS,
	})

	switch flow.Result.Result {
	case auth.StepPass:
		return true, nil
	case auth.StepFail:
		msg := flow.Result.Info
		if msg == "" {
			msg = authFailMessage(flow.Result.Err)
		}
		return false, errors.New(msg)
	}
	return false, nil
}

// SSO 深链中转页：厂商 webview 与系统浏览器共用，地址稳定可重复打开
func (s *WebAuthService) SSOReturnPage(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	pending, err := s.sessions.Get(state)
	if err != nil || pending == nil || pending.Ctx == nil {
		http.Error(w, "认证会话已过期，请重新发起认证", http.StatusBadRequest)
		return
	}
	deepLink := fmt.Sprintf("remlink://sso?token=%s", url.QueryEscape(state))
	openLink, browserLink := deepLink, ""
	if s.authSvc != nil && s.authSvc.SSOType(pending.Ctx.Conn.GroupName) == "dingtalk" {
		// 钉钉内置浏览器拦自定义 scheme，改用 Chrome intent 协议唤起；
		// 仍被拦时跳钉钉浏览器再走一次本页（系统浏览器可处理 intent://）
		openLink = dingtalkIntentLink(deepLink)
		returnPage := getServerAddr(r) + "/web-auth/sso/return?state=" + url.QueryEscape(state)
		browserLink = "dingtalk://dingtalkclient/action/jump?url=" + url.QueryEscape(returnPage)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ssoReturnHTML(openLink, browserLink)))
}

func isSSOClientWebView(r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	return strings.Contains(ua, "feishu") || strings.Contains(ua, "dingtalk")
}

func dingtalkIntentLink(deepLink string) string {
	u, err := url.Parse(deepLink)
	if err != nil || u.Scheme != "remlink" {
		return deepLink
	}
	path := u.Host
	if path == "" {
		path = strings.TrimPrefix(u.Opaque, "//")
	}
	q := ""
	if u.RawQuery != "" {
		q = "?" + u.RawQuery
	}
	return fmt.Sprintf("intent://%s%s#Intent;scheme=remlink;package=com.remlink.client;end", path, q)
}

func ssoReturnHTML(deepLink, browserLink string) string {
	browserBtn := ""
	if browserLink != "" {
		browserBtn = fmt.Sprintf(`<a class="alt" href="%s">仍未跳转？用钉钉浏览器打开</a>`, html.EscapeString(browserLink))
	}
	return fmt.Sprintf(`<!doctype html><html lang="zh"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>返回 RemLink</title>
<style>body{font-family:sans-serif;background:#0d1117;color:#e8eef8;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{text-align:center;padding:28px}a{display:inline-block;margin:16px 8px 0;padding:12px 24px;border-radius:10px;background:#409eff;color:#fff;text-decoration:none;font-weight:600}
a.alt{background:transparent;color:#8ab6f0;border:1px solid #33507a;display:block;margin:16px auto 0;width:fit-content}
.hint{margin-top:14px;font-size:13px;color:#9fb2cc;line-height:1.6}</style>
<div class="box"><h2>认证已完成</h2><p>正在返回 RemLink 客户端…</p>
<a href="%s">打开 RemLink</a>%s
<p class="hint">若未自动跳转：点右上角「⋯」选择「在浏览器中打开」</p></div>
<script>location.replace(%q)</script></html>`, html.EscapeString(deepLink), browserBtn, deepLink)
}
