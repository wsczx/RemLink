package handler

import (
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/webvpn"
	"net/http"
)

// 返回当前 WebVPN 会话用户基本信息
func WebVpnMe(mgr *webvpn.WebVPNManager, w http.ResponseWriter, r *http.Request) {
	user, ok := mgr.Session().UserFromRequest(r)
	if !ok || user == nil {
		portalError(w, "未登录")
		return
	}
	portalOK(w, map[string]any{
		"username": user.Username,
		"nickname": user.Nickname,
		"type":     user.Type,
		"email":    user.Email,
	})
}

// 单点登出：清除 WebVPN 会话 cookie 并吊销当前 jti。仅影响 WebVPN，门户登录态不受影响
// GET 返回一个最小退出确认页（同源表单 POST 到自身），方便用户在子域名下直接退出
func WebVpnLogout(mgr *webvpn.WebVPNManager, w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(webVpnLogoutPageHTML))
		return
	}
	if !webVpnSameOrigin(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	mgr.Session().RevokeGrantFromRequest(r)
	mgr.Session().RevokeFromRequest(r)
	mgr.Session().ClearCookie(w, r)
	mgr.Session().ClearGrantCookie(w, r)
	portalOK(w, nil)
}

// 供门户"我的应用"展示当前用户有权访问的 WebVPN 应用列表
func WebVpnMyApps(mgr *webvpn.WebVPNManager, w http.ResponseWriter, r *http.Request) {
	user, ok := mgr.Session().UserFromRequest(r)
	if !ok || user == nil {
		user, ok = portalCurrentUser(r)
		if !ok || user == nil {
			portalError(w, "未登录")
			return
		}
	}
	apps, err := mgr.Apps().ForUser(user)
	if err != nil {
		portalError(w, "获取应用列表失败")
		return
	}
	domain := base.GetCfg().WebVpnDomain
	host := stripPort(domain)
	port := portOf(domain)
	if port == "" {
		port = portOf(r.Host)
	}
	datas := make([]map[string]any, 0, len(apps))
	for _, a := range apps {
		urlStr := ""
		if domain != "" {
			urlStr = "https://" + a.Name + "." + host
			if port != "" {
				urlStr += ":" + port
			}
		}
		datas = append(datas, map[string]any{
			"name": a.Name,
			"note": a.Note,
			"url":  urlStr,
		})
	}
	portalOK(w, datas)
}

// 当前登录入口复用门户登录页，仅返回前端所需子域等基础配置
func WebVpnLoginConfig(w http.ResponseWriter, r *http.Request) {
	portalOK(w, map[string]any{
		"domain": base.GetCfg().WebVpnDomain,
	})
}

// 子域登录页未登录时可调用的门户接口
type PortalLoginEndpoint struct {
	Path    string
	Method  string
	Handler func(http.ResponseWriter, *http.Request)
}

// 子域下是否放行门户登录接口
func isPortalLoginEndpoint(p *PortalService, path, method string) bool {
	for _, ep := range PortalLoginEndpoints(p) {
		if ep.Path == path && ep.Method == method {
			return true
		}
	}
	return false
}
