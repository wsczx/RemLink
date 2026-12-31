// OAuth 认证端点：企业微信 / 飞书扫码登录
package handler

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/url"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

const ssoStatePrefixLen = 32 // SSO state 随机串长度

// SAML 服务提供商登录入口（根据 ssotype 分发到企微/飞书 OAuth）
func (h *SSOHandler) SPLogin(w http.ResponseWriter, r *http.Request) {
	tgname := r.URL.Query().Get("tgname")
	if tgname == "" {
		base.Error("缺少组名参数")
		http.Error(w, "缺少组名参数", http.StatusBadRequest)
		return
	}

	// 校验该组的认证配置确实包含请求的 SSO 类型
	_, err := h.svc.GroupByName(tgname)
	if err != nil {
		if utils.CheckErrNotFound(err) {
			base.Error("组不存在:", tgname)
			http.Error(w, "组不存在", http.StatusBadRequest)
			return
		}
		base.Error("查询组失败:", tgname, err)
		http.Error(w, "系统繁忙，请稍后重试", http.StatusServiceUnavailable)
		return
	}

	ssotype := r.URL.Query().Get("ssotype")
	redirect := r.URL.Query().Get("redirect")

	if ssotype == "feishu" {
		if !h.svc.GroupHasAuthType(tgname, "feishu") {
			base.Error("组未配置飞书认证:", tgname)
			http.Error(w, "组未配置飞书认证", http.StatusBadRequest)
			return
		}
		h.Start(w, r, tgname, "feishu", redirect)
		return
	}

	if ssotype == "dingtalk" {
		if !h.svc.GroupHasAuthType(tgname, "dingtalk") {
			base.Error("组未配置钉钉认证:", tgname)
			http.Error(w, "组未配置钉钉认证", http.StatusBadRequest)
			return
		}
		h.Start(w, r, tgname, "dingtalk", redirect)
		return
	}

	if ssotype == "oidc" {
		if !h.svc.GroupHasAuthType(tgname, "oidc") {
			base.Error("组未配置 OIDC 认证:", tgname)
			http.Error(w, "组未配置 OIDC 认证", http.StatusBadRequest)
			return
		}
		h.Start(w, r, tgname, "oidc", redirect)
		return
	}

	// 默认企微
	if !h.svc.GroupHasAuthType(tgname, "wxwork") {
		base.Error("组未配置企微认证:", tgname)
		http.Error(w, "组未配置企微认证", http.StatusBadRequest)
		return
	}
	h.Start(w, r, tgname, "wxwork", redirect)
}

// 企业微信 OAuth2 回调
func (h *SSOHandler) WXCallback(w http.ResponseWriter, r *http.Request) {
	h.callback(w, r, "wxwork", "企微")
}

// SAML 断言消费者端点（sso-v2-login-final）
func (h *SSOHandler) ACLogin(w http.ResponseWriter, r *http.Request) {
	encodedToken, err := GetCookie(r, "acSamlv2Token")
	if err != nil || encodedToken == "" {
		base.Error("认证信息丢失,获取Cookie失败")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("认证失败：无法获取认证信息"))
		return
	}

	tokenBytes, err := base64.StdEncoding.DecodeString(encodedToken)
	if err != nil {
		base.Error("Cookie解码失败", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	token := string(tokenBytes)

	if isInternalBrowser(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(samlSuccessHTML))
		return
	}
	// WebAuth认证成功后直接跳转到门户
	isWebAuth := false
	remLinkMobile := false
	if sess, err := h.authSessions.Get(token); err == nil && sess != nil {
		if sess.Ctx != nil {
			if sess.Ctx.State() == auth.StateWebAuthDone {
				isWebAuth = true
			}
			if isMobileDevice(r) && utils.IsRemLink(sess.Ctx.Conn.UserAgent) {
				remLinkMobile = true
			}
		}
	}
	if remLinkMobile {
		http.Redirect(w, r, fmt.Sprintf("remlink://sso?token=%s", url.QueryEscape(token)), http.StatusFound)
		return
	}

	returnURL := r.URL.Query().Get("return")
	if returnURL == "" {
		if isWebAuth {
			returnURL = fmt.Sprintf("%s/ui/#/portal", getServerAddr(r))
		} else {
			returnURL = fmt.Sprintf("%s/+CSCOE+/saml/sp/done", getServerAddr(r))
		}
	}

	localAPIURL := fmt.Sprintf("http://localhost:29786/api/sso/%s?return=%s",
		url.QueryEscape(token),
		url.QueryEscape(returnURL))
	http.Redirect(w, r, localAPIURL, http.StatusFound)
}

// SAML 认证完成页面
func (h *SSOHandler) SAMLDone(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(samlSuccessHTML))
}

// 企业微信域名验证端点（对应 wxwork 认证源配置的 verify_file_content）
func (h *SSOHandler) SAMLTest(w http.ResponseWriter, r *http.Request) {
	content, ok := h.WxworkVerifyFileByPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write([]byte(content))
}

// 根据请求路径匹配启用的 wxwork 认证源的验证文件
func (h *SSOHandler) WxworkVerifyFileByPath(path string) (string, bool) {
	for _, name := range h.providers.NamesByType("wxwork") {
		cfg, err := h.providers.ResolveConfig(name, "wxwork")
		if err != nil {
			continue
		}
		fn, _ := cfg["verify_file_name"].(string)
		fc, _ := cfg["verify_file_content"].(string)
		if fn != "" && path == "/"+fn {
			return fc, true
		}
	}
	return "", false
}

// 飞书 OAuth2 回调
func (h *SSOHandler) FeishuCallback(w http.ResponseWriter, r *http.Request) {
	h.callback(w, r, "feishu", "飞书")
}

// 钉钉 OAuth 扫码登录回调
// 回调阶段完成部门过滤与用户ID拒绝清单校验
func (h *SSOHandler) DingtalkCallback(w http.ResponseWriter, r *http.Request) {
	h.callback(w, r, "dingtalk", "钉钉")
}
func SAMLError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	errMsg := html.EscapeString(err.Error())
	errorPage := `
<!DOCTYPE html>
<html>
<head>
    <title>认证失败</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>` + samlPageCSS + `
        .icon { color: #f44336; }
        h1 { font-size: 24px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">❌</div>
        <h1>认证失败</h1>
        <div class="error-message">` + errMsg + `</div>
        <p class="detail">请确认您所在的部门是否在允许的范围内，或联系管理员解决。</p>
        <div class="note">
            提示：由于浏览器安全限制，网页可能无法自动关闭。<br>
            请手动关闭此页面并返回 AnyConnect 客户端。
        </div>
    </div>
</body>
</html>`
	w.Write([]byte(errorPage))
}
