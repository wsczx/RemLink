// 认证模板：XML 模板、渲染器、RequestData、工具函数

package handler

import (
	"bytes"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"text/template"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

const (
	tpl_request = iota
	tpl_complete
	tpl_otp
	tpl_request_saml
	tpl_accept_challenge
	tpl_request_force_pwd
)

// 模板渲染数据
type RequestData struct {
	// 登录表单
	Groups []string
	Group  string
	Error  string

	// auth-complete
	SessionId    string
	SessionToken string
	Banner       string
	ProfileName  string
	ProfileHash  string
	CertHash     string

	// SAML SSO
	ServerAddr  string
	BrowserMode string
	SsoType     string // "wxwork" 或 "feishu"

	// 强制改密
	State string // 强制改密会话 state

	// SMS 短信验证码挑战：脱敏手机号（三端与 WebAuth/门户对齐）
	PhoneMasked string
}

var tplFuncs = template.FuncMap{
	"xml": func(v string) string {
		buf := new(bytes.Buffer)
		_ = xml.EscapeText(buf, []byte(v))
		return buf.String()
	},
	"urlquery": url.QueryEscape,
}

func renderTpl(w io.Writer, name, text string, data RequestData) {
	t, err := template.New(name).Funcs(tplFuncs).Parse(text)
	if err != nil {
		base.Error("解析认证模板失败:", err)
		return
	}
	if err := t.Execute(w, data); err != nil {
		base.Error("渲染认证模板失败:", err)
	}
}

// 根据模板类型渲染认证页面模板到 ResponseWriter
func tplRequest(typ int, w io.Writer, data RequestData) {
	switch typ {
	case tpl_request:
		renderTpl(w, "auth_request", auth_request, data)
	case tpl_complete:
		renderTpl(w, "auth_complete", auth_complete, data)
	case tpl_otp:
		renderTpl(w, "auth_otp", auth_otp, data)
	case tpl_request_saml:
		renderTpl(w, "auth_request_saml", auth_request_saml, data)
	case tpl_accept_challenge:
		renderTpl(w, "accept_challenge", accept_challenge, data)
	case tpl_request_force_pwd:
		renderTpl(w, "auth_request_force_pwd", auth_request_force_pwd, data)
	}
}

var auth_request = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <opaque is-for="sg">
        <tunnel-group>{{xml .Group}}</tunnel-group>
        <group-alias>{{xml .Group}}</group-alias>
        <aggauth-handle>168179266</aggauth-handle>
        <config-hash>1595829378234</config-hash>
        <auth-method>multiple-cert</auth-method>
        <auth-method>single-sign-on-v2</auth-method>
    </opaque>
    <auth id="main">
        <title>Login</title>
        <message>请输入你的用户名和密码</message>
        <banner></banner>
        {{if .Error}}
        <error id="88" param1="{{xml .Error}}" param2="">登陆失败: {{xml .Error}}</error>
        {{end}}
        <form>
            <input type="text" name="username" label="Username:"></input>
            <input type="password" name="password" label="Password:"></input>
            <select name="group_list" label="GROUP:">
                {{range $v := .Groups}}
                <option {{if eq $v $.Group}} selected="true"{{end}}>{{xml $v}}</option>
                {{end}}
            </select>
        </form>
    </auth>
</config-auth>
`

var auth_complete = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
    <session-id>{{xml .SessionId}}</session-id>
    <session-token>{{xml .SessionToken}}</session-token>
    <auth id="success">
        <banner>{{xml .Banner}}</banner>
        <message id="0" param1="" param2=""></message>
    </auth>
    <capabilities>
        <crypto-supported>ssl-dhe</crypto-supported>
    </capabilities>
    <config client="vpn" type="private">
        <vpn-base-config>
            <server-cert-hash>{{xml .CertHash}}</server-cert-hash>
        </vpn-base-config>
        <opaque is-for="vpn-client"></opaque>
        <vpn-profile-manifest>
            <vpn rev="1.0">
                <file type="profile" service-type="user">
                    <uri>/{{xml .ProfileName}}.xml</uri>
                    <hash type="sha1">{{xml .ProfileHash}}</hash>
                </file>
            </vpn>
        </vpn-profile-manifest>
    </config>
</config-auth>
`

var auth_otp = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <auth id="otp-verification">
        <title>OTP 动态码验证</title>
        <message>请输入您的 OTP 动态码</message>
        {{if .Error}}
        <error id="otp-verification" param1="{{xml .Error}}" param2="">验证失败: {{xml .Error}}</error>
        {{end}}		
        <form method="post" action="/otp-verification">
            <input type="password" name="secondary_password" label="OTPCode:"/>
        </form>
    </auth>
</config-auth>`

var auth_request_saml = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <opaque is-for="sg">
        <tunnel-group>{{xml .Group}}</tunnel-group>
        <group-alias>{{xml .Group}}</group-alias>
        <aggauth-handle>168179266</aggauth-handle>
        <config-hash>1595829378234</config-hash>
        <auth-method>single-sign-on-v2</auth-method>
    </opaque>
    <auth id="main">
        <title>SAML SSO Login</title>
        <message>请完成SAML单点登录认证</message>
        <banner></banner>
        {{if .Error}}
        <error id="88" param1="{{xml .Error}}" param2="">SAML认证失败: {{xml .Error}}</error>
        {{end}}
        <sso-v2-login>{{xml .ServerAddr}}/+CSCOE+/saml/sp/login?tgname={{.Group | urlquery}}&#x26;ssotype={{.SsoType | urlquery}}&#x26;acsamlcap=v2</sso-v2-login>
        <sso-v2-login-final>{{xml .ServerAddr}}/+CSCOE+/saml_ac_login.html</sso-v2-login-final>
        <sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
        {{if .BrowserMode}}<sso-v2-browser-mode>{{xml .BrowserMode}}</sso-v2-browser-mode>{{end}}
        <form>
            <input type="sso" name="sso-token"></input>
            <select name="group_list" label="GROUP:">
            {{range $v := .Groups}}
            <option {{if eq $v $.Group}} selected="true"{{end}}>{{xml $v}}</option>
            {{end}}
            </select>
        </form>
    </auth>
</config-auth>`

var accept_challenge = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <auth id="radius-challenge">
        <banner>RADIUS 二次验证</banner>
        <message>{{if .Error}}{{xml .Error}}{{else}}请输入二次验证码{{end}}{{if .PhoneMasked}}（已发送至 {{xml .PhoneMasked}}）{{end}}</message>
        <form method="post" action="/otp-verification">
            <input type="password" name="secondary_password" label="Response:"/>
        </form>
    </auth>
</config-auth>`

// SAML 认证成功/失败页共享样式；图标色与 h1 字号按场景覆盖
const samlPageCSS = `
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: #f5f5f5;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            padding: 20px;
        }
        .container {
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 15px rgba(0,0,0,0.2);
            padding: 40px;
            max-width: 450px;
            width: 100%;
            text-align: center;
        }
        .icon {
            font-size: 56px;
            margin-bottom: 24px;
        }
        h1 {
            color: #303133;
            margin-bottom: 15px;
        }
        .error-message {
            color: #e6a23c;
            font-size: 16px;
            margin-bottom: 20px;
        }
        .detail {
            color: #606266;
            font-size: 15px;
            margin-bottom: 25px;
        }
        .note {
            color: #909399;
            font-size: 13px;
            margin-top: 30px;
            border-top: 1px solid #e4e7ed;
            padding-top: 20px;
        }`

// SAML 认证成功页面
var samlSuccessHTML = `<!DOCTYPE html>
<html>
<head>
    <title>认证成功 - 请关闭</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>` + samlPageCSS + `
        .icon { color: #4CAF50; }
        h1 { font-size: 28px; }
    </style>
    <script>
        function tryCloseWindow() {
            window.close(); 
            setTimeout(function() {
                alert("如果窗口未关闭，请手动关闭此页面并返回您的客户端。");
            }, 50); 
        }
    </script>
</head>
<body>
    <div class="container">
        <div class="icon">✅</div>
        <h1>认证成功！</h1>
        <p class="detail">已成功完成认证，VPN客户端将自动完成连接。</p>
        <p class="detail">
            请返回 AnyConnect 客户端查看连接状态。
        </p>
        <div class="note">
            提示：由于浏览器安全限制，网页无法自动关闭非脚本打开的窗口。
            请手动关闭此页面以完成认证流程。
        </div>
    </div>
</body>
</html>`

// 获取当前服务地址
func getServerAddr(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, ""
	}
	if name == "" || strings.ContainsAny(name, "\\\r\n /?#") {
		name, port = "localhost", ""
	}
	if port == "" {
		if strings.Contains(name, ":") && !strings.HasPrefix(name, "[") {
			name = "[" + name + "]"
		}
		return "https://" + name
	}
	return "https://" + net.JoinHostPort(name, port)
}

// 判断是否为移动设备
func isMobileDevice(r *http.Request) bool {
	return isMobileUA(r.Header.Get("User-Agent"))
}

func isMobileUA(ua string) bool {
	ua = strings.ToLower(ua)
	if ua == "" {
		return false
	}
	for _, keyword := range []string{"mobile", "android", "iphone", "ipad", "ipod"} {
		if strings.Contains(ua, keyword) {
			return true
		}
	}
	return false
}

// 仅 RemLink 专属手机端允许 SSO 深链回调，其他手机端维持原限制
func allowMobileSSO(r *http.Request) bool {
	return base.GetCfg().AllowMobileSSO || utils.IsRemLink(r.Header.Get("User-Agent"))
}

// 手机端强制使用内置浏览器（外部浏览器的 localhost:29786 回调在手机上不可用）
func samlBrowserMode(r *http.Request, ssoType, groupName string, authSvc *auth.Service) string {
	if isMobileDevice(r) && !allowMobileSSO(r) {
		return "internal"
	}
	return authSvc.SSOBrowserMode(ssoType, groupName)
}

// 判断是否是 AnyConnect 内置浏览器
func isInternalBrowser(r *http.Request) bool {
	return utils.IsInternalBrowser(r.Header.Get("User-Agent"))
}
