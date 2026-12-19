package handler

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/service"
)

// 钉钉新版 OAuth2 的多权限必须用空格分隔，且多个值之间需要用 %20 来分隔，拼 URL 时不能裸空格直接拼
const dingtalkSSOScope = "openid%20Contact.User.Read"

// 授权 URL 拼装方式与回调路径前缀
// 实际回调地址为 /callbackPath/callback
type ssoProvider struct {
	callbackPath string
	buildAuthURL func(ctx context.Context, groupName, redirectURI, state string) (authURL, codeVerifier, nonce string, err error)
}

// 新增 SSO 类型需同时登记：providers 表、auth 包的 Challenger 与回调路由、
// dbdata 的 Provider 配置与用户同步、base 配置结构、前端下拉选项
type SSOLoginDone func(w http.ResponseWriter, r *http.Request, pending *AuthSession, ssoType, username string) bool

type SSOHandler struct {
	ssoProviders  map[string]ssoProvider
	callbacks     map[string]func(groupName string) (ssoCallback, error)
	authSessions  *AuthSessionManager
	loginFinisher SSOLoginDone
	authSvc       *auth.Service
	svc           *service.Service
	providers     *dbdata.Providers
}

func (h *SSOHandler) SetSSOLoginDone(f SSOLoginDone) {
	h.loginFinisher = f
}

func NewSSOHandler(services Services) *SSOHandler {
	return &SSOHandler{
		ssoProviders: map[string]ssoProvider{
			"wxwork": {
				callbackPath: "WXAuth",
				buildAuthURL: func(_ context.Context, groupName, redirectURI, state string) (string, string, string, error) {
					cfg, err := services.Service.WeworkConfig(groupName)
					if err != nil {
						return "", "", "", err
					}
					return fmt.Sprintf("https://login.work.weixin.qq.com/wwlogin/sso/login?login_type=CorpApp&appid=%s&agentid=%s&redirect_uri=%s&state=%s",
						cfg.CorpID, cfg.AgentID, url.QueryEscape(redirectURI), url.QueryEscape(state)), "", "", nil
				}},
			"feishu": {
				callbackPath: "FeishuAuth",
				buildAuthURL: func(_ context.Context, groupName, redirectURI, state string) (string, string, string, error) {
					cfg, err := services.Service.FeishuConfig(groupName)
					if err != nil {
						return "", "", "", err
					}
					return fmt.Sprintf("https://open.feishu.cn/open-apis/authen/v1/authorize?app_id=%s&redirect_uri=%s&state=%s",
						cfg.AppID, url.QueryEscape(redirectURI), url.QueryEscape(state)), "", "", nil
				}},
			"dingtalk": {
				callbackPath: "DingtalkAuth",
				buildAuthURL: func(_ context.Context, groupName, redirectURI, state string) (string, string, string, error) {
					cfg, err := services.Service.DingtalkConfig(groupName)
					if err != nil {
						return "", "", "", err
					}
					return fmt.Sprintf("https://login.dingtalk.com/oauth2/auth?redirect_uri=%s&response_type=code&client_id=%s&state=%s&scope=%s&prompt=consent",
						url.QueryEscape(redirectURI), cfg.ClientID, url.QueryEscape(state), dingtalkSSOScope), "", "", nil
				}},
			"oidc": {
				callbackPath: "OIDCAuth",
				buildAuthURL: func(ctx context.Context, groupName, redirectURI, state string) (string, string, string, error) {
					cfg, err := services.Service.OidcConfig(groupName)
					if err != nil {
						return "", "", "", err
					}
					if cfg.RedirectURL != "" {
						redirectURI = cfg.RedirectURL
					}
					return cfg.GetAuthURL(ctx, redirectURI, state)
				}},
		},
		callbacks: map[string]func(groupName string) (ssoCallback, error){
			"wxwork": func(groupName string) (ssoCallback, error) {
				cfg, err := services.Service.WeworkConfig(groupName)
				if err != nil {
					return nil, err
				}
				return &wxworkSSOCallback{cfg: &cfg.WXWorkConfig}, nil
			},
			"feishu": func(groupName string) (ssoCallback, error) {
				cfg, err := services.Service.FeishuConfig(groupName)
				if err != nil {
					return nil, err
				}
				return &feishuSSOCallback{cfg: &cfg.FeishuConfig}, nil
			},
			"dingtalk": func(groupName string) (ssoCallback, error) {
				cfg, err := services.Service.DingtalkConfig(groupName)
				if err != nil {
					return nil, err
				}
				return &dingtalkSSOCallback{cfg: &cfg.DingtalkConfig}, nil
			},
		},
		authSessions: services.AuthSessionManager,
		authSvc:      services.AuthService,
		svc:          services.Service,
		providers:    services.DB.Providers,
	}
}

// SSO OAuth 跳转地址
func ssoProviders() map[string]ssoProvider {
	return map[string]ssoProvider{
		"wxwork":   {callbackPath: "WXAuth"},
		"feishu":   {callbackPath: "FeishuAuth"},
		"dingtalk": {callbackPath: "DingtalkAuth"},
		"oidc":     {callbackPath: "OIDCAuth"},
	}
}

func (h *SSOHandler) BuildAuthURL(ctx context.Context, ssoType, groupName, redirectURI, state string) (string, string, string, error) {
	p, ok := h.ssoProviders[ssoType]
	if !ok {
		return "", "", "", fmt.Errorf("不支持的 SSO 类型: %s", ssoType)
	}
	return p.buildAuthURL(ctx, groupName, redirectURI, state)
}

// 校验 SAML 回调的待处理会话：state 有效、未被使用
// （防重放）、来源 IP 一致，并使用 pending。返回会话与组名
func (h *SSOHandler) verifySAMLPending(w http.ResponseWriter, r *http.Request, state string) (*AuthSession, string, bool) {
	pending, err := h.authSessions.Get(state)
	if err != nil {
		base.Error("非法的 SSO state:", state[:min(16, len(state))], ", err:", err)
		SAMLError(w, fmt.Errorf("认证会话已过期或无效"))
		return nil, "", false
	}
	ssoInfo, found := h.authSvc.SSOPending(authContextForState(h.authSessions, state))
	if !found {
		base.Error("SSO pending 会话缺少上下文:", state[:min(16, len(state))])
		SAMLError(w, fmt.Errorf("认证会话已过期或无效"))
		return nil, "", false
	}
	// 仅接受 SSO 待回调会话，防止其它类型会话被当作 SSO state 使用
	if pending.Ctx == nil || pending.Ctx.State() != auth.StateSSOPending {
		base.Error("SSO state 类型非法:", state[:min(16, len(state))])
		SAMLError(w, fmt.Errorf("认证会话已过期或无效"))
		return nil, "", false
	}
	// 发起登录与回调须来自同一客户端 IP，否则拒绝冒用
	if ssoInfo.ClientIP != "" {
		want, _, _ := net.SplitHostPort(ssoInfo.ClientIP)
		got, _, _ := net.SplitHostPort(r.RemoteAddr)
		if want != "" && got != "" && want != got {
			base.Error("SSO state 来源 IP 不匹配:", want, got)
			SAMLError(w, fmt.Errorf("认证会话来源异常"))
			return nil, "", false
		}
	}
	// 消费 pending，避免同一 state 被重复使用
	h.authSessions.Delete(state)
	groupname := ssoInfo.Group
	if groupname == "" {
		base.Error("SSO pending 会话缺少组名")
		SAMLError(w, fmt.Errorf("认证会话数据异常"))
		return nil, "", false
	}
	return pending, groupname, true
}

// 建立 SAML 会话、写入 Cookie 并跳转至断言消费端点
func (h *SSOHandler) completeSSO(w http.ResponseWriter, r *http.Request, state, ssoType, groupname, userID string) {
	samlSession := &AuthSession{
		SessionID: state,
		Ctx:       h.authSvc.NewContext(&auth.ConnInfo{GroupName: groupname}),
	}
	if !samlSession.finishSSO(
		h.authSvc,
		&auth.SSOIdentity{UserID: userID, Type: ssoType},
	) {
		base.Error("SSO 回调状态写入失败:", state)
		SAMLError(w, fmt.Errorf("认证会话状态异常"))
		return
	}
	h.authSessions.Save(state, samlSession)

	// 设置 Cookie（Base64 编码 state）
	encodeState := base64.StdEncoding.EncodeToString([]byte(state))
	SetCookie(w, "acSamlv2Token", encodeState, 0)

	http.Redirect(w, r, "/+CSCOE+/saml_ac_login.html", http.StatusFound)
}

// 优先走门户二次登录；否则建立 SAML 会话并完成跳转
func (h *SSOHandler) finishSAMLOAuth(w http.ResponseWriter, r *http.Request, state, ssoType, userID string, pending *AuthSession) {
	if h.loginFinisher != nil && h.loginFinisher(w, r, pending, ssoType, userID) {
		return
	}
	h.completeSSO(w, r, state, ssoType, pending.Ctx.Conn.GroupName, userID)
}

// 生成 SSO state、创建 pending 会话并跳转至厂商授权页
// 回调路径前缀从 SSOHandler.providers 表按 ssoType 取得
func (h *SSOHandler) Start(w http.ResponseWriter, r *http.Request, tgname, ssoType, redirect string) {
	p, ok := h.ssoProviders[ssoType]
	if !ok {
		SAMLError(w, fmt.Errorf("不支持的 SSO 类型: %s", ssoType))
		return
	}
	state := utils.RandomRunes(ssoStatePrefixLen)
	conn := auth.ConnInfo{GroupName: tgname, RemoteAddr: r.RemoteAddr}
	pending := newSSOPendingSession(state, h.authSvc.NewContext(&conn))
	pending.beginSSO(h.authSvc, &auth.SSORequest{Type: ssoType, From: r.URL.Query().Get("from"), Redirect: redirect})
	h.authSessions.Save(state, pending)

	redirectURI := fmt.Sprintf("%s/%s/callback", getServerAddr(r), p.callbackPath)
	authURL, codeVerifier, nonce, err := h.BuildAuthURL(r.Context(), ssoType, tgname, redirectURI, state)
	if err != nil {
		base.Error("生成 SSO 授权地址失败:", err)
		SAMLError(w, fmt.Errorf("生成认证地址失败"))
		return
	}
	if codeVerifier != "" {
		pending.Ctx.SSO.CodeVerifier = codeVerifier
	}
	if nonce != "" {
		pending.Ctx.SSO.Nonce = nonce
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}
