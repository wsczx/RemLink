package handler

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
)

// 处理 AnyConnect XML 认证
type LinkAuthService struct {
	tokens       *jwt.TokenManager
	sessions     *session.SessionManager
	authSessions *AuthSessionManager
	locks        *auth.LockManager
	webAuth      *WebAuthService
	authSvc      *auth.Service
	svc          *service.Service
	audit        *service.AuditLog
	otpQR        http.HandlerFunc
	users        *dbdata.Users
	settings     *dbdata.Settings
	certs        *dbdata.Certs
}

func NewLinkAuthService(services Services) *LinkAuthService {
	return &LinkAuthService{
		tokens:       services.TokenManager,
		sessions:     services.SessionManager,
		authSessions: services.AuthSessionManager,
		locks:        services.LockManager,
		webAuth:      services.WebAuth,
		authSvc:      services.AuthService,
		svc:          services.Service,
		audit:        services.AuditLog,
		otpQR:        services.OTPQR,
		users:        services.DB.Users,
		settings:     services.DB.Settings,
		certs:        services.DB.Certs,
	}
}

// 返回主证书 SHA1 指纹（随证书更换实时更新）
func (s *LinkAuthService) CertHash() string {
	if s == nil || s.certs == nil {
		return ""
	}
	return s.certs.MainCertHash()
}

// 认证入口
func (s *LinkAuthService) Handle(w http.ResponseWriter, r *http.Request) {
	cr, userAgent, ok := parseLinkAuthRequest(w, r)
	if !ok {
		return
	}
	ua := newLinkAuthLog(cr, r.RemoteAddr)

	// 退出登录
	if cr.Type == "logout" {
		s.logout(w, cr)
		return
	}

	conn := newAuthConn(cr, r)
	sessionData := newPipelineSession("", s.authSvc.NewContext(&conn), ua)

	// 空组处理
	if cr.GroupSelect == "" {
		if cr.Auth.SsoToken != "" || cr.Type == "init" {
			base.Trace("允许 SSO 认证请求通过，访问IP", r.RemoteAddr)
		} else if !utils.IsOpenConnect(userAgent) && !utils.IsToConnect(userAgent) {
			base.Warn("认证请求缺少组选择与凭据 type=", cr.Type, " ua=", userAgent)
			http.Error(w, "认证请求缺少组选择或认证凭据", http.StatusBadRequest)
			return
		}
	}

	// 锁定状态判断
	if s.checkLocked(w, r, cr, ua) {
		return
	}

	// SSO Token 认证
	if cr.Auth.SsoToken != "" {
		s.handleSSOToken(w, r, cr.Auth.SsoToken, sessionData)
		return
	}

	// init 请求处理
	if cr.Type == "init" {
		// RemLink 客户端一律走 WebAuth；OpenConnect 不支持 WebAuth SAML 流程
		if !utils.IsOpenConnect(userAgent) && !utils.IsOpenAnyConnect(userAgent) &&
			(utils.IsRemLink(userAgent) ||
				(base.GetCfg().EnableWebAuth && utils.IsAnyConnect(userAgent))) {
			s.webAuth.handle(w, r, cr, ua)
			return
		}
		if s.handleCertAutoAuth(w, r, cr, sessionData) {
			return
		}
		s.handleInit(w, r, cr, "")
		return
	}

	// auth-reply：执行 Pipeline
	if cr.Type != "auth-reply" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if s.checkUnsupported(w, r, cr, ua) {
		return
	}

	// 尝试从已保存会话恢复管道
	if s.resumeSavedAuth(w, r, cr, sessionData) {
		return
	}

	// 首次认证：通过认证服务加载组配置并执行管道
	result := s.authSvc.Authenticate(sessionData.Ctx)
	s.handlePipelineResult(w, r, result, sessionData)
}

// 当组配置了证书认证且 TLS 连接包含有效客户端证书时，直接从证书提取身份信息，跳过组选择表单
// 证书无效（过期/吊销/不匹配）时回退到 handleInit 组选择
func (s *LinkAuthService) handleCertAutoAuth(w http.ResponseWriter, r *http.Request, cr *ClientRequest, sessionData *AuthSession) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}

	clientCert := r.TLS.PeerCertificates[0]
	username, groupname, ok := s.authSvc.CertIdentity(clientCert)
	if !ok {
		return false
	}

	if !s.authSvc.CertAutoAuth(groupname) {
		return false
	}

	sessionData.Ctx.SetUsername(username)
	sessionData.Ctx.SetGroupName(groupname)
	sessionData.UserActLog.Username = username
	sessionData.UserActLog.GroupName = groupname

	base.Info("证书自动认证：用户", username, "组", groupname)

	result := s.authSvc.Authenticate(sessionData.Ctx)
	if result.Result == auth.StepFail {
		// 证书自动认证失败：回退到组选择流程，不强制留在证书组
		certErr := authFailMessage(result.Err)
		if base.GetCfg().DisplayError && result.Err != nil {
			certErr = removeStepPrefix(result.Err.Error())
		}
		base.Info("证书自动认证失败，回退组选择 ou=", groupname, " err=", result.Err)
		s.handleInit(w, r, cr, certErr)
		return true
	}
	s.handlePipelineResult(w, r, result, sessionData)
	return true
}

// 处理 init 请求：返回组选择登录表单或 SSO 扫码模板
func (s *LinkAuthService) handleInit(w http.ResponseWriter, r *http.Request, cr *ClientRequest, errMsg string) {
	groups := s.svc.GroupNames()

	// ToConnect 在 init 带用户名时只返回该用户可见的组
	if utils.IsToConnect(cr.UserAgent) && cr.Auth.Username != "" {
		user, err := s.svc.ActiveUserByUsername(cr.Auth.Username)
		if err != nil || len(user.Groups) == 0 {
			data := RequestData{Group: cr.GroupSelect, Error: "用户不存在或已停用"}
			w.WriteHeader(http.StatusOK)
			tplRequest(tpl_request, w, data)
			return
		}
		groups = s.svc.VisibleGroups(user)
		if len(groups) == 0 {
			data := RequestData{Group: cr.GroupSelect, Error: "用户不存在或已停用"}
			w.WriteHeader(http.StatusOK)
			tplRequest(tpl_request, w, data)
			return
		}
	} else if cr.GroupSelect != "" && utils.IsOpenConnect(cr.UserAgent) {
		data := RequestData{
			Group:  cr.GroupSelect,
			Groups: []string{cr.GroupSelect},
			Error:  errMsg,
		}
		w.WriteHeader(http.StatusOK)
		tplRequest(tpl_request, w, data)
		return
	}

	// SSO 组：返回 SAML 模板让客户端弹扫码窗口
	if ssoType := s.authSvc.SSOType(cr.GroupSelect); ssoType != "" {
		browserMode := samlBrowserMode(r, ssoType, cr.GroupSelect, s.authSvc)
		data := RequestData{
			Group:       cr.GroupSelect,
			Groups:      groups,
			ServerAddr:  getServerAddr(r),
			BrowserMode: browserMode,
			SsoType:     ssoType,
		}
		w.WriteHeader(http.StatusOK)
		tplRequest(tpl_request_saml, w, data)
		return
	}

	data := RequestData{Group: cr.GroupSelect, Groups: groups, Error: errMsg}
	w.WriteHeader(http.StatusOK)
	tplRequest(tpl_request, w, data)
}

// 处理 SSO Token 认证：恢复 SSO 已认证身份，执行后续管道步骤
func (s *LinkAuthService) handleSSOToken(w http.ResponseWriter, r *http.Request, rawToken string, sessionData *AuthSession) {

	// 先尝试原始令牌直接查找（外部浏览器模式：客户端从 localhost:29786/api/sso/{state} 提取原始 state）
	sessionKey := rawToken
	samlSession, err := s.authSessions.Get(sessionKey)
	if err != nil {
		// 回退：尝试 Base64 解码后查找（内置浏览器模式：客户端直接发送 cookie 中的 Base64 编码值）
		// 手机端 AnyConnect 客户端会去掉 base64 padding（=），需要补齐
		if padLen := len(rawToken) % 4; padLen != 0 {
			rawToken += strings.Repeat("=", 4-padLen)
		}
		decodedBytes, decErr := base64.StdEncoding.DecodeString(rawToken)
		if decErr != nil {
			base.Error("SSO 会话不存在: token=", rawToken[:min(16, len(rawToken))], ", err=", decErr)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sessionKey = string(decodedBytes)
		samlSession, err = s.authSessions.Get(sessionKey)
		if err != nil {
			base.Error("SSO 会话不存在: token=", rawToken[:min(16, len(rawToken))], ", err=", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}

	// SSO token 仅能兑换 SSO 流程产生的会话
	// 拒绝把 OTP-pending 等认证管道会话的 id 当作 SSO token 重放冒用
	if !samlSession.canRedeemSSO() {
		base.Error("SSO token 指向非 SSO 会话，已拒绝: kind=", samlSession.Ctx.State())
		http.Error(w, "认证尚未完成：请先在飞书/钉钉/企微完成授权后再返回客户端", http.StatusUnauthorized)
		return
	}

	// 强制改密会话
	if samlSession.Ctx != nil && (samlSession.Ctx.State() == auth.StateSSOForcePwd ||
		samlSession.Ctx.State() == auth.StateForcePwd) {
		s.resumeAuthSession(w, r, samlSession)
		return
	}

	// WebAuth完成直接创建会话（要求会话确为 WebAuth 流程完成，防止管道会话冒用）
	if samlSession.Ctx != nil && samlSession.Ctx.State() == auth.StateWebAuthDone {
		username, nickname, groupName, done := s.authSvc.WebAuthDone(samlSession.Ctx)
		if !done {
			base.Error("[handleSSOToken] WebAuth 会话尚未完成认证")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		base.Info("WebAuth认证已完成", s.users.Label(username, nickname), "group:", groupName)

		if username == "" || groupName == "" {
			base.Error("[handleSSOToken] WebAuth 会话缺少用户名或组名")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		sessionData.Ctx.SetUsername(username)
		sessionData.Ctx.SetGroupName(groupName)
		sessionData.Ctx.SetNickname(nickname)
		sessionData.UserActLog.Username = username
		sessionData.UserActLog.GroupName = groupName
		sessionData.UserActLog.Info = "WebAuth 认证成功"
		sessionData.UserActLog.Status = dbdata.UserAuthSuccess
		s.audit.Record(*sessionData.UserActLog, sessionData.Ctx.Conn.UserAgent)

		s.locks.Success(username, r.RemoteAddr)
		s.CreateSession(w, sessionData)
		s.authSessions.Delete(sessionKey)
		return
	}

	userID, groupName, ssoType, ssoOK := s.authSvc.SSOIdentity(samlSession.Ctx)
	if !ssoOK {
		base.Error("[handleSSOToken] SSO 会话未通过回调验证")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// 将已验证身份写回会话，供后续 OTP 等步骤使用
	sessionData.Ctx.SetUsername(userID)
	sessionData.Ctx.SetGroupName(groupName)
	sessionData.UserActLog.Username = userID
	sessionData.UserActLog.GroupName = groupName

	// 执行认证管道：优先从已保存管道会话恢复，跳过已通过的步骤
	if sessionID, cerr := GetCookie(r, "auth-session-id"); cerr == nil && sessionID != "" {
		if sess, serr := s.authSessions.Get(sessionID); serr == nil {
			sess.Ctx.SetUsername(userID)
			sess.Ctx.SetGroupName(groupName)
			sess.UserActLog = sessionData.UserActLog
			// 清除旧管道会话
			s.authSessions.Delete(sessionID)
			input := auth.ChallengeInput{
				Username:   userID,
				RemoteAddr: r.RemoteAddr,
				TLS:        r.TLS,
			}
			defer s.authSessions.Lock(sessionID)()
			result := s.authSvc.Resume(sess.Ctx, input, &auth.SSOIdentity{UserID: userID, Type: ssoType})
			s.handlePipelineResult(w, r, result, sess)
			s.authSessions.Delete(sessionKey)
			return
		}
		DeleteCookie(w, "auth-session-id")
	}

	// 回退：无管道会话时从头执行管道
	if sessionData.Ctx == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	result := s.authSvc.AuthenticateSSO(sessionData.Ctx, &auth.SSOIdentity{UserID: userID, Type: ssoType})
	s.handlePipelineResult(w, r, result, sessionData)

	// 清理 SSO 临时会话
	s.authSessions.Delete(sessionKey)
}
