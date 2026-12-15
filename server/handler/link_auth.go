package handler

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync/atomic"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/auth/authsrv"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/sessdata"
)

var (
	certHash atomic.Value // 证书 SHA1 哈希，startTls 写入后只读
)

func init() {
	certHash.Store("")
}

// 认证入口
func LinkAuth(w http.ResponseWriter, r *http.Request) {
	if base.GetLogLevel() == base.LogLevelTrace {
		hd, err := httputil.DumpRequest(r, true)
		if err == nil {
			base.Trace("LinkAuth: ", utils.RedactSensitive(string(hd)))
		}
	}

	// 判断 AnyConnect 客户端
	userAgent := strings.ToLower(r.UserAgent())
	xAggregateAuth := r.Header.Get("X-Aggregate-Auth")
	xTranscendVersion := r.Header.Get("X-Transcend-Version")
	if !((strings.Contains(userAgent, "anyconnect") || strings.Contains(userAgent, "openconnect") || strings.Contains(userAgent, "anylink")) &&
		xAggregateAuth == "1" && xTranscendVersion == "1") {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "error request")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	cr := &ClientRequest{
		RemoteAddr: r.RemoteAddr,
		UserAgent:  userAgent,
	}
	err = xml.Unmarshal(body, &cr)
	if err != nil {
		base.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if base.GetLogLevel() == base.LogLevelTrace {
		if b, err := xml.MarshalIndent(cr, "", "  "); err == nil {
			base.Trace("LinkAuth parsed request:\n" + utils.RedactSensitive(string(b)))
		} else {
			base.Trace("LinkAuth: 结构化日志序列化失败，已跳过")
		}
	}
	// 用户活动日志
	ua := &dbdata.UserActLog{
		Username:        cr.Auth.Username,
		GroupName:       cr.GroupSelect,
		RemoteAddr:      r.RemoteAddr,
		Status:          dbdata.UserAuthSuccess,
		DeviceType:      cr.DeviceId.Type(),
		PlatformVersion: cr.DeviceId.PlatformVersion,
		Os:              dbdata.UserActLogIns.OSIdx(cr.DeviceId.OS()),
	}

	// 退出登录
	if cr.Type == "logout" {
		if cr.SessionToken != "" {
			sessdata.DelSessByStoken(cr.SessionToken)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	sessionData := &AuthSession{
		UserActLog: ua,
		Ctx:        newAuthContext(cr, r),
	}

	// 空组处理
	if cr.GroupSelect == "" {
		if cr.Auth.SsoToken != "" || cr.Type == "init" {
			base.Trace("允许 SSO 认证请求通过，访问IP", r.RemoteAddr)
		} else if !strings.Contains(userAgent, "openconnect") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}

	// 锁定状态判断
	if !lockManager.Check(cr.Auth.Username, r.RemoteAddr) {
		ua.Status = dbdata.UserAuthFail
		ua.IsLockedFail = true
		if cr.Auth.Username == "" {
			if lockManager.InBlackList(r.RemoteAddr) {
				ua.Info = "IP在黑名单中，拒绝访问"
			} else {
				ua.Info = "IP已被锁定，请稍后重试"
			}
		} else {
			ua.Info = "账号已被锁定，请稍后重试"
		}
		dbdata.UserActLogIns.Add(*ua, cr.UserAgent)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// SSO Token 认证
	if cr.Auth.SsoToken != "" {
		handleSsoToken(w, r, cr, sessionData)
		return
	}

	// init 请求处理
	if cr.Type == "init" {
		// OpenConnect 不支持 WebAuth SAML 流程，走标准 init
		if base.GetCfg().EnableWebAuth &&
			strings.Contains(userAgent, "anyconnect") &&
			!strings.Contains(userAgent, "openconnect") &&
			!strings.Contains(userAgent, "open anyconnect") {
			handlerWebAuth(w, r, cr, ua)
			return
		}
		if handleCertAutoAuth(w, r, cr, sessionData) {
			return
		}
		handleInit(w, r, cr, "")
		return
	}

	// auth-reply：执行 Pipeline
	if cr.Type != "auth-reply" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 手机端 SSO 组拒绝：无法完成企微/飞书扫码
	// 允许开启 allow_mobile_sso 开关放行，浏览器模式仍强制内置
	if cr.GroupSelect != "" && authsrv.GetSSOType(cr.GroupSelect) != "" && isMobileDevice(r) && !base.GetCfg().AllowMobileSSO {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	// SMS 认证仅支持 WebAuth/Portal，原生客户端不支持
	if cr.GroupSelect != "" {
		groupData := &dbdata.Group{}
		if err := dbdata.One("Name", cr.GroupSelect, groupData); err == nil {
			if dbdata.HasAuthType(groupData.AuthProfile, "sms") {
				ua.Status = dbdata.UserAuthFail
				ua.Info = "原生客户端不支持 SMS 认证"
				dbdata.UserActLogIns.Add(*ua, cr.UserAgent)
				base.Warn("原生客户端不支持 SMS 认证，已拒绝: user=", cr.Auth.Username, "group=", cr.GroupSelect)
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
	}

	// 尝试从已保存会话恢复管道
	if sessionID, cerr := GetCookie(r, "auth-session-id"); cerr == nil && sessionID != "" {
		if sess, serr := AuthSessionManager.Get(sessionID); serr == nil {
			// 将当前请求的密码/OTP 码及审计日志写入已保存会话
			sess.Ctx.Conn.Password = cr.Auth.Password
			if sp := cr.Auth.SecondaryPassword; sp != "" {
				// 和 RADIUS分别设置
				sess.Ctx.GetOTP().Code = sp
				sess.Ctx.GetRADIUS().ChallengeCode = sp
			}
			sess.Ctx.Conn.TLS = r.TLS
			sess.Ctx.Conn.RemoteAddr = r.RemoteAddr
			sess.UserActLog = sessionData.UserActLog
			resumeAuthSession(w, r, sess)
			return
		}
		// 会话无效，清除 cookie
		DeleteCookie(w, "auth-session-id")
	}

	// 首次认证：通过认证服务加载组配置并执行管道
	result := authsrv.Authenticate(sessionData.Ctx)
	handlePipelineResult(w, r, result, sessionData)
}

// 当组配置了证书认证且 TLS 连接包含有效客户端证书时，直接从证书提取身份信息，跳过组选择表单
// 证书无效（过期/吊销/不匹配）时回退到 handleInit 组选择
func handleCertAutoAuth(w http.ResponseWriter, r *http.Request, cr *ClientRequest, sessionData *AuthSession) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}

	clientCert := r.TLS.PeerCertificates[0]
	username := clientCert.Subject.CommonName
	if len(clientCert.Subject.OrganizationalUnit) == 0 {
		return false
	}
	groupname := clientCert.Subject.OrganizationalUnit[0]
	if username == "" || groupname == "" {
		return false
	}

	if !authsrv.CertAutoAuth(groupname) {
		return false
	}

	sessionData.Ctx.Conn.Username = username
	sessionData.Ctx.Conn.GroupName = groupname
	sessionData.UserActLog.Username = username
	sessionData.UserActLog.GroupName = groupname

	base.Info("证书自动认证：用户", username, "组", groupname)

	result := authsrv.Authenticate(sessionData.Ctx)
	if result.Result == auth.StepFail {
		// 证书自动认证失败：回退到组选择流程，不强制留在证书组
		certErr := authFailMessage(result.Err)
		if base.GetCfg().DisplayError && result.Err != nil {
			certErr = stripStepPrefix(result.Err.Error())
		}
		base.Info("证书自动认证失败，回退组选择 ou=", groupname, " err=", result.Err)
		handleInit(w, r, cr, certErr)
		return true
	}
	handlePipelineResult(w, r, result, sessionData)
	return true
}

// 处理 init 请求：返回组选择登录表单或 SSO 扫码模板
func handleInit(w http.ResponseWriter, r *http.Request, cr *ClientRequest, errMsg string) {
	// OpenConnect 组选择优化
	if cr.GroupSelect != "" && strings.Contains(cr.UserAgent, "openconnect") {
		data := RequestData{
			Group:  cr.GroupSelect,
			Groups: []string{cr.GroupSelect},
			Error:  errMsg,
		}
		w.WriteHeader(http.StatusOK)
		tplRequest(tpl_request, w, data)
		return
	}

	// ToConnect 客户端按用户名过滤可选组（纯新增分支，不影响其它客户端）
	//
	// 背景：RemLink 兼容 OpenConnect 原生客户端，而原生客户端在 init（组选择）阶段
	// 无法携带用户名，只能先拿到全部组再逐组轮试。若在此处对所有 openconnect 客户端
	// 都做过滤，会改变它们既有的组列表行为，因此只认 ToConnect 客户端。
	//
	// 识别方式：客户端 UA 形如 "OpenConnect ToConnect Windows_amd64 vX.Y.Z"
	// （已统一转小写），其中 "toconnect" 是客户端专为服务端识别而拼入的标识。
	// 原生 OpenConnect 客户端 UA 为 "OpenConnect v9.21 ..."，不含 "toconnect"，
	// 不会进入此分支，认证逻辑保持原样。
	//
	// 命中条件：UA 含 toconnect 且 init 报文已带 <auth><username>。
	//   - 命中 1 个组 → 表单只放这一个组，客户端可直接自动提交
	//   - 命中多个 → 仍按用户实际归属列出，避免选到不属于自己的组
	//   - 查不到用户（用户名错/为空）→ 明确报错并返回空组列表
	//     （不再退回全部启用组：否则无效账号也能看到全部节点，泄露节点信息；
	//      此行为对齐 WebAuth 流程 Identify 步骤的「用户不存在或已停用」校验）
	// AnyConnect / WebAuth 网页流程的组过滤由 EnableWebAuthGroupFilter 单独控制。
	groups := dbdata.GetGroupNamesNormal()
	if cr.Auth.Username != "" && strings.Contains(cr.UserAgent, "toconnect") {
		if filtered := dbdata.GetGroupNamesForUser(cr.Auth.Username); len(filtered) > 0 {
			groups = filtered
			base.Trace("ToConnect 按用户过滤可选组: user=", cr.Auth.Username, " groups=", filtered)
		} else {
			base.Trace("ToConnect 账号无可用组，拒绝并返回错误: user=", cr.Auth.Username)
			data := RequestData{Group: cr.GroupSelect, Error: "用户不存在或已停用"}
			w.WriteHeader(http.StatusOK)
			tplRequest(tpl_request, w, data)
			return
		}
	}

	// SSO 组：返回 SAML 模板让客户端弹扫码窗口
	if ssoType := authsrv.GetSSOType(cr.GroupSelect); ssoType != "" {
		browserMode := samlBrowserMode(r, ssoType, cr.GroupSelect)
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
func handleSsoToken(w http.ResponseWriter, r *http.Request, cr *ClientRequest, sessionData *AuthSession) {
	rawToken := cr.Auth.SsoToken

	// 先尝试原始令牌直接查找（外部浏览器模式：客户端从 localhost:29786/api/sso/{state} 提取原始 state）
	sessionKey := rawToken
	samlSession, err := AuthSessionManager.Get(sessionKey)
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
		samlSession, err = AuthSessionManager.Get(sessionKey)
		if err != nil {
			base.Error("SSO 会话不存在: token=", rawToken[:min(16, len(rawToken))], ", err=", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}

	// SSO token 仅能兑换 SSO 流程产生的会话
	// 拒绝把 OTP-pending 等认证管道会话的 id 当作 SSO token 重放冒用
	switch samlSession.Kind {
	case AuthKindSSODone, AuthKindSSOPending, AuthKindWebAuth:
		// 合法来源
	default:
		base.Error("SSO token 指向非 SSO 会话，已拒绝: kind=", samlSession.Kind)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	// 强制改密会话
	if samlSession.ForcePwd {
		resumeAuthSession(w, r, samlSession)
		return
	}

	// WebAuth完成直接创建会话（要求会话确为 WebAuth 流程完成，防止管道会话冒用）
	if samlSession.Kind == AuthKindWebAuth && samlSession.Ctx != nil &&
		samlSession.Ctx.SSO != nil && samlSession.Ctx.SSO.WebAuthCompleted {
		username := samlSession.Ctx.SSO.WebAuthUsername
		groupName := samlSession.Ctx.SSO.WebAuthGroup
		nickname := samlSession.Ctx.SSO.WebAuthNickname
		base.Info("WebAuth认证已完成", dbdata.UserLabel(username, nickname), "group:", groupName)

		if username == "" || groupName == "" {
			base.Error("[handleSsoToken] WebAuth 会话缺少用户名或组名")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// 将用户信息写入会话
		if samlSession.Ctx.UserInfo != nil {
			sessionData.Ctx.SetUserInfo(samlSession.Ctx.UserInfo)
		}

		sessionData.Ctx.Conn.Username = username
		sessionData.Ctx.Conn.GroupName = groupName
		sessionData.UserActLog.Username = username
		sessionData.UserActLog.GroupName = groupName
		sessionData.UserActLog.Info = "WebAuth 认证成功"
		sessionData.UserActLog.Status = dbdata.UserAuthSuccess
		dbdata.UserActLogIns.Add(*sessionData.UserActLog, sessionData.Ctx.Conn.UserAgent)

		lockManager.Success(username, r.RemoteAddr)
		CreateSession(w, sessionData)
		AuthSessionManager.Delete(sessionKey)
		return
	}

	ssoCtx := samlSession.Ctx
	var userID string
	if ssoCtx != nil && ssoCtx.SSO != nil {
		if ssoCtx.SSO.Authenticated {
			userID = ssoCtx.SSO.UserID
		}
	}

	// 将已验证身份写回会话，供后续 OTP 等步骤使用
	if sessionData.Ctx == nil {
		sessionData.Ctx = &auth.Context{}
	}
	sessionData.Ctx.Conn.Username = userID
	sessionData.Ctx.Conn.GroupName = samlSession.Ctx.Conn.GroupName
	sessionData.UserActLog.Username = userID
	sessionData.UserActLog.GroupName = samlSession.Ctx.Conn.GroupName

	// 执行认证管道：优先从已保存管道会话恢复，跳过已通过的步骤
	if sessionID, cerr := GetCookie(r, "auth-session-id"); cerr == nil && sessionID != "" {
		if sess, serr := AuthSessionManager.Get(sessionID); serr == nil {
			// 将 SSO 已验证身份注入已保存会话
			sess.Ctx.Conn.Username = userID
			sess.Ctx.Conn.GroupName = samlSession.Ctx.Conn.GroupName
			// 合并 SSO 状态
			if ssoCtx != nil && ssoCtx.SSO != nil {
				sess.Ctx.SSO = ssoCtx.SSO
			}
			sess.Ctx.Conn.TLS = r.TLS
			sess.Ctx.Conn.RemoteAddr = r.RemoteAddr
			sess.UserActLog = sessionData.UserActLog
			// 清除旧管道会话
			AuthSessionManager.Delete(sessionID)
			sess.SessionID = ""
			resumeAuthSession(w, r, sess)
			AuthSessionManager.Delete(sessionKey)
			return
		}
		DeleteCookie(w, "auth-session-id")
	}

	// 回退：无管道会话时从头执行管道
	if ssoCtx != nil && ssoCtx.SSO != nil {
		sessionData.Ctx.SSO = ssoCtx.SSO
	}
	authsrv.LoadUserInfo(sessionData.Ctx)

	result := authsrv.Authenticate(sessionData.Ctx)
	handlePipelineResult(w, r, result, sessionData)

	// 清理 SSO 临时会话
	AuthSessionManager.Delete(sessionKey)
}
