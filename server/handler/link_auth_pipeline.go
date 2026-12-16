// 认证管道交互层，将 auth.PipelineResult 映射为 HTTP 响应

package handler

import (
	"net/http"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
)

// 认证阶段前缀
var stepNamePrefixes = []string{
	"cert:", "local:", "ldap:", "radius:", "otp:", "wxwork:", "feishu:", "saml:", "admin:",
}

// 认证失败时，将错误信息映射为用户可读的文案
func removeStepPrefix(msg string) string {
	for _, p := range stepNamePrefixes {
		if strings.HasPrefix(msg, p) {
			return msg[len(p):]
		}
	}
	return msg
}

// 认证失败时，根据错误类型返回面向用户的错误信息
func authFailMessage(err error) string {
	if err == nil {
		return "认证失败"
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "cert:"):
		return "客户端证书认证失败，请检查客户端证书"
	case strings.HasPrefix(msg, "wxwork:"), strings.HasPrefix(msg, "feishu:"):
		return "单点登录认证失败"
	case strings.HasPrefix(msg, "otp:"):
		return "动态码验证失败"
	case strings.Contains(msg, "锁定"):
		return "账号已被锁定，请稍后重试"
	default:
		// local/ldap/radius 等凭据认证：统一文案，避免用户枚举
		return "用户名或密码错误"
	}
}

// 从 ClientRequest 构建连接信息（首次认证用）
func newAuthConn(cr *ClientRequest, r *http.Request) auth.ConnInfo {
	return auth.ConnInfo{
		Username:    cr.Auth.Username,
		Password:    cr.Auth.Password,
		GroupName:   cr.GroupSelect,
		RemoteAddr:  r.RemoteAddr,
		UserAgent:   cr.UserAgent,
		MacAddr:     cr.MacAddressList.MacAddress,
		DeviceID:    cr.DeviceId.UniqueIdGlobal,
		DeviceType:  cr.DeviceId.Type(),
		PlatformVer: cr.DeviceId.PlatformVersion,
		TLS:         r.TLS,
	}
}

// 从已保存的认证会话恢复管道执行
func (s *LinkAuthService) resumeAuthSession(w http.ResponseWriter, r *http.Request,
	sess *AuthSession) {

	input := auth.ChallengeInput{
		Username:   sess.Ctx.Conn.Username,
		Password:   sess.Ctx.Conn.Password,
		RemoteAddr: r.RemoteAddr,
		TLS:        r.TLS,
	}

	defer s.authSessions.Lock(sess.SessionID)()
	result := s.authSvc.Resume(sess.Ctx, input, nil)
	s.handlePipelineResult(w, r, result, sess)
}

// 将管道执行结果映射为 HTTP 响应
func (s *LinkAuthService) handlePipelineResult(w http.ResponseWriter, r *http.Request,
	result *auth.PipelineResult, sessionData *AuthSession) {

	flow := &Flow{
		Ctx:          sessionData.Ctx,
		locks:        s.locks,
		authSessions: s.authSessions,
		authSvc:      s.authSvc,
		audit:        s.audit,
		Callbacks: FlowCallbacks{
			OnPass: func(fl *Flow, w http.ResponseWriter, r *http.Request) {
				// 恢复场景：清除旧认证会话（新建会话在 CreateSession 内另发 cookie）
				if sessionData.SessionID != "" {
					s.authSessions.Delete(sessionData.SessionID)
					DeleteCookie(w, "auth-session-id")
				}
				sessionData.UserActLog.Username = fl.Ctx.Conn.Username
				sessionData.UserActLog.GroupName = fl.Ctx.Conn.GroupName
				sessionData.UserActLog.Info = fl.Result.Info
				if sessionData.UserActLog.Info == "" {
					sessionData.UserActLog.Info = "认证成功"
				}
				sessionData.UserActLog.Status = dbdata.UserAuthSuccess
				s.audit.Record(*sessionData.UserActLog, sessionData.Ctx.Conn.UserAgent)

				s.CreateSession(w, sessionData)
			},
			OnFail: func(fl *Flow, w http.ResponseWriter, r *http.Request) {
				// 恢复场景：清除旧认证会话
				if sessionData.SessionID != "" {
					s.authSessions.Delete(sessionData.SessionID)
					DeleteCookie(w, "auth-session-id")
				}
				errMsg := "认证失败"
				if fl.Result.Err != nil {
					errMsg = fl.Result.Err.Error()
				}
				base.Warn("认证失败:", fl.Result.Err, r.RemoteAddr)
				fl.RecordFail()

				w.WriteHeader(http.StatusOK)
				data := RequestData{
					Group:  sessionData.Ctx.Conn.GroupName,
					Groups: s.svc.GroupNames(),
					Error:  authFailMessage(fl.Result.Err),
				}
				if base.GetCfg().DisplayError && fl.Result.Err != nil {
					data.Error = removeStepPrefix(errMsg)
				}
				tplRequest(tpl_request, w, data)
			},
			OnChallenge: func(fl *Flow, w http.ResponseWriter, r *http.Request) {
				s.handleChallengeResult(w, r, fl, sessionData)
			},
		},
	}

	// 分发已计算的管道结果
	flow.Dispatch(w, r, result)
}

// 处理 StepPending：保存/更新会话状态 + 按挑战视图返回模板
// 由 Flow.OnChallenge 回调调用，flow 已统一处理锁定计数窗口
func (s *LinkAuthService) handleChallengeResult(w http.ResponseWriter, r *http.Request,
	flow *Flow, sessionData *AuthSession) {

	result := flow.Result

	if result.Challenge != nil && result.Challenge.Type == auth.ChallengeForcePwd && sessionData.Ctx != nil {
		ok := s.authSvc.BeginForcePwd(sessionData.Ctx)
		if hasSSOIdentity(sessionData.Ctx) {
			ok = s.authSvc.BeginSSOForcePwd(sessionData.Ctx)
		}
		if !ok {
			base.Error("强制改密状态跃迁失败")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}

	if result.Challenge == nil && result.Result == auth.StepPending {
		base.Error("StepPending 但无 Challenge 信息")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	isResume := sessionData.SessionID != ""

	// 保存断点到认证会话（管道断点由 auth 域保管）
	flow.savePendingState()

	if isResume {
		// 恢复场景：更新已有会话
		s.authSessions.Save(sessionData.SessionID, sessionData)
	} else {
		// 首次认证：会话 ID 已在认证入口生成
		sid := sessionData.SessionID
		if sid == "" {
			sid = GenerateSessionID()
			sessionData.SessionID = sid
		}
		s.authSessions.Save(sid, sessionData)
		SetCookie(w, "auth-session-id", sid, 0)
	}

	view := BuildChallengeView(sessionData.Ctx, result, result.IsRetry(sessionData.Ctx))
	view.Groups = s.svc.GroupNames()

	w.WriteHeader(http.StatusOK)
	switch view.Type {
	case auth.ChallengeSSO:
		// 手机端无法完成企微/飞书扫码，默认拒绝；开启 allow_mobile_sso 后放行
		if isMobileDevice(r) && !base.GetCfg().AllowMobileSSO {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		data := view.ToXML()
		data.ServerAddr = getServerAddr(r) // ServerAddr 由接入请求按 r 注入，ToXML 不预设
		data.BrowserMode = samlBrowserMode(r, view.SsoType, sessionData.Ctx.Conn.GroupName, s.authSvc)
		tplRequest(tpl_request_saml, w, data)

	case auth.ChallengeForcePwd:
		data := view.ToXML()
		data.ServerAddr = getServerAddr(r) // ServerAddr 由接入请求按 r 注入，ToXML 不预设
		data.State = sessionData.SessionID
		tplRequest(tpl_request_force_pwd, w, data)

	case auth.ChallengeOTP:
		tplRequest(tpl_otp, w, view.ToXML())

	case auth.ChallengeRADIUS:
		tplRequest(tpl_accept_challenge, w, view.ToXML())

	case auth.ChallengeSMS:
		// 原生客户端复用二次验证表单输入短信码；脱敏手机号随模板提示展示
		tplRequest(tpl_accept_challenge, w, view.ToXML())

	default:
		// credentials 等：返回凭据输入界面
		if view.Type != "" {
			base.Warn("原生管道收到未预期挑战类型: ", view.Type, " user=", sessionData.Ctx.Conn.Username, " group=", sessionData.Ctx.Conn.GroupName)
		}
		tplRequest(tpl_request, w, view.ToXML())
	}
}
