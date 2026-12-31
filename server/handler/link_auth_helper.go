package handler

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

// 校验 AnyConnect 请求头、读取并解析 XML 请求体
// 失败时已写错误响应；返回小写 UA 供后续的设备/浏览器判定使用
func parseLinkAuthRequest(w http.ResponseWriter, r *http.Request) (*ClientRequest, string, bool) {
	if base.GetLogLevel() == base.LogLevelTrace {
		hd, err := httputil.DumpRequest(r, true)
		if err == nil {
			base.Trace("LinkAuth: ", utils.RedactSensitive(string(hd)))
		}
	}

	userAgent := strings.ToLower(r.UserAgent())
	xAggregateAuth := r.Header.Get("X-Aggregate-Auth")
	xTranscendVersion := r.Header.Get("X-Transcend-Version")
	if !(utils.IsSupportedClient(userAgent) && xAggregateAuth == "1" && xTranscendVersion == "1") {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "error request")
		return nil, "", false
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		base.Error("LinkAuth 请求体读取失败:", err)
		http.Error(w, "认证请求读取失败", http.StatusBadRequest)
		return nil, "", false
	}
	// Body 已读到 EOF，后续流程只使用解析结果，此处即可关闭
	defer r.Body.Close()

	cr := &ClientRequest{
		RemoteAddr: r.RemoteAddr,
		UserAgent:  userAgent,
	}
	if err := xml.Unmarshal(body, cr); err != nil {
		base.Error("LinkAuth 请求解析失败:", err)
		http.Error(w, "认证请求解析失败: "+err.Error(), http.StatusBadRequest)
		return nil, "", false
	}
	if base.GetLogLevel() == base.LogLevelTrace {
		if b, err := xml.MarshalIndent(cr, "", "  "); err == nil {
			base.Trace("LinkAuth parsed request:\n" + utils.RedactSensitive(string(b)))
		} else {
			base.Trace("LinkAuth: 结构化日志序列化失败，已跳过")
		}
	}
	return cr, userAgent, true
}

// 由认证请求构造用户活动日志
func newLinkAuthLog(cr *ClientRequest, remoteAddr string) *dbdata.UserActLog {
	return &dbdata.UserActLog{
		Username:        cr.Auth.Username,
		GroupName:       cr.GroupSelect,
		RemoteAddr:      remoteAddr,
		Status:          dbdata.UserAuthSuccess,
		DeviceType:      cr.DeviceId.Type(),
		PlatformVersion: cr.DeviceId.PlatformVersion,
		Os:              dbdata.OSIdx(cr.DeviceId.OS()),
	}
}

// 账号或 IP 被锁定时写审计日志并拒绝，返回是否已处理
func (s *LinkAuthService) checkLocked(w http.ResponseWriter, r *http.Request, cr *ClientRequest, ua *dbdata.UserActLog) bool {
	if s.locks.Check(cr.Auth.Username, r.RemoteAddr) {
		return false
	}
	ua.Status = dbdata.UserAuthFail
	ua.IsLockedFail = true
	var msg string
	if cr.Auth.Username == "" {
		if s.locks.InBlackList(r.RemoteAddr) {
			msg = "IP在黑名单中，拒绝访问"
		} else {
			msg = "IP已被锁定，请稍后重试"
		}
	} else {
		msg = "账号已被锁定，请稍后重试"
	}
	ua.Info = msg
	s.audit.Record(*ua, cr.UserAgent)
	http.Error(w, msg, http.StatusBadRequest)
	return true
}

// 拒绝原生客户端无法完成的认证方式：
// 手机端 SSO 组（扫码无法在内置浏览器完成）与 SMS 认证
func (s *LinkAuthService) checkUnsupported(w http.ResponseWriter, r *http.Request, cr *ClientRequest, ua *dbdata.UserActLog) bool {
	// 开启 allow_mobile_sso 或 RemLink 专属手机端放行 SSO 组
	if cr.GroupSelect != "" && s.authSvc.SSOType(cr.GroupSelect) != "" && isMobileDevice(r) && !allowMobileSSO(r) {
		w.WriteHeader(http.StatusForbidden)
		return true
	}

	// SMS 认证仅支持 WebAuth/Portal，原生客户端不支持
	if cr.GroupSelect == "" {
		return false
	}
	if !s.svc.GroupHasAuthType(cr.GroupSelect, "sms") {
		return false
	}
	ua.Status = dbdata.UserAuthFail
	ua.Info = "原生客户端不支持 SMS 认证"
	s.audit.Record(*ua, cr.UserAgent)
	base.Warn("原生客户端不支持 SMS 认证，已拒绝: user=", cr.Auth.Username, "group=", cr.GroupSelect)
	w.WriteHeader(http.StatusForbidden)
	return true
}

// 处理客户端主动登出
func (s *LinkAuthService) logout(w http.ResponseWriter, cr *ClientRequest) {
	if cr.SessionToken != "" {
		s.sessions.DelSessByStoken(cr.SessionToken)
	}
	w.WriteHeader(http.StatusOK)
}

// 尝试从 cookie 中的会话恢复认证管道，返回是否已处理
// 会话无效时清除 cookie，让调用方继续走首次认证
func (s *LinkAuthService) resumeSavedAuth(w http.ResponseWriter, r *http.Request, cr *ClientRequest, sessionData *AuthSession) bool {
	sessionID, cerr := GetCookie(r, "auth-session-id")
	if cerr != nil || sessionID == "" {
		return false
	}
	sess, serr := s.authSessions.Get(sessionID)
	if serr != nil {
		DeleteCookie(w, "auth-session-id")
		return false
	}
	sess.UserActLog = sessionData.UserActLog
	input := auth.ChallengeInput{
		Username:    sess.Ctx.Conn.Username,
		Password:    cr.Auth.Password,
		HasPassword: true,
		OTPCode:     cr.Auth.SecondaryPassword,
		RemoteAddr:  r.RemoteAddr,
		TLS:         r.TLS,
	}
	defer s.authSessions.Lock(sessionID)()
	result := s.authSvc.Resume(sess.Ctx, input, nil)
	s.handlePipelineResult(w, r, result, sess)
	return true
}

// 判断会话是否可被 SSO token 兑换
func (s *AuthSession) canRedeemSSO() bool {
	if s == nil || s.Ctx == nil {
		return false
	}
	switch s.Ctx.State() {
	case auth.StateSSODone, auth.StateSSOForcePwd, auth.StateForcePwd, auth.StateWebAuthDone:
		return true
	default:
		return false
	}
}

func hasSSOIdentity(ctx *auth.Context) bool {
	return ctx != nil && ctx.SSO != nil && ctx.SSO.UserID != ""
}
