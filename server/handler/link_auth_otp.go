// 验证入口，通过 Cookie 恢复认证管道并执行 OTP 挑战

package handler

import (
	"encoding/xml"
	"io"
	"net/http"

	"github.com/wsczx/remlink/auth"

	"github.com/wsczx/remlink/base"
)

// 独立窗口模式的动态码验证，通过 Cookie 恢复 Pipeline
func (s *LinkAuthService) OTP(w http.ResponseWriter, r *http.Request) {
	sessionID, err := GetCookie(r, "auth-session-id")
	if err != nil {
		http.Error(w, "会话已过期，请重新登录", http.StatusUnauthorized)
		return
	}

	sessionData, err := s.authSessions.Get(sessionID)
	if err != nil {
		http.Error(w, "会话已过期，请重新登录", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		base.Error(err)
		s.authSessions.Delete(sessionID)
		DeleteCookie(w, "auth-session-id")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	cr := &ClientRequest{}
	err = xml.Unmarshal(body, cr)
	if err != nil {
		base.Error(err)
		s.authSessions.Delete(sessionID)
		DeleteCookie(w, "auth-session-id")
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	username := sessionData.Ctx.Conn.Username

	// 锁定状态判断
	if !s.locks.Check(username, r.RemoteAddr) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.authSessions.Delete(sessionID)
		DeleteCookie(w, "auth-session-id")
		return
	}

	// 携带 OTP 码恢复管道
	input := auth.ChallengeInput{
		Username:   username,
		OTPCode:    cr.Auth.SecondaryPassword,
		RemoteAddr: r.RemoteAddr,
		TLS:        r.TLS,
	}
	defer s.authSessions.Lock(sessionID)()
	result := s.authSvc.Resume(sessionData.Ctx, input, nil)
	s.handlePipelineResult(w, r, result, sessionData)
}
