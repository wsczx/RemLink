package handler

import (
	"encoding/json"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"net/http"
)

// 重新发送短信验证码
func (s *WebAuthService) ResendSMS(w http.ResponseWriter, r *http.Request) {
	pending, state, ok := s.Pending(w, r)
	if !ok {
		return
	}

	phone := s.authSvc.SMSPhone(state)
	if phone == "" {
		s.WriteError(w, "未找到手机号信息")
		return
	}

	if _, err := auth.SendSmsCode(phone); err != nil {
		s.WriteError(w, err.Error())
		return
	}

	s.sessions.Save(state, pending)

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
	})
}

// 处理 WebAuth 强制改密提交（POST /web-auth/change_password）
// 校验强度并更新密码、清除 ForcePwd 后续跑管道（forcepwd 步直接通过，继续后续 otp 等步骤）
func (s *WebAuthService) ChangePassword(w http.ResponseWriter, r *http.Request) {
	pending, state, ok := s.Pending(w, r)
	if !ok {
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
		Confirm     string `json:"new_password_confirm"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.WriteError(w, "参数错误")
		return
	}
	if req.NewPassword == "" || req.NewPassword != req.Confirm {
		s.WriteError(w, "两次输入的密码不一致")
		return
	}

	username := pending.Username

	user := &dbdata.User{}
	if err := dbdata.Users.GetByUsername(username, user); err != nil || user.Status != 1 {
		s.WriteError(w, "用户不存在或已停用")
		return
	}
	if user.Type != "" && user.Type != "local" {
		s.WriteError(w, "外部认证用户请到对应身份源修改密码")
		return
	}
	if !user.ForcePwd {
		s.WriteError(w, "无需修改密码或会话已失效")
		return
	}

	if err := RunForcePasswordChange(state, username, req.NewPassword, s.authSvc); err != nil {
		s.WriteError(w, err.Error())
		return
	}
	s.locks.Success(username, r.RemoteAddr)

	s.ResumeDispatch(w, r, state, pending, username, auth.ChallengeInput{
		Username:   username,
		RemoteAddr: r.RemoteAddr,
	})
}
