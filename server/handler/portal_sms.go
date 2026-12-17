package handler

import (
	"encoding/json"
	"net/http"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/notify"
)

// 发送短信验证码
func (p *PortalService) SendSMS(w http.ResponseWriter, r *http.Request) {
	if !base.GetCfg().EnableUserPortal || !notify.IsSmsConfigured() {
		portalError(w, "短信登录未启用")
		return
	}
	var req struct {
		Phone string `json:"phone"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Phone == "" {
		portalError(w, "请输入手机号")
		return
	}

	if _, err := p.svc.ActiveUserByPhone(req.Phone); err != nil {
		portalError(w, "手机号未注册或账号异常")
		return
	}

	_, err := auth.SendSmsCode(req.Phone, r.RemoteAddr)
	if err != nil {
		base.Warn("Portal短信登录发送失败:", err)
		portalError(w, "验证码发送失败，请稍后重试")
		return
	}

	portalOK(w, map[string]any{
		"message":    "验证码已发送",
		"phone_tail": req.Phone[len(req.Phone)-4:],
	})
}

// 验证短信验证码并登录
func (p *PortalService) VerifySMS(w http.ResponseWriter, r *http.Request) {
	if !base.GetCfg().EnableUserPortal || !notify.IsSmsConfigured() {
		portalError(w, "短信登录未启用")
		return
	}
	var req struct {
		Phone string `json:"phone"`
		Code  string `json:"code"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Phone == "" || req.Code == "" {
		portalError(w, "参数错误")
		return
	}

	if !p.locks.Check(req.Phone, r.RemoteAddr) {
		portalError(w, "验证过于频繁，请稍后重试")
		p.recordFail(r, "", "验证过于频繁，请稍后重试", true)
		return
	}

	_, err := auth.VerifySmsCode(req.Phone, req.Code)
	if err != nil {
		p.locks.Fail(req.Phone, r.RemoteAddr)
		portalError(w, err.Error())
		p.recordFail(r, "", "门户登录失败")
		return
	}

	user, err := p.svc.ActiveUserByPhone(req.Phone)
	if err != nil {
		portalError(w, "用户不存在或已禁用")
		p.recordFail(r, "", "门户登录失败")
		return
	}

	p.locks.Success(req.Phone, r.RemoteAddr)
	resp := p.issueLoginResponse(w, r, user, "短信验证码登录成功")
	if resp.Code != 0 {
		portalError(w, resp.Msg)
		p.recordFail(r, user.Username, "门户登录失败")
		return
	}
	portalOK(w, resp.Data)
}
