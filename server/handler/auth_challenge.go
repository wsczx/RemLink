// 挑战视图的 XML/JSON 序列化

package handler

import (
	"github.com/wsczx/remlink/auth"
)

// 规范化挑战状态码
// forcePwdCode 由调用方传入；WebAuth 与门户的 JSON 契约均使用 "change_pwd"
// （两端前端都按 change_pwd 切到改密表单）。注意：原生 XML 管道用的是另一套
// 模板常量 "force_pwd"（见 link_auth_tpl.go 的 tpl_request_force_pwd），与本函数无关
func challengeStatus(t auth.ChallengeType, forcePwdCode string) string {
	switch t {
	case auth.ChallengeOTP:
		return "otp"
	case auth.ChallengeSMS:
		return "sms"
	case auth.ChallengeRADIUS:
		return "radius"
	case auth.ChallengeForcePwd:
		return forcePwdCode
	case auth.ChallengeSSO:
		return "sso"
	default:
		return "credentials"
	}
}

// 所有字段都只在 BuildChallengeView 内构造一次，三端序列化时直接使用
type ChallengeView struct {
	Type        auth.ChallengeType
	Message     string // 统一文案（RADIUS challenge_msg / OTP 错误 / ForcePwd 提示）
	PhoneMasked string // SMS 脱敏手机号，仅 SMS 挑战有值
	Group       string
	Groups      []string
	SsoType     string // 仅 SSO 挑战有值
}

// 由管道结果构造挑战视图
// retry 表示挑战码错误（如 OTP 码不对），用于生成对应错误文案
func BuildChallengeView(ctx *auth.Context, result *auth.PipelineResult, retry bool) *ChallengeView {
	ch := result.Challenge
	if ch == nil {
		// NopChallenger（如 ldap/radius 缺凭据）→ 凭据输入界面
		return &ChallengeView{
			Type:    auth.ChallengeType(""),
			Group:   challengeGroup(ctx),
			Message: "请输入登录凭据",
		}
	}

	v := &ChallengeView{
		Type:    ch.Type,
		Group:   challengeGroup(ctx),
		SsoType: ssoTypeOf(ch),
	}

	switch ch.Type {
	case auth.ChallengeOTP:
		if retry {
			v.Message = "OTP 动态码错误，请重新输入"
		}
	case auth.ChallengeRADIUS:
		msg := ch.Msg
		if retry {
			if msg == "" {
				v.Message = "验证失败，请重新输入二次验证码"
			}
		} else if msg == "" {
			v.Message = "请输入二次验证码"
		} else {
			v.Message = msg
		}
	case auth.ChallengeSMS:
		v.Message = "请输入短信验证码"
		if ch.Phone != "" {
			v.PhoneMasked = maskPhone(ch.Phone)
		}
	case auth.ChallengeForcePwd:
		v.Message = "请设置新密码以继续登录"
	}
	return v
}

func ssoTypeOf(ch *auth.ChallengeInfo) string {
	if ch == nil {
		return ""
	}
	if t, ok := ch.Data["sso_type"].(string); ok {
		return t
	}
	return ""
}

// 脱敏手机号：前 3 + **** + 后 4
func maskPhone(phone string) string {
	if len(phone) > 4 {
		return phone[:3] + "****" + phone[len(phone)-4:]
	}
	return phone
}

// 将挑战视图序列化为原生管道 XML 渲染数据
func (v *ChallengeView) ToXML() RequestData {
	data := RequestData{Group: v.Group, Groups: v.Groups}
	switch v.Type {
	case auth.ChallengeOTP:
		data.Error = v.Message
	case auth.ChallengeRADIUS:
		data.Error = v.Message
	case auth.ChallengeSMS:
		data.Error = v.Message
		data.PhoneMasked = v.PhoneMasked
	case auth.ChallengeSSO:
		data.SsoType = v.SsoType
	case auth.ChallengeForcePwd:
	}
	return data
}

// WebAuth 前端契约
func (v *ChallengeView) ToWebAuthJSON() map[string]any {
	body := map[string]any{
		"status":  challengeStatus(v.Type, "change_pwd"),
		"message": v.Message,
	}
	if v.Message != "" {
		if v.Type == auth.ChallengeRADIUS {
			body["challenge_msg"] = v.Message
		} else {
			body["hint"] = v.Message
		}
	}
	if v.PhoneMasked != "" {
		body["phone_masked"] = v.PhoneMasked
	}
	return body
}

// 序列化为门户前端契约（status / message / session_id / token）
// ForcePwd 以 session_id 充当 token，复用前端既有 change_pwd 分支
func (v *ChallengeView) ToPortalJSON(sessionID string) map[string]any {
	body := map[string]any{
		"status":     challengeStatus(v.Type, "change_pwd"),
		"message":    v.Message,
		"session_id": sessionID,
	}
	if v.PhoneMasked != "" {
		body["phone_masked"] = v.PhoneMasked
	}
	if v.Type == auth.ChallengeForcePwd {
		body["token"] = sessionID
	}
	return body
}

func challengeGroup(ctx *auth.Context) string {
	if ctx == nil {
		return ""
	}
	return ctx.Conn.GroupName
}
