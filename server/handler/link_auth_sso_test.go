package handler

import (
	"testing"

	"github.com/wsczx/remlink/auth"
)

// SSO 强制改密会话必须允许继续认证，否则会死锁：
// SSO 会话进入强制改密管道后被标记为 pipeline，其原 SSO token 仍需可兑换续跑管道；
// 普通管道会话（OTP/RADIUS/SMS 等待）必须被拒绝以防冒用
func TestIsSSOTokenSessionAllowed(t *testing.T) {
	cases := []struct {
		name     string
		kind     auth.AuthState
		forcePwd bool
		want     bool
	}{
		{"sso-done", auth.StateSSODone, false, true},
		{"sso-pending", auth.StateSSOPending, false, false},
		{"webauth-done", auth.StateWebAuthDone, false, true},
		{"sso-force-pwd", auth.StateSSOForcePwd, false, true},
		{"pipeline 普通管道", auth.StatePipeline, false, false},
		{"未知类型", auth.AuthState("unknown"), false, false},
	}
	for _, c := range cases {
		s := testSSOAuthSession("s", "u", "g", c.kind)
		if c.forcePwd && s.Ctx.UserInfo == nil {
			s.Ctx.UserInfo = &auth.UserInfo{Username: "u", ForcePwd: true}
		}
		if got := s.canRedeemSSO(); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
