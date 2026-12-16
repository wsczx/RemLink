package handler

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
)

func TestSSOCallbackPathsMatchRoutes(t *testing.T) {
	expected := map[string]string{
		"wxwork":   "WXAuth",
		"feishu":   "FeishuAuth",
		"dingtalk": "DingtalkAuth",
	}
	for ssoType, want := range expected {
		p, ok := testSSO.ssoProviders[ssoType]
		if !ok {
			t.Fatalf("SSOHandler.ssoProviders 缺少类型 %q", ssoType)
		}
		if p.callbackPath != want {
			t.Errorf("ssoType=%q callbackPath=%q，期望 %q（须与 server.go 路由表一致）",
				ssoType, p.callbackPath, want)
		}
	}
}

// SAML 成功页文案应为通用「认证成功」
func TestSAMLSuccessHTML_Generic(t *testing.T) {
	html := samlSuccessHTML
	if !strings.Contains(html, "认证成功") {
		t.Fatal("成功页应含「认证成功」标题")
	}
	if strings.Contains(html, "企业微信") {
		t.Fatal("成功页不应写死「企业微信」等特定 IdP 名称")
	}
	if !strings.Contains(html, "已成功完成认证") {
		t.Fatal("成功页应包含通用认证成功描述")
	}
}

type testSSOCallback struct {
	deptErr error
	blocked bool
	allowed bool
}

func (c *testSSOCallback) getUser(string) (string, string, error) { return "alice", "Alice", nil }
func (c *testSSOCallback) checkDept(string) error                 { return c.deptErr }
func (c *testSSOCallback) isBlocked(string) bool                  { return c.blocked }
func (c *testSSOCallback) isAllowed(string) bool                  { return c.allowed }

func TestSSOAuthorizeAllowUsersBypassesDepartment(t *testing.T) {
	cb := &testSSOCallback{deptErr: errors.New("dept denied"), allowed: true}
	assert.NoError(t, ssoAuthorize(cb, "alice"))

	cb.allowed = false
	assert.Error(t, ssoAuthorize(cb, "alice"))

	cb.blocked = true
	assert.ErrorIs(t, ssoAuthorize(cb, "alice"), errSSOBlocked)
}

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
