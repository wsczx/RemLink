package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wsczx/remlink/session"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/xlzd/gotp"
)

// 准备一个本地密码认证的组与用户
func setupSmokeGroupUser(t *testing.T, group, username, password string) {
	t.Helper()
	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: group + "-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	if err := dbtest.DB(t).Policies.SetPolicy(pt); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "local"}}})
	if err := dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: group, Status: 1, PolicyId: pt.Id, AuthProfile: profile,
	}); err != nil {
		t.Fatalf("SetGroup: %v", err)
	}
	hashed, err := utils.PasswordHash(password)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1, PinCode: hashed,
	}); err != nil {
		t.Fatalf("SetUser: %v", err)
	}
}

// AnyConnect 建连/断连冒烟：init → auth-reply 建连 → logout 断连
func TestSmoke_AnyConnect_ConnectAndDisconnect(t *testing.T) {
	setupHandlerFixtures(t)
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})

	const group = "smoke-ac-group"
	const username = "smoke-ac-user"
	const password = "SmokePass@123"
	setupSmokeGroupUser(t, group, username, password)

	// 1. init：返回登录表单
	initBody := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + group + `</group-select></config-auth>`
	initReq := newAuthRequest(initBody)
	initReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	initW := httptest.NewRecorder()
	testLinkAuth.Handle(initW, initReq)
	assert.Equal(t, http.StatusOK, initW.Code)
	assert.Contains(t, initW.Body.String(), "auth-request", "init 应返回认证表单")

	// 2. auth-reply：建连
	replyBody := buildAuthReplyBody(username, password, group, "")
	replyReq := newAuthRequest(replyBody)
	replyReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	replyW := httptest.NewRecorder()
	testLinkAuth.Handle(replyW, replyReq)
	assert.Equal(t, http.StatusOK, replyW.Code)
	assert.Contains(t, replyW.Body.String(), "session-token", "认证通过应签发会话")

	// 3. logout：断连
	logoutBody := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="logout"><session-id>1</session-id><session-token>1@x</session-token></config-auth>`
	logoutReq := newAuthRequest(logoutBody)
	logoutReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	logoutW := httptest.NewRecorder()
	testLinkAuth.Handle(logoutW, logoutReq)
	assert.Equal(t, http.StatusOK, logoutW.Code)
}

// OpenConnect 建连冒烟：init 走标准流程（不走 WebAuth）→ auth-reply 建连
func TestSmoke_OpenConnect_Connect(t *testing.T) {
	setupHandlerFixtures(t)
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true, EnableWebAuth: true})

	const group = "smoke-oc-group"
	const username = "smoke-oc-user"
	const password = "SmokePass@123"
	setupSmokeGroupUser(t, group, username, password)

	initBody := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + group + `</group-select></config-auth>`
	initReq := newAuthRequest(initBody)
	initReq.Header.Set("User-Agent", "OpenConnect vpn agent")
	initW := httptest.NewRecorder()
	testLinkAuth.Handle(initW, initReq)
	assert.Equal(t, http.StatusOK, initW.Code)
	assert.Contains(t, initW.Body.String(), "auth-request", "OpenConnect init 应返回标准登录表单")
	assert.NotContains(t, initW.Body.String(), "sso-v2-login", "OpenConnect 不应走 WebAuth SAML 流程")

	replyBody := buildAuthReplyBody(username, password, group, "")
	replyReq := newAuthRequest(replyBody)
	replyReq.Header.Set("User-Agent", "OpenConnect vpn agent")
	replyW := httptest.NewRecorder()
	testLinkAuth.Handle(replyW, replyReq)
	assert.Equal(t, http.StatusOK, replyW.Code)
	assert.Contains(t, replyW.Body.String(), "session-token", "认证通过应签发会话")
}

// 断点恢复语义冒烟：local → otp 两步，提交错误码原地踏步，提交正确码建连
func TestSmoke_BreakpointResume(t *testing.T) {
	setupHandlerFixtures(t)
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})

	const group = "smoke-otp-group"
	const username = "smoke-otp-user"
	const password = "SmokePass@123"

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "smoke-otp-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	assert.NoError(t, dbtest.DB(t).Policies.SetPolicy(pt))
	profile, _ := json.Marshal(auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "local"}, {Type: "otp"}}})
	assert.NoError(t, dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: group, Status: 1, PolicyId: pt.Id, AuthProfile: profile,
	}))
	hashed, err := utils.PasswordHash(password)
	assert.NoError(t, err)
	assert.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		PinCode: hashed, OtpSecret: "JBSWY3DPEHPK3PXP",
	}))

	// 首次认证：local 通过 → otp 挂起
	replyReq := newAuthRequest(buildAuthReplyBody(username, password, group, ""))
	replyReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	replyW := httptest.NewRecorder()
	testLinkAuth.Handle(replyW, replyReq)
	assert.Equal(t, http.StatusOK, replyW.Code)
	assert.Contains(t, replyW.Body.String(), "secondary_password", "应进入 OTP 挑战")

	// 取挑战会话 cookie
	var sessionID string
	for _, c := range replyW.Result().Cookies() {
		if c.Name == "auth-session-id" {
			sessionID = c.Value
		}
	}
	assert.NotEmpty(t, sessionID, "应下发挑战会话 cookie")

	// 错误码：原地踏步，仍在挑战页
	badReq := newAuthRequest(buildAuthReplyBody(username, password, group, "000000"))
	badReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	badReq.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID})
	badW := httptest.NewRecorder()
	testLinkAuth.Handle(badW, badReq)
	assert.Equal(t, http.StatusOK, badW.Code)
	assert.Contains(t, badW.Body.String(), "动态码错误", "错误码应原地踏步并提示")
	assert.NotContains(t, badW.Body.String(), "session-token", "错误码不得建连")

	// 正确码：建连
	totp := gotp.NewDefaultTOTP("JBSWY3DPEHPK3PXP")
	goodReq := newAuthRequest(buildAuthReplyBody(username, password, group, totp.Now()))
	goodReq.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	goodReq.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID})
	goodW := httptest.NewRecorder()
	testLinkAuth.Handle(goodW, goodReq)
	assert.Equal(t, http.StatusOK, goodW.Code)
	assert.True(t, strings.Contains(goodW.Body.String(), "session-token"), "正确码应建连")
}
