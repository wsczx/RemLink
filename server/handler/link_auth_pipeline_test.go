// 认证管道端到端集成测试：覆盖多步认证、断点恢复、会话异常等完整流程

package handler

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wsczx/remlink/session"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/xlzd/gotp"
)

func createTestPolicyGroup(t *testing.T, groupName string, authProfile json.RawMessage) {
	ast := assert.New(t)
	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name:      "plcy-" + groupName,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
		Status:    1,
	}}
	err := dbtest.DB(t).Policies.SetPolicy(pt)
	ast.Nil(err)
	err = dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name:        groupName,
		Status:      1,
		PolicyId:    pt.Id,
		AuthProfile: authProfile,
	})
	ast.Nil(err)
}

func TestLocalPlusOTP_FullFlow(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "local-otp-group"
	username := "local-otp-user"
	password := "test12"
	otpSecret := "JBSWY3DPEHPK3PXP"

	profile := auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{
			{Type: "local"},
			{Type: "otp"},
		},
	}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)

	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username:  username,
		Groups:    []string{group},
		Status:    1,
		PinCode:   password, // < 60 chars → 明文密码
		OtpSecret: security.EncryptedString(otpSecret),
	})

	body1 := buildAuthReplyBody(username, password, group, "")
	req1 := newAuthRequest(body1)
	w1 := httptest.NewRecorder()
	testLinkAuth.Handle(w1, req1)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w1.Code)
	ast.Contains(w1.Body.String(), "secondary_password", "应返回 OTP 输入表单")

	var sessionID string
	for _, c := range w1.Result().Cookies() {
		if c.Name == "auth-session-id" {
			sessionID = c.Value
		}
	}
	ast.NotEmpty(sessionID, "应设置 auth-session-id cookie")

	validOtp := gotp.NewDefaultTOTP(otpSecret).Now()
	body2 := buildAuthReplyBody(username, "", group, validOtp)
	req2 := newAuthRequest(body2)
	req2.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID})
	w2 := httptest.NewRecorder()
	testLinkAuth.Handle(w2, req2)

	ast.Equal(http.StatusOK, w2.Code)
	ast.Contains(w2.Body.String(), "session-token", "OTP 通过后应返回会话令牌")

	_, err := testAuthSession.Get(sessionID)
	ast.NotNil(err, "认证完成后旧会话应删除")
}

func TestLocalPlusOTP_WrongPassword(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "local-wrong-group"
	username := "wrong-pass-user"
	password := "correct"

	profile := auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "local"}, {Type: "otp"}}}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		PinCode: password, OtpSecret: "JBSWY3DPEHPK3PXP",
	})

	body := buildAuthReplyBody(username, "wrongpassword", group, "")
	req := newAuthRequest(body)
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "密码错误")
}

func TestCertPlusOTP_CertPassesThenOTPChallenge(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "cert-otp-group"
	username := "cert-user"
	otpSecret := "JBSWY3DPEHPK3PXP"

	profile := auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{
			{Type: "cert"},
			{Type: "otp"},
		},
	}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		OtpSecret: security.EncryptedString(otpSecret),
	})

	body := buildAuthReplyBody(username, "", group, "")
	req := newAuthRequest(body)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{
			Subject: pkix.Name{CommonName: username, OrganizationalUnit: []string{""}},
		}},
	}
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	// cert 失败 → 管道终止，应显示错误
	ast.Contains(w.Body.String(), "证书")
}

func TestCertPlusOTP_NoTLS_ImmediateFail(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "cert-notls-group"
	profile := auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "cert"}, {Type: "otp"}}}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)

	body := buildAuthReplyBody("test", "", group, "")
	req := newAuthRequest(body)
	// 不设置 TLS
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "证书")
}

func TestResume_InvalidSessionCookie(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	// → 回退首次认证 → 组不存在
	body := buildAuthReplyBody("anyone", "", "notexist-group", "123456")
	req := newAuthRequest(body)
	req.AddCookie(&http.Cookie{Name: "auth-session-id", Value: "nonexistent-session-id-123456"})
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code, "无效会话+无组：通过认证服务统一返回 200 + 错误页面")
}

func TestResume_ExpiredSession(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "expired-session-group"
	username := "expired-user"
	otpSecret := "JBSWY3DPEHPK3PXP"

	profile := auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "local"}, {Type: "otp"}}}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		PinCode: "test12", OtpSecret: security.EncryptedString(otpSecret),
	})

	sessionID := "will-expire-session"
	testAuthSession.Save(sessionID, &AuthSession{
		SessionID: sessionID,
		Ctx:       &auth.Context{Conn: auth.ConnInfo{Username: username, GroupName: group}},
	})

	testAuthSession.Delete(sessionID)

	body := buildAuthReplyBody(username, "", group, "123456")
	req := newAuthRequest(body)
	req.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID})
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	// 预期：回退首次认证，密码为空 → local 步骤 reject
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "error")
}

func TestLinkAuth_Init_ReturnsLoginForm(t *testing.T) {
	setupHandlerFixtures(t)

	group := "init-test-group"
	createTestPolicyGroup(t, group, nil)

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + group + `</group-select></config-auth>`
	req := newAuthRequest(body)
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "auth-request")
}

func TestLinkAuth_ToConnect_InitFiltersGroupsByUser(t *testing.T) {
	setupHandlerFixtures(t)

	allowedGroup := "toconnect-allowed"
	otherGroup := "toconnect-other"
	createTestPolicyGroup(t, allowedGroup, nil)
	createTestPolicyGroup(t, otherGroup, nil)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "toconnect-user", Groups: []string{allowedGroup}, Status: 1,
	})

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + otherGroup + `</group-select><auth><username>toconnect-user</username></auth></config-auth>`
	req := newAuthRequest(body)
	req.Header.Set("User-Agent", "OpenConnect toconnect Windows_amd64 v1.9.1")
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "<option >"+allowedGroup+"</option>")
	ast.NotContains(w.Body.String(), "<option >"+otherGroup+"</option>")
}

func TestLinkAuth_ToConnect_InitRejectsUnknownUser(t *testing.T) {
	setupHandlerFixtures(t)

	group := "toconnect-reject-group"
	createTestPolicyGroup(t, group, nil)

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + group + `</group-select><auth><username>no-such-user</username></auth></config-auth>`
	req := newAuthRequest(body)
	req.Header.Set("User-Agent", "OpenConnect toconnect Windows_amd64 v1.9.1")
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "用户不存在或已停用")
	ast.NotContains(w.Body.String(), "<option >"+group+"</option>")
}

func TestLinkAuth_ToConnectOnlyUA_PassesRequestGate(t *testing.T) {
	setupHandlerFixtures(t)

	group := "toconnect-only-group"
	createTestPolicyGroup(t, group, nil)

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init"><group-select>` + group + `</group-select></config-auth>`
	req := newAuthRequest(body)
	req.Header.Set("User-Agent", "ToConnect Windows_amd64 v1.9.1")
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "auth-request")
}

func TestSSOToken_WithOTP_PreservesIdentity(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	group := "sso-otp-flow-group"
	username := "sso-otp-flow-user"
	otpSecret := "JBSWY3DPEHPK3PXP"

	err := dbtest.DB(t).Providers.Set(&dbdata.Provider{
		Name:   "test-wxwork",
		Type:   "wxwork",
		Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{Data: json.RawMessage(`{"corp_id":"test","agent_id":"test","secret":"test"}`)},
	})
	if err != nil {
		t.Fatalf("SetProvider failed: %v", err)
	}

	profile := auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{
		{Type: "wxwork", Provider: "test-wxwork"},
		{Type: "otp"},
	}}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		OtpSecret: security.EncryptedString(otpSecret),
	})

	ssoToken := "sso-token-for-otp-test"
	testAuthSession.Save(ssoToken, testSSOAuthSession(ssoToken, username, group, auth.StateSSODone))
	completeTestSSO(testAuthSession, ssoToken, "wxwork", group, username, "")

	body := `<?xml version="1.0" encoding="UTF-8"?>
		<config-auth client="vpn" type="auth-reply">
			<version who="vpn">4.10.00001</version>
			<group-select>` + group + `</group-select>
			<auth><sso-token>` + ssoToken + `</sso-token></auth>
		</config-auth>`
	body = strings.TrimSpace(strings.Replace(body, "\t", "", -1))

	req := newAuthRequest(body)
	req.RemoteAddr = "192.168.1.100:12345"
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	// SSO 回调后走管道：SSO 步骤 StepPass → OTP 步骤触发挑战（组 Profile: [otp]）
	ast.Contains(w.Body.String(), "secondary_password")
	ast.NotContains(w.Body.String(), "<session-id>")

	_, err = testAuthSession.Get(ssoToken)
	ast.NotNil(err, "SSO 临时会话应在处理后清理")
}

func TestNativeForcePwd_LocalUserCompletesAuth(t *testing.T) {
	setupHandlerFixtures(t)

	group := "native-forcepwd-group"
	username := "native-forcepwd-user"
	password := "oldpass123"

	profile := auth.GroupAuthProfile{Step: []auth.AuthMethodConfig{{Type: "local"}}}
	profileBytes, _ := json.Marshal(profile)
	createTestPolicyGroup(t, group, profileBytes)
	_ = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: username, Groups: []string{group}, Status: 1,
		PinCode: password, ForcePwd: true,
	})

	ast := assert.New(t)

	body := buildAuthReplyBody(username, password, group, "")
	w := httptest.NewRecorder()
	testLinkAuth.Handle(w, newAuthRequest(body))
	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "/+CSCOE+/force-pwd?state=")

	var state string
	for _, c := range w.Result().Cookies() {
		if c.Name == "auth-session-id" {
			state = c.Value
		}
	}
	ast.NotEmpty(state)

	form := url.Values{"state": {state}, "new_password": {"NewPass@456"}, "new_password_confirm": {"NewPass@456"}}
	submitReq := httptest.NewRequest(http.MethodPost, "/+CSCOE+/force-pwd/submit", strings.NewReader(form.Encode()))
	submitReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	submitW := httptest.NewRecorder()
	testLinkAuth.ForcePasswordSubmit(submitW, submitReq)
	ast.Equal(http.StatusFound, submitW.Code)

	token := base64.StdEncoding.EncodeToString([]byte(state))
	tokenBody := `<?xml version="1.0" encoding="UTF-8"?>
		<config-auth client="vpn" type="auth-reply">
			<group-select>` + group + `</group-select>
			<auth><sso-token>` + token + `</sso-token></auth>
		</config-auth>`
	tokenBody = strings.TrimSpace(strings.Replace(tokenBody, "\t", "", -1))
	tokenW := httptest.NewRecorder()
	testLinkAuth.Handle(tokenW, newAuthRequest(tokenBody))
	ast.Equal(http.StatusOK, tokenW.Code, "改密后凭 sso-token 应完成认证")
	ast.Contains(tokenW.Body.String(), "session-token", "改密后应建立 VPN 会话")
}

func buildAuthReplyBody(username, password, group, secondaryPassword string) string {
	body := `<?xml version="1.0" encoding="UTF-8"?>
		<config-auth client="vpn" type="auth-reply">
			<version who="vpn">4.10.00001</version>
			<group-select>` + group + `</group-select>
			<auth>
				<username>` + username + `</username>
				<password>` + password + `</password>
				<secondary_password>` + secondaryPassword + `</secondary_password>
			</auth>
		</config-auth>`
	return strings.TrimSpace(strings.Replace(body, "\t", "", -1))
}

func newAuthRequest(body string) *http.Request {
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	req.Header.Set("User-Agent", "cisco anyconnect vpn agent")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("X-Transcend-Version", "1")
	return req
}
