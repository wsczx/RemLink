package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/session"
	"github.com/xlzd/gotp"
)

func TestSessionStore(t *testing.T) {
	ast := assert.New(t)

	sessionID := "test-session-123"

	authSession := newTestAuthSession("", "test-user", "test-group")
	authSession.UserActLog = &dbdata.UserActLog{
		Username: "test-user",
		Status:   dbdata.UserAuthSuccess,
	}

	authSessions := NewAuthSessionManager()
	authSessions.Save(sessionID, authSession)

	retrievedSession, err := authSessions.Get(sessionID)
	ast.Nil(err)
	ast.NotNil(retrievedSession)
	ast.Equal("test-user", retrievedSession.Ctx.Conn.Username)

	_, err = authSessions.Get("nonexistent-session")
	ast.NotNil(err)
	ast.Contains(err.Error(), "会话未找到")

	authSessions.Delete(sessionID)
	_, err = authSessions.Get(sessionID)
	ast.NotNil(err)
}

func TestGenerateSessionID(t *testing.T) {
	ast := assert.New(t)

	sessionID := GenerateSessionID()
	ast.NotEmpty(sessionID)
	ast.Equal(32, len(sessionID))

	sessionID2 := GenerateSessionID()
	ast.NotEqual(sessionID, sessionID2)
}

func TestCookieOperations(t *testing.T) {
	ast := assert.New(t)

	w := httptest.NewRecorder()
	SetCookie(w, "test-cookie", "test-value", 3600)

	cookies := w.Result().Cookies()
	ast.Equal(1, len(cookies))
	ast.Equal("test-cookie", cookies[0].Name)
	ast.Equal("test-value", cookies[0].Value)
	ast.True(cookies[0].HttpOnly)
	ast.True(cookies[0].Secure)

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookies[0])

	value, err := GetCookie(req, "test-cookie")
	ast.Nil(err)
	ast.Equal("test-value", value)

	_, err = GetCookie(req, "nonexistent-cookie")
	ast.NotNil(err)

	w2 := httptest.NewRecorder()
	DeleteCookie(w2, "test-cookie")
	deleteCookies := w2.Result().Cookies()
	ast.Equal(1, len(deleteCookies))
	ast.Equal("test-cookie", deleteCookies[0].Name)
	ast.Equal("", deleteCookies[0].Value)
	ast.Equal(-1, deleteCookies[0].MaxAge)
}

func TestLinkAuthOTP(t *testing.T) {
	base.Test()
	ast := assert.New(t)

	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})

	setupHandlerFixtures(t)

	dns := []dbdata.ValData{{Val: "8.8.8.8"}}
	pt := dbdata.Policy{PolicyRules: session.PolicyRules{Name: "otp-test-policy", Status: 1, ClientDns: dns}}
	err := dbtest.DB(t).Policies.SetPolicy(&pt)
	ast.Nil(err)
	group := "otp-test-group"
	profile := auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{
			{Type: "local"},
			{Type: "otp"},
		},
	}
	profileBytes, _ := json.Marshal(profile)
	g := dbdata.Group{Name: group, Status: 1, PolicyId: pt.Id, AuthProfile: profileBytes}
	err = dbtest.DB(t).Groups.SetGroup(&g)
	ast.Nil(err)

	username := "otp-test-user"
	otpSecret := "JBSWY3DPEHPK3PXP"
	pwdHash, herr := utils.PasswordHash("TestPass@123")
	ast.Nil(herr)
	u := dbdata.User{
		Username:  username,
		Groups:    []string{group},
		Status:    1,
		OtpSecret: security.EncryptedString(otpSecret),
		PinCode:   pwdHash,
	}
	err = dbtest.DB(t).Users.SetUser(&u)
	ast.Nil(err)

	totp := gotp.NewDefaultTOTP(otpSecret)
	validOtp := totp.Now()

	authSessions := NewAuthSessionManager()
	svc := NewLinkAuthService(Services{AuthService: testAuthSvc, TokenManager: testTokens, SessionManager: session.NewSessionManager(nil), AuthSessionManager: authSessions, LockManager: auth.NewLockManager(), Service: testSvc, DB: testServices.DB, AuditLog: testServices.AuditLog})

	// 真实流程走到 OTP 挑战：local 通过 → forcepwd 通过 → otp 挂起
	newPending := func() string {
		ctx := testAuthSvc.NewContext(&auth.ConnInfo{
			Username:  username,
			Password:  "TestPass@123",
			GroupName: group,
		})
		first := testAuthSvc.Authenticate(ctx)
		ast.Equal(auth.StepPending, first.Result)
		sid := GenerateSessionID()
		authSessions.Save(sid, &AuthSession{
			SessionID: sid,
			Ctx:       ctx,
			UserActLog: &dbdata.UserActLog{
				Username: username,
				Status:   dbdata.UserAuthSuccess,
			},
		})
		return sid
	}
	sessionID := newPending()

	t.Run("ValidOTP", func(t *testing.T) {
		ast := assert.New(t)

		clientReq := ClientRequest{
			Auth: authData{
				SecondaryPassword: validOtp,
			},
		}
		reqBody, _ := xml.Marshal(clientReq)

		req := httptest.NewRequest("POST", "/otp-verification", bytes.NewReader(reqBody))
		req.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID})
		w := httptest.NewRecorder()

		svc.OTP(w, req)

		ast.Equal(http.StatusOK, w.Code)
		_, err := authSessions.Get(sessionID)
		ast.NotNil(err)
	})

	t.Run("InvalidOTP", func(t *testing.T) {
		ast := assert.New(t)

		sessionID2 := newPending()

		clientReq := ClientRequest{
			Auth: authData{
				SecondaryPassword: "123456", // 无效的OTP
			},
		}
		reqBody, _ := xml.Marshal(clientReq)

		req := httptest.NewRequest("POST", "/otp-verification", bytes.NewReader(reqBody))
		req.AddCookie(&http.Cookie{Name: "auth-session-id", Value: sessionID2})
		w := httptest.NewRecorder()

		svc.OTP(w, req)

		ast.Equal(http.StatusOK, w.Code)
		// OTP 错误返回 StepPending 重试（tpl_otp 渲染），包含 "动态码错误" 提示
		ast.Contains(w.Body.String(), "动态码错误")
		_, err := authSessions.Get(sessionID2)
		ast.Nil(err, "OTP 错误应保留会话以允许重试")
	})

	t.Run("InvalidSession", func(t *testing.T) {
		ast := assert.New(t)

		clientReq := ClientRequest{
			Auth: authData{
				SecondaryPassword: validOtp,
			},
		}
		reqBody, _ := xml.Marshal(clientReq)

		req := httptest.NewRequest("POST", "/otp-verification", bytes.NewReader(reqBody))
		req.AddCookie(&http.Cookie{Name: "auth-session-id", Value: "invalid-session"})
		w := httptest.NewRecorder()

		svc.OTP(w, req)

		ast.Equal(http.StatusUnauthorized, w.Code)
	})

	t.Run("MissingSessionCookie", func(t *testing.T) {
		ast := assert.New(t)

		clientReq := ClientRequest{
			Auth: authData{
				SecondaryPassword: validOtp,
			},
		}
		reqBody, _ := xml.Marshal(clientReq)

		req := httptest.NewRequest("POST", "/otp-verification", bytes.NewReader(reqBody))
		w := httptest.NewRecorder()

		svc.OTP(w, req)

		ast.Equal(http.StatusUnauthorized, w.Code)
	})
}

func TestHandleSSOTokenPreservesIdentityForOTPPending(t *testing.T) {
	base.Test()
	ast := assert.New(t)

	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name:      "sso-otp-test-policy",
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
		Status:    1,
	}}
	err := dbtest.DB(t).Policies.SetPolicy(pt)
	ast.Nil(err)

	group := "sso-otp-test-group"

	_ = dbtest.DB(t).Providers.Set(&dbdata.Provider{
		Name:   "test-wxwork-sso-otp",
		Type:   "wxwork",
		Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{Data: json.RawMessage(`{"corp_id":"test","agent_id":"test","secret":"test"}`)},
	})

	profile := auth.GroupAuthProfile{
		Step: []auth.AuthMethodConfig{
			{Type: "wxwork", Provider: "test-wxwork-sso-otp"},
			{Type: "otp"},
		},
	}
	profileBytes, _ := json.Marshal(profile)
	err = dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name:        group,
		Status:      1,
		PolicyId:    pt.Id,
		AuthProfile: profileBytes,
	})
	ast.Nil(err)

	username := "sso-otp-user"
	otpSecret := "JBSWY3DPEHPK3PXP"
	err = dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username:  username,
		Groups:    []string{group},
		Status:    1,
		OtpSecret: security.EncryptedString(otpSecret),
	})
	ast.Nil(err)

	ssoToken := "test-sso-token"
	authSessions := NewAuthSessionManager()
	svc := NewLinkAuthService(Services{AuthService: testAuthSvc, TokenManager: testTokens, SessionManager: session.NewSessionManager(nil), AuthSessionManager: authSessions, LockManager: auth.NewLockManager(), Service: testSvc, DB: testServices.DB, AuditLog: testServices.AuditLog})
	authSessions.Save(ssoToken, testSSOAuthSession(ssoToken, username, group, auth.StateSSODone))
	completeTestSSO(authSessions, ssoToken, "wxwork", group, username, "")

	encodedToken := base64.StdEncoding.EncodeToString([]byte(ssoToken))
	cr := &ClientRequest{
		Auth: authData{
			SsoToken: encodedToken,
		},
	}
	sessionData := &AuthSession{
		Ctx: &auth.Context{Conn: auth.ConnInfo{RemoteAddr: "192.168.1.100:12345", UserAgent: "cisco anyconnect vpn agent"}},
		UserActLog: &dbdata.UserActLog{
			RemoteAddr: "192.168.1.100:12345",
			Status:     dbdata.UserAuthSuccess,
		},
	}

	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "192.168.1.100:12345"
	w := httptest.NewRecorder()

	svc.handleSSOToken(w, req, cr.Auth.SsoToken, sessionData)

	ast.Equal(http.StatusOK, w.Code)
	// SSO 回调后走管道：SSO 步骤 StepPass → OTP 步骤触发挑战（组 Profile: [otp]）
	ast.Contains(w.Body.String(), "secondary_password")
	ast.NotContains(w.Body.String(), "<session-id>")

	// SSO 临时会话应在处理后清理
	_, err = authSessions.Get(ssoToken)
	ast.NotNil(err, "SSO 临时会话应在处理后清理")
}

// 把“等待第二因素(OTP)”的认证管道会话 id 当作 SSO token 重放，必须被拒绝
func TestHandleSSOTokenRejectsPipelineSession(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)

	// 模拟攻击者已拿到的“等待 OTP”的管道会话：第一因素已过，断点停留在 OTP 步骤
	pipelineToken := "pipeline-otp-pending-token"
	authSessions := NewAuthSessionManager()
	svc := NewLinkAuthService(Services{AuthService: testAuthSvc, TokenManager: testTokens, SessionManager: session.NewSessionManager(nil), AuthSessionManager: authSessions, LockManager: auth.NewLockManager(), Service: testSvc, DB: testServices.DB, AuditLog: testServices.AuditLog})
	authSessions.Save(pipelineToken, testSSOAuthSession(pipelineToken, "victim", "default", auth.StatePipeline))
	// 即便伪造 SSO 已认证态，也必须被 Kind 校验拦截
	completeTestSSO(authSessions, pipelineToken, "wxwork", "default", "victim", "")

	body := `<?xml version="1.0" encoding="UTF-8"?>
		<config-auth client="vpn" type="auth-reply">
			<version who="vpn">4.10.00001</version>
			<group-select>default</group-select>
			<auth><sso-token>` + pipelineToken + `</sso-token></auth>
		</config-auth>`
	body = strings.TrimSpace(strings.ReplaceAll(body, "\t", ""))

	req := newAuthRequest(body)
	req.RemoteAddr = "192.168.1.100:12345"
	w := httptest.NewRecorder()
	svc.Handle(w, req)

	ast := assert.New(t)
	// 必须为 401，且不得进入 OTP 挑战或签发任何会话
	ast.Equal(http.StatusUnauthorized, w.Code)
	ast.NotContains(w.Body.String(), "secondary_password")
	ast.NotContains(w.Body.String(), "<session-id>")

	// 被拒绝后，该管道会话不应被当作 SSO 会话消费/删除
	_, err := authSessions.Get(pipelineToken)
	ast.Nil(err)
}

func TestCreateSession(t *testing.T) {
	base.Test()
	ast := assert.New(t)

	setupHandlerFixtures(t)

	other := &dbdata.SettingOther{Banner: "测试横幅内容", BannerEnable: true}
	err := dbtest.DB(t).Settings.Save(other)
	ast.Nil(err)

	group := "session-test-group"
	username := "session-test-user"

	dns := []dbdata.ValData{{Val: "8.8.8.8"}}
	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "session-test-policy", Status: 1, ClientDns: dns}}
	err = dbtest.DB(t).Policies.SetPolicy(pt)
	ast.Nil(err)
	g := dbdata.Group{Name: group, Status: 1, PolicyId: pt.Id}
	err = dbtest.DB(t).Groups.SetGroup(&g)
	ast.Nil(err)

	u := dbdata.User{Username: username, Groups: []string{group}, Status: 1}
	err = dbtest.DB(t).Users.SetUser(&u)
	ast.Nil(err)

	authSession := &AuthSession{
		Ctx: &auth.Context{Conn: auth.ConnInfo{
			Username:   username,
			GroupName:  group,
			UserAgent:  "test-agent",
			DeviceID:   "test-device-id",
			MacAddr:    "00:11:22:33:44:55",
			RemoteAddr: "192.168.1.100",
		}},
		UserActLog: &dbdata.UserActLog{
			Username:        username,
			Status:          dbdata.UserAuthSuccess,
			DeviceType:      "test-device",
			PlatformVersion: "test-platform",
		},
	}

	w := httptest.NewRecorder()

	testLinkAuth.CreateSession(w, authSession)

	ast.Equal(http.StatusOK, w.Code)
	ast.Contains(w.Body.String(), "session-token")
	ast.Contains(w.Body.String(), "测试横幅内容")

	// 关闭 Banner 后不显示横幅
	other.BannerEnable = false
	err = dbtest.DB(t).Settings.Save(other)
	ast.Nil(err)

	w2 := httptest.NewRecorder()
	testLinkAuth.CreateSession(w2, authSession)

	ast.Equal(http.StatusOK, w2.Code)
	ast.NotContains(w2.Body.String(), "测试横幅内容")
}

func completeTestSSO(sessions authSessions, token string, args ...string) bool {
	if sess, err := sessions.Get(token); err == nil && sess != nil {
		if sess.Ctx == nil {
			sess.authContext()
		}
		if len(args) >= 4 {
			return testAuthSvc.SetSSOIdentity(sess.Ctx, &auth.SSOIdentity{UserID: args[2], Type: args[0]})
		}
	}
	return false
}

func newTestAuthSession(id, username, group string) *AuthSession {
	conn := auth.ConnInfo{Username: username, GroupName: group}
	return &AuthSession{SessionID: id, Ctx: &auth.Context{Conn: conn}}
}

func testSSOAuthSession(id, username, group string, state auth.AuthState) *AuthSession {
	ctx := &auth.Context{Conn: auth.ConnInfo{Username: username, GroupName: group}}
	switch state {
	case auth.StateSSOPending:
		ctx.Transition(auth.StateSSOPending)
	case auth.StateSSODone:
		ctx.Transition(auth.StateSSODone)
	case auth.StateWebAuthDone:
		ctx.Transition(auth.StatePipeline)
		ctx.Transition(auth.StateWebAuthDone)
	case auth.StateSSOForcePwd:
		ctx.Transition(auth.StateSSODone)
		ctx.Transition(auth.StateSSOForcePwd)
	}
	return &AuthSession{SessionID: id, Ctx: ctx}
}
