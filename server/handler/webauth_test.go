package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wsczx/remlink/session"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/utils"
)

func createWebAuthSession(_ *testing.T, groupName string) string {
	state := GenerateSessionID()

	conn := auth.ConnInfo{GroupName: groupName}
	pending := newPipelineSession(state, testAuthSvc.NewContext(&conn), &dbdata.UserActLog{GroupName: groupName})
	testAuthSession.Save(state, pending)
	return state
}

func TestWebAuthSPLogin_Valid(t *testing.T) {
	setupHandlerFixtures(t)
	base.UpdateCfg(func(c *base.ServerConfig) { c.EnableWebAuth = true })

	state := createWebAuthSession(t, "default")

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/sp/login?state="+state, nil)
	w := httptest.NewRecorder()

	testWebAuth.SPLogin(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusFound, w.Code)
	location := w.Header().Get("Location")
	ast.Contains(location, "/ui/#/web-auth?state=")
	ast.Contains(location, state)
}

func TestWebAuthSPLogin_InvalidState(t *testing.T) {
	base.Test()

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/sp/login?state=nonexistent", nil)
	w := httptest.NewRecorder()

	testWebAuth.SPLogin(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusBadRequest, w.Code)
}

func TestWebAuthSPLogin_EmptyState(t *testing.T) {
	base.Test()

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/sp/login", nil)
	w := httptest.NewRecorder()

	testWebAuth.SPLogin(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusBadRequest, w.Code)
}

func TestWebAuthStart_Success(t *testing.T) {
	setupHandlerFixtures(t)
	base.UpdateCfg(func(c *base.ServerConfig) { c.EnableWebAuth = true })

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name:      "plcy-web",
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
		Status:    1,
	}}
	err := dbtest.DB(t).Policies.SetPolicy(pt)
	assert.New(t).Nil(err)

	g := &dbdata.Group{
		Name:        "webauth-group",
		Status:      1,
		PolicyId:    pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}
	err = dbtest.DB(t).Groups.SetGroup(g)
	assert.New(t).Nil(err)

	state := createWebAuthSession(t, "webauth-group")

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state="+state, nil)
	w := httptest.NewRecorder()

	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("select_group", resp["status"])
	ast.NotNil(resp["groups"], "should return group list")
}

func TestWebAuthStart_EmptyState(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{EnableWebAuth: true})

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start", nil)
	w := httptest.NewRecorder()

	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthStart_InvalidState(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{EnableWebAuth: true})

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state=expired-session", nil)
	w := httptest.NewRecorder()

	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthStart_Disabled(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{EnableWebAuth: false})

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state=any", nil)
	w := httptest.NewRecorder()

	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusNotFound, w.Code)
}

func TestWebAuthStart_DisabledRemLinkClient(t *testing.T) {
	setupHandlerFixtures(t)
	base.SetCfgForTest(&base.ServerConfig{EnableWebAuth: false})

	state := createWebAuthSession(t, "default")
	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state="+state, nil)
	req.Header.Set("User-Agent", "remlink-client Windows_amd64 1.2.0")
	w := httptest.NewRecorder()

	testWebAuth.Start(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"status":"select_group"`)
}

func TestLinkAuthInit_RemLinkUsesWebAuthWhenDisabled(t *testing.T) {
	setupHandlerFixtures(t)
	base.SetCfgForTest(&base.ServerConfig{EnableWebAuth: false})

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="init" aggregate-auth-version="2"><version who="vpn">1.2.0</version><device-id computer-name="pc" unique-id="abc" unique-id-global="guid-abc"></device-id></config-auth>`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("User-Agent", "remlink-client Windows_amd64 1.2.0")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("X-Transcend-Version", "1")
	w := httptest.NewRecorder()

	testLinkAuth.Handle(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "<sso-v2-login>")
}

func TestWebAuthSelectGroup_Success(t *testing.T) {
	setupHandlerFixtures(t)

	ast := assert.New(t)

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name:      "plcy-sel",
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
		Status:    1,
	}}
	err := dbtest.DB(t).Policies.SetPolicy(pt)
	ast.Nil(err)

	g := &dbdata.Group{
		Name:        "select-group",
		Status:      1,
		PolicyId:    pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}
	err = dbtest.DB(t).Groups.SetGroup(g)
	ast.Nil(err)

	state := createWebAuthSession(t, "select-group")

	body := `{"group":"select-group","username":"testuser"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.SelectGroup(w, req)

	ast.Equal(http.StatusOK, w.Code)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("credentials", resp["status"], "should return credentials for local auth first step")
	ast.Equal("请输入登录凭据", resp["hint"])
}

func TestWebAuthSelectGroup_InvalidState(t *testing.T) {
	base.Test()

	body := `{"group":"any","username":"test"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state=expired", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthSelectGroup_EmptyState(t *testing.T) {
	base.Test()

	body := `{"group":"any"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthSelectGroup_GroupNotFound(t *testing.T) {
	setupHandlerFixtures(t)

	state := createWebAuthSession(t, "default")

	body := `{"group":"nonexistent-group","username":"test"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthSelectGroup_EmptyBody(t *testing.T) {
	base.Test()

	body := ``
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state=any", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthStep_InvalidState(t *testing.T) {
	base.Test()

	body := `{"username":"test","password":"test"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/step?state=expired", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.Step(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthStepPhoneIgnoresRequestUsername(t *testing.T) {
	setupHandlerFixtures(t)

	policy := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name:      "sms-identity-policy",
		Status:    1,
		ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
	}}
	require.NoError(t, dbtest.DB(t).Policies.SetPolicy(policy))
	require.NoError(t, dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name:        "sms-identity",
		Status:      1,
		PolicyId:    policy.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"sms"}]}`),
	}))
	require.NoError(t, dbtest.DB(t).Users.SetUser(&dbdata.User{
		Username: "phone-owner",
		Status:   1,
		Phone:    "13800000001",
		Groups:   []string{"sms-identity"},
	}))

	state := createWebAuthSession(t, "sms-identity")
	body := `{"phone":"13800000001","username":"victim"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/step?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.Step(w, req)

	sess, err := testAuthSession.Get(state)
	require.NoError(t, err)
	assert.Equal(t, "phone-owner", sess.Ctx.Conn.Username)
}

func TestWebAuthStep_EmptyState(t *testing.T) {
	base.Test()

	body := `{"username":"test","password":"test"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/step", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	testWebAuth.Step(w, req)

	ast := assert.New(t)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"])
}

func TestWebAuthComplete_InvalidState(t *testing.T) {
	base.Test()

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/complete?state=expired", nil)
	w := httptest.NewRecorder()

	testWebAuth.Complete(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusBadRequest, w.Code)
}

func TestWebAuthComplete_EmptyState(t *testing.T) {
	base.Test()

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/complete", nil)
	w := httptest.NewRecorder()

	testWebAuth.Complete(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusBadRequest, w.Code)
}

func TestWebAuthComplete_Success(t *testing.T) {
	setupHandlerFixtures(t)

	state := createWebAuthSession(t, "default")

	sess, err := testAuthSession.Get(state)
	assert.New(t).Nil(err)
	testAuthSvc.MarkWebAuthDone(authContextForState(testAuthSession, state), &auth.WebAuthIdentity{Username: "webuser", Nickname: "昵称"})
	testAuthSession.Save(state, sess)

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/complete?state="+state, nil)
	w := httptest.NewRecorder()

	testWebAuth.Complete(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusFound, w.Code)

	location := w.Header().Get("Location")
	ast.Contains(location, "saml_ac_login.html")
	// 回归：2026-08-08 移除了 OpenConnect 专用的 ?oc=1&token= 重定向分支，
	// 成功页应直接 302 到 saml_ac_login.html（token 在 Cookie 中），不再带 oc=1
	ast.NotContains(location, "oc=1", "不应再带 OpenConnect 专用 oc=1 参数")

	cookies := w.Result().Cookies()
	found := false
	for _, c := range cookies {
		if c.Name == "acSamlv2Token" && c.Value != "" {
			found = true
			break
		}
	}
	ast.True(found, "should set acSamlv2Token cookie")
}

// ---- 以下为 2026-08-08 修复（WebAuth 按需检测证书 + 组过滤预填）的补充测试 ----

func createWebAuthSessionWithCert(t *testing.T, groupName, certCN, certOU string) string {
	state := GenerateSessionID()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: certCN, OrganizationalUnit: []string{certOU}},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	conn := auth.ConnInfo{
		GroupName: groupName,
		TLS:       &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}},
	}
	pending := newPipelineSession(state, testAuthSvc.NewContext(&conn), &dbdata.UserActLog{GroupName: groupName})
	testAuthSession.Save(state, pending)
	return state
}

// 证书守卫：无 cert 组时即使会话含证书也不触发证书自动认证，
// 且不应把证书 CN 写入响应（防用户名锁死）
func TestWebAuthStart_CertGuardDisabled(t *testing.T) {
	setupHandlerFixtures(t)
	defer dbtest.DB(t).Groups.InvalidateCertAuthCache()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.EnableWebAuth = true
		c.EnableWebAuthGroupFilter = false
	})

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "plcy-guard", ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}, Status: 1}}
	assert.New(t).Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	assert.New(t).Nil(dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "guard-group", Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}))
	dbtest.DB(t).Groups.InvalidateCertAuthCache()
	assert.False(t, dbtest.DB(t).Groups.AnyGroupHasCertAuth(), "无 cert 组应返回 false")

	state := createWebAuthSessionWithCert(t, "guard-group", "test", "guard-group")

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state="+state, nil)
	w := httptest.NewRecorder()
	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	// 守卫关闭：证书未被消费，应回退组选择而非被证书 CN 覆盖
	ast.Equal("select_group", resp["status"])
	ast.Nil(resp["username"], "无 cert 组时不应回传证书 CN，避免锁死")
}

// 证书守卫开启但 auto-login 失败：应回退组选择并提示证书认证失败，
// 且清空临时写入的证书 CN
func TestWebAuthStart_CertAutoAuthFallback(t *testing.T) {
	setupHandlerFixtures(t)
	defer dbtest.DB(t).Groups.InvalidateCertAuthCache()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.EnableWebAuth = true
		c.EnableWebAuthGroupFilter = false
	})

	// 建一个纯 cert 首步组（触发 AnyGroupHasCertAuth()==true 且 CertAutoAuth 返回 true），
	// 但测试用的自签名证书未登记到签发记录 → 证书认证失败 → 验证回退与清空逻辑
	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "plcy-cfall", ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}, Status: 1}}
	assert.New(t).Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	assert.New(t).Nil(dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "cert-fallback", Status: 1, PolicyId: pt.Id,
		// 纯 cert 首步组：CertAutoAuth 返回 true，但自签名证书未登记 → auto-login 失败回退
		AuthProfile: json.RawMessage(`{"step":[{"type":"cert"}]}`),
	}))
	dbtest.DB(t).Groups.InvalidateCertAuthCache()
	assert.True(t, dbtest.DB(t).Groups.AnyGroupHasCertAuth(), "含 cert 组应返回 true")

	state := createWebAuthSessionWithCert(t, "cert-fallback", "test", "cert-fallback")

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/start?state="+state, nil)
	w := httptest.NewRecorder()
	testWebAuth.Start(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("select_group", resp["status"])
	ast.Contains(resp["message"], "证书自动认证失败")
	ast.Nil(resp["username"], "证书 auto-login 失败后不应残留证书 CN")
}

// 组过滤开启：预填已识别用户名，避免重复输入
func TestWebAuthSelectGroup_GroupFilterPrefill(t *testing.T) {
	setupHandlerFixtures(t)
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.EnableWebAuth = true
		c.EnableWebAuthGroupFilter = true
	})

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "plcy-prefill", ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}, Status: 1}}
	assert.New(t).Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	assert.New(t).Nil(dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "prefill-group", Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}))

	state := GenerateSessionID()
	conn := auth.ConnInfo{GroupName: "prefill-group", Username: "alice"}
	testAuthSession.Save(state, &AuthSession{
		SessionID:  state,
		Ctx:        testAuthSvc.NewContext(&conn),
		UserActLog: &dbdata.UserActLog{GroupName: "prefill-group", Username: "alice"},
	})

	body := `{"group":"prefill-group","username":"alice"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("credentials", resp["status"])
	ast.Equal("alice", resp["username"], "组过滤模式应预填用户名")
}

// 组过滤关闭：即使会话残留用户名也不预填，避免输入框锁死
func TestWebAuthSelectGroup_NoPrefillWhenFilterOff(t *testing.T) {
	setupHandlerFixtures(t)
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.EnableWebAuth = true
		c.EnableWebAuthGroupFilter = false
	})

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "plcy-noprefill", ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}, Status: 1}}
	assert.New(t).Nil(dbtest.DB(t).Policies.SetPolicy(pt))
	assert.New(t).Nil(dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "noprefill-group", Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}))

	// 会话残留用户名（模拟证书 CN 污染：test）
	state := GenerateSessionID()
	conn := auth.ConnInfo{GroupName: "noprefill-group", Username: "test"}
	testAuthSession.Save(state, &AuthSession{
		SessionID:  state,
		Ctx:        testAuthSvc.NewContext(&conn),
		UserActLog: &dbdata.UserActLog{GroupName: "noprefill-group", Username: "test"},
	})

	body := `{"group":"noprefill-group","username":"test"}`
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/select-group?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	testWebAuth.SelectGroup(w, req)

	ast := assert.New(t)
	ast.Equal(http.StatusOK, w.Code)
	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("credentials", resp["status"])
	ast.Nil(resp["username"], "组过滤关闭时不应预填残留用户名（防锁死）")
}

func TestWebAuthOnPass_NilCtxRejected(t *testing.T) {
	setupHandlerFixtures(t)

	ast := assert.New(t)

	pending := &AuthSession{} // 无挑战上下文
	result := &auth.PipelineResult{}
	req := httptest.NewRequest("POST", "/+CSCOE+/web-auth/step", nil)
	w := httptest.NewRecorder()

	testWebAuth.OnPass(w, req, "nil-ctx-state", pending, result)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"], "缺挑战上下文的会话必须显式失败")

	// 不得签发门户 JWT cookie
	for _, c := range w.Result().Cookies() {
		ast.NotEqual(portalCookieName, c.Name, "nil Ctx 会话不得签发门户 JWT")
	}
}

func TestWebAuthContinue_NilCtxRejected(t *testing.T) {
	base.Test()

	ast := assert.New(t)

	state := GenerateSessionID()
	testAuthSession.Save(state, &AuthSession{}) // 无挑战上下文

	req := httptest.NewRequest("GET", "/+CSCOE+/web-auth/continue?state="+state, nil)
	w := httptest.NewRecorder()
	testWebAuth.Continue(w, req)

	var resp map[string]any
	json.NewDecoder(w.Body).Decode(&resp)
	ast.Equal("error", resp["status"], "缺挑战上下文的会话必须显式失败")
	ast.Contains(resp["message"], "已过期")

	// 残留会话应被清理，不可再被驱动
	_, err := testAuthSession.Get(state)
	ast.Error(err, "被拒的 nil Ctx 会话应被删除")
}

// WebAuth SSO 回调必须拒绝跨组冒用
func TestWebAuthSSOCallbackRejectsCrossGroup(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)
	ast := assert.New(t)

	// 注册测试用 SSO 源；按组名返回回调，便于断言访问控制用的是哪一组配置
	testSSO.callbacks["testxgroup"] = func(groupName string) (ssoCallback, error) {
		return &stubSSOCallbackX{group: groupName}, nil
	}
	defer delete(testSSO.callbacks, "testxgroup")

	const remote = "10.9.9.9:5555"

	// A 组的 sso_state：授权结果将按 A 组配置做部门/拒绝名单校验
	ssoState := "sso-state-group-a"
	ssoConn := auth.ConnInfo{GroupName: "group-a", RemoteAddr: remote}
	testAuthSession.Save(ssoState, &AuthSession{
		SessionID: ssoState,
		Ctx:       testAuthSvc.NewContext(&ssoConn),
	})
	beginTestSSO(testAuthSession, ssoState, "testxgroup", "web_auth", "")

	// B 组的 WebAuth 管道会话（攻击目标）
	webState := "web-state-group-b"
	webConn := auth.ConnInfo{GroupName: "group-b", RemoteAddr: remote}
	testAuthSession.Save(webState, &AuthSession{
		SessionID: webState,
		Ctx:       testAuthSvc.NewContext(&webConn),
	})

	req := httptest.NewRequest("GET",
		"/web-auth/sso-callback?web_state="+webState+"&sso_state="+ssoState+"&code=fake", nil)
	req.RemoteAddr = remote
	w := httptest.NewRecorder()
	testWebAuth.SSOCallback(w, req)

	// 必须拒绝，且不得把 B 组会话标记为已认证
	ast.Equal(http.StatusBadRequest, w.Code, "跨组回调必须被拒绝")

	_, err := testAuthSession.Get(webState)
	ast.NoError(err)
	_, _, _, done := testAuthSvc.WebAuthDone(authContextForState(testAuthSession, webState))
	ast.False(done, "跨组回调不得把目标会话标记为已认证")

	// sso_state 应被消费，防重放
	_, err = testAuthSession.Get(ssoState)
	ast.Error(err, "sso_state 应在拒绝后被清理")
}

// sso_state 必须是 SSO 待回调会话，其它来源（如 OTP 等待的管道会话）不得复用
func TestWebAuthSSOCallbackRejectsNonSSOState(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)
	ast := assert.New(t)

	const remote = "10.9.9.9:5555"

	// 把「等待 OTP」的管道会话 id 当作 sso_state 重放
	pipelineState := "pipeline-otp-pending"
	pipelineConn := auth.ConnInfo{GroupName: "group-a", RemoteAddr: remote}
	testAuthSession.Save(pipelineState, &AuthSession{
		SessionID: pipelineState,
		Ctx:       testAuthSvc.NewContext(&pipelineConn),
	})
	webState := "web-state-for-nonsso"
	webConn2 := auth.ConnInfo{GroupName: "group-a", RemoteAddr: remote}
	testAuthSession.Save(webState, &AuthSession{
		SessionID: webState,
		Ctx:       testAuthSvc.NewContext(&webConn2),
	})

	req := httptest.NewRequest("GET",
		"/web-auth/sso-callback?web_state="+webState+"&sso_state="+pipelineState+"&code=fake", nil)
	req.RemoteAddr = remote
	w := httptest.NewRecorder()
	testWebAuth.SSOCallback(w, req)

	ast.Equal(http.StatusBadRequest, w.Code, "非 SSO 来源的 sso_state 必须被拒绝")

	// 被冒用的管道会话不得被消费/删除
	_, err := testAuthSession.Get(pipelineState)
	ast.NoError(err, "被冒用的管道会话不应被消费")
}

type stubSSOCallbackX struct{ group string }

func (s *stubSSOCallbackX) getUser(code string) (string, string, error) {
	return "attacker", "攻击者", nil
}

func (s *stubSSOCallbackX) checkDept(userID string) error { return nil }

func (s *stubSSOCallbackX) isBlocked(userID string) bool { return false }
func (s *stubSSOCallbackX) isAllowed(userID string) bool { return false }

func beginTestSSO(sessions authSessions, state string, ssoType, from, redirect string) {
	if sess, err := sessions.Get(state); err == nil && sess != nil {
		if sess.Ctx == nil {
			sess.authContext()
		}
		testAuthSvc.BeginSSO(sess.Ctx, &auth.SSORequest{Type: ssoType, From: from, Redirect: redirect})
		sessions.Save(state, sess)
	}
}

func TestWebAuthStepSyncsRequestCredentialsIntoContext(t *testing.T) {
	setupHandlerFixtures(t)
	base.UpdateCfg(func(c *base.ServerConfig) { c.EnableWebAuth = true })

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "sync-cred-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	require.NoError(t, dbtest.DB(t).Policies.SetPolicy(pt))
	require.NoError(t, dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: "sync-cred-group", Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"local"}]}`),
	}))
	hash, err := utils.PasswordHash("TestPass@123")
	require.NoError(t, err)
	require.NoError(t, dbtest.Engine(t).Insert(&dbdata.User{
		Username: "sync-cred-user", Type: "local", Status: 1,
		Groups: []string{"sync-cred-group"}, PinCode: hash,
	}))

	state := createWebAuthSession(t, "sync-cred-group")
	body := `{"group":"sync-cred-group","username":"sync-cred-user"}`
	req := httptest.NewRequest(http.MethodPost, "/web-auth/groups?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	testWebAuth.SelectGroup(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	body = `{"username":"sync-cred-user","password":"TestPass@123"}`
	req = httptest.NewRequest(http.MethodPost, "/web-auth/step?state="+state, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	testWebAuth.Step(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "格式错误", w.Body.String())
	require.Contains(t, w.Body.String(), `"status":"done"`, w.Body.String())
}

func TestWebAuthSSOCallbackOIDCBranch(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)
	ast := assert.New(t)

	if testWebAuth.svc == nil {
		testWebAuth.svc = testSvc
	}

	const remote = "10.9.9.9:5555"
	const group = "oidc-group"

	ssoState := "sso-state-oidc"
	ssoConn := auth.ConnInfo{GroupName: group, RemoteAddr: remote}
	testAuthSession.Save(ssoState, &AuthSession{
		SessionID: ssoState,
		Ctx:       testAuthSvc.NewContext(&ssoConn),
	})
	beginTestSSO(testAuthSession, ssoState, "oidc", "web_auth", "")

	webState := "web-state-oidc"
	webConn := auth.ConnInfo{GroupName: group, RemoteAddr: remote}
	testAuthSession.Save(webState, &AuthSession{
		SessionID: webState,
		Ctx:       testAuthSvc.NewContext(&webConn),
	})

	req := httptest.NewRequest("GET",
		"/web-auth/sso-callback?web_state="+webState+"&sso_state="+ssoState+"&code=fake", nil)
	req.RemoteAddr = remote
	w := httptest.NewRecorder()
	require.NotPanics(t, func() { testWebAuth.SSOCallback(w, req) })

	// 配置缺失应走 OIDC 分支，而非"不支持的类型"
	ast.Equal(http.StatusInternalServerError, w.Code)
	ast.NotContains(w.Body.String(), "不支持的 SSO 类型")

	// sso_state 应被消费
	_, err := testAuthSession.Get(ssoState)
	ast.Error(err)
}
