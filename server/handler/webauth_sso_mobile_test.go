package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/security"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/session"
)

func TestMobileAppSSOURL(t *testing.T) {
	const authURL = "https://open.feishu.cn/open-apis/authen/v1/authorize?app_id=cli_1&state=abc"
	const mobileUA = "remlink-client Android_arm64 0.1.2"
	const desktopUA = "remlink-client Windows_amd64 0.1.3"

	s := &WebAuthService{}
	req := httptest.NewRequest("POST", "/web-auth/step", nil)
	req.Header.Set("User-Agent", desktopUA)
	assert.Equal(t, authURL, s.mobileAppSSOURL(req, "feishu", "g1", "web1", "sso1", authURL))

	req.Header.Set("User-Agent", mobileUA)
	got := s.mobileAppSSOURL(req, "feishu", "g1", "web1", "sso1", authURL)
	assert.True(t, strings.HasPrefix(got, "https://applink.feishu.cn/client/web_url/open?mode=window&url="))
	assert.Contains(t, got, "https%3A%2F%2Fopen.feishu.cn")

	got = s.mobileAppSSOURL(req, "dingtalk", "g1", "web1", "sso1", authURL)
	assert.True(t, strings.HasPrefix(got, "https://applink.dingtalk.com/page/link?url="))
	assert.Contains(t, got, "&target=fullScreen")

	got = s.mobileAppSSOURL(req, "wxwork", "g1", "web1", "sso1", authURL)
	assert.Equal(t, authURL, got)

	otherMobile := httptest.NewRequest("POST", "/web-auth/step", nil)
	otherMobile.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) "+utils.UAAnyConnect)
	assert.Equal(t, authURL, s.mobileAppSSOURL(otherMobile, "feishu", "g1", "web1", "sso1", authURL))

	lowerUA := httptest.NewRequest("POST", "/web-auth/step", nil)
	lowerUA.Header.Set("User-Agent", "remlink-client/0.1.4 (android)")
	got = s.mobileAppSSOURL(lowerUA, "feishu", "g1", "web1", "sso1", authURL)
	assert.True(t, strings.HasPrefix(got, "https://applink.feishu.cn/client/web_url/open"))
}

func TestSSOReturnHTMLContainsDeepLink(t *testing.T) {
	page := ssoReturnHTML("remlink://sso?token=abc123", "")
	assert.Contains(t, page, "remlink://sso?token=abc123")
	assert.Contains(t, page, "打开 RemLink")
}

type stubSSOCallbackM struct{}

func (s *stubSSOCallbackM) getUser(string) (string, string, error) {
	return "mobile-user", "手机用户", nil
}
func (s *stubSSOCallbackM) checkDept(string) error { return nil }
func (s *stubSSOCallbackM) isBlocked(string) bool  { return false }
func (s *stubSSOCallbackM) isAllowed(string) bool  { return false }

// 移动端深链回调必须先在服务端完成管道（webauth-done）再发 remlink:// 深链，
// 否则客户端兑换 handleSSOToken 时命不中 WebAuth 完成分支（历史 401 回归）
func TestWebAuthSSOMobileDeepLinkCompletesPipeline(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{DisplayError: true})
	setupHandlerFixtures(t)
	ast := assert.New(t)

	const remote = "10.9.9.9:5555"
	const group = "mobile-sso-group"

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{
		Name: "mobile-sso-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}},
	}}
	require.NoError(t, dbtest.DB(t).Policies.SetPolicy(pt))
	require.NoError(t, dbtest.DB(t).Providers.Set(&dbdata.Provider{
		Name: "test-wxwork", Type: "wxwork", Status: 1,
		Config: security.EncryptedJSON[json.RawMessage]{Data: json.RawMessage(`{"corp_id":"test","agent_id":"test","secret":"test"}`)},
	}))
	require.NoError(t, dbtest.DB(t).Groups.SetGroup(&dbdata.Group{
		Name: group, Status: 1, PolicyId: pt.Id,
		AuthProfile: json.RawMessage(`{"step":[{"type":"wxwork","provider":"test-wxwork"}]}`),
	}))

	testSSO.callbacks["testmsso"] = func(string) (ssoCallback, error) {
		return &stubSSOCallbackM{}, nil
	}
	defer delete(testSSO.callbacks, "testmsso")

	ssoState := "sso-state-mobile"
	ssoConn := auth.ConnInfo{GroupName: group, RemoteAddr: remote}
	testAuthSession.Save(ssoState, &AuthSession{
		SessionID: ssoState,
		Ctx:       testAuthSvc.NewContext(&ssoConn),
	})
	beginTestSSO(testAuthSession, ssoState, "testmsso", "web_auth", "")

	webState := "web-state-mobile"
	webConn := auth.ConnInfo{
		GroupName: group, RemoteAddr: remote,
		UserAgent: "remlink-client/0.1.4 (android)",
	}
	// 裸 Context 内部 state 为空，State() 空值回退显示 pipeline 但 Transition 不认，须用 newPipelineSession
	testAuthSession.Save(webState, newPipelineSession(webState, testAuthSvc.NewContext(&webConn), nil))

	req := httptest.NewRequest(http.MethodGet,
		"/web-auth/sso-callback?web_state="+webState+"&sso_state="+ssoState+"&code=fake", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36")
	req.RemoteAddr = remote
	w := httptest.NewRecorder()
	testWebAuth.SSOCallback(w, req)

	ast.Equal(http.StatusFound, w.Code, "回调应以深链 302 结束，实际: %d %s", w.Code, w.Body.String())
	ast.Contains(w.Header().Get("Location"), "remlink://sso?token="+webState)

	// 管道必须已在服务端落定为 webauth-done，客户端才能兑换成功
	ctx := authContextForState(testAuthSession, webState)
	require.NotNil(t, ctx)
	ast.Equal(auth.StateWebAuthDone, ctx.State(), "深链发出前会话必须已完成 WebAuth")
	_, _, _, done := testAuthSvc.WebAuthDone(ctx)
	ast.True(done, "WebAuthDone 必须判定完成")

	// sso_state 应被消费
	_, err := testAuthSession.Get(ssoState)
	ast.Error(err, "sso_state 应被消费")

	// 厂商 webview 兜底：中转页地址稳定，重复打开（右上角浏览器）不得报会话过期
	rp := httptest.NewRequest(http.MethodGet, "/web-auth/sso/return?state="+webState, nil)
	rp.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) DingTalkBrowser/1.0")
	rw := httptest.NewRecorder()
	testWebAuth.SSOReturnPage(rw, rp)
	ast.Equal(http.StatusOK, rw.Code, "中转页应可重复打开，实际: %d %s", rw.Code, rw.Body.String())
	ast.Contains(rw.Body.String(), "remlink://sso?token="+webState)
}
