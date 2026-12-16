package handler

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/tunnel"
	"github.com/wsczx/remlink/webvpn"
)

var testSvc *service.Service

// 测试共享服务实例（生产代码已无全局，测试包内自建完整装配）
var (
	testSessions    *session.SessionManager
	testAuthSession *AuthSessionManager
	testLocks       *auth.LockManager
	testWebvpn      *webvpn.WebVPNManager
	testSources     *auth.Sources
	testAuthSvc     *auth.Service
	testSSO         *SSOHandler
	testTokens      *jwt.TokenManager
	testWebAuth     *WebAuthService
	testLinkAuth    *LinkAuthService
	testPortal      *PortalService
	testServices    Services
)

func TestMain(m *testing.M) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	session.SetPayloads(session.NewBufferPool())

	testSources = &auth.Sources{}
	testAuthSvc = nil
	testSessions = session.NewSessionManager(nil)
	testAuthSession = NewAuthSessionManager()
	testLocks = auth.NewLockManager()
	testTokens = nil
	testWebvpn = nil
	testSvc = nil
	testServices = Services{
		AuthSvc:      testAuthSvc,
		Tokens:       testTokens,
		AccessAudit:  tunnel.NewAccessAudit(testSessions, nil),
		Sessions:     testSessions,
		Locks:        testLocks,
		Webvpn:       testWebvpn,
		AuthSessions: testAuthSession,
		Service:      testSvc,
	}
	testSSO = NewSSOHandler(testServices)
	testServices.SSO = testSSO
	testWebAuth = NewWebAuthService(testServices)
	testServices.WebAuth = testWebAuth
	testLinkAuth = NewLinkAuthService(testServices)
	testServices.LinkAuth = testLinkAuth
	testPortal = NewPortalService(testServices)
	testServices.Portal = testPortal
	testSSO.SetSSOLoginDone(testPortal.FinishSSOLogin)
	os.Exit(m.Run())
}

func setupHandlerFixtures(t *testing.T) {
	t.Helper()
	base.Test()
	dbtest.SetupDB(t)
	db := dbtest.DB()
	testServices.AuditLog = service.NewAuditLog(dbdata.NewUserActLogProcess(db))
	testLinkAuth.audit = testServices.AuditLog
	testPortal.audit = testServices.AuditLog
	testWebAuth.audit = testServices.AuditLog
	testSources = dbdata.NewAuthSources(dbtest.NewStores(t))
	testAuthSvc = auth.NewService(testSources)
	testTokens = jwt.NewTokenManager(dbdata.NewWebVpnRevocations(dbdata.WebVpn))
	userRecords := dbdata.NewUserStore(db)
	groupRecords := dbdata.NewGroupStore(db)
	settingRecords := dbdata.NewSettingStore(db)
	policyRecords := dbdata.NewPolicyStore(db)
	webVpnRecords := dbdata.NewWebVpnStore(db)
	testWebvpn = webvpn.NewManager(testTokens, userRecords, webVpnRecords)
	providerRecords := dbdata.NewProviderStore(db)
	testSvc = service.New(testAuthSvc, service.Tables{
		Groups: groupRecords, Users: userRecords, WebVpn: webVpnRecords,
		Settings: settingRecords, Policies: policyRecords, Providers: providerRecords,
	}, testSessions, testTokens, testWebvpn.Users(), testWebvpn.Session())
	testServices.AuthSvc = testAuthSvc
	testServices.Tokens = testTokens
	testServices.Webvpn = testWebvpn
	testServices.Service = testSvc
	testServices.Users = userRecords
	testServices.Settings = settingRecords
	testServices.Providers = dbdata.NewProviderStore(db)
	testServices.Certs = dbdata.NewCertStore(db)
	testPortal.certs = testServices.Certs
	testPortal.forgotLimiter = &portalForgotLimiter{next: make(map[string]time.Time)}
	testPortal.resetTokens = &portalResetTokenStore{used: make(map[string]int64)}
	testLinkAuth.users = testServices.Users
	testLinkAuth.settings = testServices.Settings
	testSSO.providerStore = testServices.Providers
	testPortal.users = testServices.Users
	testPortal.settings = testServices.Settings
	testSSO.authSvc = testAuthSvc
	testSSO.svc = testSvc
	testWebAuth.authSvc = testAuthSvc
	testWebAuth.svc = testSvc
	testWebAuth.webvpn = testWebvpn
	testLinkAuth.tokens = testTokens
	testLinkAuth.authSvc = testAuthSvc
	testLinkAuth.svc = testSvc
	testPortal.svc = testSvc
	testPortal.tokens = testTokens
	testPortal.authSvc = testAuthSvc
	testPortal.webvpn = testWebvpn
	testSSO.SetSSOLoginDone(testPortal.FinishSSOLogin)
	require.NotNil(t, testSSO.providerStore)
}

func TestLinkAuth_AuthCert(t *testing.T) {
	setupHandlerFixtures(t)

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-reply"><auth><username>test</username><password>test</password></auth><group-select>default</group-select></config-auth>`

	pt := &dbdata.Policy{Name: "cert-auth-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}
	_ = dbdata.Policies.SetPolicy(pt)

	t.Run("CertOnly_NoTLS", func(t *testing.T) {
		g := dbdata.Group{
			Name:        "default",
			Status:      1,
			PolicyId:    pt.Id,
			AuthProfile: json.RawMessage(`{"step":[{"type":"cert"}]}`),
		}
		_ = dbdata.Groups.SetGroup(&g)

		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set("User-Agent", "cisco anyconnect vpn agent")
		req.Header.Set("X-Aggregate-Auth", "1")
		req.Header.Set("X-Transcend-Version", "1")
		w := httptest.NewRecorder()
		testLinkAuth.Handle(w, req)

		if w.Code != http.StatusOK {
			t.Error("expected 200 with auth error page, got", w.Code)
		}
	})

	t.Run("CertOnly_NoOU", func(t *testing.T) {
		g := dbdata.Group{
			Name:        "default",
			Status:      1,
			PolicyId:    pt.Id,
			AuthProfile: json.RawMessage(`{"step":[{"type":"cert"}]}`),
		}
		_ = dbdata.Groups.SetGroup(&g)

		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set("User-Agent", "cisco anyconnect vpn agent")
		req.Header.Set("X-Aggregate-Auth", "1")
		req.Header.Set("X-Transcend-Version", "1")
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{
				Subject: pkix.Name{
					CommonName:         "",
					OrganizationalUnit: []string{""},
				},
			}},
		}
		w := httptest.NewRecorder()
		testLinkAuth.Handle(w, req)

		if w.Code != http.StatusOK {
			t.Error("expected 200 with auth error page, got", w.Code)
		}
	})

	t.Run("CertFail", func(t *testing.T) {
		g := dbdata.Group{
			Name:        "default",
			Status:      1,
			PolicyId:    pt.Id,
			AuthProfile: json.RawMessage(`{"step":[{"type":"cert"},{"type":"local"}]}`),
		}
		_ = dbdata.Groups.SetGroup(&g)

		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		req.Header.Set("User-Agent", "cisco anyconnect vpn agent")
		req.Header.Set("X-Aggregate-Auth", "1")
		req.Header.Set("X-Transcend-Version", "1")
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{{
				Subject: pkix.Name{
					CommonName:         "",
					OrganizationalUnit: []string{""},
				},
			}},
		}
		w := httptest.NewRecorder()
		testLinkAuth.Handle(w, req)

		// cert 失败直接终止管道，local 步骤不会执行
		if w.Code != http.StatusOK {
			t.Error("expected 200 with auth error page, got", w.Code)
		}
	})
}
