package handler

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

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

	testSources = &auth.Sources{
		Users:        &dbdata.AuthUsers{},
		Groups:       &dbdata.AuthGroups{},
		Providers:    &dbdata.AuthProviders{},
		Certificates: &dbdata.AuthCertificates{},
	}
	testAuthSvc = auth.NewService(testSources)
	testSessions = session.NewSessionManager(nil)
	testAuthSession = NewAuthSessionManager()
	testLocks = auth.NewLockManager()
	testTokens = jwt.NewTokenManager(dbdata.NewWebVpnRevocations(nil))
	testWebvpn = webvpn.NewManager(testTokens, dbdata.NewUserStore(nil))
	testSvc = service.New(testAuthSvc, nil, testSessions, testTokens, testWebvpn.Users(), testWebvpn.Session())
	testServices = Services{
		AuthSvc:      testAuthSvc,
		AuditLog:     service.NewAuditLog(),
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

func TestLinkAuth_AuthCert(t *testing.T) {
	base.Test()
	dbtest.SetupDB(t)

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
