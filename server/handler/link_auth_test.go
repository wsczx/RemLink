package handler

import (
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wsczx/remlink/session"

	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/webvpn"
)

func setupHandlerFixtures(t *testing.T) {
	t.Helper()
	base.Test()
	db := dbtest.SetupDB(t)
	testServices.AuditLog = service.NewAuditLog(db.UserActLogs)
	testLinkAuth.audit = testServices.AuditLog
	testPortal.audit = testServices.AuditLog
	testWebAuth.audit = testServices.AuditLog
	testData = dbdata.NewAuthData(db)
	testAuthSvc = auth.NewService(testData)
	testTokens = jwt.NewTokenManager(dbdata.NewWebVpnRevocations(db.WebVpn))
	userRecords := db.Users
	groupRecords := db.Groups
	settingRecords := db.Settings
	policyRecords := db.Policies
	webVpnRecords := db.WebVpn
	testWebvpn = webvpn.NewManager(testTokens, userRecords, webVpnRecords)
	providerRecords := db.Providers
	testSvc = service.New(testAuthSvc, service.Tables{
		Groups: groupRecords, Users: userRecords, WebVpn: webVpnRecords,
		Settings: settingRecords, Policies: policyRecords, Providers: providerRecords,
	}, testSessions, testTokens, testWebvpn.Users(), testWebvpn.Session())
	testServices.AuthService = testAuthSvc
	testServices.TokenManager = testTokens
	testServices.WebVPNManager = testWebvpn
	testServices.Service = testSvc
	testServices.DB = db
	testServices.DB.Users = userRecords
	testServices.DB.Settings = settingRecords
	testServices.DB.Providers = db.Providers
	testServices.DB.Certs = db.Certs
	testPortal.certs = testServices.DB.Certs
	testPortal.forgotLimiter = &portalForgotLimiter{next: make(map[string]time.Time)}
	testPortal.resetTokens = &portalResetTokenStore{used: make(map[string]int64)}
	testLinkAuth.users = testServices.DB.Users
	testLinkAuth.settings = testServices.DB.Settings
	testLinkAuth.certs = testServices.DB.Certs
	testSSO.providers = testServices.DB.Providers
	testPortal.users = testServices.DB.Users
	testPortal.settings = testServices.DB.Settings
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
	require.NotNil(t, testSSO.providers)
}

func TestLinkAuth_AuthCert(t *testing.T) {
	setupHandlerFixtures(t)

	body := `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-reply"><auth><username>test</username><password>test</password></auth><group-select>default</group-select></config-auth>`

	pt := &dbdata.Policy{PolicyRules: session.PolicyRules{Name: "cert-auth-policy", Status: 1, ClientDns: []dbdata.ValData{{Val: "8.8.8.8"}}}}
	_ = dbtest.DB(t).Policies.SetPolicy(pt)

	t.Run("CertOnly_NoTLS", func(t *testing.T) {
		g := dbdata.Group{
			Name:        "default",
			Status:      1,
			PolicyId:    pt.Id,
			AuthProfile: json.RawMessage(`{"step":[{"type":"cert"}]}`),
		}
		_ = dbtest.DB(t).Groups.SetGroup(&g)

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
		_ = dbtest.DB(t).Groups.SetGroup(&g)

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
		_ = dbtest.DB(t).Groups.SetGroup(&g)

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

func TestGetServerAddrKeepsClientIPAndPort(t *testing.T) {
	snapshot := *base.GetCfg()
	defer base.SetCfgForTest(&snapshot)
	base.UpdateCfg(func(c *base.ServerConfig) { c.WebVpnDomain = "webvpn.example.com" })

	req := httptest.NewRequest(http.MethodGet, "https://192.0.2.10:443/", nil)
	req.Host = "192.0.2.10:443"
	require.Equal(t, "https://192.0.2.10:443", getServerAddr(req))
}

func TestGetServerAddrKeepsIPv6Host(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://[::1]:443/", nil)
	req.Host = "[::1]:443"
	require.Equal(t, "https://[::1]:443", getServerAddr(req))
}

func TestLinkAuthCertHashUsesLoadedCertificate(t *testing.T) {
	db := dbtest.SetupDB(t)
	cert, err := selfsign.GenerateSelfSignedWithDNS("vpn.example.com")
	require.NoError(t, err)
	db.Certs.LoadCertificate(&cert)

	linkAuth := NewLinkAuthService(Services{DB: db})
	want := sha1.Sum(cert.Certificate[0])
	require.Equal(t, strings.ToUpper(hex.EncodeToString(want[:])), linkAuth.CertHash())
}
