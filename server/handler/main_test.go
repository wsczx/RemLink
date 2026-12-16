package handler

import (
	"os"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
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
		DB:                 &dbdata.DB{},
		AuthService:        testAuthSvc,
		TokenManager:       testTokens,
		AccessAudit:        tunnel.NewAccessAudit(testSessions, nil),
		SessionManager:     testSessions,
		LockManager:        testLocks,
		WebVPNManager:      testWebvpn,
		AuthSessionManager: testAuthSession,
		Service:            testSvc,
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
