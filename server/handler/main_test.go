package handler

import (
	"os"
	"testing"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/tunnel"
	"github.com/wsczx/remlink/webvpn"
	"github.com/xlzd/gotp"
)

type fixtureOTPChecker struct{}

func (fixtureOTPChecker) CheckOtp(_, otp, secret string) bool {
	totp := gotp.NewDefaultTOTP(secret)
	now := time.Now().Unix()
	return totp.Verify(otp, now) ||
		totp.Verify(otp, now-30) || totp.Verify(otp, now+30) ||
		totp.Verify(otp, now-60) || totp.Verify(otp, now+60)
}

var testSvc *service.Service

// 测试共享服务实例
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
	auth.Registry.Register("otp", func() auth.Authenticator {
		return auth.NewOTPAuth(nil, fixtureOTPChecker{}, nil)
	})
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
