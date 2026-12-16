package handler

import (
	"sync"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/webvpn"
)

type PortalService struct {
	tokens        *jwt.TokenManager
	forgotLimiter *portalForgotLimiter
	resetTokens   *portalResetTokenStore
	sessions      *session.SessionManager
	authSessions  *AuthSessionManager
	locks         *auth.LockManager
	webvpn        *webvpn.WebVPNManager
	authSvc       *auth.Service
	svc           *service.Service
	audit         *service.AuditLog
	users         *dbdata.Users
	settings      *dbdata.Settings
	certs         *dbdata.Certs
}

type portalForgotLimiter struct {
	mu   sync.Mutex
	next map[string]time.Time
}

type portalResetTokenStore struct {
	mu     sync.Mutex
	used   map[string]int64 // jti -> used_at unix
	inited bool
}

func NewPortalService(services Services) *PortalService {
	return &PortalService{
		tokens:        services.TokenManager,
		forgotLimiter: &portalForgotLimiter{next: make(map[string]time.Time)},
		resetTokens:   &portalResetTokenStore{used: make(map[string]int64)},
		sessions:      services.SessionManager,
		authSessions:  services.AuthSessionManager,
		locks:         services.LockManager,
		webvpn:        services.WebVPNManager,
		authSvc:       services.AuthService,
		svc:           services.Service,
		audit:         services.AuditLog,
		users:         services.DB.Users,
		settings:      services.DB.Settings,
		certs:         services.DB.Certs,
	}
}

func (p *PortalService) initResetTokens() {
	p.resetTokens.mu.Lock()
	if p.resetTokens.inited {
		p.resetTokens.mu.Unlock()
		return
	}
	p.resetTokens.inited = true
	p.resetTokens.mu.Unlock()

	data := dbdata.SettingPortalResetTokens{}
	if err := p.settings.Get(&data); err == nil && data.Tokens != nil {
		p.resetTokens.mu.Lock()
		now := time.Now().Unix()
		for jti, ts := range data.Tokens {
			if now-ts < 900 {
				p.resetTokens.used[jti] = ts
			}
		}
		p.resetTokens.mu.Unlock()
	}
}

func (p *PortalService) isTokenUsed(jti string) bool {
	p.initResetTokens()
	p.resetTokens.mu.Lock()
	defer p.resetTokens.mu.Unlock()
	_, ok := p.resetTokens.used[jti]
	return ok
}

// 返回 true 表示 token 已经被消费过
func (p *PortalService) checkAndMarkToken(jti string) bool {
	p.initResetTokens()
	p.resetTokens.mu.Lock()
	defer p.resetTokens.mu.Unlock()

	if _, ok := p.resetTokens.used[jti]; ok {
		return true
	}

	now := time.Now().Unix()
	p.resetTokens.used[jti] = now

	cutoff := now - 900
	clean := make(map[string]int64, len(p.resetTokens.used))
	for j, ts := range p.resetTokens.used {
		if ts >= cutoff {
			clean[j] = ts
		}
	}
	p.resetTokens.used = clean
	if err := p.settings.Save(&dbdata.SettingPortalResetTokens{Tokens: clean}); err != nil {
		base.Error("用户门户保存重置token状态失败:", err)
	}
	return false
}
