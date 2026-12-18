// Package service 承载业务编排：跨聚合的流程、配置变更与会话/缓存联动
package service

import (
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/session"
)

type UserCache interface {
	Invalidate(username string)
}

type WebVPNGrants interface {
	IssueGrantToken(user *dbdata.User, portalJTI, clientIP string) (string, error)
}

// 管理域编排
type Service struct {
	authService    *auth.Service
	tokenManager   *jwt.TokenManager
	sessionManager *session.SessionManager
	groups         *dbdata.Groups
	users          *dbdata.Users
	webVPNManager  *dbdata.WebVpn
	userCache      UserCache
	webvpnGrants   WebVPNGrants
	settings       *dbdata.Settings
	policies       *dbdata.Policies
	providers      *dbdata.Providers
}

type Tables struct {
	Groups    *dbdata.Groups
	Users     *dbdata.Users
	WebVpn    *dbdata.WebVpn
	Settings  *dbdata.Settings
	Policies  *dbdata.Policies
	Providers *dbdata.Providers
}

func New(authService *auth.Service, tables Tables, sessionManager *session.SessionManager, tokenManager *jwt.TokenManager, userCache UserCache, webvpnGrants WebVPNGrants) *Service {
	if tables.Groups == nil || tables.Users == nil || tables.WebVpn == nil ||
		tables.Settings == nil || tables.Policies == nil || tables.Providers == nil {
		base.Fail("service tables unbound")
	}
	return &Service{
		authService:    authService,
		tokenManager:   tokenManager,
		userCache:      userCache,
		webvpnGrants:   webvpnGrants,
		sessionManager: sessionManager,
		groups:         tables.Groups,
		users:          tables.Users,
		webVPNManager:  tables.WebVpn,
		settings:       tables.Settings,
		policies:       tables.Policies,
		providers:      tables.Providers,
	}
}
