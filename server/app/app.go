package app

import (
	"context"
	"embed"
	"time"

	"github.com/wsczx/remlink/admin"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cron"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/handler"
	"github.com/wsczx/remlink/pkg/notify"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/tunnel"
	"github.com/wsczx/remlink/webvpn"
)

type App struct {
	UI        embed.FS
	db        *dbdata.DB
	cron      *cron.Cron
	syslogHub *handler.SyslogHub
	audit     *tunnel.AccessAudit
	servers   *handler.Servers

	// 认证/会话/链路域实例
	registry    *auth.ProviderRegistry
	serviceSvc  *service.Service
	sessions    *session.SessionManager
	locks       *auth.LockManager
	webvpn      *webvpn.WebVPNManager
	authSession *handler.AuthSessionManager
	tap         *tunnel.TapLink
	dtlsLimiter *tunnel.DTLSHandshakeLimiter
	tunnel      *tunnel.Tunnel
	sso         *handler.SSOHandler
	webAuth     *handler.WebAuthService
	linkAuth    *handler.LinkAuthService
	authSvc     *auth.Service
	portal      *handler.PortalService
	services    handler.Services
	adminApi    *admin.Api
	stop        context.CancelFunc
}

func New(ui embed.FS) *App {
	return &App{UI: ui}
}

func (a *App) Init(ver, commit, buildDate string) {
	admin.SetUIData(a.UI)
	base.SetVersion(ver, commit, buildDate)
	a.registry = auth.NewProviderRegistry()
	auth.SetRegistry(a.registry)
	auth.RegisterProviders(a.registry)
	base.ValidateConfigMetas()
	base.Start()
}

func (a *App) OpenStore() error {
	db, err := dbdata.Open()
	if err != nil {
		return err
	}
	a.db = db
	notify.SetLoader(dbdata.NotifyLoader{})
	return nil
}

func (a *App) SetDB(s *dbdata.DB) {
	dbdata.SetDB(s)
	a.db = s
}

func (a *App) Start(ctx context.Context) error {
	if a.servers != nil {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	rollback := func(err error) error {
		cancel()
		if a.cron != nil {
			a.cron.Stop()
			a.cron = nil
		}
		return err
	}

	a.syslogHub = handler.NewSyslogHub()
	a.locks = auth.NewLockManager()
	a.authSvc = auth.NewService(&auth.Sources{
		Users:        &dbdata.AuthUsers{},
		Groups:       &dbdata.AuthGroups{},
		Providers:    &dbdata.AuthProviders{},
		Certificates: &dbdata.AuthCertificates{},
	})
	a.sessions = session.NewSessionManager(&session.Sources{
		Users:    &dbdata.SessionUsers{},
		Groups:   &dbdata.SessionGroups{},
		Policies: &dbdata.SessionPolicies{},
		Audit:    &dbdata.SessionAudit{},
		Metrics:  &dbdata.SessionMetrics{},
		IPMaps:   &dbdata.SessionIPMaps{},
	})
	a.serviceSvc = service.New(a.db, a.sessions)
	a.audit = tunnel.NewAccessAudit(a.sessions, dbdata.NewAccessAuditSink(a.db))
	session.SetPayloads(session.NewBufferPool())
	dbdata.SetBackups(dbdata.NewBackupManager(a.db))

	a.webvpn = webvpn.NewManager()
	a.adminApi = &admin.Api{Sessions: a.sessions, Locks: a.locks, Service: a.serviceSvc}
	a.authSession = handler.NewAuthSessionManager()
	a.tap = tunnel.NewTapLink(a.sessions)
	a.dtlsLimiter = tunnel.NewDTLSHandshakeLimiter()
	a.tunnel = tunnel.NewTunnel(a.sessions, a.tap)
	a.sso = handler.NewSSOHandler(a.authSession, a.authSvc)
	a.webAuth = handler.NewWebAuthService(a.authSession, a.locks, a.webvpn, a.sso, a.authSvc, a.serviceSvc)
	a.linkAuth = handler.NewLinkAuthService(a.sessions, a.authSession, a.locks, a.webAuth, a.authSvc, a.serviceSvc, a.adminApi.UserOtpQr)
	a.portal = handler.NewPortalService(a.sessions, a.authSession, a.locks, a.webvpn, a.sso, a.authSvc, a.serviceSvc)
	a.sso.UsePortal(a.portal)

	a.services = handler.Services{
		SyslogHub:    a.syslogHub,
		AccessAudit:  a.audit,
		Sessions:     a.sessions,
		Locks:        a.locks,
		Webvpn:       a.webvpn,
		AuthSessions: a.authSession,
		Tunnel:       a.tunnel,
		Tap:          a.tap,
		DTLSLimiter:  a.dtlsLimiter,
		Portal:       a.portal,
		LinkAuth:     a.linkAuth,
		WebAuth:      a.webAuth,
		SSO:          a.sso,
		Service:      a.serviceSvc,
		Admin:        a.adminApi,
	}

	c, err := cron.New()
	if err != nil {
		return rollback(err)
	}
	a.cron = c
	if err := c.Start(); err != nil {
		return rollback(err)
	}

	auth.StartAdminOTPCleaner(runCtx)
	auth.StartOtpCleaner(runCtx)
	auth.StartSmsCleaner(runCtx)

	servers, err := handler.Start(runCtx, a.services)
	if err != nil {
		return rollback(err)
	}
	a.servers = servers
	a.stop = cancel
	return nil
}

func (a *App) Run(ctx context.Context) error {
	if err := a.OpenStore(); err != nil {
		return err
	}
	if err := a.Start(ctx); err != nil {
		a.Stop()
		return err
	}
	<-ctx.Done()
	a.Stop()
	return nil
}

func (a *App) Stop() {
	if a.stop != nil {
		a.stop()
		a.stop = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if a.servers != nil {
		a.servers.Shutdown(ctx)
		a.servers = nil
	}
	if a.cron != nil {
		a.cron.Stop()
		a.cron = nil
	}
	handler.Stop(a.services)
}
