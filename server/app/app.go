package app

import (
	"context"
	"embed"
	"sync"
	"time"

	"github.com/wsczx/remlink/admin"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cron"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/handler"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/pkg/notify"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/tunnel"
	"github.com/wsczx/remlink/webvpn"
)

type App struct {
	UI       embed.FS
	db       *dbdata.DB
	cron     *cron.Cron
	servers  *handler.Servers
	services handler.Services
	registry *auth.ProviderRegistry
	upgrader *base.Upgrader
	stop     context.CancelFunc
	mu       sync.Mutex
}

func New(ui embed.FS) *App {
	return &App{UI: ui}
}

func (a *App) Init(ver, commit, buildDate string) error {
	admin.SetUIData(a.UI)
	base.SetBuild(ver, commit, buildDate)
	a.upgrader = base.NewUpgrader(base.Version())
	a.registry = auth.NewProviderRegistry()
	auth.SetRegistry(a.registry)
	a.registry.RegisterBuiltin()
	base.ValidateConfigMetas()
	return base.Start()
}

// 存储相关的全局绑定集中在此，进程级单实例
func (a *App) bindDb(db *dbdata.DB) {
	a.db = db
	dbdata.SetDB(db)
	notify.SetLoader(dbdata.NotifyLoader{})
	dbdata.SetBackups(dbdata.NewBackupManager(db))
	session.SetPayloads(session.NewBufferPool())
}

func (a *App) OpenStore() error {
	db, err := dbdata.Open()
	if err != nil {
		return err
	}
	a.bindDb(db)
	return nil
}

func (a *App) SetDB(s *dbdata.DB) {
	a.bindDb(s)
}

func (a *App) Start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.servers != nil {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	rollback := func(err error) error {
		cancel()
		handler.Stop(a.services)
		if a.cron != nil {
			a.cron.Stop()
			a.cron = nil
		}
		return err
	}

	// 基础域
	syslogHub := handler.NewSyslogHub()
	locks := auth.NewLockManager()
	tokens := jwt.NewTokenManager(dbdata.NewWebVpnRevocations(a.db))
	authSvc := auth.NewService(dbdata.NewAuthSources(a.db))
	sessions := session.NewSessionManager(dbdata.NewSessionSources(a.db))
	audit := tunnel.NewAccessAudit(sessions, dbdata.NewAccessAuditSink(a.db))

	// HTTP 域
	webvpn := webvpn.NewManager(tokens, dbdata.NewUserStore(a.db))
	webvpn.SetAppRecords(dbdata.NewWebVpnStore(a.db))
	serviceSvc := service.New(authSvc, a.db, sessions, tokens, webvpn.Users(), webvpn.Session())
	adminApi := &admin.Api{Tokens: tokens, Sessions: sessions, Locks: locks, Service: serviceSvc, Upgrader: a.upgrader}
	authSession := handler.NewAuthSessionManager()
	tap := tunnel.NewTapLink(sessions)
	dtlsLimiter := tunnel.NewDTLSHandshakeLimiter()
	tun := tunnel.NewTunnel(sessions, tap)

	services := handler.Services{
		AuthSvc:      authSvc,
		AuditLog:     service.NewAuditLog(),
		OTPQR:        adminApi.UserOtpQr,
		Tokens:       tokens,
		SyslogHub:    syslogHub,
		AccessAudit:  audit,
		Sessions:     sessions,
		Locks:        locks,
		Webvpn:       webvpn,
		AuthSessions: authSession,
		Tunnel:       tun,
		Tap:          tap,
		DTLSLimiter:  dtlsLimiter,
		Service:      serviceSvc,
		Admin:        adminApi,
	}
	services.SSO = handler.NewSSOHandler(services)
	services.WebAuth = handler.NewWebAuthService(services)
	services.LinkAuth = handler.NewLinkAuthService(services)
	services.Portal = handler.NewPortalService(services)
	services.SSO.SetSSOLoginDone(services.Portal.FinishSSOLogin)

	a.services = services

	c, err := cron.New()
	if err != nil {
		return rollback(err)
	}
	a.cron = c
	if err := c.Start(); err != nil {
		return rollback(err)
	}

	auth.StartAdminOTPCleaner(runCtx)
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
	defer dbdata.Stop()
	if err := a.Start(ctx); err != nil {
		a.Stop()
		return err
	}
	<-ctx.Done()
	a.Stop()
	return nil
}

func (a *App) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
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
