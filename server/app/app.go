package app

import (
	"context"
	"embed"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/wsczx/remlink/admin"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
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
	cluster  *cluster.Manager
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

// 存储相关的全局绑定集中在此
func (a *App) bindDb(engine *dbdata.Engine) {
	if a.db != nil {
		return
	}
	a.db = dbdata.NewDB(engine)
	notify.SetLoader(dbdata.NewNotifyLoader(a.db.Settings))
	session.SetPayloads(session.NewBufferPool())
}

func (a *App) OpenStore() error {
	cfg := base.GetCfg()
	if cfg.ClusterMode && !strings.EqualFold(cfg.DbType, "mysql") &&
		!strings.EqualFold(cfg.DbType, "postgres") {
		return errors.New("集群模式仅支持 MySQL/PostgreSQL")
	}
	engine, err := dbdata.Open()
	if err != nil {
		return err
	}
	a.bindDb(engine)
	return dbdata.Start(a.db)
}

func (a *App) Start(ctx context.Context) error {
	if err := base.ValidateJwtSecret(base.GetCfg().JwtSecret); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.servers != nil {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	rollback := func(err error) error {
		cancel()
		if a.cluster != nil {
			a.cluster.Stop()
			a.cluster = nil
		}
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
	tokens := jwt.NewTokenManager(dbdata.NewWebVpnRevocations(a.db.WebVpn))
	authSvc := auth.NewService(dbdata.NewAuthData(a.db))
	clusterMode := base.GetCfg().ClusterMode
	nodeID := "local"
	if clusterMode {
		cfg := base.GetCfg()
		info, err := cluster.LoadNodeInfo(cfg.NodeID, cfg.NodeName, cfg.NodeAdminAddr)
		if err != nil {
			return rollback(err)
		}
		nodeID = info.NodeID
	}
	users := a.db.Users
	webVpn := a.db.WebVpn
	clusterNodes := a.db.ClusterNodes

	sessions := session.NewSessionManager(dbdata.NewSessionData(a.db, nodeID))
	sessions.Pools().SetNodeID(nodeID)
	a.cluster = cluster.NewManager(nodeID, sessions, cluster.Tables{
		Nodes: clusterNodes, Commands: a.db.ClusterCommands,
		Locks: a.db.ClusterLocks, Sessions: a.db.ClusterSessions,
		Configs: a.db.ClusterConfigs, Identities: a.db.ClusterIdentities,
	})
	if clusterMode {
		sessions.SetEvents(a.cluster.SessionIndexer())
	}

	audit := tunnel.NewAccessAudit(sessions, dbdata.NewAccessAuditSink(a.db.Engine()))

	// HTTP 域
	webvpn := webvpn.NewManager(tokens, users, webVpn)
	serviceSvc := service.New(authSvc, service.Tables{
		Groups: a.db.Groups, Users: users, WebVpn: webVpn,
		Settings: a.db.Settings, Policies: a.db.Policies, Providers: a.db.Providers,
	}, sessions, tokens, webvpn.Users(), webvpn.Session())
	adminApi := &admin.Api{
		DB:             a.db,
		TokenManager:   tokens,
		SessionManager: sessions,
		LockManager:    locks,
		Service:        serviceSvc,
		Upgrader:       a.upgrader,
		Cluster:        a.cluster,
	}
	a.cluster.SetLocks(locks)
	a.cluster.SetNodeActions(service.NewClusterActions(a.db, sessions, a.upgrader, nodeID, a.cluster, clusterNodes))
	authSession := handler.NewAuthSessionManager()
	tap := tunnel.NewTapLink(sessions)
	dtlsLimiter := tunnel.NewDTLSHandshakeLimiter()
	tun := tunnel.NewTunnel(sessions, tap)
	tun.SetReady(func() bool {
		return a.cluster == nil || !clusterMode || a.cluster.Ready()
	})
	tun.SetPortalToken(func(username string) (string, error) {
		user := &dbdata.User{}
		if err := users.GetByUsername(username, user); err != nil {
			return "", err
		}
		// 吊销阈值按 iat<=before 判定，同秒内重签需等到下一秒才有效
		if before := tokens.RevokeBefore(username); time.Now().Unix() <= before {
			time.Sleep(time.Until(time.Unix(before+1, 0)))
		}
		return serviceSvc.IssueClientPortalToken(user)
	})

	services := handler.Services{
		DB:                 a.db,
		AuthService:        authSvc,
		AuditLog:           service.NewAuditLog(a.db.UserActLogs),
		OTPQR:              adminApi.UserOtpQr,
		TokenManager:       tokens,
		SyslogHub:          syslogHub,
		AccessAudit:        audit,
		SessionManager:     sessions,
		LockManager:        locks,
		WebVPNManager:      webvpn,
		AuthSessionManager: authSession,
		Tunnel:             tun,
		Tap:                tap,
		DTLSLimiter:        dtlsLimiter,
		Service:            serviceSvc,
		Admin:              adminApi,
	}
	services.SSO = handler.NewSSOHandler(services)
	services.WebAuth = handler.NewWebAuthService(services)
	services.LinkAuth = handler.NewLinkAuthService(services)
	services.Portal = handler.NewPortalService(services)
	services.SSO.SetSSOLoginDone(services.Portal.FinishSSOLogin)

	a.services = services

	c, err := cron.New(cron.Tables{
		Certs:        a.db.Certs,
		Groups:       a.db.Groups,
		AdminLogs:    a.db.AdminLogs,
		Audits:       a.db.Audits,
		UserActLogs:  a.db.UserActLogs,
		Policies:     a.db.Policies,
		Settings:     a.db.Settings,
		Stats:        a.db.Stats,
		UserResolver: webvpn.Users(),
	})
	if err != nil {
		return rollback(err)
	}
	a.cron = c
	if err := c.Start(); err != nil {
		return rollback(err)
	}

	if err := a.cluster.Start(runCtx); err != nil {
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
	defer func() { _ = a.db.Close() }()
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
	if a.cluster != nil {
		a.cluster.Stop()
		a.cluster = nil
	}
	handler.Stop(a.services)
	if a.db != nil {
		a.db.Release()
	}
}
