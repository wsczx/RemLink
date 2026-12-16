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
	stores   *dbdata.Stores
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
func (a *App) bindDb(db *dbdata.DB) {
	if a.stores != nil {
		return
	}
	a.db = db
	a.stores = dbdata.NewStores(db)
	dbdata.SetStores(a.stores)
	dbdata.SetDB(db)
	notify.SetLoader(dbdata.NotifyLoader{})
	dbdata.SetBackups(dbdata.NewBackupManager(db))
	session.SetPayloads(session.NewBufferPool())
}

func (a *App) OpenStore() error {
	cfg := base.GetCfg()
	if cfg.ClusterMode && !strings.EqualFold(cfg.DbType, "mysql") &&
		!strings.EqualFold(cfg.DbType, "postgres") {
		return errors.New("集群模式仅支持 MySQL/PostgreSQL")
	}
	db, err := dbdata.Open()
	if err != nil {
		return err
	}
	a.bindDb(db)
	return dbdata.Start()
}

func (a *App) SetDB(s *dbdata.DB) {
	a.bindDb(s)
}

func (a *App) Start(ctx context.Context) error {
	if err := base.ValidateJwtSecret(); err != nil {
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
	tokens := jwt.NewTokenManager(dbdata.NewWebVpnRevocations(a.stores.WebVpn))
	authSvc := auth.NewService(dbdata.NewAuthSources(a.stores))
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
	userStore := a.stores.Users
	groupStore := a.stores.Groups
	webVpnStore := a.stores.WebVpn
	settingStore := a.stores.Settings
	policyStore := a.stores.Policies
	clusterNodeStore := a.stores.ClusterNodes
	clusterCommandStore := a.stores.ClusterCommands
	clusterLockStore := a.stores.ClusterLocks
	clusterSessionStore := a.stores.ClusterSessions
	clusterConfigStore := a.stores.ClusterConfigs
	clusterIdentityStore := a.stores.ClusterIdentities

	sessions := session.NewSessionManager(dbdata.NewSessionSources(a.stores, nodeID))
	sessions.Pools().SetNodeID(nodeID)
	a.cluster = cluster.NewManager(nodeID, sessions, cluster.Tables{
		Nodes: clusterNodeStore, Commands: clusterCommandStore,
		Locks: clusterLockStore, Sessions: clusterSessionStore,
		Configs: clusterConfigStore, Identities: clusterIdentityStore,
	})
	if clusterMode {
		sessions.SetEvents(a.cluster.SessionIndexer())
	}

	audit := tunnel.NewAccessAudit(sessions, dbdata.NewAccessAuditSink(a.db))

	// HTTP 域
	webvpn := webvpn.NewManager(tokens, userStore, webVpnStore)
	providerStore := a.stores.Providers
	serviceSvc := service.New(authSvc, service.Tables{
		Groups: groupStore, Users: userStore, WebVpn: webVpnStore,
		Settings: settingStore, Policies: policyStore, Providers: providerStore,
	}, sessions, tokens, webvpn.Users(), webvpn.Session())
	adminApi := &admin.Api{
		Tokens:              tokens,
		Sessions:            sessions,
		Locks:               locks,
		Service:             serviceSvc,
		Upgrader:            a.upgrader,
		Cluster:             a.cluster,
		Settings:            settingStore,
		Users:               userStore,
		Groups:              groupStore,
		Policies:            policyStore,
		IpMaps:              a.stores.IpMaps,
		Providers:           providerStore,
		ClusterCommandStore: clusterCommandStore,
		ClusterNodeStore:    clusterNodeStore,
		ClusterSessionStore: clusterSessionStore,
		ClusterLockStore:    clusterLockStore,
		ClusterConfigs:      clusterConfigStore,
		ConfigRevisions:     a.stores.ConfigRevisions,
		AdminLogs:           a.stores.AdminLogs,
		UserActLogs:         a.stores.UserActLogs,
		Audits:              a.stores.Audits,
		Certs:               a.stores.Certs,
		Secrets:             a.stores.Secrets,
		StatsInfo:           a.stores.StatsInfo,
		WebVpn:              webVpnStore,
		Backups:             dbdata.NewBackupManager(a.db),
	}
	a.cluster.SetLocks(locks)
	a.cluster.SetNodeActions(service.NewClusterActions(sessions, a.upgrader, nodeID, a.cluster, clusterNodeStore))
	authSession := handler.NewAuthSessionManager()
	tap := tunnel.NewTapLink(sessions)
	dtlsLimiter := tunnel.NewDTLSHandshakeLimiter()
	tun := tunnel.NewTunnel(sessions, tap)
	tun.SetReady(func() bool {
		return a.cluster == nil || !clusterMode || a.cluster.Ready()
	})

	services := handler.Services{
		AuthSvc:      authSvc,
		AuditLog:     service.NewAuditLog(a.stores.UserActLogs),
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
		Users:        adminApi.Users,
		Settings:     adminApi.Settings,
		Providers:    adminApi.Providers,
		Certs:        adminApi.Certs,
	}
	services.SSO = handler.NewSSOHandler(services)
	services.WebAuth = handler.NewWebAuthService(services)
	services.LinkAuth = handler.NewLinkAuthService(services)
	services.Portal = handler.NewPortalService(services)
	services.SSO.SetSSOLoginDone(services.Portal.FinishSSOLogin)

	a.services = services

	c, err := cron.New(cron.Tables{
		Certs:       a.stores.Certs,
		Groups:      groupStore,
		AdminLogs:   adminApi.AdminLogs,
		Audits:      adminApi.Audits,
		UserActLogs: a.stores.UserActLogs,
		Policies:    policyStore,
		Settings:    settingStore,
		StatsInfo:   a.stores.StatsInfo,
		UsersCache:  webvpn.Users(),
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
	if a.cluster != nil {
		a.cluster.Stop()
		a.cluster = nil
	}
	handler.Stop(a.services)
}
