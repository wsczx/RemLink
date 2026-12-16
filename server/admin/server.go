// admin:后台管理接口
package admin

import (
	"crypto/tls"
	"embed"
	"errors"
	"net"
	"net/http"
	"net/http/pprof"
	"time"

	"github.com/arl/statsviz"
	"github.com/gorilla/handlers"
	"github.com/gorilla/mux"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/cluster"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
)

var UiData embed.FS

// 注入前端静态资源，启动时由 App 调用
func SetUIData(fs embed.FS) { UiData = fs }

type Api struct {
	LocalSyslogWS       http.Handler
	Tokens              *jwt.TokenManager
	Sessions            *session.SessionManager
	Locks               *auth.LockManager
	Service             *service.Service
	Upgrader            *base.Upgrader
	Cluster             *cluster.Manager
	Settings            *dbdata.SettingStore
	Users               *dbdata.UserStore
	Groups              *dbdata.GroupStore
	Policies            *dbdata.PolicyStore
	IpMaps              *dbdata.IpMapStore
	Providers           *dbdata.ProviderStore
	ClusterCommandStore *dbdata.ClusterCommandStore
	ClusterNodeStore    *dbdata.ClusterNodeStore
	ClusterSessionStore *dbdata.ClusterSessionStore
	ClusterLockStore    *dbdata.ClusterLockStore
	ClusterConfigs      *dbdata.ClusterConfigStore
	ConfigRevisions     *dbdata.ConfigRevisionStore
	AdminLogs           *dbdata.AdminOpLogStore
	UserActLogs         *dbdata.UserActLogProcess
	Audits              *dbdata.AccessAuditStore
	Certs               *dbdata.CertStore
	Secrets             *dbdata.SecretStore
	StatsInfo           *dbdata.StatsInfo
	WebVpn              *dbdata.WebVpnStore
	Backups             *dbdata.BackupManager
}

func initRoute(ws http.Handler, api *Api) *mux.Router {
	r := mux.NewRouter()
	r.Use(recoverHttp, api.authMiddleware, handlers.CompressHandler)
	// 所有路由添加安全头
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			utils.SetSecureHeader(w)
			next.ServeHTTP(w, req)
		})
	})

	// 监控检测
	r.HandleFunc("/status.html", func(w http.ResponseWriter, r *http.Request) {
		if api.Cluster != nil && !api.Cluster.Ready() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	}).Name("index")

	r.Handle("/", http.RedirectHandler("/ui/", http.StatusFound)).Name("index")
	r.PathPrefix("/ui/").Handler(api.ServeUI()).Name("static")
	r.HandleFunc("/base/login", api.Login).Name("login")
	r.HandleFunc("/base/login/otp", api.LoginOTP).Name("login_otp")
	r.HandleFunc("/base/auth_check", api.AuthCheck).Name("auth_check")
	r.HandleFunc("/base/logout", api.Logout).Name("logout")
	// 品牌配置免鉴权：供管理后台侧边栏与登录页在 8800 端口直接加载
	r.HandleFunc("/portal/api/login-config", api.AdminPortalLoginConfig).Methods(http.MethodGet).Name("login_config")
	r.HandleFunc("/set/change_password", api.ChangeAdminPassword).Methods(http.MethodPost)
	r.HandleFunc("/cluster/status", api.ClusterStatus).Methods(http.MethodGet).Name("cluster_status")
	r.HandleFunc("/cluster/nodes", api.ClusterNodes).Methods(http.MethodGet).Name("cluster_nodes")
	r.HandleFunc("/cluster/overview", api.ClusterOverview).Methods(http.MethodGet).Name("cluster_overview")
	r.HandleFunc("/cluster/session/kick", api.ClusterSessionKick).Methods(http.MethodPost).Name("cluster_session_kick")
	r.HandleFunc("/cluster/syslog/history", api.ClusterSyslogHistory).Methods(http.MethodGet).Name("cluster_syslog_history")
	r.HandleFunc("/cluster/syslog/ws", api.ClusterSyslogWS).Methods(http.MethodGet).Name("cluster_syslog_ws")
	r.HandleFunc("/cluster/sessions", api.ClusterSessions).Methods(http.MethodGet).Name("cluster_sessions")
	r.HandleFunc("/cluster/locks", api.ClusterLocks).Methods(http.MethodGet).Name("cluster_locks")
	r.HandleFunc("/cluster/stats", api.ClusterStats).Methods(http.MethodGet).Name("cluster_stats")
	r.HandleFunc("/cluster/nodes/options", api.ClusterNodeOptions).Methods(http.MethodGet).Name("cluster_nodes_options")
	r.HandleFunc("/cluster/user/kick", api.ClusterUserKick).Methods(http.MethodPost).Name("cluster_user_kick")
	r.HandleFunc("/cluster/node/drain", api.ClusterNodeDrain).Methods(http.MethodPost).Name("cluster_node_drain")
	r.HandleFunc("/cluster/node/resume", api.ClusterNodeResume).Methods(http.MethodPost).Name("cluster_node_resume")
	r.HandleFunc("/cluster/config/revision", api.ClusterConfigRevision).Methods(http.MethodGet).Name("cluster_config_revision")
	r.HandleFunc("/cluster/session/reline", api.ClusterSessionReline).Methods(http.MethodPost).Name("cluster_session_reline")
	r.HandleFunc("/cluster/unlock", api.ClusterUnlock).Methods(http.MethodPost).Name("cluster_unlock")
	r.HandleFunc("/cluster/commands", api.ClusterCommands).Methods(http.MethodGet).Name("cluster_commands")
	r.HandleFunc("/cluster/rpc/execute", api.ClusterRPCExecute).Methods(http.MethodPost).Name("cluster_rpc_execute")
	r.HandleFunc("/cluster/node/update", api.ClusterNodeUpdate).Methods(http.MethodPost).Name("cluster_node_update")
	r.HandleFunc("/cluster/restart", api.ClusterRestart).Methods(http.MethodPost).Name("cluster_restart")
	r.HandleFunc("/cluster/restart/all", api.ClusterRestartAll).Methods(http.MethodPost).Name("cluster_restart_all")
	r.HandleFunc("/cluster/upgrade", api.ClusterUpgrade).Methods(http.MethodPost).Name("cluster_upgrade")
	r.HandleFunc("/cluster/upgrade/all", api.ClusterUpgradeAll).Methods(http.MethodPost).Name("cluster_upgrade_all")
	r.HandleFunc("/set/otp_qr", api.AdminOtpQr).Methods(http.MethodGet, http.MethodPost)
	r.HandleFunc("/set/otp_generate", api.AdminOtpGenerate).Methods(http.MethodPost)
	r.HandleFunc("/set/otp_confirm", api.AdminOtpConfirm).Methods(http.MethodPost)
	r.HandleFunc("/set/otp_disable", api.AdminOtpDisable).Methods(http.MethodPost)

	r.HandleFunc("/set/home", api.SetHome)
	r.HandleFunc("/set/system", api.SetSystem)
	r.HandleFunc("/set/soft", api.SetSoft)
	r.HandleFunc("/set/soft/status", api.SetSoftStatus)
	r.HandleFunc("/set/soft/edit", api.SetSoftEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/soft/ipv4", api.SetIPv4Config).Methods(http.MethodPost)
	r.HandleFunc("/set/profile", api.SetProfile)
	r.HandleFunc("/set/profile/edit", api.SetProfileEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/restart", api.SetRestart).Methods(http.MethodPost)
	r.HandleFunc("/set/upgrade/check", api.CheckUpgrade).Methods(http.MethodGet)
	r.HandleFunc("/set/upgrade/start", api.StartUpgrade).Methods(http.MethodPost)
	r.HandleFunc("/set/upgrade/status", api.UpgradeStatusHandler).Methods(http.MethodGet)
	r.HandleFunc("/set/db/table_sizes", api.SetDbTableSizes)
	r.HandleFunc("/set/db/backup", api.SetDbBackup).Methods(http.MethodPost)
	r.HandleFunc("/set/db/backups", api.SetDbBackups)
	r.HandleFunc("/set/db/restore", api.SetDbRestore).Methods(http.MethodPost)
	r.HandleFunc("/set/db/backup/delete", api.SetDbBackupDelete).Methods(http.MethodPost)
	r.HandleFunc("/set/db/test_connection", api.SetDbTestConnection)
	r.HandleFunc("/set/db/switch", api.SetDbSwitch).Methods(http.MethodPost)
	r.HandleFunc("/set/other", api.SetOther)
	r.HandleFunc("/set/other/edit", api.SetOtherEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/other/smtp", api.SetOtherSmtp)
	r.HandleFunc("/set/other/smtp/edit", api.SetOtherSmtpEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/other/smtp/test", api.SetOtherSmtpTest).Methods(http.MethodPost)
	r.HandleFunc("/set/other/sms", api.SetOtherSms)
	r.HandleFunc("/set/other/sms/edit", api.SetOtherSmsEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/other/sms/test", api.SetOtherSmsTest).Methods(http.MethodPost)
	r.HandleFunc("/set/other/audit_log", api.SetOtherAuditLog)
	r.HandleFunc("/set/other/audit_log/edit", api.SetOtherAuditLogEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/portal_brand", api.SetPortalBrand)
	r.HandleFunc("/set/portal_brand/edit", api.SetPortalBrandEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/portal_dashboard", api.SetPortalDashboard)

	// WebVPN 应用管理
	r.HandleFunc("/webvpn/domain", api.WebVpnDomain)
	r.HandleFunc("/webvpn/app/list", api.WebVpnAppList)
	r.HandleFunc("/webvpn/app/detail", api.WebVpnAppDetail)
	r.HandleFunc("/webvpn/app/set", api.WebVpnAppSet).Methods(http.MethodPost)
	r.HandleFunc("/webvpn/app/del", api.WebVpnAppDel).Methods(http.MethodPost)
	r.HandleFunc("/webvpn/audit/list", api.WebVpnAuditList)
	r.HandleFunc("/webvpn/audit/export", api.WebVpnAuditExport)
	r.HandleFunc("/webvpn/session/kick", api.WebVpnSessionKick).Methods(http.MethodPost)
	r.HandleFunc("/set/portal_dashboard/edit", api.SetPortalDashboardEdit).Methods(http.MethodPost)
	r.HandleFunc("/set/audit/list", api.SetAuditList)
	r.HandleFunc("/set/audit/export", api.SetAuditExport)
	r.HandleFunc("/set/audit/act_log_list", api.UserActLogList)
	r.HandleFunc("/set/audit/admin_op_log_list", api.AdminOpLogList)
	r.HandleFunc("/set/syslog/ws", syslogWSHandler(ws)) // WebSocket 系统日志实时推送
	r.HandleFunc("/set/syslog/history_enabled", api.SyslogHistoryEnabled)
	r.HandleFunc("/set/syslog/history_dates", api.SyslogHistoryDates)
	r.HandleFunc("/set/syslog/history_list", api.SyslogHistoryList).Name("syslog_history_list")
	r.HandleFunc("/set/other/createcert", api.CreatCert).Methods(http.MethodPost)
	r.HandleFunc("/set/other/getcertset", api.GetCertSetting)
	r.HandleFunc("/set/other/customcert", api.CustomCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/ca_status", api.CheckCAStatus)
	r.HandleFunc("/set/client_cert/init_ca", api.InitClientCA).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/generate", api.GenerateClientCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/batch_generate", api.BatchGenerateClientCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/renew", api.RenewClientCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/download", api.DownloadClientP12)
	r.HandleFunc("/set/client_cert/list", api.GetClientCertList)
	r.HandleFunc("/set/client_cert/changecertstatus", api.ChangeClientCertStatus).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/delete", api.DeleteClientCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/batch_delete", api.BatchDeleteClientCert).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/batch_download", api.BatchDownloadClientP12)
	r.HandleFunc("/set/client_cert/cert_mail_template", api.GetCertMailTemplate)
	r.HandleFunc("/set/client_cert/user_cert_info", api.UserCertInfo)
	r.HandleFunc("/set/client_cert/unbind_device", api.UnbindDevice).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/update_max_devices", api.UpdateClientCertMaxDevices).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/update_device_binding", api.UpdateClientCertDeviceBinding).Methods(http.MethodPost)
	r.HandleFunc("/set/client_cert/send_mail", api.SendClientCertMail).Methods(http.MethodPost)

	r.HandleFunc("/user/list", api.UserList)
	r.HandleFunc("/user/detail", api.UserDetail)
	r.HandleFunc("/user/set", api.UserSet).Methods(http.MethodPost)
	r.HandleFunc("/user/uploaduser", api.UserUpload).Methods(http.MethodPost)
	r.HandleFunc("/user/uploaduser_template", api.UserUploadTemplate)
	r.HandleFunc("/user/del", api.UserDel).Methods(http.MethodPost)
	r.HandleFunc("/user/online", api.UserOnline)
	r.HandleFunc("/user/offline", api.UserOffline).Methods(http.MethodPost)
	r.HandleFunc("/user/reline", api.UserReline).Methods(http.MethodPost)
	r.HandleFunc("/user/reset_traffic", api.UserResetTraffic).Methods(http.MethodPost)
	r.HandleFunc("/user/otp_qr", api.UserOtpQr)
	r.HandleFunc("/user/ip_map/list", api.UserIpMapList)
	r.HandleFunc("/user/ip_map/detail", api.UserIpMapDetail)
	r.HandleFunc("/user/ip_map/set", api.UserIpMapSet).Methods(http.MethodPost)
	r.HandleFunc("/user/ip_map/del", api.UserIpMapDel).Methods(http.MethodPost)
	r.HandleFunc("/user/ip_map/batch_del", api.UserIpMapBatchDel).Methods(http.MethodPost)
	r.HandleFunc("/user/batch/send_email", api.UserBatchSendEmail).Methods(http.MethodPost)
	r.HandleFunc("/user/batch/delete", api.UserBatchDelete).Methods(http.MethodPost)

	r.HandleFunc("/group/list", api.GroupList)
	r.HandleFunc("/group/names", api.GroupNames)
	r.HandleFunc("/group/names_ids", api.GroupNamesIds)
	r.HandleFunc("/group/detail", api.GroupDetail)
	r.HandleFunc("/group/ifaces", api.GroupIfaces)
	r.HandleFunc("/group/set", api.GroupSet).Methods(http.MethodPost)
	r.HandleFunc("/group/del", api.GroupDel).Methods(http.MethodPost)
	r.HandleFunc("/group/auth_login", api.GroupAuthLogin)
	r.HandleFunc("/group/cert_check", api.GroupCertCheck)
	r.HandleFunc("/group/cert_auth_check", api.GroupCertAuthCheck)

	// 策略管理
	r.HandleFunc("/policy/list", api.PolicyList)
	r.HandleFunc("/policy/names", api.PolicyNames)
	r.HandleFunc("/policy/all_names", api.AllPolicyNames)
	r.HandleFunc("/policy/detail", api.PolicyDetail)
	r.HandleFunc("/policy/set", api.PolicySet).Methods(http.MethodPost)
	r.HandleFunc("/policy/del", api.PolicyDel).Methods(http.MethodPost)
	r.HandleFunc("/policy/copy", api.PolicyCopy).Methods(http.MethodPost)
	r.HandleFunc("/policy/used_by", api.PolicyUsedBy)
	r.HandleFunc("/policy/apply_to_groups", api.PolicyApplyToGroups).Methods(http.MethodPost)
	r.HandleFunc("/policy/apply_to_users", api.PolicyApplyToUsers).Methods(http.MethodPost)
	r.HandleFunc("/policy/remove_from_groups", api.PolicyRemoveFromGroups).Methods(http.MethodPost)
	r.HandleFunc("/policy/remove_from_users", api.PolicyRemoveFromUsers).Methods(http.MethodPost)

	r.HandleFunc("/provider/list", api.ProviderList)
	r.HandleFunc("/provider/names", api.ProviderNames)
	r.HandleFunc("/provider/detail", api.ProviderDetail)
	r.HandleFunc("/provider/set", api.ProviderSet).Methods(http.MethodPost)
	r.HandleFunc("/provider/del", api.ProviderDel).Methods(http.MethodPost)
	r.HandleFunc("/provider/test_login", api.ProviderAuthLogin).Methods(http.MethodPost)
	r.HandleFunc("/provider/sync_users", api.ProviderSyncUsers).Methods(http.MethodPost)
	r.HandleFunc("/provider/ldap_directories", api.ProviderLdapDirectories).Methods(http.MethodPost)

	r.HandleFunc("/set/secret/status", api.SecretStatus)
	r.HandleFunc("/set/secret/enable", api.SecretEnable).Methods(http.MethodPost)
	r.HandleFunc("/set/secret/upload", api.SecretUpload).Methods(http.MethodPost)
	r.HandleFunc("/set/secret/disable", api.SecretDisable).Methods(http.MethodPost)

	r.HandleFunc("/statsinfo/list", api.StatsInfoList)
	r.HandleFunc("/locksinfo/list", api.GetLocksInfo)
	r.HandleFunc("/locksinfo/unlok", api.UnlockUser).Methods(http.MethodPost)

	// pprof - 始终注册路由，运行时根据配置动态开关
	pprofGuard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !base.GetCfg().Pprof {
				http.Error(w, "pprof is disabled", http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
	r.HandleFunc("/debug/pprof/cmdline", pprofGuard(pprof.Cmdline)).Name("debug")
	r.HandleFunc("/debug/pprof/profile", pprofGuard(pprof.Profile)).Name("debug")
	r.HandleFunc("/debug/pprof/symbol", pprofGuard(pprof.Symbol)).Name("debug")
	r.HandleFunc("/debug/pprof/trace", pprofGuard(pprof.Trace)).Name("debug")
	r.HandleFunc("/debug/pprof", pprofGuard(location("/debug/pprof/"))).Name("debug")
	r.PathPrefix("/debug/pprof/").HandlerFunc(pprofGuard(pprof.Index)).Name("debug")
	// statsviz - 复用 pprofGuard 统一按 Pprof 配置开关
	vizSrv, err := statsviz.NewServer()
	if err != nil {
		base.Error("初始化 statsviz 失败，跳过 statsviz 路由:", err)
	} else {
		r.Path("/debug/statsviz/ws").Name("debug").HandlerFunc(pprofGuard(vizSrv.Ws()))
		r.PathPrefix("/debug/statsviz/").Name("debug").Handler(
			pprofGuard(func(w http.ResponseWriter, r *http.Request) {
				vizSrv.Index().ServeHTTP(w, r)
			}),
		)
	}
	r.NotFoundHandler = api.NotFound()
	return r
}

func StartAdmin(ws http.Handler, api *Api) (*http.Server, error) {
	if api == nil || api.Sessions == nil || api.Locks == nil || api.Service == nil {
		return nil, errors.New("admin 依赖未注入")
	}
	api.LocalSyslogWS = ws
	r := initRoute(ws, api)

	base.Info("Listen admin", base.GetCfg().AdminAddr)

	// 仅启用安全的 TLS 密码套件
	cipherSuites := tls.CipherSuites()
	selectedCipherSuites := make([]uint16, 0, len(cipherSuites))
	for _, s := range cipherSuites {
		selectedCipherSuites = append(selectedCipherSuites, s.ID)
	}

	// 设置tls信息
	tlsConfig := &tls.Config{
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: selectedCipherSuites,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return api.Certs.GetCertificateBySNI(chi.ServerName)
		},
	}
	srv := &http.Server{
		Addr:              base.FormatListenAddr(base.GetCfg().AdminAddr),
		Handler:           r,
		TLSConfig:         tlsConfig,
		ErrorLog:          base.GetServerLog(),
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			base.Error("管理后台运行异常:", err)
		}
	}()
	return srv, nil
}

func location(url string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", url)
		w.WriteHeader(http.StatusFound)
	}
}
