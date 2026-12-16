package handler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wsczx/remlink/admin"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/service"
	"github.com/wsczx/remlink/session"
	"github.com/wsczx/remlink/tunnel"
	"github.com/wsczx/remlink/webvpn"
)

var (
	started       atomic.Bool
	auditWg       sync.WaitGroup
	stopCtxCancel context.CancelFunc
)

// 聚合本进程全部监听服务实例，停止时由 App 显式关闭
type Servers struct {
	Admin *http.Server // 管理后台 HTTPS 服务
	TLS   *http.Server // VPN 主 TLS 服务（CSTP/AnyConnect/WebVPN）
	DTLS  net.Listener // 服务监听（可选，按配置启用）
}

type Services struct {
	DB                 *dbdata.DB
	AuthService        *auth.Service
	AuditLog           *service.AuditLog
	OTPQR              http.HandlerFunc
	TokenManager       *jwt.TokenManager
	SyslogHub          *SyslogHub
	AccessAudit        *tunnel.AccessAudit
	SessionManager     *session.SessionManager
	LockManager        *auth.LockManager
	WebVPNManager      *webvpn.WebVPNManager
	AuthSessionManager *AuthSessionManager
	Tunnel             *tunnel.Tunnel
	Tap                *tunnel.TapLink
	DTLSLimiter        *tunnel.DTLSHandshakeLimiter
	Portal             *PortalService
	LinkAuth           *LinkAuthService
	WebAuth            *WebAuthService
	SSO                *SSOHandler
	Service            *service.Service
	Admin              *admin.Api
}

// 优雅关闭全部监听服务，超时由 ctx 控制
func (s *Servers) Shutdown(ctx context.Context) {
	if s == nil {
		return
	}
	if s.Admin != nil {
		_ = s.Admin.Shutdown(ctx)
	}
	if s.TLS != nil {
		_ = s.TLS.Shutdown(ctx)
	}
	if s.DTLS != nil {
		_ = s.DTLS.Close()
	}
}

func (s Services) validate() error {
	missing := make([]string, 0, 8)
	require := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	require("DB", s.DB != nil)
	require("DB.Users", s.DB != nil && s.DB.Users != nil)
	require("DB.Settings", s.DB != nil && s.DB.Settings != nil)
	require("DB.Providers", s.DB != nil && s.DB.Providers != nil)
	require("DB.Certs", s.DB != nil && s.DB.Certs != nil)
	require("DB.UserActLogs", s.DB != nil && s.DB.UserActLogs != nil)
	require("AuthService", s.AuthService != nil)
	require("AuditLog", s.AuditLog != nil)
	require("TokenManager", s.TokenManager != nil)
	require("OTPQR", s.OTPQR != nil)
	require("SessionManager", s.SessionManager != nil)
	require("LockManager", s.LockManager != nil)
	require("AuthSessionManager", s.AuthSessionManager != nil)
	require("WebVPNManager", s.WebVPNManager != nil)
	require("AccessAudit", s.AccessAudit != nil)
	require("SyslogHub", s.SyslogHub != nil)
	require("Tunnel", s.Tunnel != nil)
	require("Tap", s.Tap != nil)
	require("DTLSLimiter", s.DTLSLimiter != nil)
	require("Service", s.Service != nil)
	require("Admin", s.Admin != nil)
	require("Portal", s.Portal != nil)
	require("WebAuth", s.WebAuth != nil)
	require("LinkAuth", s.LinkAuth != nil)
	require("SSO", s.SSO != nil)
	if len(missing) > 0 {
		return fmt.Errorf("handler 依赖未注入: %s", strings.Join(missing, ", "))
	}
	return nil
}

// 初始化并启动所有服务组件：定时任务、认证会话、IP转发、管理后台等
// 依赖由 App 构造并经 services 注入；前置条件不满足时返回 error
func Start(ctx context.Context, services Services) (*Servers, error) {
	if err := services.validate(); err != nil {
		return nil, err
	}
	if started.Swap(true) {
		return nil, errors.New("服务已启动")
	}
	runCtx, cancel := context.WithCancel(ctx)
	tunnel.AuditInstance = services.AccessAudit
	var (
		adminSrv *http.Server
		tlsSrv   *http.Server
		dtlsLn   net.Listener
	)
	// 已启动资源按逆序回滚，各 Stop 幂等
	fail := func(err error) (*Servers, error) {
		if dtlsLn != nil {
			_ = dtlsLn.Close()
		}
		if tlsSrv != nil {
			_ = tlsSrv.Close()
		}
		if adminSrv != nil {
			_ = adminSrv.Close()
		}
		cancel()
		services.SessionManager.CloseAll()
		auditWg.Wait()
		services.AuthSessionManager.Stop()
		services.LockManager.Stop()
		services.WebVPNManager.Stop()
		tunnel.DestroyVtap()
		services.SessionManager.StopFakeDNS()
		if fw := services.SessionManager.Firewall().Instance(); fw != nil {
			fw.CleanupGlobal()
		}
		started.Store(false)
		return nil, err
	}
	if err := session.Start(runCtx, services.SessionManager); err != nil {
		return fail(err)
	}

	services.LockManager.Init()                  // 初始化防爆破定时器和IP白名单
	services.AuthSessionManager.Start()          // 启动认证会话管理器
	services.SessionManager.CleanupAllNatRules() // 清理所有防火墙残留规则
	services.WebVPNManager.Start()               // 启动 WebVPN 子系统（吊销阈值加载 + 审计批处理）

	// 开启服务器转发
	var err error
	if err = tunnel.EnableIPv4Forwarding(); err != nil {
		return fail(err)
	}
	if base.GetCfg().Ipv6CIDR != "" {
		if err = tunnel.EnableIPv6Forwarding(base.GetCfg().MasterDev); err != nil {
			return fail(err)
		}
	}

	var linkErr error
	switch base.GetCfg().LinkMode {
	case base.LinkModeTUN:
		linkErr = tunnel.TestTun(services.SessionManager.Firewall().Get())
	case base.LinkModeTAP:
		linkErr = services.Tap.CheckAndSetGateway()
	case base.LinkModeMacvtap:
		linkErr = tunnel.TestMacvtap(services.Tap)
	default:
		linkErr = errors.New("LinkMode 配置错误")
	}
	if linkErr != nil {
		return fail(fmt.Errorf("数据链路检查失败: %w", linkErr))
	}

	// 系统日志 WebSocket Hub 与审计批量写入
	services.SyslogHub.start(runCtx)
	auditWg.Add(1)
	base.SafeGo(func() {
		defer auditWg.Done()
		services.AccessAudit.RunBatch(runCtx)
	})

	adminSrv, err = admin.StartAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		HandleSyslogWS(services.SyslogHub, w, r)
	}), services.Admin)
	if err != nil {
		return fail(fmt.Errorf("管理后台启动失败: %w", err))
	}
	tlsSrv, err = startTls(services)
	if err != nil {
		return fail(err)
	}
	dtlsLn, err = tunnel.StartDTLS(runCtx, tunnel.DTLSServices{Sessions: services.SessionManager, DTLSLimiter: services.DTLSLimiter})
	if err != nil {
		return fail(err)
	}
	stopCtxCancel = cancel
	return &Servers{Admin: adminSrv, TLS: tlsSrv, DTLS: dtlsLn}, nil
}

func Stop(services Services) {
	if !started.Swap(false) {
		return
	}
	if stopCtxCancel != nil {
		stopCtxCancel()
		stopCtxCancel = nil
	}
	services.AuthSessionManager.Stop() // 停止认证会话管理器
	services.LockManager.Stop()        // 停止防暴力破解清理协程
	services.WebVPNManager.Stop()      // 停止 WebVPN 子系统
	services.SessionManager.CloseAll() // 关闭 VPN 会话，完成流量结算与登出审计
	auditWg.Wait()                     // 等审计协程刷盘完成，避免写已关闭的库
	tunnel.DestroyVtap()               // 销毁虚拟网卡
	services.SessionManager.StopFakeDNS()
	// 清理全局NAT规则
	if fw := services.SessionManager.Firewall().Instance(); fw != nil {
		fw.CleanupGlobal()
	}
}
