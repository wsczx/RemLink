package webvpn

import (
	"net/http"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
)

// 聚合 WebVPN 子组件
type WebVPNManager struct {
	apps    *AppStore
	session *AuthSessions
	users   *UserResolver
	audit   *AuditBatcher
}

func NewManager(tokens *jwt.TokenManager, users *dbdata.UserStore, records *dbdata.WebVpnStore) *WebVPNManager {
	resolver := NewUserResolver(users)
	m := &WebVPNManager{
		apps:    NewAppStore(),
		session: NewAuthSessions(tokens, resolver),
		users:   resolver,
		audit:   NewAuditBatcher(records.AddBatchAudit),
	}
	m.SetAppRecords(records)
	return m
}

// 启动审计批处理
func (m *WebVPNManager) Start() {
	m.audit.Start()
	base.Debug("WebVPN 子系统已启动")
}

// 等待在途审计落库
func (m *WebVPNManager) Stop() {
	m.audit.Stop()
	base.Debug("WebVPN 子系统已停止")
}

// 注入应用数据来源
func (m *WebVPNManager) SetAppRecords(records AppRecords) {
	m.apps.SetRecords(records)
}

func (m *WebVPNManager) Apps() *AppStore { return m.apps }

func (m *WebVPNManager) Users() *UserResolver { return m.users }

func (m *WebVPNManager) Session() *AuthSessions { return m.session }

func (m *WebVPNManager) Audit() *AuditBatcher { return m.audit }

// 从请求解析当前会话用户
func (m *WebVPNManager) CurrentUser(r *http.Request) (*dbdata.User, bool) {
	return m.session.CurrentUser(r)
}

// 兑换一次性授权并写入会话 cookie
func (m *WebVPNManager) ExchangeGrant(w http.ResponseWriter, r *http.Request) (string, *dbdata.User, bool) {
	return m.session.ExchangeGrant(w, r)
}

// 刷新会话 cookie
func (m *WebVPNManager) Renew(w http.ResponseWriter, r *http.Request) (bool, error) {
	return m.session.Renew(w, r)
}

// 签发一次性授权并写入 cookie
func (m *WebVPNManager) IssueGrant(w http.ResponseWriter, r *http.Request, user *dbdata.User, portalJTI string) (string, error) {
	return m.session.IssueGrant(w, r, user, portalJTI)
}

// 写入一次性授权 cookie
func (m *WebVPNManager) SetGrantCookie(w http.ResponseWriter, r *http.Request, token string) {
	m.session.SetGrantCookie(w, r, token)
}

// 清除会话与授权 cookie
func (m *WebVPNManager) ClearCookies(w http.ResponseWriter, r *http.Request) {
	m.session.RevokeGrantFromRequest(r)
	m.session.RevokeFromRequest(r)
	m.session.ClearCookie(w, r)
	m.session.ClearGrantCookie(w, r)
}

// 清除授权 cookie
func (m *WebVPNManager) ClearGrantCookie(w http.ResponseWriter, r *http.Request) {
	m.session.ClearGrantCookie(w, r)
}

// 清除会话 cookie
func (m *WebVPNManager) ClearCookie(w http.ResponseWriter, r *http.Request) {
	m.session.ClearCookie(w, r)
}

// 按名称查询应用
func (m *WebVPNManager) AppByName(name string) (*dbdata.WebVpnApp, error) {
	return m.apps.GetByName(name)
}

// 判断用户是否有权访问应用
func (m *WebVPNManager) UserAllowed(app *dbdata.WebVpnApp, user *dbdata.User) bool {
	return m.apps.UserAllowed(app, user)
}

// 判断 CORS 来源是否被应用允许
func (m *WebVPNManager) CorsOriginAllowed(app *dbdata.WebVpnApp, origin string) bool {
	return m.apps.CorsOriginAllowed(app, origin)
}

// 返回用户可访问的应用
func (m *WebVPNManager) AppsForUser(user *dbdata.User) ([]dbdata.WebVpnApp, error) {
	return m.apps.ForUser(user)
}

// 写入 WebVPN 访问审计
func (m *WebVPNManager) LogAudit(rec dbdata.WebVpnAudit) {
	m.audit.Log(rec)
}
