// 认证会话管理：存储、CRUD、Cookie 操作

package handler

import (
	"crypto/md5"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/session"
)

// 临时认证会话存储
// 认证状态只在 Ctx 中维护
type AuthSession struct {
	SessionID  string             // 认证会话ID
	Ctx        *auth.Context      // 唯一认证状态：连接信息/用户信息/断点/SSO/生命周期
	UserActLog *dbdata.UserActLog // 审计日志缓冲（只写，不参与认证判断）
	CreatedAt  time.Time
}

// 新建管道会话
func newPipelineSession(id string, ctx *auth.Context, ua *dbdata.UserActLog) *AuthSession {
	if ctx != nil && !ctx.Transition(auth.StatePipeline) {
		base.Error("管道会话初始状态无效:", id)
		return nil
	}
	return &AuthSession{SessionID: id, Ctx: ctx, UserActLog: ua}
}

// 新建 SSO 待回调会话
func newSSOPendingSession(id string, ctx *auth.Context) *AuthSession {
	if ctx != nil && !ctx.Transition(auth.StateSSOPending) {
		base.Error("SSO 会话初始状态无效:", id)
		return nil
	}
	return &AuthSession{SessionID: id, Ctx: ctx}
}

// 开始 SSO 授权
func (s *AuthSession) beginSSO(svc *auth.Service, request *auth.SSORequest) bool {
	if s == nil {
		return false
	}
	return svc.BeginSSO(s.authContext(), request)
}

// 完成 SSO 回调
func (s *AuthSession) finishSSO(svc *auth.Service, identity *auth.SSOIdentity) bool {
	if s == nil {
		return false
	}
	return svc.CompleteSSO(s.authContext(), identity)
}

// 将 SSO 身份写入管道会话
func (s *AuthSession) acceptSSO(svc *auth.Service, identity *auth.SSOIdentity) bool {
	if s == nil {
		return false
	}
	return svc.SetSSOIdentity(s.authContext(), identity)
}

// 完成 WebAuth 流程
func (s *AuthSession) finishWebAuth(svc *auth.Service, identity *auth.WebAuthIdentity) bool {
	if s == nil {
		return false
	}
	return svc.MarkWebAuthDone(s.authContext(), identity)
}

// 返回认证上下文，数据源由服务在执行时绑定
func (s *AuthSession) authContext() *auth.Context {
	if s != nil && s.Ctx == nil {
		s.Ctx = &auth.Context{}
	}
	if s == nil {
		return nil
	}
	return s.Ctx
}

// 会话管理器（单例）
type AuthSessionManager struct {
	mu              sync.Mutex
	sessions        map[string]*AuthSession
	locksMu         sync.Mutex
	locks           map[string]*sessionLock
	ttl             time.Duration
	cleanupInterval time.Duration
	stopCh          chan struct{}
	wg              sync.WaitGroup
	started         bool // 由 mu 保护，标记清理协程是否在运行
}

// TTL 5 分钟、清理周期 1 分钟
func NewAuthSessionManager() *AuthSessionManager {
	return &AuthSessionManager{
		sessions:        make(map[string]*AuthSession),
		locks:           make(map[string]*sessionLock),
		ttl:             5 * time.Minute,
		cleanupInterval: 1 * time.Minute,
	}
}

// 启动后台过期清理协程。可安全重复调用，运行中重复调用无效
func (m *AuthSessionManager) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.stopCh = make(chan struct{})
	stopCh := m.stopCh
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(m.cleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				m.cleanExpired()
			case <-stopCh:
				return
			}
		}
	}()
}

// 停止后台清理协程并等待其退出。可安全重复调用，未启动时为空操作
func (m *AuthSessionManager) Stop() {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	close(m.stopCh)
	m.mu.Unlock()

	m.wg.Wait()
}

type sessionLock struct {
	mu   sync.Mutex
	refs int
}

// 串行化同一认证会话的恢复操作
func (m *AuthSessionManager) Lock(id string) func() {
	if id == "" || m == nil {
		return func() {}
	}
	m.locksMu.Lock()
	entry := m.locks[id]
	if entry == nil {
		entry = &sessionLock{}
		m.locks[id] = entry
	}
	entry.refs++
	m.locksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		m.locksMu.Lock()
		entry.refs--
		if entry.refs == 0 && m.locks[id] == entry {
			delete(m.locks, id)
		}
		m.locksMu.Unlock()
	}
}

// 保存会话，自动记录创建时间与会话ID
func (m *AuthSessionManager) Save(id string, data *AuthSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.sessions[id]; ok && old != nil && !old.CreatedAt.IsZero() {
		data.CreatedAt = old.CreatedAt
	} else {
		data.CreatedAt = time.Now()
	}
	data.SessionID = id
	m.sessions[id] = data
}

// 获取认证会话并做 TTL 过期校验
func (m *AuthSessionManager) Get(id string) (*AuthSession, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("会话未找到")
	}
	if time.Since(s.CreatedAt) > m.ttl {
		m.Delete(id)
		return nil, fmt.Errorf("会话过期")
	}
	s.SessionID = id
	return s, nil
}

// 删除会话
func (m *AuthSessionManager) Delete(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

// 清理超过 TTL 的会话
func (m *AuthSessionManager) cleanExpired() {
	m.mu.Lock()
	now := time.Now()
	for id, s := range m.sessions {
		if now.Sub(s.CreatedAt) > m.ttl {
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()
}

func (s *LinkAuthService) CreateSession(w http.ResponseWriter, authSession *AuthSession) {
	ua := authSession.UserActLog
	conn := authSession.Ctx.Conn

	token := utils.RandomHex(32)
	uniqueMac := true
	macHw, err := net.ParseMAC(conn.MacAddr)
	if err != nil {
		var sum [16]byte
		if conn.DeviceID != "" {
			sum = md5.Sum([]byte(conn.DeviceID))
		} else {
			sum = md5.Sum([]byte(token))
			uniqueMac = false
		}
		macHw = sum[0:5]
		macHw = append([]byte{0x02}, macHw...)
	}

	sess := &session.Session{
		Token:           token,
		Sid:             fmt.Sprintf("%d", time.Now().Unix()),
		Username:        conn.Username,
		Group:           conn.GroupName,
		UniqueIdGlobal:  conn.DeviceID,
		UserAgent:       conn.UserAgent,
		DeviceType:      ua.DeviceType,
		PlatformVersion: ua.PlatformVersion,
		Os:              ua.Os,
		RemoteAddr:      conn.RemoteAddr,
		UniqueMac:       uniqueMac,
		MacAddr:         macHw.String(),
		MacHw:           macHw,
	}
	if authSession.Ctx != nil && authSession.Ctx.UserInfo != nil && authSession.Ctx.UserInfo.LimitTime != nil {
		sess.LimitTime = authSession.Ctx.UserInfo.LimitTime
	}

	other := &dbdata.SettingOther{}
	dbdata.Settings.Get(other)
	profileHash, err := dbdata.Settings.GetProfileHash()
	if err != nil {
		base.Error(err)
		http.Error(w, "profile err", http.StatusInternalServerError)
		return
	}
	s.sessions.Add(sess)
	rd := RequestData{
		SessionId:    sess.Sid,
		SessionToken: sess.Sid + "@" + sess.Token,
		ProfileName:  base.GetCfg().ProfileName,
		ProfileHash:  profileHash,
		CertHash:     s.CertHash(),
	}
	if other.BannerEnable {
		rd.Banner = other.Banner
	}

	w.WriteHeader(http.StatusOK)
	tplRequest(tpl_complete, w, rd)
	base.Info("login", dbdata.Users.Label(conn.Username, conn.Nickname), conn.UserAgent)
}

// 设置认证会话 Cookie
func SetCookie(w http.ResponseWriter, name, value string, maxAge int) {
	cookie := &http.Cookie{
		Name:     name,
		Value:    value,
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}

// 获取指定名称的 Cookie 值
func GetCookie(r *http.Request, name string) (string, error) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", fmt.Errorf("failed to get cookie: %w", err)
	}
	return cookie.Value, nil
}

// 删除认证会话 Cookie
func DeleteCookie(w http.ResponseWriter, name string) {
	cookie := &http.Cookie{
		Name:     name,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

// 生成 32 位随机会话 ID
func GenerateSessionID() string {
	return utils.RandomRunes(32)
}
