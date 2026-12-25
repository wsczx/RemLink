package webvpn

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/jwt"
	"github.com/wsczx/remlink/pkg/utils"
)

type AuthSessions struct {
	tokens  *jwt.TokenManager
	users   *UserResolver
	grantMu sync.Mutex
}

const (
	sessionTTLDefaultMin         = 60
	sessionMaxLifetimeDefaultMin = 480
	grantTTLSec                  = 600
)

type crossSiteCookieContextKey struct{}

func WithCrossSiteCookie(r *http.Request, enabled bool) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), crossSiteCookieContextKey{}, enabled))
}
func NewAuthSessions(tokens *jwt.TokenManager, users *UserResolver) *AuthSessions {
	return &AuthSessions{tokens: tokens, users: users}
}
func (m *AuthSessions) ttl() time.Duration {
	min := base.GetCfg().WebVpnSessionTTL
	if min <= 0 {
		min = sessionTTLDefaultMin
	}
	return time.Duration(min) * time.Minute
}

// 签发会话并写入 cookie
func (m *AuthSessions) Issue(w http.ResponseWriter, r *http.Request, user *dbdata.User, issuedAt int64) (string, error) {
	now := time.Now()
	if issuedAt <= 0 {
		issuedAt = now.Unix()
	}
	expiresAt := now.Add(m.ttl()).Unix()
	iat := now.Unix()
	if before := m.tokens.RevokeBefore(user.Username); before >= iat {
		iat = before + 1
	}
	token, err := m.tokens.Issue(map[string]any{
		"iat":           iat,
		"webvpn_user":   user.Username,
		"webvpn_type":   user.Type,
		"webvpn_groups": user.Groups,
		"webvpn_issued": issuedAt,
	}, expiresAt)
	if err != nil {
		return "", err
	}
	m.setSessionCookie(w, r, token)
	return token, nil
}

// 签发绑定门户会话的一次性授权
func (m *AuthSessions) IssueGrant(w http.ResponseWriter, r *http.Request, user *dbdata.User, portalJTI string) (string, error) {
	token, err := m.IssueGrantToken(user, portalJTI, ClientIP(r))
	if err != nil {
		return "", err
	}
	m.SetGrantCookie(w, r, token)
	return token, nil
}

// 签发一次性授权令牌
func (m *AuthSessions) IssueGrantToken(user *dbdata.User, portalJTI, clientIP string) (string, error) {
	expiresAt := time.Now().Add(grantTTLSec * time.Second).Unix()
	iat := time.Now().Unix()
	if before := m.tokens.RevokeBefore(user.Username); before >= iat {
		iat = before + 1
	}
	return m.tokens.Issue(map[string]any{
		"iat":               iat,
		"webvpn_grant_user": user.Username,
		"webvpn_grant_type": user.Type,
		"webvpn_grant_jti":  portalJTI, // 绑定门户会话，门户登出后该 grant 也应随之失效
		"webvpn_grant_ip":   clientIP,
		"webvpn_groups":     user.Groups,
	}, expiresAt)
}

// 写入一次性授权 cookie
func (m *AuthSessions) SetGrantCookie(w http.ResponseWriter, r *http.Request, token string) {
	m.setGrantCookie(w, r, token)
}

// 先兑换一次性授权，失败回退门户会话
func (m *AuthSessions) ExchangeGrant(w http.ResponseWriter, r *http.Request) (string, *dbdata.User, bool) {
	// 优先兑换一次性 grant；URL 参数用于跨门户子域回跳，Cookie 作为兼容回退
	grantValue := ""
	if value := r.URL.Query().Get(grantCookieName); value != "" {
		grantValue = value
	} else if c, err := r.Cookie(grantCookieName); err == nil && c.Value != "" {
		grantValue = c.Value
	}
	if grantValue != "" {
		m.grantMu.Lock()
		defer m.grantMu.Unlock()

		data, err := m.tokens.Get(grantValue)
		if err != nil {
			base.Warn("WebVPN grant 兑换失败: 令牌无效或已过期 ", err, " client=", ClientIP(r))
			// 确定失效，清 cookie 避免重复兑换
			m.ClearGrantCookie(w, r)
		} else {
			username, _ := data["webvpn_grant_user"].(string)
			grantJTI, _ := data["webvpn_grant_jti"].(string)
			portal, portalOK := m.portalSessionData(r)
			portalJTI, _ := portal["jti"].(string)
			// 子域收不到主门户 host-only cookie，无门户会话也允许兑换；有则校验 JTI
			grantValid := username != "" && grantJTI != "" && (!portalOK || grantJTI == portalJTI)
			if !grantValid {
				base.Warn("WebVPN grant 兑换失败: 门户会话不匹配 user=", username)
			}
			if grantValid {
				if before := m.tokens.RevokeBefore(username); before > 0 && jwtInt64(data, "iat") <= before {
					grantValid = false
					base.Warn("WebVPN grant 兑换失败: grant 已被吊销 user=", username)
				}
			}
			if !grantValid {
				m.ClearGrantCookie(w, r)
			} else {
				user := m.users.LoadUser(username)
				if user == nil {
					base.Warn("WebVPN grant 兑换失败: 用户不存在 ", username)
					m.ClearGrantCookie(w, r)
				} else if user.IsExpired() {
					base.Warn("WebVPN grant 兑换失败: 用户已过期 ", username)
					m.ClearGrantCookie(w, r)
				} else {
					token, err := m.Issue(w, r, user, 0)
					if err == nil {
						// 仅首次吊销成功才签发会话
						if m.tokens.RevokeToken(grantValue) {
							base.Info("WebVPN grant 兑换成功: ", username, " client=", ClientIP(r))
							m.ClearGrantCookie(w, r)
							return token, user, true
						}
						// 并发：吊销已发生，丢弃本次签发的 token
					} else {
						base.Warn("WebVPN grant 兑换失败: 签发会话失败 ", err)
					}
				}
			}
		}
	}
	if user, ok := m.userFromPortalSession(r); ok && user != nil {
		if user.IsExpired() {
			return "", nil, false
		}
		if before := m.tokens.RevokeBefore(user.Username); before > 0 && m.portalIssuedAt(r) <= before {
			return "", nil, false
		}
		token, err := m.Issue(w, r, user, 0)
		if err == nil {
			if _, err := r.Cookie(grantCookieName); err == nil {
				m.ClearGrantCookie(w, r)
			}
			return token, user, true
		}
	}
	return "", nil, false
}
func (m *AuthSessions) portalSessionData(r *http.Request) (map[string]any, bool) {
	c, err := r.Cookie("portal_session")
	if err != nil || c.Value == "" {
		return nil, false
	}
	data, err := m.tokens.Get(c.Value)
	if err != nil {
		return nil, false
	}
	return data, true
}

// 无有效门户会话时返回 0
func (m *AuthSessions) portalIssuedAt(r *http.Request) int64 {
	data, ok := m.portalSessionData(r)
	if !ok {
		return 0
	}
	return jwtInt64(data, "iat")
}

// 无有效门户会话时返回 (nil, false)
func (m *AuthSessions) userFromPortalSession(r *http.Request) (*dbdata.User, bool) {
	data, ok := m.portalSessionData(r)
	if !ok {
		return nil, false
	}
	username, _ := data["portal_user"].(string)
	if username == "" {
		return nil, false
	}
	if u := m.users.LoadUser(username); u != nil {
		return u, true
	}
	return nil, false
}

// 从请求解析当前会话用户
func (m *AuthSessions) CurrentUser(r *http.Request) (*dbdata.User, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	return m.UserFromToken(c.Value)
}

// 校验 token 并返回当前用户
func (m *AuthSessions) UserFromToken(token string) (*dbdata.User, bool) {
	data, err := m.tokens.Get(token)
	if err != nil {
		return nil, false
	}
	username, _ := data["webvpn_user"].(string)
	if username == "" {
		return nil, false
	}

	// 整用户踢出：该时间戳及之前签发的会话一律失效
	if iat := jwtInt64(data, "iat"); iat > 0 {
		if before := m.tokens.RevokeBefore(username); before > 0 && iat <= before {
			return nil, false
		}
	}

	user := m.users.Resolve(username, data)
	if user == nil {
		return nil, false
	}
	return user, true
}

// 过半生命周期后按数据库状态重签并刷新 cookie
func (m *AuthSessions) Renew(w http.ResponseWriter, r *http.Request) (bool, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false, nil
	}
	data, err := m.tokens.Get(c.Value)
	if err != nil {
		return false, nil
	}
	iat := jwtInt64(data, "iat")
	if iat <= 0 {
		return false, nil
	}
	ttl := m.ttl()
	if ttl <= 0 || time.Since(time.Unix(iat, 0)) <= ttl/2 {
		return false, nil
	}
	username, _ := data["webvpn_user"].(string)
	if before := m.tokens.RevokeBefore(username); before > 0 && iat <= before {
		m.ClearCookie(w, r)
		return false, nil
	}
	issued := jwtInt64(data, "webvpn_issued")
	fresh := m.users.LoadUser(username)
	if fresh != nil && (fresh.Status != 1 || fresh.IsExpired()) {
		fresh = nil
	}
	if fresh == nil {
		return false, nil
	}
	if _, err := m.Issue(w, r, fresh, issued); err != nil {
		return false, err
	}
	return true, nil
}

// 吊销用户的全部会话
func (m *AuthSessions) RevokeUser(username string) error {
	if m == nil || username == "" {
		return nil
	}
	if _, err := m.tokens.RevokeSubject(username); err != nil {
		return err
	}
	m.users.Invalidate(username)
	return nil
}

// 吊销当前 token
func (m *AuthSessions) RevokeFromRequest(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return
	}
	if jti, jerr := m.tokens.JTI(c.Value); jerr == nil {
		if data, err := m.tokens.Get(c.Value); err == nil {
			m.tokens.Revoke(jti, jwtInt64(data, "exp"))
		}
	}
}

func (m *AuthSessions) RevokeGrantFromRequest(r *http.Request) {
	values := make([]string, 0, 2)
	if value := r.URL.Query().Get(grantCookieName); value != "" {
		values = append(values, value)
	}
	if c, err := r.Cookie(grantCookieName); err == nil && c.Value != "" {
		values = append(values, c.Value)
	}
	for _, value := range values {
		m.tokens.RevokeToken(value)
	}
}

// 清除一次性授权 cookie
func (m *AuthSessions) ClearGrantCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     grantCookieName,
		Value:    "",
		Path:     "/",
		Domain:   wildcardDomain(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   utils.IsTLS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// 清空用户缓存
func (m *AuthSessions) ResetCache() {
	m.users.Reset()
}

// 清除会话 cookie
func (m *AuthSessions) ClearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Domain:   CookieDomain(r.Host),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   utils.IsTLS(r),
		SameSite: sessionSameSite(r),
	})
}

func (m *AuthSessions) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, m.cookie(sessionCookieName, token, r))
}

func (m *AuthSessions) setGrantCookie(w http.ResponseWriter, r *http.Request, token string) {
	c := m.cookie(grantCookieName, token, r)
	c.Domain = wildcardDomain()
	http.SetCookie(w, c)
}

func (m *AuthSessions) cookie(name, token string, r *http.Request) *http.Cookie {
	sameSite := http.SameSiteLaxMode
	if name == sessionCookieName {
		sameSite = sessionSameSite(r)
	}
	return &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Domain:   CookieDomain(r.Host),
		HttpOnly: true,
		Secure:   utils.IsTLS(r),
		SameSite: sameSite,
	}
}

func sessionSameSite(r *http.Request) http.SameSite {
	if enabled, _ := r.Context().Value(crossSiteCookieContextKey{}).(bool); enabled && utils.IsTLS(r) {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

// 兼容 JWT 数字字段的多种解码类型
func jwtInt64(data map[string]any, key string) int64 {
	switch v := data[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case int32:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	return 0
}
