package jwt

import (
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

const (
	AdminLoginTTL     = 3600 * 3
	UserResetTTL      = 3600 * 24 * 3
	RevokeFallbackTTL = 3600 * 24
)

type issuedRecord struct {
	JTI       string
	Subject   string
	ExpiresAt int64
}

type Revocations interface {
	RevokeBefore(username string) int64
	RevokeUser(username string) error
}

type TokenManager struct {
	mu          sync.Mutex
	revoked     map[string]int64
	issued      map[string]issuedRecord
	notBefore   int64
	revocations Revocations
}

// 管理 JWT 签发、校验与吊销状态
func NewTokenManager(revocations ...Revocations) *TokenManager {
	var rev Revocations
	if len(revocations) > 0 {
		rev = revocations[0]
	}
	return &TokenManager{
		revoked:     make(map[string]int64),
		issued:      make(map[string]issuedRecord),
		notBefore:   time.Now().Unix(),
		revocations: rev,
	}
}

// 吊销指定 jti，expiresAt 为过期时间，0 表示未知
func (m *TokenManager) Revoke(jti string, expiresAt int64) {
	if m == nil || jti == "" {
		return
	}
	now := time.Now().Unix()
	if expiresAt <= 0 {
		expiresAt = now + RevokeFallbackTTL
	}
	m.mu.Lock()
	for k, exp := range m.revoked {
		if exp < now {
			delete(m.revoked, k)
		}
	}
	m.revoked[jti] = expiresAt
	m.mu.Unlock()
}

// 解析 token 并按 jti 吊销
func (m *TokenManager) RevokeToken(tokenString string) bool {
	if m == nil {
		return false
	}
	claims, err := m.parse(tokenString)
	if err != nil {
		return false
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return false
	}
	exp, _ := claims["exp"].(float64)

	m.mu.Lock()
	_, already := m.revoked[jti]
	if !already {
		m.revoked[jti] = int64(exp)
	}
	m.mu.Unlock()
	return !already
}

// 登记已签发的登录令牌，仅登录令牌需要登记
func (m *TokenManager) Register(subject, tokenString string) {
	if m == nil || subject == "" || tokenString == "" {
		return
	}
	claims, err := m.parse(tokenString)
	if err != nil {
		return
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return
	}
	exp, _ := claims["exp"].(float64)

	m.mu.Lock()
	m.issued[jti] = issuedRecord{JTI: jti, Subject: subject, ExpiresAt: int64(exp)}
	if len(m.issued) > 10000 {
		now := time.Now().Unix()
		for key, rec := range m.issued {
			if rec.ExpiresAt < now {
				delete(m.issued, key)
			}
		}
	}
	m.mu.Unlock()
}

// 返回用户吊销阈值
func (m *TokenManager) RevokeBefore(username string) int64 {
	if m == nil || m.revocations == nil || username == "" {
		return 0
	}
	return m.revocations.RevokeBefore(username)
}

// 吊销主体全部令牌并抬高持久化阈值
func (m *TokenManager) RevokeSubject(subject string) (int, error) {
	if m == nil || subject == "" {
		return 0, nil
	}

	var revErr error
	if m.revocations != nil {
		revErr = m.revocations.RevokeUser(subject)
	}

	m.mu.Lock()
	items := m.takeIssued(subject)
	m.mu.Unlock()
	for _, item := range items {
		m.Revoke(item.JTI, item.ExpiresAt)
	}
	return len(items), revErr
}

// 吊销多个主体全部令牌并抬高持久化阈值
func (m *TokenManager) RevokeSubjects(subjects []string) error {
	var firstErr error
	for _, subject := range subjects {
		if _, err := m.RevokeSubject(subject); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *TokenManager) takeIssued(subject string) []issuedRecord {
	now := time.Now().Unix()
	var items []issuedRecord
	for jti, rec := range m.issued {
		if rec.ExpiresAt < now {
			delete(m.issued, jti)
			continue
		}
		if rec.Subject == subject {
			items = append(items, rec)
			delete(m.issued, jti)
		}
	}
	return items
}

// 签发令牌
func (m *TokenManager) Issue(data map[string]any, expiresAt int64) (string, error) {
	jti := utils.RandomRunes(16)
	claims := jwt.MapClaims{"exp": expiresAt, "jti": jti, "iat": time.Now().Unix()}
	maps.Copy(claims, data)
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(base.GetCfg().JwtSecret))
}

// 取令牌中的 jti
func (m *TokenManager) JTI(tokenString string) (string, error) {
	claims, err := m.parse(tokenString)
	if err != nil {
		return "", err
	}
	if jti, _ := claims["jti"].(string); jti != "" {
		return jti, nil
	}
	return "", errors.New("JWT 无 jti")
}

// 取 WebVPN 令牌中的用户名
func (m *TokenManager) Username(tokenString string) (string, error) {
	claims, err := m.parse(tokenString)
	if err != nil {
		return "", err
	}
	if username, _ := claims["webvpn_user"].(string); username != "" {
		return username, nil
	}
	return "", errors.New("JWT 无 webvpn_user")
}

// 读取并校验令牌数据
func (m *TokenManager) Get(tokenString string) (map[string]any, error) {
	if m == nil {
		return nil, errors.New("令牌管理器未初始化")
	}
	claims, err := m.parse(tokenString)
	if err != nil {
		return nil, err
	}
	if jti, _ := claims["jti"].(string); jti != "" {
		m.mu.Lock()
		_, revoked := m.revoked[jti]
		m.mu.Unlock()
		if revoked {
			return nil, errors.New("JWT 已吊销")
		}
	}
	subject := jwtSubject(claims)
	if subject != "" {
		if before := m.RevokeBefore(subject); before > 0 {
			if iat, _ := claims["iat"].(float64); int64(iat) <= before {
				return nil, errors.New("JWT 已吊销")
			}
		}
	}
	exempt := subject != "" && subjectClaimsExist(claims, "webvpn_user")
	if !exempt {
		if iat, _ := claims["iat"].(float64); int64(iat) < m.notBefore {
			return nil, errors.New("JWT 已吊销")
		}
	}
	return claims, nil

}

func jwtSubject(claims jwt.MapClaims) string {
	for _, key := range []string{"webvpn_user", "webvpn_grant_user", "portal_user", "admin_user", "otp_user"} {
		if value, _ := claims[key].(string); value != "" {
			return value
		}
	}
	return ""
}

func subjectClaimsExist(claims jwt.MapClaims, key string) bool {
	value, _ := claims[key].(string)
	return value != ""
}

func (m *TokenManager) parse(tokenString string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("不支持的签名算法: %v", token.Header["alg"])
		}
		return []byte(base.GetCfg().JwtSecret), nil
	})
	if err != nil || !token.Valid {
		if err == nil {
			err = errors.New("JWT token 无效")
		}
		return nil, err
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("data is parse err")
	}
	return claims, nil
}
