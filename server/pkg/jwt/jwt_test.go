package jwt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/base"
)

func TestNilManagerRejectsToken(t *testing.T) {
	var m *TokenManager
	_, err := m.Get("token")
	assert.Error(t, err)
}

func TestJwtData(t *testing.T) {
	assert := assert.New(t)
	m := NewTokenManager(nil)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "dsfasfdfsadfasdfasd3sdaf"})
	data := map[string]any{
		"key": "value",
	}
	expiresAt := time.Now().Add(time.Minute).Unix()
	token, err := m.Issue(data, expiresAt)
	assert.Nil(err)
	dataN, err := m.Get(token)
	assert.Nil(err)
	assert.Equal(dataN["key"], "value")
}

func TestJwtNotBefore(t *testing.T) {
	assert := assert.New(t)
	m := NewTokenManager(nil)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "dsfasfdfsadfasdfasd3sdaf"})

	now := time.Now().Unix()
	token, err := m.Issue(map[string]any{"key": "value"}, now+3600)
	assert.Nil(err)
	_, err = m.Get(token)
	assert.Nil(err, "本次启动后签发的令牌应通过")

	m.notBefore = time.Now().Unix() + 2 // 必定晚于签发时刻，避免跨秒边界
	_, err = m.Get(token)
	assert.Error(err, "早于本次启动签发的令牌应被拒绝")
	if err != nil {
		assert.Contains(err.Error(), "已吊销")
	}

	m.notBefore = now
	newToken, err := m.Issue(map[string]any{"key": "value"}, now+3600)
	assert.Nil(err)
	_, err = m.Get(newToken)
	assert.Nil(err, "重启后新签发的令牌应通过")
}

func TestJwtNotBeforeExemptsWebVpnSession(t *testing.T) {
	assert := assert.New(t)
	m := NewTokenManager(nil)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "dsfasfdfsadfasdfasd3sdaf"})

	token, err := m.Issue(map[string]any{
		"webvpn_user":   "vpnuser",
		"webvpn_groups": []string{"default"},
	}, time.Now().Add(time.Hour).Unix())
	assert.Nil(err)

	m.notBefore = time.Now().Unix() + 1
	_, err = m.Get(token)
	assert.Nil(err, "WebVPN 会话令牌不应受启动 cutoff 影响")

	m.RevokeToken(token)
	_, err = m.Get(token)
	assert.Error(err, "jti 级吊销对 WebVPN 会话令牌仍生效")
}

func TestRevokeSubject(t *testing.T) {
	assert := assert.New(t)
	m := NewTokenManager(nil)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "dsfasfdfsadfasdfasd3sdaf"})

	expiresAt := time.Now().Add(time.Hour).Unix()
	tokenA1, err := m.Issue(map[string]any{"portal_user": "alice"}, expiresAt)
	assert.Nil(err)
	tokenA2, err := m.Issue(map[string]any{"portal_user": "alice"}, expiresAt)
	assert.Nil(err)
	tokenB1, err := m.Issue(map[string]any{"portal_user": "bob"}, expiresAt)
	assert.Nil(err)

	m.Register("alice", tokenA1)
	m.Register("alice", tokenA2)
	m.Register("bob", tokenB1)

	_, err = m.Get(tokenA1)
	assert.Nil(err)
	_, err = m.Get(tokenA2)
	assert.Nil(err)
	_, err = m.Get(tokenB1)
	assert.Nil(err)

	n, err := m.RevokeSubject("alice")
	assert.NoError(err)
	assert.Equal(2, n)

	_, err = m.Get(tokenA1)
	assert.Error(err)
	_, err = m.Get(tokenA2)
	assert.Error(err)
	_, err = m.Get(tokenB1)
	assert.Nil(err)

	n, err = m.RevokeSubject("alice")
	assert.NoError(err)
	assert.Equal(0, n)
	n, err = m.RevokeSubject("")
	assert.NoError(err)
	assert.Equal(0, n)
}

func TestRegisterInvalid(t *testing.T) {
	assert := assert.New(t)
	m := NewTokenManager(nil)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "dsfasfdfsadfasdfasd3sdaf"})

	m.Register("", "some-token")
	m.Register("user", "")
	m.Register("user", "not-a-jwt")

	assert.Empty(m.issued)
}

func TestTokenManagerStateIsIsolated(t *testing.T) {
	assert := assert.New(t)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "isolation-secret"})
	first := NewTokenManager(nil)
	second := NewTokenManager(nil)

	expiresAt := time.Now().Add(time.Hour).Unix()
	token, err := first.Issue(map[string]any{"key": "value"}, expiresAt)
	assert.NoError(err)

	first.Register("user", token)
	first.RevokeToken(token)

	_, err = first.Get(token)
	assert.Error(err)

	_, err = second.Get(token)
	assert.NoError(err, "另一个管理器不应共享吊销状态")
	n2, err := second.RevokeSubject("user")
	assert.NoError(err)
	assert.Equal(0, n2)
}

type testRevocations struct {
	threshold map[string]int64
	revoked   []string
}

func (r *testRevocations) RevokeBefore(username string) int64 {
	return r.threshold[username]
}

func (r *testRevocations) RevokeUser(username string) error {
	r.revoked = append(r.revoked, username)
	return nil
}

func TestTokenManagerUsesRevocations(t *testing.T) {
	assert := assert.New(t)
	store := &testRevocations{threshold: map[string]int64{"alice": 123}}
	m := NewTokenManager(store)

	assert.Equal(int64(123), m.RevokeBefore("alice"))
	assert.Equal(int64(0), m.RevokeBefore("bob"))

	assert.NoError(m.RevokeSubjects([]string{"alice", "bob"}))
	assert.Equal([]string{"alice", "bob"}, store.revoked)
}

type persistentRevocations struct {
	threshold map[string]int64
}

func (r *persistentRevocations) RevokeBefore(username string) int64 {
	return r.threshold[username]
}

func (r *persistentRevocations) RevokeUser(username string) error {
	r.threshold[username] = time.Now().Unix()
	return nil
}

func TestRevokeSubjectPersistsThreshold(t *testing.T) {
	assert := assert.New(t)
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "persist-secret"})
	store := &persistentRevocations{threshold: map[string]int64{}}
	first := NewTokenManager(store)

	token, err := first.Issue(map[string]any{"webvpn_user": "alice"}, time.Now().Add(time.Hour).Unix())
	assert.NoError(err)

	n, err := first.RevokeSubject("alice")
	assert.NoError(err)
	assert.Equal(0, n, "未登记 jti 时吊销数为 0")

	second := NewTokenManager(store)
	_, err = second.Get(token)
	assert.Error(err, "新管理器应从持久化阈值拒绝旧 token")

	assert.Greater(store.RevokeBefore("alice"), int64(0))
}

type failingRevocations struct{}

func (failingRevocations) RevokeBefore(string) int64 { return 0 }
func (failingRevocations) RevokeUser(string) error   { return assert.AnError }

func TestRevokeSubjectReturnsPersistenceFailure(t *testing.T) {
	base.SetCfgForTest(&base.ServerConfig{JwtSecret: "revoke-failure-secret"})
	m := NewTokenManager(failingRevocations{})
	token, err := m.Issue(map[string]any{"portal_user": "alice"}, time.Now().Add(time.Hour).Unix())
	assert.NoError(t, err)
	m.Register("alice", token)

	n, err := m.RevokeSubject("alice")
	assert.Error(t, err)
	assert.Equal(t, 1, n, "当前进程仍必须吊销已登记令牌")

	_, err = m.Get(token)
	assert.Error(t, err, "持久化失败时内存吊销仍生效")
}
