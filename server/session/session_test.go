package session

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
)

var testAuthSvc *auth.Service

func init() {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	SetPayloads(NewBufferPool())
	sources := &auth.Sources{
		Users:        fakeAuthUsers{},
		Groups:       fakeAuthGroups{},
		Providers:    fakeAuthProviders{},
		Certificates: fakeAuthCertificates{},
	}
	testAuthSvc = auth.NewService(sources)
}

func TestNewSession(t *testing.T) {
	ast := assert.New(t)
	m := NewSessionManager(nil)
	sess := m.Add(&Session{})
	token := sess.Token
	v := m.Token2Sess(token)
	ast.NotNil(v)
	ast.Equal(sess, v)
}

func TestConnSession(t *testing.T) {
	ast := assert.New(t)
	base.Test()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.Ipv4CIDR = "192.168.3.0/24"
		c.Ipv4Gateway = "192.168.3.1"
		c.Ipv4Start = "192.168.3.100"
		c.Ipv4End = "192.168.3.150"
		c.MaxClient = 100
		c.MaxUserClient = 3
	})
	src := testSources()
	src.Groups.(*fakeSessionGroups).data["group1"] = SessionGroup{Id: 1, Name: "group1"}
	m := NewSessionManager(src)
	require.NoError(t, m.Pools().Init())
	sess := m.Add(&Session{})
	sess.Username = "user-test"
	sess.Group = "group1"
	sess.MacAddr = "00:15:5d:50:14:43"

	cSess := sess.NewConn()

	err := cSess.RateLimit(100, true)
	ast.Nil(err)
	ast.Equal(cSess.BandwidthUp.Load(), uint64(100))
	err = cSess.RateLimit(200, false)
	ast.Nil(err)
	ast.Equal(cSess.BandwidthDown.Load(), uint64(200))

	var (
		cmpName string
		ok      bool
	)
	base.SetCfgForTest(&base.ServerConfig{Compression: true})

	cmpName, ok = cSess.SetPickCmp("cstp", "oc-lz4,lzs")
	fmt.Println(cmpName, ok)
	ast.True(ok)
	ast.Equal(cmpName, "lzs")
	cmpName, ok = cSess.SetPickCmp("dtls", "lzs")
	ast.True(ok)
	ast.Equal(cmpName, "lzs")
	cmpName, ok = cSess.SetPickCmp("dtls", "test")
	ast.False(ok)
	ast.Equal(cmpName, "")

	// 验证 Close() 回收三通道残留 Payload，避免会话关闭时池泄漏
	cSess.PayloadIn <- Payloads.GetPayload()
	cSess.PayloadOutCstp <- Payloads.GetPayload()
	cSess.PayloadOutDtls <- Payloads.GetPayload()
	cSess.Close()
	ast.Equal(0, len(cSess.PayloadIn))
	ast.Equal(0, len(cSess.PayloadOutCstp))
	ast.Equal(0, len(cSess.PayloadOutDtls))
}

func TestNewConnReleasesIPWhenPolicyLoadFails(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{
		Ipv4CIDR:      "192.168.3.0/24",
		Ipv4Gateway:   "192.168.3.1",
		Ipv4Start:     "192.168.3.100",
		Ipv4End:       "192.168.3.100",
		MaxClient:     100,
		MaxUserClient: 3,
	})

	src := testSources()
	src.Groups.(*fakeSessionGroups).data["group1"] = SessionGroup{Id: 1, Name: "group1"}
	policies := src.Policies.(*fakeSessionPolicies)
	policies.err = errors.New("policy load failed")

	m := NewSessionManager(src)
	require.NoError(t, m.Pools().Init())
	sess := m.Add(&Session{})
	sess.Username = "user-test"
	sess.Group = "group1"
	sess.MacAddr = "00:15:5d:50:14:44"

	require.Nil(t, sess.NewConn())

	policies.err = nil
	cSess := sess.NewConn()
	require.NotNil(t, cSess, "策略失败后 IP 必须释放，否则单 IP 池无法重新分配")
	cSess.Close()
}

func TestNewDtlsConnConcurrent(t *testing.T) {
	ast := assert.New(t)
	sess := &Session{IsActive: true}
	cs := &ConnSession{Sess: sess, dSess: &atomic.Value{}}
	cs.dSess.Store(&DtlsSession{isActive: -1})

	var (
		wg     sync.WaitGroup
		passed atomic.Int32
	)
	for range 32 {
		wg.Go(func() {
			if cs.NewDtlsConn() != nil {
				passed.Add(1)
			}
		})
	}
	wg.Wait()

	ast.Equal(int32(1), passed.Load())
	ast.NotNil(cs.GetDtlsSession())
}
