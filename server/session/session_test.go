package session

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
)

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
	src := testData()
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

	src := testData()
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

func TestRatePeriodStopsImmediatelyOnClose(t *testing.T) {
	cs := &ConnSession{
		CloseChan: make(chan struct{}),
		traffic:   &TrafficLedger{},
	}
	cs.BandwidthUp.Store(100)
	cs.BandwidthDown.Store(200)
	cs.rateWg.Add(1)

	done := make(chan struct{})
	go func() {
		cs.ratePeriod()
		close(done)
	}()
	close(cs.CloseChan)

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ratePeriod 未在关闭后立即退出")
	}

	up, down := cs.traffic.Total()
	require.Equal(t, uint64(100), up)
	require.Equal(t, uint64(200), down)
}

type recordingEvents struct {
	added  []string
	closed []string
}

func (o *recordingEvents) Added(token string) {
	o.added = append(o.added, token)
}
func (o *recordingEvents) Closed(token string) { o.closed = append(o.closed, token) }

func TestSessionEvents(t *testing.T) {
	obs := &recordingEvents{}
	m := NewSessionManager(testData())
	m.SetEvents(obs)

	s := m.Add(&Session{})
	assert.Equal(t, []string{s.Token}, obs.added)

	m.CloseSess(s.Token)
	assert.Equal(t, []string{s.Token}, obs.closed)
}

func TestNotifyDisconnectScope(t *testing.T) {
	cases := []struct {
		code uint8
		want bool
	}{
		{UserLogoutAdmin, true},
		{UserLogoutExpire, true},
		{UserLogoutQuota, true},
		{UserLogoutTimeout, true},
		{UserIdleTimeout, true},
		{UserLogoutPolicy, true},
		{UserLogoutGroup, true},
		{UserLogoutUser, true},
		{UserLogoutReconn, false},
		{UserLogoutLink, false},
		{UserLogoutClient, false},
		{UserLogoutBanner, false},
		{UserLogoutLose, false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, notifyDisconnect(tc.code), "code=%d", tc.code)
	}
}

func TestCloseSessSendsDisconnectBeforeClose(t *testing.T) {
	base.Test()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.Ipv4CIDR = "192.168.3.0/24"
		c.Ipv4Gateway = "192.168.3.1"
		c.Ipv4Start = "192.168.3.100"
		c.Ipv4End = "192.168.3.150"
		c.MaxClient = 100
		c.MaxUserClient = 3
	})
	src := testData()
	src.Groups.(*fakeSessionGroups).data["g1"] = SessionGroup{Id: 1, Name: "g1"}
	m := NewSessionManager(src)
	require.NoError(t, m.Pools().Init())

	newSess := func(mac string, code uint8) (*ConnSession, *uint8) {
		sess := m.Add(&Session{Username: "u1", Group: "g1", MacAddr: mac})
		cs := sess.NewConn()
		require.NotNil(t, cs)
		var got uint8
		var called bool
		cs.SetBeforeClose(func(ptype, reason uint8) {
			called = true
			got = ptype
			select {
			case <-cs.CloseChan:
				t.Error("beforeClose 必须在 CloseChan 关闭前调用")
			default:
			}
		})
		m.CloseSess(sess.Token, code)
		if !called {
			return cs, nil
		}
		return cs, &got
	}

	_, ptype := newSess("00:15:5d:50:14:60", UserLogoutAdmin)
	require.NotNil(t, ptype, "管理员踢下线应下发 DISCONNECT")
	assert.Equal(t, uint8(PTypeDisconnect), *ptype)

	_, ptype = newSess("00:15:5d:50:14:61", UserLogoutReconn)
	assert.Nil(t, ptype, "同 token 顶替不应下发帧")
}

func TestConfigChangeReconfigureCustomClient(t *testing.T) {
	base.Test()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.Ipv4CIDR = "192.168.3.0/24"
		c.Ipv4Gateway = "192.168.3.1"
		c.Ipv4Start = "192.168.3.100"
		c.Ipv4End = "192.168.3.150"
		c.MaxClient = 100
		c.MaxUserClient = 3
	})
	src := testData()
	src.Groups.(*fakeSessionGroups).data["g1"] = SessionGroup{Id: 1, Name: "g1"}

	run := func(mac string, custom bool) (*ConnSession, *Session, uint8, uint8) {
		m := NewSessionManager(src)
		require.NoError(t, m.Pools().Init())
		sess := m.Add(&Session{Username: "u1", Group: "g1", MacAddr: mac})
		cs := sess.NewConn()
		require.NotNil(t, cs)
		cs.MarkCustomClient(custom)
		var got uint8
		cs.SetBeforeClose(func(ptype, reason uint8) { got = ptype })
		m.CloseSess(sess.Token, UserLogoutPolicy)
		return cs, sess, got, cs.LogoutCode()
	}

	cs, sess, ptype, code := run("00:15:5d:50:14:62", true)
	assert.Equal(t, uint8(PTypeReconfigure), ptype, "专属客户端应收到 0x0A")
	assert.Equal(t, uint8(UserLogoutPolicy), code, "重连路径也应记正确的登出原因")
	assert.NotNil(t, sess.manager.Token2Sess(sess.Token), "保留 session 供带原 token 重连")
	select {
	case <-cs.CloseChan:
	default:
		t.Error("连接仍应关闭，客户端才会发起重连")
	}

	_, sess2, ptype2, _ := run("00:15:5d:50:14:63", false)
	assert.Equal(t, uint8(PTypeDisconnect), ptype2, "标准客户端应收到 0x05 而非自定义帧")
	assert.Nil(t, sess2.manager.Token2Sess(sess2.Token), "标准客户端走下线，会话应删除")
}

func TestDisconnectReleaseIpReuseOnReconnect(t *testing.T) {
	base.Test()
	base.UpdateCfg(func(c *base.ServerConfig) {
		c.Ipv4CIDR = "192.168.3.0/24"
		c.Ipv4Gateway = "192.168.3.1"
		c.Ipv4Start = "192.168.3.100"
		c.Ipv4End = "192.168.3.150"
		c.MaxClient = 100
		c.MaxUserClient = 3
	})
	src := testData()
	src.Groups.(*fakeSessionGroups).data["g1"] = SessionGroup{Id: 1, Name: "g1"}
	m := NewSessionManager(src)
	require.NoError(t, m.Pools().Init())

	sess := m.Add(&Session{Username: "u1", Group: "g1", MacAddr: "00:15:5d:50:14:48"})
	cs1 := sess.NewConn()
	require.NotNil(t, cs1)
	ip1 := append(net.IP(nil), cs1.IpAddr...)
	require.True(t, m.Pools().leases.IsActive(ip1.String()))
	require.Len(t, src.IPMaps.(*memIPMaps).snapshot(), 1)

	cs1.Close()

	assert.False(t, m.Pools().leases.IsActive(ip1.String()), "断线应释放进程内地址占用")
	rows := src.IPMaps.(*memIPMaps).snapshot()
	require.Len(t, rows, 1)
	assert.Equal(t, "expired", rows[0].Status, "断线应把租约置 expired")

	cs2 := sess.NewConn()
	require.NotNil(t, cs2)
	assert.True(t, ip1.Equal(cs2.IpAddr), "重连应复用同一 IP")
	assert.True(t, m.Pools().leases.IsActive(ip1.String()), "重连应重新占用地址")
	assert.Len(t, src.IPMaps.(*memIPMaps).snapshot(), 1, "重连不应新增绑定行")
}

type batchUsersStub struct {
	batchCalls int
	getCalls   int
}

func (s *batchUsersStub) SessionUser(name string) (SessionUser, error) {
	s.getCalls++
	return SessionUser{Nickname: name}, nil
}

func (s *batchUsersStub) GetMany(names []string) (map[string]SessionUser, error) {
	s.batchCalls++
	out := make(map[string]SessionUser)
	for _, name := range names {
		out[name] = SessionUser{Nickname: name}
	}
	return out, nil
}

func TestListOnlineUsesBatchUsers(t *testing.T) {
	users := &batchUsersStub{}
	m := NewSessionManager(&Data{Users: users})
	for i := range 3 {
		sess := &Session{
			Username: fmt.Sprintf("user-%d", i),
			Group:    "group",
			IsActive: true,
		}
		sess.CSess = &ConnSession{IpAddr: net.ParseIP("10.0.0.2")}
		m.Add(sess)
	}

	rows := m.ListOnline("", "", false)
	if len(rows) != 3 {
		t.Fatalf("expected 3 online sessions, got %d", len(rows))
	}
	if users.batchCalls != 1 {
		t.Fatalf("expected one batch user query, got %d", users.batchCalls)
	}
	if users.getCalls != 0 {
		t.Fatalf("expected no per-session user query, got %d", users.getCalls)
	}
}

func TestStartStopsOnPoolInitFailure(t *testing.T) {
	base.Test()
	base.SetCfgForTest(&base.ServerConfig{Ipv4CIDR: "invalid"})
	m := NewSessionManager(nil)
	ctx := t.Context()

	err := Start(ctx, m)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "IP池初始化失败")
}
