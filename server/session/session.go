package session

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

// 会话域聚合根：持有会话表与地址池、并发限制、防火墙、FakeDNS 等会话生命周期组件
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	dtlsIds  map[string]string

	pools     *IPPool
	limiter   *ClientLimiter
	firewall  *FirewallManager
	fakeDNS   *FakeDNSManager
	fakeDNSMu sync.Mutex
	policy    *PolicyRuntime
	data      *Data
	events    SessionEvents
}

func NewSessionManager(data *Data) *SessionManager {
	m := &SessionManager{
		sessions: make(map[string]*Session),
		dtlsIds:  make(map[string]string),
		limiter:  NewClientLimiter(),
		firewall: &FirewallManager{},
		events:   NoopSessionEvents{},
	}
	m.data = data
	if data != nil {
		m.policy = NewPolicyRuntime(data.Policies)
	}
	if data != nil && data.IPMaps != nil {
		m.pools = NewIPPool(data.IPMaps)
	} else {
		m.pools = NewIPPool(nil)
	}
	return m
}

func (m *SessionManager) SetNodeID(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	if m.Pools() != nil {
		m.Pools().SetNodeID(id)
	}
	if m.data != nil {
		if setter, ok := m.data.Metrics.(interface{ SetNodeID(string) }); ok {
			setter.SetNodeID(id)
		}
	}
}

func (m *SessionManager) SetEvents(o SessionEvents) {
	if o != nil {
		m.events = o
	}
}

// 注册关闭前下发帧的回调，ptype 为 PTypeDisconnect 或 PTypeReconfigure
func (cs *ConnSession) SetBeforeClose(fn func(ptype, reason uint8)) {
	cs.beforeClose = fn
}

// 标记是否为 RemLink-Client；仅此类会话可接收 0x0A 重连帧
func (cs *ConnSession) MarkCustomClient(v bool) {
	cs.customClient = v
}

func (m *SessionManager) Pools() *IPPool                     { return m.pools }
func (m *SessionManager) Firewall() *FirewallManager         { return m.firewall }
func (m *SessionManager) RemoveGroupNAT(v4, v6, dev string)  { m.firewall.RemoveGroupNAT(v4, v6, dev) }
func (m *SessionManager) SyncGroupNAT(v4, v6, egress string) { m.firewall.SyncGroupNAT(v4, v6, egress) }

// FakeIP 反查域名（未启用 FakeDNS 返回空）
func (m *SessionManager) FakeDNSDomain(ip string) string {
	m.fakeDNSMu.Lock()
	defer m.fakeDNSMu.Unlock()
	if m.fakeDNS == nil {
		return ""
	}
	return m.fakeDNS.GetDomain(ip)
}

// 在持有读锁期间对每个会话调用 fn；fn 内部可安全加 v.mux 读写锁
func (m *SessionManager) Range(fn func(s *Session)) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.sessions {
		fn(v)
	}
}

// 连接sess
type ConnSession struct {
	Sess                *Session
	MasterSecret        string        // dtls协议的 master_secret
	CipherSuite         string        // dtls 协商的套件名
	IpAddr              net.IP        // 分配的ip地址
	IpAddr6             net.IP        // 分配的 IPv6 地址（连通优先版，单 Ipv6CIDR 池；nil 表示纯 v4）
	IpPool              *ipPoolConfig // 组自定义 IP 池
	IpPoolGlobal        bool          // 本次分配回退到了全局池（组未配置自定义池）
	LocalIp             net.IP
	MacHw               net.HardwareAddr // 客户端mac地址,从Session取出
	Username            string
	Nickname            string
	RemoteAddr          string
	Mtu                 int
	IfName              string
	Client              string        // 客户端  mobile pc
	UserAgent           string        // 客户端信息
	userLogoutCode      atomic.Uint32 // 登出原因码，多 goroutine 并发写，只保留首次设置的值
	CstpDpd             int
	ConnSettings        *ConnSettings
	manager             *SessionManager
	Limit               *LimitRater // 下行限速器
	LimitUp             *LimitRater // 上行限速器
	FakeDNS             *FakeDNSManager
	BandwidthUp         atomic.Uint64 // 本周期上行字节数（每 BandwidthPeriodSec 清零）
	BandwidthDown       atomic.Uint64 // 本周期下行字节数
	BandwidthUpPeriod   atomic.Uint64 // 上一周期每秒上行速率
	BandwidthDownPeriod atomic.Uint64 // 上一周期每秒下行速率
	BandwidthUpAll      atomic.Uint64 // 会话累计上行字节
	BandwidthDownAll    atomic.Uint64 // 会话累计下行字节
	traffic             *TrafficLedger
	closeOnce           sync.Once
	rateWg              sync.WaitGroup // ratePeriod goroutine 退出信号
	beforeClose         func(ptype, reason uint8)
	reconfigure         bool // 专属客户端：配置变更时发重连帧而非下线帧
	customClient        bool // User-Agent 标识为 RemLink-Client
	CloseChan           chan struct{}
	LastDataTime        atomic.Int64 // 最后数据传输时间
	PayloadIn           chan *Payload
	PayloadOutCstp      chan *Payload // Cstp的数据
	PayloadOutDtls      chan *Payload // Dtls的数据
	// dSess *DtlsSession
	dSess  *atomic.Value
	dtlsMu sync.Mutex
	// compress
	CstpPickCmp CmpEncoding
	DtlsPickCmp CmpEncoding
}

type DtlsSession struct {
	isActive  int32
	CloseChan chan struct{}
	closeOnce sync.Once
	IpAddr    net.IP
	boundAddr net.Addr // 首次 DTLS 握手的远端地址，用于防伪造
}

type Session struct {
	mux             sync.RWMutex
	connMu          sync.Mutex
	manager         *SessionManager
	Sid             string // auth返回的 session-id
	Token           string // session信息的唯一token
	DtlsSid         string // dtls协议的 session_id
	MacAddr         string // 客户端mac地址
	UniqueIdGlobal  string // 客户端唯一标示
	MacHw           net.HardwareAddr
	UniqueMac       bool   // 客户端获取到真实设备mac
	Username        string // 用户名
	Group           string
	AuthStep        string
	AuthPass        string
	RemoteAddr      string
	UserAgent       string
	DeviceType      string
	PlatformVersion string
	Os              uint8 // 操作系统分类索引

	LastLogin time.Time
	IsActive  bool
	LimitTime *time.Time // 用户过期时间，登录时从 user 表缓存；nil 表示永不过期

	// 开启 link 后设置
	CSess *ConnSession
}

// 判定该会话所属用户是否已过期（在线期间到期，或断线后到期）
func (s *Session) IsExpired() bool {
	s.mux.RLock()
	defer s.mux.RUnlock()
	return utils.IsExpired(s.LimitTime)
}

func (m *SessionManager) checkSession(ctx context.Context) {
	// 检测过期的session
	go func() {
		tick := time.NewTicker(time.Second * 60)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			timeoutSeconds := base.GetCfg().SessionTimeout
			timeout := time.Duration(timeoutSeconds) * time.Second

			timeoutToken := []string{} // 会话超时
			expiredToken := []string{} // 用户已到期
			m.Range(func(v *Session) {
				v.mux.RLock()
				// 活跃/非活跃会话：用户在线期间到期，踢下线
				if utils.IsExpired(v.LimitTime) {
					expiredToken = append(expiredToken, v.Token)
				} else if !v.IsActive && timeoutSeconds != 0 && time.Since(v.LastLogin) > timeout {
					timeoutToken = append(timeoutToken, v.Token)
				}
				v.mux.RUnlock()
			})

			// 删除过期session
			for _, v := range timeoutToken {
				m.CloseSess(v, userLogoutTimeout)
			}
			for _, v := range expiredToken {
				m.CloseSess(v, userLogoutExpire)
			}
		}
	}()
}
func (m *SessionManager) UpdateUserLimitTime(username string, limitTime *time.Time) {
	expiredToken := []string{}
	m.Range(func(v *Session) {
		v.mux.Lock()
		if v.Username == username {
			v.LimitTime = limitTime
			if utils.IsExpired(limitTime) {
				expiredToken = append(expiredToken, v.Token)
			}
		}
		v.mux.Unlock()
	})

	for _, token := range expiredToken {
		m.CloseSess(token, userLogoutExpire)
	}
}

// 初始化会话索引并发布实例
func (m *SessionManager) Add(sess *Session) *Session {
	if sess.Token == "" {
		sess.Token = utils.RandomHex(32)
	}
	if sess.Sid == "" {
		sess.Sid = fmt.Sprintf("%d", time.Now().Unix())
	}
	if sess.DtlsSid == "" {
		sess.DtlsSid = utils.RandomHex(32)
	}
	if sess.LastLogin.IsZero() {
		sess.LastLogin = time.Now()
	}
	sess.manager = m

	m.mu.Lock()
	m.sessions[sess.Token] = sess
	m.dtlsIds[sess.DtlsSid] = sess.Token
	m.mu.Unlock()
	m.events.Added(sess.Token)
	return sess
}

func (s *Session) connection() *ConnSession {
	s.mux.RLock()
	cs := s.CSess
	s.mux.RUnlock()
	return cs
}

func (s *Session) NewConn() *ConnSession {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.manager != nil && s.manager.Token2Sess(s.Token) != s {
		return nil
	}

	s.mux.RLock()
	active := s.IsActive
	oldCSess := s.CSess
	macAddr := s.MacAddr
	macHw := s.MacHw
	username := s.Username
	uniqueMac := s.UniqueMac
	s.mux.RUnlock()
	if active && oldCSess != nil {
		// 同一 session token 重连，旧链接被顶替，不是真正的掉线
		oldCSess.SetLogoutCode(userLogoutReconn)
		oldCSess.Close()
	}

	limit := s.manager.limiter.LimitClient(username, false)
	if !limit {
		base.Warn("limit is full", username)
		return nil
	}

	if s.manager.data == nil || s.manager.data.Users == nil || s.manager.data.Groups == nil || s.manager.data.Policies == nil {
		base.Error("会话数据源未配置:", s.Group)
		s.manager.limiter.LimitClient(username, true)
		return nil
	}
	group, err := s.manager.data.Groups.SessionGroup(s.Group)
	if err != nil {
		base.Error(err)
		s.manager.limiter.LimitClient(username, true)
		return nil
	}

	// 获取组的 IP 池（组未配置则回退全局）
	ipPool := s.manager.pools.GetGroupPool(group)
	ip := s.manager.pools.Acquire(username, macAddr, uniqueMac, ipPool)
	if ip == nil {
		s.manager.limiter.LimitClient(username, true)
		return nil
	}
	// IPv6 地址（组配置了 v6 段则从组池分配，否则全局 Ipv6CIDR 池；分配失败则降级为纯 v4）
	var ip6 net.IP
	if base.GetCfg().Ipv6CIDR != "" {
		ip6 = s.manager.pools.acquireV6(username, macAddr, uniqueMac, ipPool)
		if ip6 == nil {
			base.Warn("IPv6 地址池分配失败，客户端将以纯 v4 接入:", username)
		}
	}
	user, _ := s.manager.data.Users.SessionUser(username)

	cSess := &ConnSession{
		Sess:           s,
		manager:        s.manager,
		MacHw:          macHw,
		Username:       username,
		Nickname:       user.Nickname,
		Mtu:            user.Mtu,
		IpAddr:         ip,
		IpAddr6:        ip6,
		IpPool:         ipPool,
		IpPoolGlobal:   ipPool == s.manager.pools.Global,
		traffic:        &TrafficLedger{},
		closeOnce:      sync.Once{},
		CloseChan:      make(chan struct{}),
		PayloadIn:      make(chan *Payload, 256),
		PayloadOutCstp: make(chan *Payload, 256),
		PayloadOutDtls: make(chan *Payload, 256),
		dSess:          &atomic.Value{},
	}
	// IPv6 要求链路 MTU ≥ 1280，否则触发 v6 PMTU 黑洞
	// 用户级 Mtu 覆盖（非 0）会绕过下方 link_tunnel 的 SetMtu，此处单独强制下限
	if base.GetCfg().Ipv6CIDR != "" && cSess.Mtu != 0 && cSess.Mtu < 1280 {
		base.Warn("用户级 Mtu=", cSess.Mtu, " 低于 IPv6 要求下限 1280，已自动上调到 1280 (user=", username, ")")
		cSess.Mtu = 1280
	}

	cSess.LastDataTime.Store(time.Now().Unix())

	dSess := &DtlsSession{
		isActive: -1,
	}
	cSess.dSess.Store(dSess)

	// 编译不可变快照：用户个人策略优先于组策略
	cSess.ConnSettings, err = s.manager.data.Policies.SessionPolicy(username, group.Name)
	if err != nil || cSess.ConnSettings == nil {
		base.Error("策略加载失败，拒绝连接:", username, group.Name)
		s.manager.pools.Release(ip, ip6, macAddr)
		s.manager.limiter.LimitClient(username, true)
		return nil
	}

	if exceeded, used := s.manager.data.Policies.SessionQuotaExceeded(cSess.ConnSettings); exceeded {
		base.Warn("流量配额已超，拒绝连接:", username, "used:", used, "quota:", cSess.ConnSettings.TrafficQuota)
		s.manager.pools.Release(ip, ip6, macAddr)
		s.manager.limiter.LimitClient(username, true)
		return nil
	}

	if cSess.ConnSettings.Bandwidth > 0 {
		cSess.Limit = NewLimitRater(cSess.ConnSettings.Bandwidth)
	}
	if cSess.ConnSettings.BandwidthUp > 0 {
		cSess.LimitUp = NewLimitRater(cSess.ConnSettings.BandwidthUp)
	}
	if cSess.ConnSettings.EnableFakeDNS {
		cSess.FakeDNS = s.manager.fakeDNSManager()
	}
	cSess.rateWg.Add(1)
	go cSess.ratePeriod()

	s.mux.Lock()
	s.MacAddr = macAddr
	s.IsActive = true
	s.CSess = cSess
	s.mux.Unlock()
	return cSess
}

// 记录登出原因。只有首次设置生效
func (cs *ConnSession) SetLogoutCode(code uint8) {
	// code+1 存储，使零值可区分「未设置」与 UserLogoutLose(0)
	cs.userLogoutCode.CompareAndSwap(0, uint32(code)+1)
}

// 返回登出原因码，未设置过则返回 UserLogoutLose
func (cs *ConnSession) LogoutCode() uint8 {
	v := cs.userLogoutCode.Load()
	if v == 0 {
		return userLogoutLose
	}
	return uint8(v - 1)
}

func (cs *ConnSession) Close() {
	cs.closeOnce.Do(func() {
		base.Debug("closeOnce:", cs.IpAddr)

		// 在 conn.Close() 之前下发，连接关闭后帧发不出去
		if cs.beforeClose != nil {
			if cs.reconfigure {
				cs.beforeClose(PTypeReconfigure, 0)
			} else if notifyDisconnect(cs.LogoutCode()) {
				cs.beforeClose(PTypeDisconnect, DisconnectReasonInvalid)
			}
		}

		cs.Sess.mux.Lock()
		loginTime := cs.Sess.LastLogin
		close(cs.CloseChan)
		cs.Sess.IsActive = false
		cs.Sess.LastLogin = time.Now()
		cs.Sess.CSess = nil
		cs.Sess.mux.Unlock()

		dSess := cs.GetDtlsSession()
		if dSess != nil {
			dSess.Close()
		}

		cs.Sess.manager.pools.Release(cs.IpAddr, cs.IpAddr6, cs.Sess.MacAddr)
		cs.Sess.manager.limiter.LimitClient(cs.Username, true)
		cs.rateWg.Wait() // 确保 ratePeriod 退出后再结算，避免流量丢失
		cs.payloadChannels()
		cs.flushBandwidth()
		cs.settleTraffic()
		cs.Sess.manager.addUserActLog(cs, loginTime)
	})
}

// 本连接的 v6 网关；组池未配置 v6 段时回退全局池（客户端 v6 从全局池分配）
func (cs *ConnSession) V6Gateway() net.IP {
	if cs.IpPool != nil && cs.IpPool.Ipv6Gateway != nil {
		return cs.IpPool.Ipv6Gateway
	}
	return cs.Sess.manager.pools.Global.Ipv6Gateway
}

// 经所属管理器按登出码关闭本连接会话
func (cs *ConnSession) CloseSess(code ...uint8) {
	cs.Sess.manager.CloseSess(cs.Sess.Token, code...)
}

// 回收三通道残留 Payload，避免会话关闭时 sync.Pool 缓冲随 goroutine 退出而流失（池泄漏）
func (cs *ConnSession) payloadChannels() {
	pool := Payloads
	drain := func(ch chan *Payload) {
		for {
			select {
			case pl := <-ch:
				if pl != nil {
					pool.PutPayload(pl)
				}
			default:
				return
			}
		}
	}
	drain(cs.PayloadIn)
	drain(cs.PayloadOutCstp)
	drain(cs.PayloadOutDtls)
}

// 创建dtls链接
func (cs *ConnSession) NewDtlsConn() *DtlsSession {
	cs.Sess.mux.RLock()
	defer cs.Sess.mux.RUnlock()
	if !cs.Sess.IsActive {
		return nil
	}

	cs.dtlsMu.Lock()
	defer cs.dtlsMu.Unlock()
	ds := cs.dSess.Load().(*DtlsSession)
	if atomic.LoadInt32(&ds.isActive) > 0 {
		return nil // 已有活跃 DTLS 连接
	}

	dSess := &DtlsSession{
		isActive:  1,
		CloseChan: make(chan struct{}),
		closeOnce: sync.Once{},
		IpAddr:    cs.IpAddr,
	}
	cs.dSess.Store(dSess)
	atomic.StoreInt32(&ds.isActive, -1)
	return dSess
}

// 绑定 DTLS 远端地址（首次握手时调用）
func (ds *DtlsSession) BindAddr(addr net.Addr) {
	if ds.boundAddr == nil {
		ds.boundAddr = addr
	}
}

// 校验 DTLS 远端地址是否与首次握手一致
func (ds *DtlsSession) VerifyAddr(addr net.Addr) bool {
	if ds.boundAddr == nil {
		return true // 未绑定则允许（兼容旧逻辑，首次握手会绑定）
	}
	return ds.boundAddr.String() == addr.String()
}

// 关闭dtls链接
func (ds *DtlsSession) Close() {
	ds.closeOnce.Do(func() {
		base.Debug("closeOnce dtls:", ds.IpAddr)
		atomic.StoreInt32(&ds.isActive, -1)
		close(ds.CloseChan)
	})
}

func (cs *ConnSession) GetDtlsSession() *DtlsSession {
	if cs.dSess == nil || cs.dSess.Load() == nil {
		return nil
	}
	ds := cs.dSess.Load().(*DtlsSession)
	isActive := atomic.LoadInt32(&ds.isActive)
	if isActive > 0 {
		return ds
	}
	return nil
}

const BandwidthPeriodSec = 10 // 流量速率统计周期(秒)
const QuotaCheckSec = 60      // 流量配额检查周期(秒)

func (cs *ConnSession) ratePeriod() {
	defer cs.rateWg.Done()
	tick := time.NewTicker(time.Second * BandwidthPeriodSec)
	defer tick.Stop()
	var quotaTick int
	var policyTick int

	for {
		select {
		case <-cs.CloseChan:
			cs.flushBandwidth()
			return
		case <-tick.C:
		}

		// 速率统计：清零本周期计数，更新每秒速率，累加会话总量
		cs.flushBandwidth()

		if cs.ConnSettings != nil && cs.manager.policy != nil {
			policyTick++
			if policyTick*BandwidthPeriodSec >= QuotaCheckSec {
				policyTick = 0
				if cs.manager.policy.Outdated(cs.Username, cs.ConnSettings) {
					base.Warn("策略已变更，强制下线:", cs.Username)
					base.SafeGo(func() { cs.CloseSess(UserLogoutPolicy) })
					return
				}
			}
		}

		// 配额检查：独立周期（QuotaCheckSec），减少 Engine 压力
		if cs.ConnSettings == nil || cs.ConnSettings.TrafficQuota <= 0 {
			continue
		}
		quotaTick++
		if quotaTick*BandwidthPeriodSec < QuotaCheckSec {
			continue
		}
		quotaTick = 0
		cs.settleTraffic()
		if exceeded, _ := cs.manager.data.Policies.SessionQuotaExceeded(cs.ConnSettings); exceeded {
			base.Warn("流量配额超限，强制下线:", cs.Username)
			base.SafeGo(func() { cs.CloseSess(userLogoutQuota) }) // 异步避免死锁
			return
		}
	}
}

func (cs *ConnSession) flushBandwidth() {
	up := cs.BandwidthUp.Swap(0)
	down := cs.BandwidthDown.Swap(0)
	cs.BandwidthUpPeriod.Swap(up / BandwidthPeriodSec)
	cs.BandwidthDownPeriod.Swap(down / BandwidthPeriodSec)
	cs.traffic.Add(up, down)
}

// 把未入库的流量写回 Engine，CAS 保证并发安全
func (cs *ConnSession) settleTraffic() {
	if cs.ConnSettings == nil || cs.ConnSettings.TrafficQuota <= 0 {
		return
	}
	cs.traffic.Settle(tokenOf(cs), periodOf(cs), cs.Username, cs.manager.data.Policies)
}

const defaultMtu = 1460

func (cs *ConnSession) SetMtu(mtu string) {
	maxMtu := defaultMtu
	if cfgMtu := base.GetCfg().Mtu; cfgMtu > 0 {
		maxMtu = cfgMtu
	}

	cs.Sess.mux.Lock()
	defer cs.Sess.mux.Unlock()
	cs.Mtu = maxMtu

	mi, err := strconv.Atoi(mtu)
	if err == nil && mi >= 100 && mi < maxMtu {
		cs.Mtu = mi
	}
	if base.GetCfg().Ipv6CIDR != "" && cs.Mtu < 1280 {
		base.Warn("链路 MTU=", cs.Mtu, " 低于 IPv6 要求下限 1280，已自动上调到 1280")
		cs.Mtu = 1280
	}
}

func (cs *ConnSession) SetIfName(name string) {
	cs.Sess.mux.Lock()
	defer cs.Sess.mux.Unlock()
	cs.IfName = name
}

func (cs *ConnSession) RateLimit(byt int, isUp bool) error {
	if isUp {
		cs.BandwidthUp.Add(uint64(byt))
		if cs.LimitUp != nil {
			return cs.LimitUp.Wait(byt)
		}
		return nil
	}
	cs.BandwidthDown.Add(uint64(byt))
	if cs.Limit == nil {
		return nil
	}
	return cs.Limit.Wait(byt)
}

func (cs *ConnSession) SetPickCmp(cate, encoding string) (string, bool) {
	var cmpName string
	if !base.GetCfg().Compression {
		return cmpName, false
	}
	var cmp CmpEncoding
	switch {
	case strings.Contains(encoding, "lzs"):
		cmpName = "lzs"
		cmp = LzsgoCmp{}
	default:
		return cmpName, false
	}
	if cate == "cstp" {
		cs.CstpPickCmp = cmp
	} else {
		cs.DtlsPickCmp = cmp
	}
	return cmpName, true
}

func (m *SessionManager) SToken2Sess(stoken string) *Session {
	stoken = strings.TrimSpace(stoken)
	sarr := strings.SplitN(stoken, "@", 2)
	if len(sarr) != 2 || sarr[1] == "" {
		return nil
	}

	return m.Token2Sess(sarr[1])
}

func (m *SessionManager) Token2Sess(token string) *Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[token]
}

func (m *SessionManager) Dtls2Sess(did string) *Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	token := m.dtlsIds[did]
	return m.sessions[token]
}

func (m *SessionManager) Dtls2CSess(did string) *ConnSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	token := m.dtlsIds[did]
	sess := m.sessions[token]
	if sess == nil {
		return nil
	}

	sess.mux.RLock()
	defer sess.mux.RUnlock()
	return sess.CSess
}

func (m *SessionManager) Dtls2Resume(did string) (string, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	token := m.dtlsIds[did]
	sess := m.sessions[token]
	if sess == nil {
		return "", ""
	}

	sess.mux.RLock()
	defer sess.mux.RUnlock()
	if sess.CSess == nil {
		return "", ""
	}
	return sess.CSess.MasterSecret, sess.CSess.CipherSuite
}

func (m *SessionManager) CloseSess(token string, code ...uint8) {
	m.mu.Lock()
	sess, ok := m.sessions[token]
	if !ok {
		m.mu.Unlock()
		return
	}

	// 配置变更对专属客户端发重连帧：保留 session，客户端带原 token 回来取新配置
	reconfigure := false
	if len(code) > 0 && isConfigChange(code[0]) {
		sess.mux.RLock()
		cs := sess.CSess
		reconfigure = cs != nil && cs.customClient
		sess.mux.RUnlock()
	}
	if reconfigure {
		m.mu.Unlock()
		sess.connMu.Lock()
		if cs := sess.connection(); cs != nil {
			cs.SetLogoutCode(code[0])
			cs.reconfigure = true
			cs.Close()
		}
		sess.connMu.Unlock()
		return
	}

	delete(m.sessions, token)
	delete(m.dtlsIds, sess.DtlsSid)
	m.mu.Unlock()
	m.events.Closed(token)

	sess.connMu.Lock()
	defer sess.connMu.Unlock()
	cs := sess.connection()
	if cs != nil {
		if len(code) > 0 {
			cs.SetLogoutCode(code[0])
		}
		cs.Close()
		return
	}
	m.addUserActLogBySess(sess, code...)
}

func (m *SessionManager) CloseCSess(token string) {
	m.mu.RLock()
	sess, ok := m.sessions[token]
	m.mu.RUnlock()
	if !ok {
		return
	}

	sess.connMu.Lock()
	defer sess.connMu.Unlock()
	if cs := sess.connection(); cs != nil {
		cs.Close()
	}
}

func (m *SessionManager) DelSessByStoken(stoken string) {
	stoken = strings.TrimSpace(stoken)
	sarr := strings.SplitN(stoken, "@", 2)
	if len(sarr) != 2 || sarr[1] == "" {
		return
	}
	m.CloseSess(sarr[1], userLogoutBanner)
}

// 关闭全部会话，服务停机时调用以完成流量结算与登出审计
func (m *SessionManager) CloseAll() {
	tokens := []string{}
	m.Range(func(v *Session) {
		v.mux.RLock()
		token := v.Token
		v.mux.RUnlock()
		tokens = append(tokens, token)
	})
	for _, token := range tokens {
		m.CloseSess(token, UserLogout)
	}
}

// 关闭指定用户的全部会话
func (m *SessionManager) CloseUserSessions(username string, code ...uint8) {
	username = strings.TrimSpace(username)
	if username == "" {
		return
	}

	tokens := []string{}
	m.Range(func(v *Session) {
		v.mux.RLock()
		matched := v.Username == username
		v.mux.RUnlock()
		if matched {
			tokens = append(tokens, v.Token)
		}
	})

	for _, token := range tokens {
		m.CloseSess(token, code...)
	}
}

// 关闭指定组的会话；personal 中的用户跳过（其使用个人策略，不受组策略变更影响）
func (m *SessionManager) CloseGroupSessions(group string, personal map[string]struct{}, code ...uint8) {
	group = strings.TrimSpace(group)
	if group == "" {
		return
	}
	tokens := []string{}
	m.Range(func(v *Session) {
		v.mux.RLock()
		_, skip := personal[v.Username]
		matched := v.Group == group && !skip
		v.mux.RUnlock()
		if matched {
			tokens = append(tokens, v.Token)
		}
	})
	for _, token := range tokens {
		m.CloseSess(token, code...)
	}
}

// 记录用户下线日志，包含登出原因、上下行流量和在线时长
// 记录连接成功审计
func (m *SessionManager) AddUserConnected(cs *ConnSession, remoteAddr, info string) {
	if m == nil || m.data == nil || m.data.Audit == nil || cs == nil {
		return
	}
	groupName := ""
	if cs.ConnSettings != nil {
		groupName = cs.ConnSettings.GroupName
	}
	m.data.Audit.Emit(ActLog{
		Username: cs.Username, Nickname: cs.Nickname, GroupName: groupName,
		IpAddr: cs.IpAddr.String(), RemoteAddr: remoteAddr,
		Status: UserConnected, Info: info,
		DeviceType: cs.Sess.DeviceType, PlatformVersion: cs.Sess.PlatformVersion, Os: cs.Sess.Os,
	}, cs.UserAgent)
}

func (m *SessionManager) addUserActLog(cs *ConnSession, loginTime time.Time) {
	if m.data == nil || m.data.Audit == nil {
		return
	}
	audit := m.data.Audit
	info := audit.LogoutReason(cs.LogoutCode())
	duration := time.Since(loginTime)
	up, down := cs.traffic.Total()
	info = fmt.Sprintf("%s | 上行:%s 下行:%s | 在线:%s", info,
		utils.HumanByte(up), utils.HumanByte(down), formatDuration(duration))
	audit.Emit(ActLog{
		Username: cs.Sess.Username, GroupName: cs.Sess.Group,
		IpAddr: cs.IpAddr.String(), RemoteAddr: cs.RemoteAddr,
		DeviceType: cs.Sess.DeviceType, PlatformVersion: cs.Sess.PlatformVersion,
		Os: cs.Sess.Os, Status: userLogout, Info: info,
	}, cs.UserAgent)
}

func (m *SessionManager) addUserActLogBySess(sess *Session, code ...uint8) {
	if m.data == nil || m.data.Audit == nil {
		return
	}
	audit := m.data.Audit
	var reason uint8 = userLogoutBanner
	if len(code) > 0 {
		reason = code[0]
	}
	audit.Emit(ActLog{
		Username: sess.Username, GroupName: sess.Group,
		RemoteAddr: sess.RemoteAddr, DeviceType: sess.DeviceType,
		PlatformVersion: sess.PlatformVersion, Os: sess.Os,
		Status: userLogout, Info: audit.LogoutReason(reason),
	}, sess.UserAgent)
}

// 将时长格式化为可读字符串
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh%dm", h, m)
}

// 返回当前会话管理器所属节点标识
func tokenOf(cs *ConnSession) string {
	if cs == nil || cs.Sess == nil {
		return ""
	}
	return cs.Sess.Token
}

func periodOf(cs *ConnSession) string {
	if cs == nil || cs.ConnSettings == nil {
		return ""
	}
	return cs.ConnSettings.TrafficPeriod
}
