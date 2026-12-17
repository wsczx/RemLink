package dbdata

import (
	"strconv"
	"time"

	"github.com/wsczx/remlink/session"
)

func (st *Users) SessionUser(name string) (session.SessionUser, error) {
	u := &User{}
	if err := st.GetByUsername(name, u); err != nil {
		return session.SessionUser{}, err
	}
	return sessionUser(u), nil
}

func (st *Users) GetMany(names []string) (map[string]session.SessionUser, error) {
	out := make(map[string]session.SessionUser)
	seen := make(map[string]struct{}, len(names))
	unique := make([]string, 0, len(names))
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		unique = append(unique, name)
	}
	if len(unique) == 0 {
		return out, nil
	}
	users, err := st.FindIn("username", unique, sessionUserColumns...)
	if err != nil {
		return out, err
	}
	for _, u := range users {
		out[u.Username] = sessionUser(&u)
	}
	return out, nil
}

var sessionUserColumns = []string{"username", "nickname", "mtu", "traffic_used"}

func sessionUser(u *User) session.SessionUser {
	return session.SessionUser{
		Nickname: u.Nickname, Mtu: u.Mtu, TrafficUsed: u.TrafficUsed,
	}
}

func (st *Groups) SessionGroup(name string) (session.SessionGroup, error) {
	g, err := st.FindByName(name)
	if err != nil {
		return session.SessionGroup{}, err
	}
	return session.SessionGroup{
		Id: g.Id, Name: g.Name, PolicyId: g.PolicyId,
		ClientCidr: g.ClientCidr, ClientStart: g.ClientStart,
		ClientEnd: g.ClientEnd, ClientGateway: g.ClientGateway,
		ClientCidr6: g.ClientCidr6, OutDev: g.OutDev,
		SplitDns: toRouteEntries(g.SplitDns),
	}, nil
}

func (st *Policies) SessionPolicy(user, group string) (*session.ConnSettings, error) {
	g, err := st.groups().FindByName(group)
	if err != nil {
		return nil, err
	}
	p := st.ApplyPolicy(user, g)
	if p == nil {
		return nil, nil
	}
	u := &User{}
	_ = st.users().GetByUsername(user, u)
	raw := &session.ConnSettings{
		Username: user, GroupId: g.Id, GroupName: group,
		OutDev:   g.OutDev,
		AllowLan: p.AllowLan, Bandwidth: p.Bandwidth, BandwidthUp: p.BandwidthUp,
		TrafficQuota: p.TrafficQuota, TrafficReset: p.TrafficReset,
		TrafficPeriod: trafficPeriod(u),
		EnableFakeDNS: p.EnableFakeDNS, PreferIPv6: p.PreferIPv6,
		DsExcludeDomains: p.DsExcludeDomains, DsIncludeDomains: p.DsIncludeDomains,
		RouteInclude: toRouteEntries(p.RouteInclude), RouteExclude: toRouteEntries(p.RouteExclude),
		SplitDns: toRouteEntries(g.SplitDns), ClientDns: toRouteEntries(p.ClientDns),
		LinkAcl:           toAclRules(p.LinkAcl),
		FakeDNSUpstream:   p.FakeDNSUpstream,
		FakeDNSIncludeSet: p.FakeDNSIncludeSet, FakeDNSExcludeSet: p.FakeDNSExcludeSet,
	}
	raw.PolicyVersion = raw.ComputePolicyVersion()
	return session.CopyConnSettings(raw), nil
}

func (st *Policies) groups() *Groups { return st.db.Groups }
func (st *Policies) users() *Users   { return st.db.Users }

func trafficPeriod(u *User) string {
	if u == nil {
		return ""
	}
	if u.TrafficResetAt != nil {
		return u.TrafficResetAt.UTC().Format("20060102150405")
	}
	return "none"
}

func (st *Policies) SessionQuotaExceeded(c *session.ConnSettings) (bool, int64) {
	if c == nil {
		return false, 0
	}
	return st.QuotaExceeded(c.Username, &Policy{
		TrafficQuota: c.TrafficQuota, TrafficReset: c.TrafficReset,
	})
}

func toRouteEntries(src []ValData) []session.RouteEntry {
	dst := make([]session.RouteEntry, len(src))
	for i, v := range src {
		dst[i] = session.RouteEntry{Val: v.Val, IpMask: v.IpMask}
	}
	return dst
}

func toAclRules(src []GroupLinkAcl) []session.AclRule {
	dst := make([]session.AclRule, len(src))
	for i, v := range src {
		dst[i] = session.AclRule{
			Action: v.Action, Protocol: v.Protocol, IpProto: int(v.IpProto),
			Val: v.Val, Port: v.Port, Ports: v.Ports, IpNet: v.IpNet,
		}
	}
	return dst
}

func (ua *UserActLogs) Emit(log session.ActLog, userAgent string) {
	ua.Add(UserActLog{
		Username: log.Username, Nickname: log.Nickname, GroupName: log.GroupName,
		IpAddr: log.IpAddr, RemoteAddr: log.RemoteAddr, Os: log.Os,
		DeviceType: log.DeviceType, PlatformVersion: log.PlatformVersion,
		Status: log.Status, Info: log.Info,
	}, userAgent)
}

func (ua *UserActLogs) LogoutReason(code uint8) string {
	return ua.GetInfoOpsById(code)
}

// Stats 同时承担会话统计投递契约
func (s *Stats) Update(save bool, sample session.StatsSample) {
	at := time.Unix(sample.At, 0)
	n, _ := strconv.Atoi(sample.Online)
	nodeID := sample.NodeID
	if nodeID == "" {
		s.nodeIDMu.RLock()
		nodeID = s.nodeID
		s.nodeIDMu.RUnlock()
	}
	so := StatsOnline{NodeID: nodeID, Num: n, NumGroups: sample.NumGroups, CreatedAt: at}
	sn := StatsNetwork{
		NodeID: nodeID, Up: sample.Up, Down: sample.Down, UpGroups: sample.UpGroups, DownGroups: sample.DownGroups, CreatedAt: at,
	}
	sc := StatsCpu{NodeID: nodeID, Percent: sample.CpuPercent, CreatedAt: at}
	sm := StatsMem{NodeID: nodeID, Percent: sample.MemPercent, CreatedAt: at}
	s.SetRealTime("online", so)
	s.SetRealTime("network", sn)
	s.SetRealTime("cpu", sc)
	s.SetRealTime("mem", sm)
	if save {
		s.SaveStatsInfo(so, sn, sc, sm)
	}
}

func (s *Stats) SetNodeID(id string) {
	s.nodeIDMu.Lock()
	s.nodeID = id
	s.nodeIDMu.Unlock()
}

// 组装会话数据源
func NewSessionData(db *DB, nodeID ...string) *session.Data {
	if db == nil {
		return &session.Data{}
	}
	if len(nodeID) > 0 && nodeID[0] != "" {
		db.Stats.SetNodeID(nodeID[0])
	}
	return &session.Data{
		Users:    db.Users,
		Groups:   db.Groups,
		Policies: db.Policies,
		Audit:    db.UserActLogs,
		Metrics:  db.Stats,
		IPMaps:   db.IpMaps,
	}
}

var (
	_ session.Users                  = (*Users)(nil)
	_ session.UsersBatch             = (*Users)(nil)
	_ session.Groups                 = (*Groups)(nil)
	_ session.Policies               = (*Policies)(nil)
	_ session.Audit                  = (*UserActLogs)(nil)
	_ session.Metrics                = (*Stats)(nil)
	_ session.IPMaps                 = (*IpMaps)(nil)
	_ interface{ SetNodeID(string) } = (*Stats)(nil)
)
