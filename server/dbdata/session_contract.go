package dbdata

import (
	"github.com/wsczx/remlink/session"
)

// 会话用户查询
type SessionUsers struct{ stores *Stores }

func (s SessionUsers) users() *UserStore {
	if s.stores == nil {
		panic("dbdata session source unbound")
	}
	return s.stores.Users
}

var sessionUserColumns = []string{"username", "nickname", "mtu", "traffic_used"}

func sessionUser(u *User) session.SessionUser {
	return session.SessionUser{
		Nickname: u.Nickname, Mtu: u.Mtu, TrafficUsed: u.TrafficUsed,
	}
}

func (s SessionUsers) Get(name string) (session.SessionUser, error) {
	u := &User{}
	if err := s.users().GetByUsername(name, u); err != nil {
		return session.SessionUser{}, err
	}
	return sessionUser(u), nil
}

func (s SessionUsers) GetMany(names []string) (map[string]session.SessionUser, error) {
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
	var users []User
	if err := s.users().database().Engine().In("username", unique).
		Cols(sessionUserColumns...).
		Find(&users); err != nil {
		return out, err
	}
	for _, u := range users {
		out[u.Username] = sessionUser(&u)
	}
	return out, nil
}

// 会话组查询
type SessionGroups struct{ stores *Stores }

func (s SessionGroups) groups() *GroupStore {
	if s.stores == nil {
		panic("dbdata session source unbound")
	}
	return s.stores.Groups
}

func (s SessionGroups) Get(name string) (session.SessionGroup, error) {
	g, err := s.groups().FindByName(name)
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

// 会话策略查询
type SessionPolicies struct{ stores *Stores }

func (s SessionPolicies) groups() *GroupStore {
	if s.stores == nil {
		panic("dbdata session source unbound")
	}
	return s.stores.Groups
}

func (s SessionPolicies) users() *UserStore {
	if s.stores == nil {
		panic("dbdata session source unbound")
	}
	return s.stores.Users
}

func (s SessionPolicies) policies() *PolicyStore {
	if s.stores == nil {
		panic("dbdata session source unbound")
	}
	return s.stores.Policies
}

func (s SessionPolicies) Get(user, group string) (*session.ConnSettings, error) {
	g, err := s.groups().FindByName(group)
	if err != nil {
		return nil, err
	}
	p := s.policies().ApplyPolicy(user, g)
	if p == nil {
		return nil, nil
	}
	u := &User{}
	_ = s.users().GetByUsername(user, u)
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

func trafficPeriod(u *User) string {
	if u == nil {
		return ""
	}
	if u.TrafficResetAt != nil {
		return u.TrafficResetAt.UTC().Format("20060102150405")
	}
	return "none"
}

func (s SessionPolicies) QuotaExceeded(c *session.ConnSettings) (bool, int64) {
	if c == nil {
		return false, 0
	}
	return s.policies().QuotaExceeded(c.Username, &Policy{
		TrafficQuota: c.TrafficQuota, TrafficReset: c.TrafficReset,
	})
}

func (s SessionPolicies) AddSettlement(sessionToken, period, username string, cursor, delta int64) error {
	return s.policies().AddSettlement(sessionToken, period, username, cursor, delta)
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

// 组装会话数据源
func NewSessionSources(stores *Stores, nodeID ...string) *session.Sources {
	return &session.Sources{
		Users:    &SessionUsers{stores: stores},
		Groups:   &SessionGroups{stores: stores},
		Policies: &SessionPolicies{stores: stores},
		Audit:    newSessionAudit(stores.DB),
		Metrics:  newSessionMetrics(stores.DB, nodeID...),
		IPMaps:   &SessionIPMaps{stores: stores},
	}
}
