package dbdata

import (
	"github.com/wsczx/remlink/session"
)

// 会话用户查询
type SessionUsers struct{}

func (SessionUsers) Get(name string) (session.SessionUser, error) {
	u := &User{}
	if err := Users.GetByUsername(name, u); err != nil {
		return session.SessionUser{}, err
	}
	return session.SessionUser{
		Nickname: u.Nickname, Mtu: u.Mtu, TrafficUsed: u.TrafficUsed, Groups: u.Groups, Status: u.Status,
	}, nil
}

// 会话组查询
type SessionGroups struct{}

func (SessionGroups) Get(name string) (session.SessionGroup, error) {
	g, err := Groups.FindByName(name)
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
type SessionPolicies struct{}

func (SessionPolicies) Get(user, group string) (*session.ConnSettings, error) {
	g, err := Groups.FindByName(group)
	if err != nil {
		return nil, err
	}
	p := Policies.ApplyPolicy(user, g)
	if p == nil {
		return nil, nil
	}
	raw := &session.ConnSettings{
		GroupId: g.Id, GroupName: group, OutDev: g.OutDev,
		AllowLan: p.AllowLan, Bandwidth: p.Bandwidth, BandwidthUp: p.BandwidthUp,
		TrafficQuota: p.TrafficQuota, TrafficReset: p.TrafficReset,
		EnableFakeDNS: p.EnableFakeDNS, PreferIPv6: p.PreferIPv6,
		DsExcludeDomains: p.DsExcludeDomains, DsIncludeDomains: p.DsIncludeDomains,
		RouteInclude: toRouteEntries(p.RouteInclude), RouteExclude: toRouteEntries(p.RouteExclude),
		SplitDns: toRouteEntries(g.SplitDns), ClientDns: toRouteEntries(p.ClientDns),
		LinkAcl:           toAclRules(p.LinkAcl),
		FakeDNSUpstream:   p.FakeDNSUpstream,
		FakeDNSIncludeSet: p.FakeDNSIncludeSet, FakeDNSExcludeSet: p.FakeDNSExcludeSet,
	}
	return session.NewConnSettings(raw), nil
}

func (SessionPolicies) QuotaExceeded(username string, s *session.ConnSettings) (bool, int64) {
	return Policies.QuotaExceeded(username, &Policy{
		TrafficQuota: s.TrafficQuota, TrafficReset: s.TrafficReset,
	})
}

func (SessionPolicies) AddTrafficUsed(username string, delta int64) {
	Policies.AddTrafficUsed(username, delta)
}

func toRouteEntries(src []ValData) []session.RouteEntry {
	dst := make([]session.RouteEntry, len(src))
	for i, v := range src {
		dst[i] = session.RouteEntry{Val: v.Val, IpMask: v.IpMask}
	}
	return dst
}

// 组装会话数据源
func NewSessionSources() *session.Sources {
	return &session.Sources{
		Users:    &SessionUsers{},
		Groups:   &SessionGroups{},
		Policies: &SessionPolicies{},
		Audit:    &SessionAudit{},
		Metrics:  &SessionMetrics{},
		IPMaps:   &SessionIPMaps{},
	}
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
