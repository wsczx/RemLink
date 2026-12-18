package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
	"time"
)

// DNS/路由条目；Note 仅管理端展示，不参与运行时匹配
type RouteEntry struct {
	Val    string `json:"val"`
	IpMask string `json:"ip_mask"`
	Note   string `json:"note"`
}

// ACL 规则；Note 仅管理端展示，不参与运行时匹配
type AclRule struct {
	Action   string          `json:"action"`
	Protocol string          `json:"protocol"`
	IpProto  int             `json:"ip_protocol"`
	Val      string          `json:"val"`
	Port     string          `json:"port"`
	Ports    map[uint16]int8 `json:"-"`
	IpNet    *net.IPNet      `json:"ip_net"`
	Note     string          `json:"note"`
}

// 策略字段唯一定义：dbdata.Policy 与 ConnSettings 都是它的别名
type PolicyRules struct {
	Id   int    `json:"id" xorm:"pk autoincr not null"`
	Name string `json:"name" xorm:"varchar(60) not null unique"`
	Note string `json:"note" xorm:"varchar(255)"`

	AllowLan         bool         `json:"allow_lan" xorm:"Bool"`
	ClientDns        []RouteEntry `json:"client_dns" xorm:"Text"`
	RouteInclude     []RouteEntry `json:"route_include" xorm:"Text"`
	RouteExclude     []RouteEntry `json:"route_exclude" xorm:"Text"`
	DsExcludeDomains string       `json:"ds_exclude_domains" xorm:"Text"`
	DsIncludeDomains string       `json:"ds_include_domains" xorm:"Text"`
	LinkAcl          []AclRule    `json:"link_acl" xorm:"Text"`
	Bandwidth        int          `json:"bandwidth" xorm:"Int"`
	BandwidthUp      int          `json:"bandwidth_up" xorm:"Int"`
	TrafficQuota     int64        `json:"traffic_quota" xorm:"BigInt"`
	TrafficReset     string       `json:"traffic_reset" xorm:"varchar(10)"`

	EnableFakeDNS   bool   `json:"enable_fakedns" xorm:"Bool"`
	FakeDNSUpstream string `json:"fake_dns_upstream" xorm:"varchar(20)"`
	FakeDNSInclude  string `json:"fake_dns_include" xorm:"LongText"`
	FakeDNSExclude  string `json:"fake_dns_exclude" xorm:"LongText"`
	PreferIPv6      bool   `json:"prefer_ipv6" xorm:"Bool"`
	DisableDTLS     bool   `json:"disable_dtls" xorm:"Bool"` // 全局开启 DTLS 时个别策略强制走 TCP

	FakeDNSIncludeSet map[string]struct{} `json:"-" xorm:"-"`
	FakeDNSExcludeSet map[string]struct{} `json:"-" xorm:"-"`

	DomainAllow    string              `json:"domain_allow" xorm:"Text"`
	DomainDeny     string              `json:"domain_deny" xorm:"Text"`
	DomainAllowSet map[string]struct{} `json:"-" xorm:"-"`
	DomainDenySet  map[string]struct{} `json:"-" xorm:"-"`

	Status    int8      `json:"status" xorm:"Int default 1"`
	CreatedAt time.Time `json:"created_at" xorm:"DateTime created"`
	UpdatedAt time.Time `json:"updated_at" xorm:"DateTime updated"`

	Username      string       `json:"-" xorm:"-"`
	GroupId       int          `json:"-" xorm:"-"`
	GroupName     string       `json:"-" xorm:"-"`
	OutDev        string       `json:"-" xorm:"-"`
	SplitDns      []RouteEntry `json:"-" xorm:"-"`
	TrafficPeriod string       `json:"-" xorm:"-"`
	PolicyVersion string       `json:"-" xorm:"-"`
}

// 会话侧周期性策略检查
func (s *PolicyRules) ComputePolicyVersion() string {
	if s == nil {
		return ""
	}
	snapshot := *s
	snapshot.PolicyVersion = ""
	snapshot.TrafficPeriod = ""
	snapshot.Username = ""
	snapshot.GroupId = 0
	snapshot.GroupName = ""
	snapshot.Id = 0
	snapshot.Name = ""
	snapshot.Note = ""
	snapshot.Status = 0
	snapshot.CreatedAt = time.Time{}
	snapshot.UpdatedAt = time.Time{}
	snapshot.FakeDNSInclude = ""
	snapshot.FakeDNSExclude = ""
	snapshot.DomainAllow = ""
	snapshot.DomainDeny = ""
	snapshot.ClientDns = stripRouteNotes(snapshot.ClientDns)
	snapshot.RouteInclude = stripRouteNotes(snapshot.RouteInclude)
	snapshot.RouteExclude = stripRouteNotes(snapshot.RouteExclude)
	snapshot.LinkAcl = stripAclNotes(snapshot.LinkAcl)
	// OutDev/SplitDns/两个域名集合带 json:"-"，改前无 tag 时参与哈希，这里显式补回
	view := struct {
		*PolicyRules
		OutDev            string              `json:"out_dev"`
		SplitDns          []RouteEntry        `json:"split_dns"`
		FakeDNSIncludeSet map[string]struct{} `json:"fake_dns_include_set"`
		FakeDNSExcludeSet map[string]struct{} `json:"fake_dns_exclude_set"`
		DomainAllowSet    map[string]struct{} `json:"domain_allow_set"`
		DomainDenySet     map[string]struct{} `json:"domain_deny_set"`
	}{PolicyRules: &snapshot, OutDev: snapshot.OutDev, SplitDns: stripRouteNotes(snapshot.SplitDns),
		FakeDNSIncludeSet: snapshot.FakeDNSIncludeSet, FakeDNSExcludeSet: snapshot.FakeDNSExcludeSet,
		DomainAllowSet: snapshot.DomainAllowSet, DomainDenySet: snapshot.DomainDenySet}
	b, err := json.Marshal(view)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// 返回 FakeDNS 上游地址
func (s *PolicyRules) UpstreamDNS() string {
	if s.FakeDNSUpstream != "" {
		return s.FakeDNSUpstream
	}
	if len(s.ClientDns) > 0 {
		return s.ClientDns[0].Val
	}
	return "8.8.8.8"
}

func CopyPolicyRules(raw *PolicyRules) *PolicyRules {
	if raw == nil {
		return &PolicyRules{}
	}
	s := *raw
	s.ClientDns = cloneRoutes(raw.ClientDns)
	s.RouteInclude = cloneRoutes(raw.RouteInclude)
	s.RouteExclude = cloneRoutes(raw.RouteExclude)
	s.LinkAcl = cloneAclRules(raw.LinkAcl)
	s.SplitDns = cloneRoutes(raw.SplitDns)
	s.FakeDNSIncludeSet = cloneStringSet(raw.FakeDNSIncludeSet)
	s.FakeDNSExcludeSet = cloneStringSet(raw.FakeDNSExcludeSet)
	s.DomainAllowSet = cloneStringSet(raw.DomainAllowSet)
	s.DomainDenySet = cloneStringSet(raw.DomainDenySet)
	return &s
}

func stripRouteNotes(src []RouteEntry) []RouteEntry {
	dst := make([]RouteEntry, len(src))
	for i, v := range src {
		v.Note = ""
		dst[i] = v
	}
	return dst
}

func stripAclNotes(src []AclRule) []AclRule {
	dst := make([]AclRule, len(src))
	for i, v := range src {
		v.Note = ""
		dst[i] = v
	}
	return dst
}

func cloneRoutes(src []RouteEntry) []RouteEntry {
	if src == nil {
		return nil
	}
	return append([]RouteEntry(nil), src...)
}

func cloneAclRules(src []AclRule) []AclRule {
	if src == nil {
		return nil
	}
	dst := make([]AclRule, len(src))
	for i, v := range src {
		dst[i] = v
		if v.Ports != nil {
			dst[i].Ports = maps.Clone(v.Ports)
		}
		if v.IpNet != nil {
			ipNet := *v.IpNet
			ipNet.IP = append(net.IP(nil), v.IpNet.IP...)
			ipNet.Mask = append(net.IPMask(nil), v.IpNet.Mask...)
			dst[i].IpNet = &ipNet
		}
	}
	return dst
}

func cloneStringSet(src map[string]struct{}) map[string]struct{} {
	if src == nil {
		return nil
	}
	dst := make(map[string]struct{}, len(src))
	for k := range src {
		dst[k] = struct{}{}
	}
	return dst
}
