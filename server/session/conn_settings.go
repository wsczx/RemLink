package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net"
)

const (
	aclAllow = "allow"
	aclAll   = "all"
)

// DNS/路由条目
type RouteEntry struct {
	Val    string
	IpMask string
}

// ACL 规则
type AclRule struct {
	Action   string
	Protocol string
	IpProto  int
	Val      string
	Port     string
	Ports    map[uint16]int8
	IpNet    *net.IPNet
}

// 建连所需用户字段
type SessionUser struct {
	Nickname    string
	Mtu         int
	TrafficUsed int64
	Groups      []string
	Status      int8
}

// 建连所需组字段
type SessionGroup struct {
	Id            int
	Name          string
	PolicyId      int
	ClientCidr    string
	ClientStart   string
	ClientEnd     string
	ClientGateway string
	ClientCidr6   string
	OutDev        string
	SplitDns      []RouteEntry
}

// 数据面只读策略快照
type ConnSettings struct {
	Username      string
	GroupId       int
	GroupName     string
	PolicyVersion string
	OutDev        string

	AllowLan         bool
	RouteInclude     []RouteEntry
	RouteExclude     []RouteEntry
	DsExcludeDomains string
	DsIncludeDomains string
	SplitDns         []RouteEntry
	ClientDns        []RouteEntry
	LinkAcl          []AclRule

	Bandwidth     int
	BandwidthUp   int
	TrafficQuota  int64
	TrafficReset  string
	TrafficPeriod string
	EnableFakeDNS bool
	PreferIPv6    bool

	FakeDNSUpstream   string
	FakeDNSIncludeSet map[string]struct{}
	FakeDNSExcludeSet map[string]struct{}
}

func (s *ConnSettings) ComputePolicyVersion() string {
	if s == nil {
		return ""
	}
	snapshot := *s
	snapshot.PolicyVersion = ""
	snapshot.TrafficPeriod = ""
	snapshot.Username = ""
	snapshot.GroupId = 0
	snapshot.GroupName = ""
	b, err := json.Marshal(snapshot)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// 返回 FakeDNS 上游地址
func (s *ConnSettings) UpstreamDNS() string {
	if s.FakeDNSUpstream != "" {
		return s.FakeDNSUpstream
	}
	if len(s.ClientDns) > 0 {
		return s.ClientDns[0].Val
	}
	return "8.8.8.8"
}

// 登出原因码，与存储层保持一致
const (
	UserLogout        = 3
	UserLogoutLose    = 0
	UserLogoutBanner  = 1
	UserLogoutClient  = 2
	UserLogoutTimeout = 3
	UserLogoutAdmin   = 4
	UserLogoutExpire  = 5
	UserLogoutQuota   = 8
	UserLogoutReconn  = 9
	UserLogoutLink    = 10
	UserLogoutTunErr  = 11
)

const (
	UserConnected   = 2
	UserIdleTimeout = 6
)

// 内部别名
const (
	userLogout        = UserLogout
	userLogoutLose    = UserLogoutLose
	userLogoutBanner  = UserLogoutBanner
	userLogoutTimeout = UserLogoutTimeout
	userLogoutExpire  = UserLogoutExpire
	userLogoutQuota   = UserLogoutQuota
	userLogoutReconn  = UserLogoutReconn
)

// 深拷贝快照
func CopyConnSettings(raw *ConnSettings) *ConnSettings {
	if raw == nil {
		return &ConnSettings{}
	}
	s := *raw
	s.RouteInclude = cloneRoutes(raw.RouteInclude)
	s.RouteExclude = cloneRoutes(raw.RouteExclude)
	s.SplitDns = cloneRoutes(raw.SplitDns)
	s.ClientDns = cloneRoutes(raw.ClientDns)
	s.LinkAcl = cloneAclRules(raw.LinkAcl)
	s.FakeDNSIncludeSet = cloneStringSet(raw.FakeDNSIncludeSet)
	s.FakeDNSExcludeSet = cloneStringSet(raw.FakeDNSExcludeSet)
	return &s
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
			ports := make(map[uint16]int8, len(v.Ports))
			maps.Copy(ports, v.Ports)
			dst[i].Ports = ports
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
