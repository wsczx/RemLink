package session

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConnSettingsComputePolicyVersion(t *testing.T) {
	ast := assert.New(t)
	settings := &ConnSettings{
		Username:  "user",
		GroupId:   1,
		GroupName: "group",
		OutDev:    "eth0",
		AllowLan:  true,
		RouteInclude: []RouteEntry{
			{Val: "10.0.0.0/8", IpMask: "255.0.0.0"},
		},
		ClientDns:         []RouteEntry{{Val: "1.1.1.1", IpMask: "255.255.255.255"}},
		Bandwidth:         100,
		BandwidthUp:       50,
		TrafficQuota:      1024,
		TrafficReset:      "daily",
		TrafficPeriod:     "20261214000000",
		EnableFakeDNS:     true,
		FakeDNSUpstream:   "1.1.1.1",
		FakeDNSIncludeSet: map[string]struct{}{"example.com": {}},
		FakeDNSExcludeSet: map[string]struct{}{"test.com": {}},
		PreferIPv6:        true,
	}

	first := settings.ComputePolicyVersion()
	ast.NotEmpty(first)
	ast.Equal(first, settings.ComputePolicyVersion())

	settings.PolicyVersion = "from-old-db"
	settings.TrafficPeriod = "20261215000000"
	settings.Username = "other-user"
	settings.GroupId = 2
	settings.GroupName = "other-group"
	ast.Equal(first, settings.ComputePolicyVersion(), "身份和计费字段不应影响策略版本")

	settings.Username = "user"
	settings.GroupId = 1
	settings.GroupName = "group"
	settings.TrafficPeriod = "20261214000000"
	settings.PolicyVersion = ""

	settings.Bandwidth = 200
	ast.NotEqual(first, settings.ComputePolicyVersion())
	settings.Bandwidth = 100

	settings.RouteInclude = append(settings.RouteInclude, RouteEntry{Val: "192.168.0.0/16"})
	ast.NotEqual(first, settings.ComputePolicyVersion())
}

func TestPolicyVersionIgnoresDisplayOnlyFields(t *testing.T) {
	base := &PolicyRules{
		Name: "p", Note: "策略备注", Status: 1,
		Bandwidth: 100,
		ClientDns: []RouteEntry{{Val: "1.1.1.1", Note: "dns备注"}},
		SplitDns:  []RouteEntry{{Val: "split.example"}},
		LinkAcl:   []AclRule{{Action: "allow", Val: "0.0.0.0/0", Note: "acl备注"}},
		Username:  "u", GroupName: "g", TrafficPeriod: "20260101000000",
	}
	first := base.ComputePolicyVersion()

	changed := *CopyPolicyRules(base)
	changed.Note = "改策略备注"
	changed.ClientDns[0].Note = "改dns备注"
	changed.LinkAcl[0].Note = "改acl备注"
	changed.Name = "改名"
	changed.Username = "other"
	changed.GroupName = "other-g"
	changed.TrafficPeriod = "20270202000000"
	assert.Equal(t, first, changed.ComputePolicyVersion(), "展示字段与身份计费字段不应影响策略版本")

	changed.Bandwidth = 200
	assert.NotEqual(t, first, changed.ComputePolicyVersion(), "策略字段变化应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.OutDev = "eth1"
	assert.NotEqual(t, first, changed.ComputePolicyVersion(), "出网网卡变化应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.SplitDns[0].Val = "changed.example"
	assert.NotEqual(t, first, changed.ComputePolicyVersion(), "分割 DNS 变化应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.FakeDNSIncludeSet = map[string]struct{}{"new.example": {}}
	assert.NotEqual(t, first, changed.ComputePolicyVersion(), "FakeDNS 域名集合变化应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.FakeDNSInclude = "仅格式不同 "
	assert.Equal(t, first, changed.ComputePolicyVersion(), "FakeDNS 原始字符串格式变化不应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.SplitDns[0].Note = "改备注"
	changed.ClientDns[0].Note = "改备注"
	assert.Equal(t, first, changed.ComputePolicyVersion(), "条目备注变化不应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.DomainDenySet = map[string]struct{}{"blocked.example": {}}
	assert.NotEqual(t, first, changed.ComputePolicyVersion(), "域名过滤集合变化应影响策略版本")

	changed = *CopyPolicyRules(base)
	changed.DomainDeny = "仅格式不同 "
	assert.Equal(t, first, changed.ComputePolicyVersion(), "域名过滤原始字符串格式变化不应影响策略版本")
}

func TestCopyPolicyRulesDeepCopy(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/8")
	raw := &ConnSettings{
		ClientDns:         []RouteEntry{{Val: "8.8.8.8"}},
		FakeDNSIncludeSet: map[string]struct{}{"example.com": {}},
		DomainDenySet:     map[string]struct{}{"ads.example": {}},
		DomainAllowSet:    map[string]struct{}{"www.ads.example": {}},
		LinkAcl: []AclRule{{
			Action: "allow", IpNet: ipNet,
			Ports: map[uint16]int8{443: 1},
		}},
	}
	s := CopyPolicyRules(raw)
	s.ClientDns[0].Val = "1.1.1.1"
	s.LinkAcl[0].Ports[443] = 0
	s.LinkAcl[0].IpNet.IP[0] = 9
	s.FakeDNSIncludeSet["evil.com"] = struct{}{}
	s.DomainDenySet["evil.com"] = struct{}{}
	s.DomainAllowSet["evil.com"] = struct{}{}

	assert.Equal(t, "8.8.8.8", raw.ClientDns[0].Val)
	assert.Equal(t, int8(1), raw.LinkAcl[0].Ports[443])
	assert.Equal(t, byte(10), raw.LinkAcl[0].IpNet.IP[0])
	_, polluted := raw.FakeDNSIncludeSet["evil.com"]
	assert.False(t, polluted)
	_, polluted = raw.DomainDenySet["evil.com"]
	assert.False(t, polluted)
	_, polluted = raw.DomainAllowSet["evil.com"]
	assert.False(t, polluted)
}
