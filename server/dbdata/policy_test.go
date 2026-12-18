package dbdata

import (
	"encoding/json"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/pkg/utils"
	"github.com/wsczx/remlink/session"
	"xorm.io/xorm"
)

func TestPolicySetAndLoad(t *testing.T) {
	ast := assert.New(t)

	preIpData(t)
	defer closeIpdata()

	p1 := Policy{PolicyRules: session.PolicyRules{Name: "test-p1", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}, DsExcludeDomains: "baidu.com,163.com"}}
	err := testDB(t).Policies.SetPolicy(&p1)
	ast.Nil(err)

	p2 := Policy{PolicyRules: session.PolicyRules{Name: "test-p2", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}, DsExcludeDomains: "com.cn,qq.com"}}
	err = testDB(t).Policies.SetPolicy(&p2)
	ast.Nil(err)

	route := []ValData{{Val: "192.168.1.0/24"}}
	p3 := Policy{PolicyRules: session.PolicyRules{Name: "test-p3", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}, RouteInclude: route, DsExcludeDomains: "com.cn,qq.com"}}
	err = testDB(t).Policies.SetPolicy(&p3)
	ast.Nil(err)
	ast.Equal(p3.RouteInclude[0].IpMask, "192.168.1.0/255.255.255.0")

	route2 := []ValData{{Val: "192.168.2.0/24"}}
	p4 := Policy{PolicyRules: session.PolicyRules{Name: "test-p4", Status: 1, ClientDns: []ValData{{Val: "114.114.114.114"}}, RouteInclude: route2, RouteExclude: route2, DsIncludeDomains: "com.cn,qq.com"}}
	err = testDB(t).Policies.SetPolicy(&p4)
	ast.Nil(err)
	ast.Equal(p4.RouteExclude[0].IpMask, "192.168.2.0/255.255.255.0")

	pAll := []string{"test-p1", "test-p2", "test-p3", "test-p4"}
	for _, name := range pAll {
		pt := &Policy{}
		err := testDB(t).Policies.ByName(name, pt)
		ast.Nil(err)
		ast.NotEqual(pt.Id, 0)
		ast.Equal(name, pt.Name)
	}
}

func TestPolicyTrafficQuotaValidate(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	err := testDB(t).Policies.SetPolicy(&Policy{PolicyRules: session.PolicyRules{Name: "t-q1", Status: 1, TrafficQuota: -1, ClientDns: []ValData{{Val: "8.8.8.8"}}}})
	ast.NotNil(err)
	ast.Contains(err.Error(), "流量配额不能小于0")

	err = testDB(t).Policies.SetPolicy(&Policy{PolicyRules: session.PolicyRules{Name: "t-q2", Status: 1, BandwidthUp: -1, ClientDns: []ValData{{Val: "8.8.8.8"}}}})
	ast.NotNil(err)
	ast.Contains(err.Error(), "上行带宽")

	err = testDB(t).Policies.SetPolicy(&Policy{PolicyRules: session.PolicyRules{Name: "t-q3", Status: 1, TrafficQuota: 1024, TrafficReset: "yearly", ClientDns: []ValData{{Val: "8.8.8.8"}}}})
	ast.NotNil(err)
	ast.Contains(err.Error(), "重置周期")

	p := &Policy{PolicyRules: session.PolicyRules{Name: "t-q4", Status: 1, TrafficQuota: 1024, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	err = testDB(t).Policies.SetPolicy(p)
	ast.Nil(err)
	ast.Equal("monthly", p.TrafficReset)

	p0 := &Policy{PolicyRules: session.PolicyRules{Name: "t-q5", Status: 1, TrafficQuota: 0, TrafficReset: "daily", ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	err = testDB(t).Policies.SetPolicy(p0)
	ast.Nil(err)
	ast.Equal("", p0.TrafficReset)
}

func TestNextTrafficReset(t *testing.T) {
	ast := assert.New(t)

	t1 := time.Date(2026, 7, 5, 13, 0, 0, 0, time.Local)
	next := nextTrafficReset("daily", t1)
	ast.Equal(time.Date(2026, 7, 6, 0, 0, 0, 0, time.Local), next)

	t2 := time.Date(2026, 7, 5, 13, 0, 0, 0, time.Local)
	next = nextTrafficReset("weekly", t2)
	ast.Equal(time.Date(2026, 7, 6, 0, 0, 0, 0, time.Local), next)

	t3 := time.Date(2026, 7, 6, 13, 0, 0, 0, time.Local)
	next = nextTrafficReset("weekly", t3)
	ast.Equal(time.Date(2026, 7, 13, 0, 0, 0, 0, time.Local), next)

	t4 := time.Date(2026, 7, 5, 13, 0, 0, 0, time.Local)
	next = nextTrafficReset("monthly", t4)
	ast.Equal(time.Date(2026, 8, 1, 0, 0, 0, 0, time.Local), next)

	next = nextTrafficReset("unknown", t4)
	ast.True(next.IsZero())
}

// 流量配额检查与累加
func TestQuotaExceededAndAdd(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	pGroup := &Policy{PolicyRules: session.PolicyRules{Name: "q-group-policy", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(pGroup)
	_ = testDB(t).Groups.SetGroup(&Group{Name: "qg1", PolicyId: pGroup.Id, Status: 1})

	u := &User{Username: "quota-user", Groups: []string{"qg1"}, Status: 1, PinCode: "123456"}
	err := testDB(t).Users.SetUser(u)
	ast.Nil(err)

	p := &Policy{PolicyRules: session.PolicyRules{Name: "quota-policy", Status: 1, TrafficQuota: 1000, TrafficReset: "monthly",
		ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	err = testDB(t).Policies.SetPolicy(p)
	ast.Nil(err)

	exceeded, used := testDB(t).Policies.QuotaExceeded("quota-user", p)
	ast.False(exceeded)
	ast.Equal(int64(0), used)
	testDB(t).Policies.AddSettlement("session-a", "period", "quota-user", 500, 500)
	exceeded, used = testDB(t).Policies.QuotaExceeded("quota-user", p)
	ast.False(exceeded)
	ast.Equal(int64(500), used)
	testDB(t).Policies.AddSettlement("session-a-2", "period", "quota-user", 1000, 500)
	exceeded, used = testDB(t).Policies.QuotaExceeded("quota-user", p)
	ast.True(exceeded)
	ast.Equal(int64(1000), used)

	u2 := &User{}
	_ = testDB(t).Users.GetByUsername("quota-user", u2)
	ast.NotNil(u2.TrafficResetAt)
	ast.True(u2.TrafficResetAt.After(time.Now()))

	pNoQuota := &Policy{PolicyRules: session.PolicyRules{Name: "no-quota", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(pNoQuota)
	exceeded, _ = testDB(t).Policies.QuotaExceeded("quota-user", pNoQuota)
	ast.False(exceeded)

	exceeded, _ = testDB(t).Policies.QuotaExceeded("quota-user", nil)
	ast.False(exceeded)

	exceeded, _ = testDB(t).Policies.QuotaExceeded("quota-user", p)
	ast.True(exceeded)
}

// 并发累加安全性
func TestAddTrafficUsedConcurrent(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	pGroup := &Policy{PolicyRules: session.PolicyRules{Name: "conc-group-policy", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(pGroup)
	_ = testDB(t).Groups.SetGroup(&Group{Name: "cg1", PolicyId: pGroup.Id, Status: 1})

	u := &User{Username: "concurrent-user", Groups: []string{"cg1"}, Status: 1, PinCode: "123456"}
	err := testDB(t).Users.SetUser(u)
	ast.Nil(err)

	p := &Policy{PolicyRules: session.PolicyRules{Name: "conc-policy", Status: 1, TrafficQuota: 100000, TrafficReset: "monthly",
		ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(p)

	done := make(chan struct{}, 100)
	for range 100 {
		go func() {
			testDB(t).Policies.AddSettlement(utils.RandomRunes(16), "period", "concurrent-user", 100, 100)
			done <- struct{}{}
		}()
	}
	for range 100 {
		<-done
	}

	u2 := &User{}
	_ = testDB(t).Users.GetByUsername("concurrent-user", u2)
	ast.Equal(int64(10000), u2.TrafficUsed)
}

func TestResetTrafficUsed(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	pGroup := &Policy{PolicyRules: session.PolicyRules{Name: "reset-group-policy", Status: 1, ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(pGroup)
	_ = testDB(t).Groups.SetGroup(&Group{Name: "rg1", PolicyId: pGroup.Id, Status: 1})

	u := &User{Username: "reset-user", Groups: []string{"rg1"}, Status: 1, PinCode: "123456"}
	_ = testDB(t).Users.SetUser(u)

	p := &Policy{PolicyRules: session.PolicyRules{Name: "reset-policy", Status: 1, TrafficQuota: 1000, TrafficReset: "daily",
		ClientDns: []ValData{{Val: "8.8.8.8"}}}}
	_ = testDB(t).Policies.SetPolicy(p)
	testDB(t).Policies.AddSettlement("session-c", "period", "reset-user", 500, 500)

	err := testDB(t).Policies.ResetTrafficUsed("reset-user", p)
	ast.Nil(err)

	u2 := &User{}
	_ = testDB(t).Users.GetByUsername("reset-user", u2)
	ast.Equal(int64(0), u2.TrafficUsed)
	ast.NotNil(u2.TrafficResetAt)

	pastTime := time.Now().Add(-1 * time.Hour)
	_, err = getEngine().Engine().Where("username=?", "reset-user").
		Cols("traffic_reset_at").Update(&User{TrafficResetAt: &pastTime})
	ast.Nil(err)
	testDB(t).Policies.AddSettlement("session-d", "period", "reset-user", 200, 200)

	exceeded, _ := testDB(t).Policies.QuotaExceeded("reset-user", p)
	ast.False(exceeded)

	u3 := &User{}
	_ = testDB(t).Users.GetByUsername("reset-user", u3)
	ast.NotNil(u3.TrafficResetAt)
	ast.True(u3.TrafficResetAt.After(time.Now()))
}

func TestAddTrafficUsedIdempotent(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	policy := &Policy{PolicyRules: session.PolicyRules{Name: "traffic-idempotent-policy", Status: 1, ClientDns: []ValData{{Val: "1.1.1.1"}}}}
	ast.NoError(testDB(t).Policies.SetPolicy(policy))
	group := &Group{Name: "traffic-idempotent", Status: 1, PolicyId: policy.Id}
	ast.NoError(testDB(t).Groups.SetGroup(group))
	user := &User{Username: "traffic-idempotent-user", Groups: []string{group.Name}, Status: 1, PinCode: "123456"}
	ast.NoError(testDB(t).Users.SetUser(user))

	testDB(t).Policies.AddSettlement("session-idempotent", "period-1", user.Username, 250, 250)
	testDB(t).Policies.AddSettlement("session-idempotent", "period-1", user.Username, 250, 250)

	got := &User{}
	ast.NoError(testDB(t).Users.GetByUsername(user.Username, got))
	ast.Equal(int64(250), got.TrafficUsed, "相同游标重复提交只记一次")

	testDB(t).Policies.AddSettlement("session-idempotent", "period-1", user.Username, 500, 250)
	got = &User{}
	ast.NoError(testDB(t).Users.GetByUsername(user.Username, got))
	ast.Equal(int64(500), got.TrafficUsed, "相同 delta 但新游标必须继续记账")
}

func TestPolicyColumnsContract(t *testing.T) {
	e, err := xorm.NewEngine("sqlite3", ":memory:")
	require.NoError(t, err)
	require.NoError(t, e.Sync2(new(Policy)))
	metas, err := e.DBMetas()
	require.NoError(t, err)
	require.NotEmpty(t, metas)
	var got []string
	for _, c := range metas[0].Columns() {
		got = append(got, c.Name)
	}
	sort.Strings(got)
	want := []string{
		"allow_lan", "bandwidth", "bandwidth_up", "client_dns", "created_at",
		"disable_d_t_l_s", "domain_allow", "domain_deny",
		"ds_exclude_domains", "ds_include_domains", "enable_fake_d_n_s", "fake_d_n_s_exclude",
		"fake_d_n_s_include", "fake_d_n_s_upstream", "id", "link_acl", "name", "note",
		"prefer_i_pv6", "route_exclude", "route_include", "status", "traffic_quota",
		"traffic_reset", "updated_at",
	}
	sort.Strings(want)
	assert.Equal(t, want, got)
}

func TestPolicyJSONShapeContract(t *testing.T) {
	b, err := json.Marshal(&Policy{})
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	var got []string
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	want := []string{
		"allow_lan", "bandwidth", "bandwidth_up", "client_dns", "created_at",
		"disable_dtls", "domain_allow", "domain_deny",
		"ds_exclude_domains", "ds_include_domains", "enable_fakedns", "fake_dns_exclude",
		"fake_dns_include", "fake_dns_upstream", "id", "link_acl", "name", "note",
		"prefer_ipv6", "route_exclude", "route_include", "status", "traffic_quota",
		"traffic_reset", "updated_at",
	}
	sort.Strings(want)
	assert.Equal(t, want, got)
}

func TestPolicyBackupRowIncludesRules(t *testing.T) {
	row, err := marshalEncryptedRow(&Policy{PolicyRules: session.PolicyRules{
		Name: "backup-policy", Bandwidth: 100,
		ClientDns: []session.RouteEntry{{Val: "1.1.1.1"}},
	}})
	require.NoError(t, err)
	var got map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(row, &got))
	assert.Contains(t, got, "name")
	assert.Contains(t, got, "bandwidth")
	assert.Contains(t, got, "client_dns")
	assert.Contains(t, got, "link_acl")
}
