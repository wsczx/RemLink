package session

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

type recordingPolicies struct {
	deltas []int64
}

func (p *recordingPolicies) SessionPolicy(string, string) (*ConnSettings, error) {
	return nil, nil
}

func (p *recordingPolicies) SessionQuotaExceeded(*ConnSettings) (bool, int64) {
	return false, 0
}

func (p *recordingPolicies) AddSettlement(_ string, _ string, _ string, _ int64, delta int64) error {
	p.deltas = append(p.deltas, delta)
	return nil
}

func TestIPLeaseManagerActiveIndex(t *testing.T) {
	ast := assert.New(t)
	leases := NewIPLeaseManager(nil)

	ast.False(leases.IsActive("10.0.0.2"))
	leases.Hold("10.0.0.2")
	ast.True(leases.IsActive("10.0.0.2"))
	leases.Free("10.0.0.2")
	ast.False(leases.IsActive("10.0.0.2"))

	leases.Hold("10.0.0.3")
	leases.Reset()
	ast.False(leases.IsActive("10.0.0.3"))
}

func TestTrafficLedgerSettlesDeltaOnce(t *testing.T) {
	ast := assert.New(t)
	policies := &recordingPolicies{}
	ledger := &TrafficLedger{}

	ledger.Add(100, 50)
	ledger.Settle("session-token", "period", "user", policies)
	ast.Equal([]int64{150}, policies.deltas)

	ledger.Settle("session-token", "period", "user", policies)
	ast.Len(policies.deltas, 1)

	ledger.Add(20, 10)
	ledger.Settle("session-token", "period", "user", policies)
	ast.Equal([]int64{150, 30}, policies.deltas)
}

type versionPolicies struct {
	version string
}

func (p *versionPolicies) SessionPolicy(string, string) (*ConnSettings, error) {
	return &ConnSettings{PolicyVersion: p.version}, nil
}

func (p *versionPolicies) SessionQuotaExceeded(*ConnSettings) (bool, int64) {
	return false, 0
}

func (p *versionPolicies) AddSettlement(string, string, string, int64, int64) error { return nil }

func TestPolicyRuntimeDetectsOutdatedSnapshot(t *testing.T) {
	ast := assert.New(t)
	policies := &versionPolicies{version: "v2"}
	runtime := NewPolicyRuntime(policies)

	old := &ConnSettings{Username: "user", GroupName: "group", PolicyVersion: "v1"}
	fresh := &ConnSettings{Username: "user", GroupName: "group", PolicyVersion: "v2"}

	ast.True(runtime.Outdated("user", old))
	ast.False(runtime.Outdated("user", fresh))
	ast.False(runtime.Outdated("user", nil))
}

type failingPolicies struct {
	recordingPolicies
	fail bool
}

func (p *failingPolicies) AddSettlement(_ string, _ string, _ string, _ int64, delta int64) error {
	if p.fail {
		return assert.AnError
	}
	return p.recordingPolicies.AddSettlement("", "", "", 0, delta)
}

func TestTrafficLedgerRetriesAfterSettlementFailure(t *testing.T) {
	ast := assert.New(t)
	policies := &failingPolicies{fail: true}
	ledger := &TrafficLedger{}

	ledger.Add(100, 50)
	ledger.Settle("session", "period", "user", policies)
	ast.Empty(policies.recordingPolicies.deltas)

	policies.fail = false
	ledger.Settle("session", "period", "user", policies)
	ast.Equal([]int64{150}, policies.recordingPolicies.deltas)
}

func TestLzsCompress(t *testing.T) {
	var (
		n   int
		err error
	)
	assert := assert.New(t)
	c := LzsgoCmp{}
	s := "hello remlink, you are best!"
	src := []byte(strings.Repeat(s, 50))

	comprBuf := make([]byte, 2048)
	n, err = c.Compress(src, comprBuf)
	assert.Nil(err)

	unprBuf := make([]byte, 2048)
	n, err = c.Uncompress(comprBuf[:n], unprBuf)
	assert.Nil(err)
	assert.Equal(src, unprBuf[:n])
}
