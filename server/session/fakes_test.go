package session

import (
	"sync"
	"time"

	"github.com/wsczx/remlink/pkg/utils"
)

type fakeSessionUsers struct{ data map[string]SessionUser }

func (f *fakeSessionUsers) SessionUser(name string) (SessionUser, error) {
	u, ok := f.data[name]
	if !ok {
		return SessionUser{}, nil
	}
	return u, nil
}

type fakeSessionGroups struct{ data map[string]SessionGroup }

func (f *fakeSessionGroups) SessionGroup(name string) (SessionGroup, error) {
	g, ok := f.data[name]
	if !ok {
		return SessionGroup{}, nil
	}
	return g, nil
}

type fakeSessionPolicies struct {
	settings *ConnSettings
	err      error
}

func (f *fakeSessionPolicies) SessionPolicy(_, _ string) (*ConnSettings, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.settings, nil
}
func (f *fakeSessionPolicies) SessionQuotaExceeded(*ConnSettings) (bool, int64) {
	return false, 0
}
func (f *fakeSessionPolicies) AddSettlement(string, string, string, int64, int64) error { return nil }

func testData() *Data {
	return &Data{
		Users:    &fakeSessionUsers{data: map[string]SessionUser{}},
		Groups:   &fakeSessionGroups{data: map[string]SessionGroup{}},
		Policies: &fakeSessionPolicies{settings: &ConnSettings{}},
		IPMaps:   newMemIPMaps(),
		Audit:    fakeAudit{},
		Metrics:  fakeMetrics{},
	}
}

type fakeAudit struct{}

func (fakeAudit) Emit(ActLog, string)       {}
func (fakeAudit) LogoutReason(uint8) string { return "" }

type fakeMetrics struct{}

func (fakeMetrics) Update(bool, StatsSample) {}

// 内存 IP 绑定存储
type memIPMaps struct {
	mu   sync.Mutex
	next int
	rows map[int]IPMap
}

func newMemIPMaps() *memIPMaps { return &memIPMaps{rows: map[int]IPMap{}} }

var testIPMaps = newMemIPMaps()

func resetIPMaps() *memIPMaps {
	testIPMaps = newMemIPMaps()
	return testIPMaps
}

func newTestIPPool() *IPPool { return NewIPPool(resetIPMaps()) }

func (m *memIPMaps) snapshot() []IPMap {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]IPMap, 0, len(m.rows))
	for _, row := range m.rows {
		out = append(out, row)
	}
	return out
}

func (m *memIPMaps) ByIP(ip string, dest *IPMap) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.rows {
		if row.IpAddr == ip || row.IpAddr6 == ip {
			*dest = row
			return nil
		}
	}
	return utils.ErrNotFound
}

func (m *memIPMaps) ByMAC(mac, group string) (*IPMap, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.rows {
		if row.MacAddr == mac && row.Group == group {
			v := row
			return &v, nil
		}
	}
	return nil, utils.ErrNotFound
}

func (m *memIPMaps) ByUser(username, group string, limit int) ([]IPMap, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []IPMap
	for _, row := range m.rows {
		if row.Username == username && row.Group == group {
			out = append(out, row)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, utils.ErrNotFound
	}
	return out, nil
}

func (m *memIPMaps) SaveAddress(row *IPMap) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if row.Id == 0 {
		m.next++
		row.Id = m.next
		row.Status = "expired"
		row.LeaseUntil = time.Time{}
		row.NodeID = ""
		m.rows[row.Id] = *row
		return nil
	}
	old := m.rows[row.Id]
	old.IpAddr = row.IpAddr
	old.IpAddr6 = row.IpAddr6
	old.MacAddr = row.MacAddr
	old.Group = row.Group
	old.UniqueMac = row.UniqueMac
	old.Username = row.Username
	old.Keep = row.Keep
	old.KeepTime = row.KeepTime
	old.Note = row.Note
	old.LastLogin = row.LastLogin
	m.rows[row.Id] = old
	return nil
}

func (m *memIPMaps) ClaimIP(ip, nodeID, mac, group, username string, uniqueMac bool, expires time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.rows {
		if row.IpAddr == ip || row.IpAddr6 == ip {
			return false, nil
		}
	}
	m.next++
	row := IPMap{
		Id: m.next, IpAddr: ip, NodeID: nodeID, MacAddr: mac, Group: group,
		Username: username, UniqueMac: uniqueMac, Status: "active", LeaseUntil: expires,
	}
	m.rows[row.Id] = row
	return true, nil
}

func (m *memIPMaps) TakeOver(id int, nodeID, mac, group, username string, expires time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[id]
	if !ok || (row.NodeID != "" && row.NodeID != "local" && row.NodeID != nodeID) {
		return false, nil
	}
	for _, other := range m.rows {
		if other.Id == id || other.MacAddr != mac || other.Group != group {
			continue
		}
		if other.Keep || (other.Status == "active" && !other.LeaseUntil.After(time.Now())) {
			return false, nil
		}
		delete(m.rows, other.Id)
	}
	row.NodeID = nodeID
	row.MacAddr = mac
	row.Group = group
	row.Username = username
	row.LastLogin = time.Now()
	row.Status = "active"
	row.LeaseUntil = expires
	m.rows[id] = row
	return true, nil
}

func (m *memIPMaps) ReleaseAddress(id int, nodeID, ip string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[id]
	if !ok || row.NodeID != nodeID || ip == "" || row.IpAddr6 != ip {
		return false, nil
	}
	row.IpAddr6 = ""
	row.Status = "expired"
	row.LeaseUntil = time.Now()
	m.rows[id] = row
	return true, nil
}

func (m *memIPMaps) ReleaseLease(id int, nodeID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[id]
	if !ok || row.NodeID != nodeID {
		return false, nil
	}
	row.Status = "expired"
	row.LeaseUntil = time.Now()
	m.rows[id] = row
	return true, nil
}

func (m *memIPMaps) Delete(id int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, id)
	return nil
}

// 把测试组定义转为会话域组值
func groupValue(g *testGroup) SessionGroup {
	return SessionGroup{
		Id: g.Id, Name: g.Name, PolicyId: g.PolicyId,
		ClientCidr: g.ClientCidr, ClientStart: g.ClientStart,
		ClientEnd: g.ClientEnd, ClientGateway: g.ClientGateway,
		ClientCidr6: g.ClientCidr6, OutDev: g.OutDev,
	}
}

type testGroup struct {
	Id                                                             int
	Name                                                           string
	PolicyId                                                       int
	ClientCidr, ClientStart, ClientEnd, ClientGateway, ClientCidr6 string
	OutDev                                                         string
}
