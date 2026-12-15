package session

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
)

// 管理进程内 IP 占用索引与 ip_map 持久化访问
type IPLeaseManager struct {
	active map[string]bool
	ipMaps IPMaps
	nodeID string
	mu     sync.Mutex
}

type atomicIPMaps interface {
	ClaimIP(ip, nodeID, mac, group, username string, uniqueMac bool, expires time.Time) (bool, error)
	TakeOver(id int, nodeID, mac, group, username string, expires time.Time) (bool, error)
	ReleaseLease(id int, nodeID string) (bool, error)
	ReleaseAddress(id int, nodeID, ip string) (bool, error)
}

func NewIPLeaseManager(ipMaps IPMaps) *IPLeaseManager {
	return &IPLeaseManager{
		active: make(map[string]bool),
		ipMaps: ipMaps,
		nodeID: "local",
	}
}

func (m *IPLeaseManager) SetNodeID(id string) {
	if strings.TrimSpace(id) == "" {
		return
	}
	m.mu.Lock()
	m.nodeID = id
	m.mu.Unlock()
}

func (m *IPLeaseManager) Claim(entry *IPMap) (bool, error) {
	if m == nil || entry == nil {
		return false, nil
	}
	m.mu.Lock()
	nodeID := m.nodeID
	m.mu.Unlock()
	expires := time.Now().Add(time.Duration(base.GetCfg().IpLease) * time.Second)
	entry.Status = "active"
	entry.LeaseUntil = expires
	entry.NodeID = nodeID
	atomicStore, ok := m.ipMaps.(atomicIPMaps)
	if !ok {
		return false, errors.New("IP 租约存储不支持条件更新")
	}
	if entry.Id > 0 {
		return atomicStore.TakeOver(entry.Id, nodeID, entry.MacAddr, entry.Group, entry.Username, expires)
	}
	return atomicStore.ClaimIP(entry.IpAddr, nodeID, entry.MacAddr, entry.Group, entry.Username, entry.UniqueMac, expires)
}

// 标记地址在本进程内被占用
func (m *IPLeaseManager) Hold(ip string) {
	if m == nil || ip == "" {
		return
	}
	m.mu.Lock()
	m.active[ip] = true
	m.mu.Unlock()
}

// 查询地址是否在本进程内被占用
func (m *IPLeaseManager) IsActive(ip string) bool {
	if m == nil || ip == "" {
		return false
	}
	m.mu.Lock()
	active := m.active[ip]
	m.mu.Unlock()
	return active
}

// 释放本进程内地址占用
func (m *IPLeaseManager) Free(ip string) {
	if m == nil || ip == "" {
		return
	}
	m.mu.Lock()
	delete(m.active, ip)
	m.mu.Unlock()
}

// 清空本进程内地址占用索引
func (m *IPLeaseManager) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.active = make(map[string]bool)
	m.mu.Unlock()
}

func (m *IPLeaseManager) ByIP(ip string, dest *IPMap) error {
	return m.ipMaps.ByIP(ip, dest)
}

func (m *IPLeaseManager) ByMAC(mac, group string) (*IPMap, error) {
	return m.ipMaps.ByMAC(mac, group)
}

func (m *IPLeaseManager) ByUser(username, group string, limit int) ([]IPMap, error) {
	return m.ipMaps.ByUser(username, group, limit)
}

// 保存 IP 地址映射字段，不修改租约状态
func (m *IPLeaseManager) Store(entry *IPMap) error {
	if m == nil || entry == nil {
		return nil
	}
	return m.ipMaps.SaveAddress(entry)
}

func (m *IPLeaseManager) Release(entry *IPMap) error {
	if m == nil || entry == nil {
		return nil
	}
	m.mu.Lock()
	nodeID := m.nodeID
	m.mu.Unlock()
	entry.Status = "expired"
	entry.LeaseUntil = time.Now()
	atomicStore, ok := m.ipMaps.(atomicIPMaps)
	if !ok {
		return errors.New("IP 租约存储不支持条件更新")
	}
	if entry.Id <= 0 {
		return nil
	}
	_, err := atomicStore.ReleaseLease(entry.Id, nodeID)
	return err
}

// 释放指定的 IPv6 地址，保留同一行的 IPv4 字段
func (m *IPLeaseManager) ReleaseV6(entry *IPMap, ip string) error {
	if m == nil || entry == nil || ip == "" {
		return nil
	}
	m.mu.Lock()
	nodeID := m.nodeID
	m.mu.Unlock()
	atomicStore, ok := m.ipMaps.(atomicIPMaps)
	if !ok {
		return errors.New("IP 租约存储不支持条件更新")
	}
	if entry.Id <= 0 {
		return nil
	}
	entry.Status = "expired"
	entry.LeaseUntil = time.Now()
	_, err := atomicStore.ReleaseAddress(entry.Id, nodeID, ip)
	entry.IpAddr6 = ""
	return err
}

func leaseExpired(entry *IPMap, now time.Time) bool {
	if entry == nil {
		return true
	}
	if entry.Status == "expired" {
		return true
	}
	if entry.LeaseUntil.IsZero() {
		return entry.LastLogin.Before(now.Add(-time.Duration(base.GetCfg().IpLease) * time.Second))
	}
	return !entry.LeaseUntil.After(now)
}

func (m *IPLeaseManager) Delete(id int) error {
	return m.ipMaps.Delete(id)
}
