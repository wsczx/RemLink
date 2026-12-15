package dbdata

import (
	"errors"
	"net"
	"strings"
	"time"

	"xorm.io/xorm"
)

// IP 与 MAC 映射的存储入口
type IpMapStore struct{ *table[IpMap] }

// 按条件分页查询
func (st *IpMapStore) FindPage(page, pageSize int, where string, args ...any) ([]IpMap, int, error) {
	var dest []IpMap
	var count int
	var err error
	if where != "" {
		count = st.database().CountWhere(&IpMap{}, where, args...)
		err = st.database().FindWhere(&dest, pageSize, page, where, args...)
	} else {
		count = st.database().Count(&IpMap{})
		err = st.database().Find(&dest, pageSize, page)
	}
	if dest == nil {
		dest = []IpMap{}
	}
	return dest, count, err
}

// IP 与 MAC 映射的存储入口实例，由 SetDB 注入持久化实现
var IpMaps = &IpMapStore{}

// 创建绑定指定 DB 的存储入口
func NewIpMapStore(db *DB) *IpMapStore {
	return &IpMapStore{table: &table[IpMap]{db: db}}
}

type IpMap struct {
	Id         int       `json:"id" xorm:"pk autoincr not null"`
	IpAddr     string    `json:"ip_addr" xorm:"varchar(64) not null unique"`
	IpAddr6    string    `json:"ip_addr6" xorm:"varchar(64)"`                                              // IPv6 双栈地址；与 v4 同属一行（同 mac_addr+ip_group），不单独建行以避免 mac_addr 唯一约束冲突
	MacAddr    string    `json:"mac_addr" xorm:"varchar(32) not null unique(MacGroup)"`                    // mac_addr 与 ip_group 组成复合唯一（同 MAC 跨组可有多行绑定）
	Group      string    `json:"group" xorm:"varchar(60) not null default '' 'ip_group' unique(MacGroup)"` // 所属组/出口；同 MAC 跨组允许多行
	UniqueMac  bool      `json:"unique_mac" xorm:"Bool index"`
	Username   string    `json:"username" xorm:"varchar(60)"`
	Nickname   string    `json:"nickname" xorm:"-"`
	Keep       bool      `json:"keep" xorm:"Bool"` // 保留 ip-mac 绑定
	KeepTime   time.Time `json:"keep_time" xorm:"DateTime"`
	Note       string    `json:"note" xorm:"varchar(255)"` // 备注
	LastLogin  time.Time `json:"last_login" xorm:"DateTime"`
	NodeID     string    `json:"node_id" xorm:"varchar(64) 'node_id' index"`
	LeaseUntil time.Time `json:"lease_until" xorm:"DateTime index"`
	Status     string    `json:"status" xorm:"varchar(16) default 'expired' index"`
	UpdatedAt  time.Time `json:"updated_at" xorm:"DateTime updated"`
}

func (st *IpMapStore) SetIpMap(v *IpMap) error {
	var err error

	if len(v.IpAddr) < 4 || len(v.MacAddr) < 6 {
		return errors.New("IP或MAC错误")
	}

	if ip := net.ParseIP(v.IpAddr); ip == nil || ip.To4() == nil {
		return errors.New("IP错误：仅支持 IPv4 地址")
	}
	if v.IpAddr6 != "" {
		if ip6 := net.ParseIP(v.IpAddr6); ip6 == nil || ip6.To4() != nil {
			return errors.New("IPv6 地址错误")
		}
	}

	macHw, err := net.ParseMAC(v.MacAddr)
	if err != nil {
		return errors.New("MAC错误")
	}
	// 统一macAddr的格式
	v.MacAddr = macHw.String()

	v.UpdatedAt = time.Now()
	if v.Id > 0 {
		var old IpMap
		if err = st.database().Get("Id", v.Id, &old); err != nil {
			return err
		}
		v.NodeID = old.NodeID
		v.LeaseUntil = old.LeaseUntil
		v.Status = old.Status
		if old.Status == "active" && (v.IpAddr != old.IpAddr || v.IpAddr6 != old.IpAddr6) {
			return errors.New("活跃租约的 IP 地址不能手工修改")
		}
		_, err = st.database().Engine().ID(v.Id).Cols(
			"ip_addr", "ip_addr6", "mac_addr", "unique_mac", "ip_group", "username",
			"keep", "keep_time", "note", "last_login", "updated_at",
		).Update(v)
		return err
	}
	v.Status = "expired"
	v.LeaseUntil = time.Time{}
	v.NodeID = ""
	err = st.database().Insert(v)
	return err
}

func (st *IpMapStore) RenameNode(sess *xorm.Session, oldID, newID string) error {
	oldID = strings.TrimSpace(oldID)
	newID = strings.TrimSpace(newID)
	if oldID == "" || newID == "" || oldID == newID {
		return nil
	}
	_, err := sess.Where("node_id = ?", oldID).
		Cols("node_id").
		Update(&IpMap{NodeID: newID})
	return err
}

// 按 ID 加载 IP 映射
func (st *IpMapStore) GetByID(id int, dest *IpMap) error {
	return st.database().Get("Id", id, dest)
}

// 按 IPv4 地址加载 IP 映射
func (st *IpMapStore) GetByIP(ip string, dest *IpMap) error {
	return st.database().Get("ip_addr", ip, dest)
}

// 按 IPv6 地址加载 IP 映射
func (st *IpMapStore) GetByIP6(ip string, dest *IpMap) error {
	return st.database().Get("ip_addr6", ip, dest)
}

// 按 ID 删除 IP 映射
func (st *IpMapStore) Delete(id int) error {
	return st.database().Delete(&IpMap{Id: id})
}

func (st *IpMapStore) DeleteMapping(id int) error {
	row := &IpMap{}
	if err := st.database().Get("Id", id, row); err != nil {
		return err
	}
	if row.Status == "active" && row.LeaseUntil.After(time.Now()) {
		return errors.New("活跃租约不能直接删除，请先释放或等待租约过期")
	}
	return st.Delete(id)
}

// 返回 IP 映射总行数
func (st *IpMapStore) Count() int {
	return st.database().Count(&IpMap{})
}

func isDuplicateRowErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "duplicate entry") || strings.Contains(msg, "duplicate key")
}

func (st *IpMapStore) ClaimIP(ip, nodeID, mac, group, username string, uniqueMac bool, expires time.Time) (bool, error) {
	row := &IpMap{
		IpAddr: ip, MacAddr: mac, Group: group, UniqueMac: uniqueMac,
		Username: username, LastLogin: time.Now(), NodeID: nodeID,
		LeaseUntil: expires, Status: "active", UpdatedAt: time.Now(),
	}
	if err := st.database().Insert(row); err != nil {
		if isDuplicateRowErr(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (st *IpMapStore) TakeOver(id int, nodeID, mac, group, username string, expires time.Time) (bool, error) {
	now := time.Now()
	engine := st.database().Engine()

	var conflict IpMap
	has, err := engine.Where("mac_addr = ? AND ip_group = ? AND id <> ?", mac, group, id).Get(&conflict)
	if err != nil {
		return false, err
	}
	if has {
		if conflict.Keep || (conflict.Status == "active" && !conflict.LeaseUntil.Before(now)) {
			return false, nil
		}
		if _, err := engine.ID(conflict.Id).Delete(&IpMap{}); err != nil {
			return false, err
		}
	}

	row := &IpMap{
		MacAddr: mac, Group: group, Username: username, LastLogin: now,
		NodeID: nodeID, LeaseUntil: expires, Status: "active", UpdatedAt: now,
	}
	res, err := engine.
		Where("id = ? AND node_id IN ('', 'local', ?)", id, nodeID).
		Cols("mac_addr", "ip_group", "username", "last_login", "node_id", "lease_until", "status", "updated_at").
		Update(row)
	if err != nil {
		return false, err
	}
	return res > 0, nil
}

func (st *IpMapStore) ReleaseAddress(id int, nodeID, ip string) (bool, error) {
	now := time.Now()
	row := &IpMap{Status: "expired", LeaseUntil: now, UpdatedAt: now}
	if ip != "" {
		row.IpAddr6 = ""
	}
	where, args := "id = ? AND node_id IN ('', 'local', ?)", []any{id, nodeID}
	cols := []string{"status", "lease_until", "updated_at"}
	if ip != "" {
		where += " AND ip_addr6 = ?"
		args = append(args, ip)
		cols = append(cols, "ip_addr6")
	}
	res, err := st.database().Engine().Where(where, args...).Cols(cols...).Update(row)
	if err != nil {
		return false, err
	}
	return res > 0, nil
}

func (st *IpMapStore) ReleaseLease(id int, nodeID string) (bool, error) {
	now := time.Now()
	row := &IpMap{Status: "expired", LeaseUntil: now, UpdatedAt: now}
	res, err := st.database().Engine().
		Where("id = ? AND node_id IN ('', 'local', ?)", id, nodeID).
		Cols("status", "lease_until", "updated_at").
		Update(row)
	if err != nil {
		return false, err
	}
	return res > 0, nil
}
