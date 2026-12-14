package dbdata

import (
	"time"

	"github.com/wsczx/remlink/session"
)

// 会话 IP 绑定查询
type SessionIPMaps struct{ db *DB }

func (s SessionIPMaps) maps() *IpMapStore {
	if s.db != nil {
		return NewIpMapStore(s.db)
	}
	return IpMaps
}

func (s SessionIPMaps) ByIP(ip string, dest *session.IPMap) error {
	m := &IpMap{}
	if err := s.maps().GetByIP(ip, m); err != nil {
		if err2 := s.maps().GetByIP6(ip, m); err2 != nil {
			return err
		}
	}
	assignIPMap(dest, m)
	return nil
}

func (s SessionIPMaps) ByMAC(mac, group string) (*session.IPMap, error) {
	m, err := s.maps().GetWhere("mac_addr=? AND ip_group=?", mac, group)
	if err != nil {
		return nil, err
	}
	dest := &session.IPMap{}
	assignIPMap(dest, m)
	return dest, nil
}

func (s SessionIPMaps) ByUser(username, group string, limit int) ([]session.IPMap, error) {
	src, err := s.maps().FindWhere(limit, 1, "username=? AND ip_group=?", username, group)
	if err != nil {
		return nil, err
	}
	dst := make([]session.IPMap, len(src))
	for i := range src {
		assignIPMap(&dst[i], &src[i])
	}
	return dst, nil
}

func (s SessionIPMaps) Save(m *session.IPMap) error {
	row := &IpMap{
		Id: m.Id, IpAddr: m.IpAddr, IpAddr6: m.IpAddr6, MacAddr: m.MacAddr,
		Group: m.Group, UniqueMac: m.UniqueMac, Username: m.Username,
		Nickname: m.Nickname, Keep: m.Keep, KeepTime: m.KeepTime,
		Note: m.Note, LastLogin: m.LastLogin,
		LeaseUntil: m.LeaseUntil, Status: m.Status, UpdatedAt: m.UpdatedAt,
		NodeID: m.NodeID,
	}
	if row.Id == 0 {
		return s.maps().Insert(row)
	}
	_, err := s.maps().database().Engine().ID(row.Id).Cols(
		"ip_addr", "ip_addr6", "mac_addr", "unique_mac", "ip_group", "username",
		"keep", "keep_time", "note", "last_login", "node_id", "lease_until", "status", "updated_at",
	).Update(row)
	return err
}

func (s SessionIPMaps) Delete(id int) error { return s.maps().Delete(id) }

func (s SessionIPMaps) ClaimIP(ip, nodeID, mac, group, username string, uniqueMac bool, expires time.Time) (bool, error) {
	return s.maps().ClaimIP(ip, nodeID, mac, group, username, uniqueMac, expires)
}

func (s SessionIPMaps) RenewOwned(id int, nodeID string, expires time.Time) (bool, error) {
	return s.maps().RenewOwned(id, nodeID, expires)
}

func (s SessionIPMaps) ClaimExpired(id int, nodeID, mac, group, username string, expires time.Time) (bool, error) {
	return s.maps().ClaimExpired(id, nodeID, mac, group, username, expires)
}

func (s SessionIPMaps) ReleaseLease(id int, nodeID string) (bool, error) {
	return s.maps().ReleaseLease(id, nodeID)
}

func assignIPMap(dest *session.IPMap, src *IpMap) {
	dest.Id = src.Id
	dest.IpAddr = src.IpAddr
	dest.IpAddr6 = src.IpAddr6
	dest.MacAddr = src.MacAddr
	dest.Group = src.Group
	dest.Username = src.Username
	dest.Nickname = src.Nickname
	dest.UniqueMac = src.UniqueMac
	dest.Keep = src.Keep
	dest.KeepTime = src.KeepTime
	dest.Note = src.Note
	dest.LastLogin = src.LastLogin
	dest.LeaseUntil = src.LeaseUntil
	dest.Status = src.Status
	dest.UpdatedAt = src.UpdatedAt
	dest.NodeID = src.NodeID
}
