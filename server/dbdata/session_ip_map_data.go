package dbdata

import (
	"time"

	"github.com/wsczx/remlink/session"
)

func (st *IpMaps) ByIP(ip string, dest *session.IPMap) error {
	m := &IpMap{}
	if err := st.GetByIP(ip, m); err != nil {
		if err2 := st.GetByIP6(ip, m); err2 != nil {
			return err
		}
	}
	assignIPMap(dest, m)
	return nil
}

func (st *IpMaps) ByMAC(mac, group string) (*session.IPMap, error) {
	m, err := st.GetWhere("mac_addr=? AND ip_group=?", mac, group)
	if err != nil {
		return nil, err
	}
	dest := &session.IPMap{}
	assignIPMap(dest, m)
	return dest, nil
}

func (st *IpMaps) ByUser(username, group string, limit int) ([]session.IPMap, error) {
	src, err := st.FindWhere(limit, 1, "username=? AND ip_group=?", username, group)
	if err != nil {
		return nil, err
	}
	dst := make([]session.IPMap, len(src))
	for i := range src {
		assignIPMap(&dst[i], &src[i])
	}
	return dst, nil
}

func (st *IpMaps) SaveAddress(m *session.IPMap) error {
	row := &IpMap{
		Id: m.Id, IpAddr: m.IpAddr, IpAddr6: m.IpAddr6, MacAddr: m.MacAddr,
		Group: m.Group, UniqueMac: m.UniqueMac, Username: m.Username,
		Keep: m.Keep, KeepTime: m.KeepTime, Note: m.Note,
		LastLogin: m.LastLogin, UpdatedAt: time.Now(),
	}
	if row.Id == 0 {
		row.Status = "expired"
		row.LeaseUntil = time.Time{}
		row.NodeID = ""
		return st.Insert(row)
	}
	return st.UpdateColumnsByID(row.Id, []string{
		"ip_addr", "ip_addr6", "mac_addr", "unique_mac", "ip_group", "username",
		"keep", "keep_time", "note", "last_login", "updated_at",
	}, row)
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
