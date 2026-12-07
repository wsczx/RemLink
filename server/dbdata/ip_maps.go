package dbdata

import (
	"github.com/wsczx/remlink/session"
)

// 会话 IP 绑定查询
type SessionIPMaps struct{}

func (SessionIPMaps) ByIP(ip string, dest *session.IPMap) error {
	m := &IpMap{}
	if err := IpMaps.GetByIP(ip, m); err != nil {
		if err2 := IpMaps.GetByIP6(ip, m); err2 != nil {
			return err
		}
	}
	assignIPMap(dest, m)
	return nil
}

func (SessionIPMaps) ByMAC(mac, group string) (*session.IPMap, error) {
	m, err := IpMaps.GetWhere("mac_addr=? AND ip_group=?", mac, group)
	if err != nil {
		return nil, err
	}
	dest := &session.IPMap{}
	assignIPMap(dest, m)
	return dest, nil
}

func (SessionIPMaps) ByUser(username, group string, limit int) ([]session.IPMap, error) {
	src, err := IpMaps.FindWhere(limit, 1, "username=? AND ip_group=?", username, group)
	if err != nil {
		return nil, err
	}
	dst := make([]session.IPMap, len(src))
	for i := range src {
		assignIPMap(&dst[i], &src[i])
	}
	return dst, nil
}

func (SessionIPMaps) Save(m *session.IPMap) error {
	row := &IpMap{
		Id: m.Id, IpAddr: m.IpAddr, IpAddr6: m.IpAddr6, MacAddr: m.MacAddr,
		Group: m.Group, UniqueMac: m.UniqueMac, Username: m.Username,
		Nickname: m.Nickname, Keep: m.Keep, KeepTime: m.KeepTime,
		Note: m.Note, LastLogin: m.LastLogin, UpdatedAt: m.UpdatedAt,
	}
	if row.Id == 0 {
		return IpMaps.Insert(row)
	}
	return IpMaps.Save(row)
}

func (SessionIPMaps) Delete(id int) error { return IpMaps.Delete(id) }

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
	dest.UpdatedAt = src.UpdatedAt
}
