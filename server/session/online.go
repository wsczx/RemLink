package session

import (
	"bytes"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/wsczx/remlink/pkg/utils"
)

type Online struct {
	Token             string    `json:"token"`
	IsActive          bool      `json:"is_active"`
	Username          string    `json:"username"`
	Nickname          string    `json:"nickname"`
	Group             string    `json:"group"`
	MacAddr           string    `json:"mac_addr"`
	UniqueMac         bool      `json:"unique_mac"`
	Ip                net.IP    `json:"ip"`
	RemoteAddr        string    `json:"remote_addr"`
	TransportProtocol string    `json:"transport_protocol"`
	TunName           string    `json:"tun_name"`
	Mtu               int       `json:"mtu"`
	Client            string    `json:"client"`
	DeviceType        string    `json:"device_type"`
	PlatformVersion   string    `json:"platform_version"`
	BandwidthUp       string    `json:"bandwidth_up"`
	BandwidthDown     string    `json:"bandwidth_down"`
	BandwidthUpAll    string    `json:"bandwidth_up_all"`
	BandwidthDownAll  string    `json:"bandwidth_down_all"`
	TrafficQuota      string    `json:"traffic_quota"`
	TrafficUsed       string    `json:"traffic_used"`
	TrafficReset      string    `json:"traffic_reset"`
	LastLogin         time.Time `json:"last_login"`
}

type Onlines []Online

func (o Onlines) Len() int {
	return len(o)
}

func (o Onlines) Less(i, j int) bool {
	return bytes.Compare(o[i].Ip, o[j].Ip) < 0
}

func (o Onlines) Swap(i, j int) {
	o[i], o[j] = o[j], o[i]
}

// 统计匹配 match 的会话数；每个会话只计一次
func (m *SessionManager) CountSessions(match func(username, group string) bool) int {
	count := 0
	m.Range(func(v *Session) {
		v.mux.RLock()
		defer v.mux.RUnlock()
		if match(v.Username, v.Group) {
			count++
		}
	})
	return count
}

// 返回在线会话列表，支持按用户名/组/MAC/IP/远端地址模糊搜索
func (m *SessionManager) ListOnline(search_cate string, search_text string, show_sleeper bool) []Online {
	if strings.TrimSpace(search_text) == "" {
		search_cate = ""
	}

	type onlineCandidate struct {
		session  *Session
		username string
	}
	var candidates []onlineCandidate
	m.Range(func(v *Session) {
		v.mux.RLock()
		defer v.mux.RUnlock()

		cSess := v.CSess
		if cSess == nil {
			cSess = &ConnSession{}
		}
		var compareText string
		switch search_cate {
		case "username":
			compareText = v.Username
		case "group":
			compareText = v.Group
		case "mac_addr":
			compareText = v.MacAddr
		case "ip":
			compareText = cSess.IpAddr.String()
		case "remote_addr":
			compareText = cSess.RemoteAddr
		}
		if search_cate != "" && !strings.Contains(compareText, search_text) {
			return
		}
		if (show_sleeper && !v.IsActive) || (v.IsActive && cSess.IpAddr != nil) {
			candidates = append(candidates, onlineCandidate{session: v, username: v.Username})
		}
	})

	names := make([]string, 0, len(candidates))
	for _, item := range candidates {
		names = append(names, item.username)
	}
	users := m.loadOnlineUsers(names)
	datas := make(Onlines, 0, len(candidates))
	for _, item := range candidates {
		v := item.session
		func() {
			v.mux.RLock()
			defer v.mux.RUnlock()

			cSess := v.CSess
			if cSess == nil {
				cSess = &ConnSession{}
			}
			transportProtocol := "TCP"
			if dSess := cSess.GetDtlsSession(); dSess != nil {
				transportProtocol = "UDP"
			}
			quotaStr, usedStr, resetStr := "", "", ""
			user := users[item.username]
			if cSess.ConnSettings != nil && cSess.ConnSettings.TrafficQuota > 0 {
				quotaStr = utils.HumanByte(uint64(cSess.ConnSettings.TrafficQuota))
				usedStr = utils.HumanByte(uint64(user.TrafficUsed))
				resetStr = cSess.ConnSettings.TrafficReset
			}
			upAll, downAll := cSess.traffic.Total()
			datas = append(datas, Online{
				Token:             v.Token,
				IsActive:          v.IsActive,
				Ip:                cSess.IpAddr,
				Username:          item.username,
				Nickname:          user.Nickname,
				Group:             v.Group,
				MacAddr:           v.MacAddr,
				UniqueMac:         v.UniqueMac,
				RemoteAddr:        cSess.RemoteAddr,
				TransportProtocol: transportProtocol,
				TunName:           cSess.IfName,
				Mtu:               cSess.Mtu,
				Client:            cSess.Client,
				DeviceType:        v.DeviceType,
				PlatformVersion:   v.PlatformVersion,
				BandwidthUp:       utils.HumanByte(cSess.BandwidthUpPeriod.Load()) + "/s",
				BandwidthDown:     utils.HumanByte(cSess.BandwidthDownPeriod.Load()) + "/s",
				BandwidthUpAll:    utils.HumanByte(upAll),
				BandwidthDownAll:  utils.HumanByte(downAll),
				TrafficQuota:      quotaStr,
				TrafficUsed:       usedStr,
				TrafficReset:      resetStr,
				LastLogin:         v.LastLogin,
			})
		}()
	}
	sort.Sort(&datas)
	return datas
}

func (m *SessionManager) loadOnlineUsers(names []string) map[string]SessionUser {
	out := make(map[string]SessionUser)
	if m.data == nil || m.data.Users == nil || len(names) == 0 {
		return out
	}
	if batch, ok := m.data.Users.(UsersBatch); ok {
		users, err := batch.GetMany(names)
		if err == nil {
			return users
		}
	}
	for _, name := range names {
		if user, err := m.data.Users.SessionUser(name); err == nil {
			out[name] = user
		}
	}
	return out
}
