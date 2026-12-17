package session

import "time"

// 会话域数据能力，生产实现由 dbdata.NewSessionData 装配
type Data struct {
	Users    Users
	Groups   Groups
	Policies Policies
	Audit    Audit
	Metrics  Metrics
	IPMaps   IPMaps
}

// 会话用户查询，生产实现：dbdata.Users
type Users interface {
	SessionUser(name string) (SessionUser, error)
}

// 批量用户查询，生产实现：dbdata.Users
type UsersBatch interface {
	GetMany(names []string) (map[string]SessionUser, error)
}

// 会话组查询，生产实现：dbdata.Groups
type Groups interface {
	SessionGroup(name string) (SessionGroup, error)
}

// 会话策略查询与配额操作，生产实现：dbdata.Policies
type Policies interface {
	SessionPolicy(user, group string) (*ConnSettings, error)
	SessionQuotaExceeded(settings *ConnSettings) (bool, int64)
	AddSettlement(sessionToken, period, username string, cursor, delta int64) error
}

// 会话审计记录，生产实现：dbdata.UserActLogs
type ActLog struct {
	Username, Nickname, GroupName, IpAddr, RemoteAddr string
	DeviceType, PlatformVersion                       string
	Os                                                uint8
	Status                                            uint8
	Info                                              string
}

// 审计投递，生产实现：dbdata.UserActLogs
type Audit interface {
	Emit(log ActLog, userAgent string)
	LogoutReason(code uint8) string
}

// 统计采样
type StatsSample struct {
	At                     int64
	NodeID                 string
	Online, NumGroups      string
	Up, Down               uint64
	UpGroups, DownGroups   string
	CpuPercent, MemPercent float64
}

// 统计投递，生产实现：dbdata.Stats
type Metrics interface {
	Update(save bool, s StatsSample)
}

// IP/MAC 绑定记录
type IPMap struct {
	Id                              int
	IpAddr, IpAddr6, MacAddr, Group string
	Username, Nickname              string
	UniqueMac, Keep                 bool
	KeepTime, LastLogin, UpdatedAt  time.Time
	LeaseUntil                      time.Time
	Status                          string
	Note                            string
	NodeID                          string
}

// IP/MAC 绑定查询，生产实现：dbdata.IpMaps
type IPMaps interface {
	ByIP(ip string, dest *IPMap) error
	ByMAC(mac, group string) (*IPMap, error)
	ByUser(username, group string, limit int) ([]IPMap, error)
	SaveAddress(m *IPMap) error
	Delete(id int) error
}

// 会话事件钩子
type SessionEvents interface {
	Added(token string)
	Closed(token string)
}

// 空会话事件钩子
type NoopSessionEvents struct{}

func (NoopSessionEvents) Added(string)  {}
func (NoopSessionEvents) Closed(string) {}
