package session

import "time"

// 会话域数据来源
type Sources struct {
	Users    Users
	Groups   Groups
	Policies Policies
	Audit    Audit
	Metrics  Metrics
	IPMaps   IPMaps
}

// 用户查询
type Users interface {
	Get(name string) (SessionUser, error)
}

// 批量用户查询，避免在线列表逐会话访问存储
type UsersBatch interface {
	GetMany(names []string) (map[string]SessionUser, error)
}

// 组查询
type Groups interface {
	Get(name string) (SessionGroup, error)
}

// 策略查询与配额操作
type Policies interface {
	Get(user, group string) (*ConnSettings, error)
	QuotaExceeded(settings *ConnSettings) (bool, int64)
	AddSettlement(sessionToken, period, username string, cursor, delta int64) error
}

// 会话审计记录
type ActLog struct {
	Username, Nickname, GroupName, IpAddr, RemoteAddr string
	DeviceType, PlatformVersion                       string
	Os                                                uint8
	Status                                            uint8
	Info                                              string
}

// 审计投递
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

// 统计投递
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

// IP/MAC 绑定查询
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
