package session

const (
	aclAllow = "allow"
	aclAll   = "all"
)

// 建连所需用户字段
type SessionUser struct {
	Nickname    string
	Mtu         int
	TrafficUsed int64
}

// 建连所需组字段
type SessionGroup struct {
	Id            int
	Name          string
	PolicyId      int
	ClientCidr    string
	ClientStart   string
	ClientEnd     string
	ClientGateway string
	ClientCidr6   string
	OutDev        string
	SplitDns      []RouteEntry
}

// 数据面只读策略快照；与事实源共用 session.PolicyRules 字段定义
type ConnSettings = PolicyRules

// 登出原因码，与存储层保持一致
const (
	UserLogout        = 3
	UserLogoutLose    = 0
	UserLogoutBanner  = 1
	UserLogoutClient  = 2
	UserLogoutTimeout = 3
	UserLogoutAdmin   = 4
	UserLogoutExpire  = 5
	UserLogoutQuota   = 8
	UserLogoutReconn  = 9
	UserLogoutLink    = 10
	UserLogoutTunErr  = 11
)

const (
	UserConnected   = 2
	UserIdleTimeout = 6
)

// 内部别名
const (
	userLogout        = UserLogout
	userLogoutLose    = UserLogoutLose
	userLogoutBanner  = UserLogoutBanner
	userLogoutClient  = UserLogoutClient
	userLogoutTimeout = UserLogoutTimeout
	userLogoutAdmin   = UserLogoutAdmin
	userLogoutExpire  = UserLogoutExpire
	userLogoutQuota   = UserLogoutQuota
	userLogoutReconn  = UserLogoutReconn
	userLogoutLink    = UserLogoutLink
	userLogoutTunErr  = UserLogoutTunErr
)
