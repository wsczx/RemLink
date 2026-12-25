package dbdata

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

const (
	UserAuthFail       = 0  // 认证失败
	UserAuthSuccess    = 1  // 认证成功
	UserConnected      = 2  // 连线成功
	UserLogout         = 3  // 用户登出
	UserLogoutLose     = 0  // 用户掉线
	UserLogoutBanner   = 1  // 用户banner弹窗取消
	UserLogoutClient   = 2  // 用户主动登出
	UserLogoutTimeout  = 3  // 用户超时登出
	UserLogoutAdmin    = 4  // 账号被管理员踢下线
	UserLogoutExpire   = 5  // 账号过期被踢下线
	UserIdleTimeout    = 6  // 用户空闲链接超时
	UserLogoutOneAdmin = 7  // 账号被管理员一键下线
	UserLogoutQuota    = 8  // 流量配额超限被踢下线
	UserLogoutReconn   = 9  // 客户端自动重连，旧连接已关闭
	UserLogoutLink     = 10 // 链路读写异常/超时断开
	UserLogoutTunErr   = 11 // 虚拟网卡建立失败
	UserLogoutPolicy   = 12 // 策略变更导致会话失效
	UserLogoutGroup    = 13 // 组配置变更导致会话失效
	UserLogoutUser     = 14 // 用户归属/个人策略变更导致会话失效

	UserPortalClient = 4 // 门户/浏览器登录
	UserPortalOs     = 6 // 门户登录操作系统
	UserAdminClient  = 5 // 管理后台登录
)

type UserActLogs struct {
	db          *DB
	Pool        *utils.WorkerPool
	StatusOps   []string
	OsOps       []string
	ClientOps   []string
	InfoOps     []string
	failLimiter *base.WarnLimiter
}

func statusOps() []string {
	return []string{
		UserAuthFail:    "认证失败",
		UserAuthSuccess: "认证成功",
		UserConnected:   "连接成功",
		UserLogout:      "用户登出",
	}
}

func osOps() []string {
	return []string{
		0: "Unknown",
		1: "Windows",
		2: "macOS",
		3: "Linux",
		4: "Android",
		5: "iOS",
		6: "浏览器",
	}
}

func clientOps() []string {
	return []string{
		0: "Unknown",
		1: "AnyConnect",
		2: "OpenConnect",
		3: "RemLink",
		4: "门户",
		5: "后台",
	}
}

func infoOps() []string {
	return []string{
		UserLogoutLose:     "用户掉线",
		UserLogoutBanner:   "用户取消弹窗/客户端发起的logout",
		UserLogoutClient:   "用户/客户端主动断开",
		UserLogoutTimeout:  "Session过期被踢下线",
		UserLogoutAdmin:    "账号被管理员踢下线",
		UserLogoutExpire:   "账号过期被踢下线",
		UserIdleTimeout:    "用户空闲链接超时",
		UserLogoutOneAdmin: "账号被管理员一键下线",
		UserLogoutQuota:    "流量配额超限被踢下线",
		UserLogoutReconn:   "客户端自动重连，旧连接已关闭",
		UserLogoutLink:     "链路异常断开",
		UserLogoutTunErr:   "虚拟网卡建立失败",
		UserLogoutPolicy:   "策略变更导致会话失效",
		UserLogoutGroup:    "组配置变更导致会话失效",
		UserLogoutUser:     "用户归属/个人策略变更导致会话失效",
	}
}

// 将操作系统描述映射为分类索引
func NewUserActLogs(db *DB) *UserActLogs {
	p := &UserActLogs{
		Pool:      utils.NewWorkerPool(1, 100),
		StatusOps: statusOps(),
		OsOps:     osOps(),
		ClientOps: clientOps(),
		InfoOps:   infoOps(),
	}
	p.db = db
	p.failLimiter = base.NewWarnLimiter(time.Minute)
	return p
}

func (ua *UserActLogs) engine() *Engine {
	if ua == nil || ua.db == nil || ua.db.engine == nil {
		base.Fail("dbdata DB unbound")
	}
	return ua.db.engine
}

func OSIdx(raw string) uint8 {
	raw = strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(raw, "windows") || raw == "win" || strings.HasPrefix(raw, "win-") || strings.HasPrefix(raw, "win_"):
		return 1
	case strings.Contains(raw, "iphone") || strings.Contains(raw, "ipad") ||
		strings.Contains(raw, "applesslvpn") || strings.Contains(raw, "ios"):
		return 5
	case strings.Contains(raw, "mac") || strings.Contains(raw, "darwin") || strings.Contains(raw, "osx"):
		return 2
	case strings.Contains(raw, "android"):
		return 4
	case strings.Contains(raw, "linux"):
		return 3
	}
	return 0
}

// 异步写入用户操作日志。isPortal 为 true 时按门户（浏览器）解析客户端与系统
func (ua *UserActLogs) Add(u UserActLog, userAgent string, isPortal ...bool) {
	// 账号/IP 已被锁定后的重复登录失败没有新的审计价值，按 username|ip 每分钟限频一条，
	// 避免前端自动重试刷屏撑爆数据库
	if u.Status == UserAuthFail && u.IsLockedFail {
		host, _, _ := net.SplitHostPort(u.RemoteAddr)
		if host == "" {
			host = u.RemoteAddr
		}
		key := u.Username + "|" + host
		if !ua.failLimiter.Allow(key, time.Now()) {
			return
		}
	}
	os_idx, client_idx, ver := ua.ParseUserAgent(userAgent)
	if len(isPortal) > 0 && isPortal[0] {
		u.Os = UserPortalOs
		u.Client = UserPortalClient
		u.Version = ""
		browserName, browserVer := parseBrowserUA(userAgent)
		if browserName != "" {
			u.DeviceType = browserName
			u.PlatformVersion = browserVer
		}
	} else {
		// 调用方已指定客户端类型（如后台管理员）时，仍需按 User-Agent 识别操作系统
		if u.Os == 0 {
			u.Os = os_idx
		}
		if u.Client == 0 {
			u.Client = client_idx
			u.Version = ver
		}
		// 后台/门户等浏览器场景，补充浏览器信息
		if (u.Client == UserPortalClient || u.Client == UserAdminClient) && u.DeviceType == "" {
			browserName, browserVer := parseBrowserUA(userAgent)
			if browserName != "" {
				u.DeviceType = browserName
				u.PlatformVersion = browserVer
			}
		}
		// 调用方已提供设备信息时直接保留（如 WebAuth 失败路径传入了 DeviceType/PlatformVer），无需覆盖
	}
	if host, _, err := net.SplitHostPort(u.RemoteAddr); err == nil {
		u.RemoteAddr = host
	}
	// 去除 Info 中的用户名前缀和分隔符
	infoSlice := strings.Split(u.Info, " ")
	infoLen := len(infoSlice)
	if infoLen > 1 {
		if u.Username == infoSlice[0] {
			u.Info = strings.Join(infoSlice[1:], " ")
		}
		if infoLen > 2 && infoSlice[1] == "-" {
			u.Info = u.Info[2:]
		}
	}
	// 截断超长字段
	u.Version = substr(u.Version, 0, 15)
	u.DeviceType = substr(u.DeviceType, 0, 128)
	u.PlatformVersion = substr(u.PlatformVersion, 0, 128)
	u.Info = substr(u.Info, 0, 255)

	// 异步落库：队列满或已关闭时丢弃本条
	if !ua.Pool.Submit(func() {
		if err := ua.engine().Insert(u); err != nil {
			base.Error("Add UserActLog error: ", err)
		}
	}) {
		base.Warn("UserActLog 队列已满，丢弃本条审计日志: ", u.Username)
	}
}

// 返回带 tag 颜色的操作类型列表（供前端下拉选择）
func (ua *UserActLogs) GetStatusOpsWithTag() any {
	type StatusTag struct {
		Key   int    `json:"key"`
		Value string `json:"value"`
		Tag   string `json:"tag"`
	}
	var res []StatusTag
	for k, v := range ua.StatusOps {
		tag := "info"
		switch k {
		case UserAuthFail:
			tag = "danger"
		case UserAuthSuccess:
			tag = "success"
		case UserConnected:
			tag = ""
		}
		res = append(res, StatusTag{k, v, tag})
	}
	return res
}

func (ua *UserActLogs) GetInfoOpsById(id uint8) string {
	if int(id) >= len(ua.InfoOps) {
		return "未知的信息类型"
	}
	return ua.InfoOps[id]
}

var ieVerRe = regexp.MustCompile(`trident/.*rv:([0-9.]+)`)

// 匹配纯版本号串（如 4.10.05085）
var verRe = regexp.MustCompile(`^(\d+\.?)+$`)

// 取版本号开头的数字与点部分，如： 9.12-unknown 这类带后缀的版本
var verPrefixRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*`)

// ToConnect 安卓端把版本放在 toconnect/x.y.z，末段是 openconnect
var toconnectVerRe = regexp.MustCompile(`toconnect/([0-9.]+)`)

// 从常见浏览器 UA 中提取浏览器名称和版本
func parseBrowserUA(userAgent string) (name, version string) {
	ua := strings.ToLower(userAgent)
	if ua == "" {
		return "", ""
	}

	if m := regexp.MustCompile(`edg/([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "Edge", m[1]
	}
	// Opera
	if m := regexp.MustCompile(`opr/([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "Opera", m[1]
	}
	// Samsung Browser
	if m := regexp.MustCompile(`samsungbrowser/([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "Samsung Browser", m[1]
	}
	// Chrome
	if m := regexp.MustCompile(`chrome/([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "Chrome", m[1]
	}
	// Firefox
	if m := regexp.MustCompile(`firefox/([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "Firefox", m[1]
	}
	// Safari（Chrome/Firefox 已排除，只剩 Safari）
	if m := regexp.MustCompile(`version/([0-9.]+).+safari/`).FindStringSubmatch(ua); len(m) > 1 {
		return "Safari", m[1]
	}
	// IE
	if m := regexp.MustCompile(`msie ([0-9.]+)`).FindStringSubmatch(ua); len(m) > 1 {
		return "IE", m[1]
	}
	if m := ieVerRe.FindStringSubmatch(ua); len(m) > 1 {
		return "IE", m[1]
	}

	return "", ""
}

// 从 User-Agent 解析操作系统、客户端类型和版本
func (ua *UserActLogs) ParseUserAgent(userAgent string) (os_idx, client_idx uint8, ver string) {
	userAgent = strings.ToLower(userAgent)
	if len(userAgent) == 0 {
		return 0, 0, ""
	}
	os_idx = OSIdx(userAgent)
	// 客户端类型判定
	// openconnect必须在 anyconnect 之前判定，否则会被误识别成 AnyConnect
	switch {
	case utils.IsOpenConnect(userAgent) || utils.IsOpenAnyConnect(userAgent):
		client_idx = 2
	case utils.IsRemLink(userAgent):
		client_idx = 3
	case utils.IsAnyConnect(userAgent):
		client_idx = 1
	case utils.IsAnyLink(userAgent):
		client_idx = 3
	default:
		client_idx = 0
	}
	if m := toconnectVerRe.FindStringSubmatch(userAgent); len(m) > 1 {
		ver = m[1]
	} else {
		uaSlice := strings.Split(userAgent, " ")
		ver = uaSlice[len(uaSlice)-1]
		if len(ver) > 0 && ver[0] == 'v' {
			ver = ver[1:]
		}
		ver = verPrefixRe.FindString(ver)
	}
	if !verRe.MatchString(ver) {
		ver = ""
	}
	return
}

// 清除用户操作日志
func (ua *UserActLogs) ClearUserActLog(ts string) (int64, error) {
	affected, err := ua.engine().DeleteWhere(&UserActLog{}, "created_at < ?", ts)
	return affected, err
}

// 后台筛选用户操作日志
func (ua *UserActLogs) Search(values url.Values, limit, page int) ([]UserActLog, int64, error) {
	datas := make([]UserActLog, 0)
	session := ua.engine().Engine().Where("1=1")
	if v := values.Get("username"); v != "" {
		fuzzy := "%" + v + "%"
		session.And("username IN (SELECT username FROM "+ua.engine().QuoteIdent("user")+" WHERE username LIKE ? OR nickname LIKE ?)", fuzzy, fuzzy)
	}
	if values.Get("sdate") != "" {
		session.And("created_at >= ?", values.Get("sdate")+" 00:00:00")
	}
	if values.Get("edate") != "" {
		session.And("created_at <= ?", values.Get("edate")+" 23:59:59")
	}
	if v := values.Get("status"); v != "" {
		n, _ := strconv.ParseUint(v, 10, 8)
		session.And("status = ?", uint8(n)-1)
	}
	if v := values.Get("os"); v != "" {
		n, _ := strconv.ParseUint(v, 10, 8)
		session.And("os = ?", uint8(n)-1)
	}
	if v := values.Get("client"); v != "" {
		n, _ := strconv.ParseUint(v, 10, 8)
		session.And("client = ?", uint8(n)-1)
	}
	if values.Get("sort") == "1" {
		session.OrderBy("id desc")
	} else {
		session.OrderBy("id asc")
	}
	count, err := FindAndCount(session, &datas, limit, page)
	return datas, count, err
}

// 截取字符串
func substr(s string, pos, length int) string {
	runes := []rune(s)
	l := min(pos+length, len(runes))
	return string(runes[pos:l])
}
