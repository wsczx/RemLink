// 新增配置项：在 ServerConfig 加字段并在 configMetas 加元数据
// ServerConfig 只放值类型，避免 update 的浅拷贝并发失效
package base

import (
	"fmt"
	"math"
	"reflect"
	"sort"

	"github.com/wsczx/remlink/pkg/mask"
)

const (
	LinkModeTUN     = "tun"
	LinkModeTAP     = "tap"
	LinkModeMacvtap = "macvtap"
	LinkModeIpvtap  = "ipvtap"
)

const InitialSetupWarning = "检测到默认初始化配置，请修改系统名称，完成后此提示将自动消失"

type SystemWarning struct {
	Code       string `json:"code"`
	Level      string `json:"level"`
	Message    string `json:"message"`
	ActionPath string `json:"action_path,omitempty"`
}

type ServerConfig struct {
	// 基础信息
	ProfileName   string `json:"profile_name"`
	Issuer        string `json:"issuer"`
	AdminUser     string `json:"admin_user"`
	AdminPass     string `json:"admin_pass"`
	AdminOtp      string `json:"admin_otp"`
	JwtSecret     string `json:"jwt_secret"`
	AdminTemp     bool   `json:"admin_temp"`
	UpgradeSource string `json:"upgrade_source"`

	// 服务监听
	ServerAddr        string `json:"server_addr"`
	ServerDTLS        bool   `json:"server_dtls"`
	ServerDTLSAddr    string `json:"server_dtls_addr"`
	AdvertiseDTLSAddr string `json:"advertise_dtls_addr"`
	AdminAddr         string `json:"admin_addr"`
	ProxyProtocol     bool   `json:"proxy_protocol"`
	FilesPath         string `json:"files_path"`

	// 数据库
	DbType   string `json:"db_type"`
	DbSource string `json:"db_source"`
	ShowSQL  bool   `json:"show_sql"`

	// 虚拟网络
	LinkMode       string `json:"link_mode"`
	MasterDev      string `json:"master_dev"`
	Ipv4CIDR       string `json:"ipv4_cidr"`
	Ipv4Gateway    string `json:"ipv4_gateway"`
	Ipv4Start      string `json:"ipv4_start"`
	Ipv4End        string `json:"ipv4_end"`
	Ipv6CIDR       string `json:"ipv6_cidr"`
	IpLease        int    `json:"ip_lease"`
	FirewallDriver string `json:"firewall_driver"`
	GlobalNat      bool   `json:"global_nat"`
	GlobalNat6     bool   `json:"global_nat6"`

	// 连接控制
	MaxClient       int    `json:"max_client"`
	MaxUserClient   int    `json:"max_user_client"`
	DefaultGroup    string `json:"default_group"`
	CstpKeepalive   int    `json:"cstp_keepalive"`
	CstpDpd         int    `json:"cstp_dpd"`
	MobileKeepalive int    `json:"mobile_keepalive"`
	MobileDpd       int    `json:"mobile_dpd"`
	Mtu             int    `json:"mtu"`
	DefaultDomain   string `json:"default_domain"`
	IdleTimeout     int    `json:"idle_timeout"`
	SessionTimeout  int    `json:"session_timeout"`
	Compression     bool   `json:"compression"`
	NoCompressLimit int    `json:"no_compress_limit"`

	// 日志/调试
	LogPath       string `json:"log_path"`
	LogLevel      string `json:"log_level"`
	HttpServerLog bool   `json:"http_server_log"`
	Pprof         bool   `json:"pprof"`
	AuditInterval int    `json:"audit_interval"`

	// 安全/认证
	DisplayError       bool   `json:"display_error"`
	ExcludeExportIp    bool   `json:"exclude_export_ip"`
	SendOtp            bool   `json:"send_otp"`
	SendOtpType        string `json:"send_otp_type"`
	EncryptionPassword bool   `json:"encryption_password"`

	// 防暴破
	AntiBruteForce bool   `json:"anti_brute_force"`
	IPWhiteList    string `json:"ip_whitelist"`
	IPBlackList    string `json:"ip_blacklist"`

	// 锁定策略
	MaxBanCount                   int `json:"max_ban_score"`
	BanResetTime                  int `json:"ban_reset_time"`
	LockTime                      int `json:"lock_time"`
	MaxGlobalUserBanCount         int `json:"max_global_user_ban_count"`
	GlobalUserBanResetTime        int `json:"global_user_ban_reset_time"`
	GlobalUserLockTime            int `json:"global_user_lock_time"`
	MaxGlobalIPBanCount           int `json:"max_global_ip_ban_count"`
	GlobalIPBanResetTime          int `json:"global_ip_ban_reset_time"`
	GlobalIPLockTime              int `json:"global_ip_lock_time"`
	GlobalLockStateExpirationTime int `json:"global_lock_state_expiration_time"`

	// 门户设置
	EnableUserPortal         bool   `json:"enable_user_portal"`
	EnableWebAuth            bool   `json:"enable_web_auth"`
	WebAuthBrowserMode       string `json:"web_auth_browser_mode"`
	EnableWebAuthGroupFilter bool   `json:"enable_web_auth_group_filter"`
	AllowMobileSSO           bool   `json:"allow_mobile_sso"`

	WebVpnDomain    string `json:"webvpn_domain"`
	WebVpnSsoDomain string `json:"webvpn_sso_domain"`

	// WebVPN 会话时效
	WebVpnSessionTTL         int `json:"webvpn_session_ttl"`
	WebVpnSessionMaxLifetime int `json:"webvpn_session_max_lifetime"`

	// 集群配置
	ClusterMode bool `json:"cluster_mode"`
	// 启动参数注入节点身份，运行期编辑走集群管理页，故不在设置页显示
	NodeID              string `json:"node_id"`
	NodeName            string `json:"node_name"`
	NodeAdminAddr       string `json:"node_admin_addr"`
	ClusterHeartbeatSec int    `json:"cluster_heartbeat_sec"`
	ClusterTLSInsecure  bool   `json:"cluster_tls_insecure"`

	// 高级功能可见性
	ShowFakeDNS bool `json:"show_fakedns"`
}

type configMeta struct {
	defaultVal string
	usage      string
	group      string
	restart    bool
	sensitive  bool
	hidden     bool
	readonly   bool
	multiline  bool
	options    map[string]string // 可选项: 显示名 -> 值
}

var configMetas = map[string]configMeta{
	"profile_name":   {usage: "profile name(用于区分不同服务端的配置)", group: "基础信息", defaultVal: "profile"},
	"issuer":         {usage: "系统名称", group: "基础信息", defaultVal: "XX公司VPN"},
	"admin_user":     {usage: "管理用户名", group: "基础信息", defaultVal: "admin", restart: true},
	"admin_pass":     {usage: "管理用户密码", group: "基础信息", defaultVal: "defaultPwd", sensitive: true, hidden: true, restart: true},
	"admin_otp":      {usage: "管理用户OTP两步验证密钥,可在安全设置页面扫码绑定", group: "基础信息", sensitive: true, hidden: true, restart: true},
	"jwt_secret":     {usage: "JWT密钥", group: "基础信息", sensitive: true},
	"admin_temp":     {usage: "管理员仍在使用首次生成或重置后的临时密码", group: "基础信息", hidden: true},
	"upgrade_source": {usage: "在线升级更新源：github / gitee；部署在国内的服务端可选 gitee 镜像", group: "基础信息", defaultVal: "github", options: map[string]string{"GitHub": "github", "Gitee": "gitee"}},

	"server_addr":         {usage: "TCP服务监听地址，可只填端口(如 8443)监听所有网卡，或 IP:端口", group: "服务监听", defaultVal: ":443", restart: true},
	"server_dtls":         {usage: "开启DTLS", group: "服务监听", restart: true},
	"server_dtls_addr":    {usage: "DTLS监听地址，可只填端口(如 8443)监听所有网卡，或 IP:端口", group: "服务监听", defaultVal: ":443", restart: true},
	"advertise_dtls_addr": {usage: "DTLS对外映射端口(为空则与server_dtls_addr相同)，可只填端口", group: "服务监听"},
	"admin_addr":          {usage: "后台服务监听地址，可只填端口(如 8800)监听所有网卡，或 IP:端口", group: "服务监听", defaultVal: ":8800", restart: true},
	"proxy_protocol":      {usage: "TCP代理协议", group: "服务监听", restart: true},
	"files_path":          {usage: "外部下载文件路径", group: "服务监听", defaultVal: "./conf/files"},

	"db_type":   {usage: "数据库类型 [sqlite3 mysql postgres mssql]", group: "数据库", defaultVal: "sqlite3", restart: true, readonly: true},
	"db_source": {usage: "数据库source", group: "数据库", defaultVal: "./conf/remlink.db", restart: true, readonly: true},
	"show_sql":  {usage: "显示sql语句，用于调试", group: "数据库"},

	"cluster_mode":          {usage: "启用集群模式；需外部 MySQL/PostgreSQL，不支持共享 SQLite；修改后所有节点需重启", group: "集群配置", restart: true},
	"node_id":               {usage: "节点ID，留空则读取或生成 conf/node.json", group: "集群配置", restart: true, hidden: true},
	"node_name":             {usage: "节点名称", group: "集群配置", hidden: true},
	"node_admin_addr":       {usage: "节点管理地址，如 https://node1.example.com:8800", group: "集群配置", restart: true, hidden: true},
	"cluster_heartbeat_sec": {usage: "集群心跳间隔(秒)", group: "集群配置", defaultVal: "5", restart: true},
	"cluster_tls_insecure":  {usage: "跳过节点间 HTTPS 证书校验，仅自签证书环境显式启用", group: "集群配置", restart: true, hidden: true},

	"link_mode":       {usage: "虚拟网络类型", group: "虚拟网络", defaultVal: "tun", restart: true, options: map[string]string{"TUN": "tun", "TAP": "tap", "MACVTAP": "macvtap", "IPVTAP": "ipvtap"}},
	"master_dev":      {usage: "NAT出网主网卡名称", group: "虚拟网络", defaultVal: "eth0", restart: true},
	"ipv4_cidr":       {usage: "ip地址网段", group: "虚拟网络", defaultVal: "192.168.90.0/24", restart: true},
	"ipv4_gateway":    {usage: "ipv4_gateway", group: "虚拟网络", defaultVal: "192.168.90.1", restart: true},
	"ipv4_start":      {usage: "IPV4开始地址", group: "虚拟网络", defaultVal: "192.168.90.100", restart: true},
	"ipv4_end":        {usage: "IPV4结束", group: "虚拟网络", defaultVal: "192.168.90.200", restart: true},
	"ipv6_cidr":       {usage: "IPv6地址池CIDR(如 2001:db8:1::/64，前缀须<128)；为空则纯v4", group: "虚拟网络", restart: true},
	"ip_lease":        {usage: "IP租期(秒)", group: "虚拟网络", defaultVal: "86400"},
	"global_nat":      {usage: "是否自动添加全局NAT(IPv4)", group: "虚拟网络", defaultVal: "true", restart: true},
	"global_nat6":     {usage: "是否自动添加全局NAT66(IPv6)；关闭即纯路由模式，需上游回指v6池", group: "虚拟网络", defaultVal: "true", restart: true},
	"firewall_driver": {usage: "防火墙后端", group: "虚拟网络", defaultVal: "auto", restart: true, options: map[string]string{"自动选择": "auto", "nftables": "nftables", "iptables": "iptables"}},

	"max_client":        {usage: "最大用户连接", group: "连接控制", defaultVal: "200"},
	"max_user_client":   {usage: "最大单用户连接", group: "连接控制", defaultVal: "3"},
	"default_group":     {usage: "默认用户组", group: "连接控制", defaultVal: "one"},
	"cstp_keepalive":    {usage: "keepalive时间(秒)", group: "连接控制", defaultVal: "3"},
	"cstp_dpd":          {usage: "死链接检测时间(秒)", group: "连接控制", defaultVal: "20"},
	"mobile_keepalive":  {usage: "移动端keepalive接检测时间(秒)", group: "连接控制", defaultVal: "4"},
	"mobile_dpd":        {usage: "移动端死链接检测时间(秒)", group: "连接控制", defaultVal: "60"},
	"mtu":               {usage: "最大传输单元MTU", group: "连接控制", defaultVal: "1460"},
	"default_domain":    {usage: "客户端dns的默认搜索域", group: "连接控制", defaultVal: "example.com"},
	"idle_timeout":      {usage: "空闲链接超时时间(秒)-超时后断开链接，0关闭此功能", group: "连接控制"},
	"session_timeout":   {usage: "session过期时间(秒)-用于断线重连，0永不过期", group: "连接控制", defaultVal: "3600"},
	"compression":       {usage: "启用压缩", group: "连接控制"},
	"no_compress_limit": {usage: "低于及等于多少字节不压缩", group: "连接控制", defaultVal: "256"},

	"log_path":        {usage: "日志文件路径,默认标准输出", group: "日志/调试"},
	"log_level":       {usage: "日志等级", group: "日志/调试", defaultVal: "info", options: map[string]string{"Trace": "trace", "Debug": "debug", "Info": "info", "Warn": "warn", "Error": "error"}},
	"http_server_log": {usage: "开启go标准库http.Server的日志", group: "日志/调试"},
	"pprof":           {usage: "开启pprof", group: "日志/调试", defaultVal: "false"},
	"audit_interval":  {usage: "审计去重间隔(秒),-1关闭", group: "日志/调试", defaultVal: "600"},

	"display_error":       {usage: "客户端显示详细错误信息(线上环境慎开启)", group: "安全/认证"},
	"exclude_export_ip":   {usage: "排除出口ip路由(出口ip不加密传输)", group: "安全/认证", defaultVal: "true"},
	"send_otp":            {usage: "是否发送OTP", group: "安全/认证"},
	"send_otp_type":       {usage: "发送OTP方式", group: "安全/认证", options: map[string]string{"邮件": "mail", "短信": "phone"}},
	"encryption_password": {usage: "用户密码是否加密保存", group: "安全/认证", defaultVal: "true"},

	"anti_brute_force": {usage: "是否开启防爆功能", group: "防暴破", defaultVal: "true"},
	"ip_whitelist":     {usage: "IP白名单(命中则跳过防爆破锁定；白名单优先)", group: "防暴破", defaultVal: "127.0.0.1", multiline: true},
	"ip_blacklist":     {usage: "IP黑名单(命中则显式拒绝；白名单优先)", group: "防暴破", multiline: true},

	"max_ban_score":                     {usage: "单位时间内最大尝试次数，0为关闭该功能", group: "锁定策略", defaultVal: "5"},
	"ban_reset_time":                    {usage: "设置单位时间(秒)，超过则重置计数", group: "锁定策略", defaultVal: "600"},
	"lock_time":                         {usage: "超过最大尝试次数后的锁定时长(秒)", group: "锁定策略", defaultVal: "300"},
	"max_global_user_ban_count":         {usage: "全局用户单位时间内最大尝试次数，0为关闭该功能", group: "锁定策略", defaultVal: "20"},
	"global_user_ban_reset_time":        {usage: "全局用户设置单位时间(秒)", group: "锁定策略", defaultVal: "600"},
	"global_user_lock_time":             {usage: "全局用户锁定时间(秒)", group: "锁定策略", defaultVal: "300"},
	"max_global_ip_ban_count":           {usage: "全局IP单位时间内最大尝试次数，0为关闭该功能", group: "锁定策略", defaultVal: "40"},
	"global_ip_ban_reset_time":          {usage: "全局IP设置单位时间(秒)", group: "锁定策略", defaultVal: "1200"},
	"global_ip_lock_time":               {usage: "全局IP锁定时间(秒)", group: "锁定策略", defaultVal: "300"},
	"global_lock_state_expiration_time": {usage: "全局锁定状态的保存生命周期(秒),超过则删除记录", group: "锁定策略", defaultVal: "3600"},

	"enable_user_portal":           {usage: "开启用户门户，浏览器访问 VPN 服务地址时进入用户自助页面", group: "门户设置"},
	"enable_web_auth":              {usage: "开启 Web 认证模式，客户端登录改为浏览器认证流程", group: "门户设置"},
	"web_auth_browser_mode":        {usage: "Web 认证浏览器模式", group: "门户设置", defaultVal: "external", options: map[string]string{"内置": "internal", "系统": "external"}},
	"enable_web_auth_group_filter": {usage: "Web 认证先输入用户名，按所属用户组过滤组列表（仅支持本地用户）;关闭则展示全部启用组", group: "门户设置"},
	"webvpn_domain":                {usage: "WebVPN 子域名反代根域名（如 wv.example.com）。解析 *.wv.example.com 到本机，访问 <应用名>.wv.example.com 即反代到对应内网 Web 应用", group: "门户设置"},
	"webvpn_sso_domain":            {usage: "WebVPN 子域名三方登录（企微/飞书/钉钉）跳转认证用的门户域名。留空则子域名登录页不显示三方登录入口", group: "门户设置"},
	"webvpn_session_ttl":           {usage: "WebVPN 会话滑动续期周期（分钟）。用户持续活跃时按此周期刷新登录态，到期前 1 小时触发续期；建议 30~120", group: "门户设置", defaultVal: "60"},
	"webvpn_session_max_lifetime":  {usage: "WebVPN 会话绝对寿命上限（分钟）。自首次登录起算，超过后无论是否活跃都强制重新登录；建议 240~1440", group: "门户设置", defaultVal: "480"},
	"allow_mobile_sso":             {usage: "允许手机端使用 SSO 单点登录（企微/飞书/钉钉等）。默认关闭，开启后手机端浏览器模式仍强制内置", group: "门户设置"},

	"show_fakedns": {usage: "在管理界面显示 FakeDNS 功能入口", group: "高级功能可见性", defaultVal: "false"},
}

const DefaultProfileXML = `<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                   xsi:schemaLocation="http://schemas.xmlsoap.org/encoding/ AnyConnectProfile.xsd">
    <ClientInitialization>
        <UseStartBeforeLogon>false</UseStartBeforeLogon>
        <AutoConnectOnStart>true</AutoConnectOnStart>
        <StrictCertificateTrust>false</StrictCertificateTrust>
        <RestrictPreferenceCaching>false</RestrictPreferenceCaching>
        <RestrictTunnelProtocols>IPSec</RestrictTunnelProtocols>
        <BypassDownloader>true</BypassDownloader>
        <AutoUpdate>false</AutoUpdate>
        <LocalLanAccess>true</LocalLanAccess>
        <WindowsVPNEstablishment>AllowRemoteUsers</WindowsVPNEstablishment>
        <LinuxVPNEstablishment>AllowRemoteUsers</LinuxVPNEstablishment>
        <CertEnrollmentPin>pinAllowed</CertEnrollmentPin>
        <CertificateStore>User</CertificateStore>
        <AutomaticCertSelection>true</AutomaticCertSelection>
    </ClientInitialization>
    <ServerList>
        <HostEntry>
            <HostName>RemLink</HostName>
            <HostAddress>https://remlink.example.com</HostAddress>
        </HostEntry>
    </ServerList>
</AnyConnectProfile>
`

// 客户端下载页默认 HTML
const DefaultDownloadHtml = `<div style="background:#fff;border:1px solid #edf1f7;border-left:3px solid #0078d4;border-radius:6px;padding:10px 14px;margin-bottom:8px">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
<span style="font-size:13px;font-weight:600;color:#303133">Windows 客户端</span>
<span style="font-size:11px;color:#909399">Win 7 及以上</span>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
<a href="/files/remlink-windows-amd64.exe" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">x64 安装包</a>
<a href="/files/remlink-windows-arm64.exe" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">ARM64 安装包</a>
</div>
</div>

<div style="background:#fff;border:1px solid #edf1f7;border-left:3px solid #555;border-radius:6px;padding:10px 14px;margin-bottom:8px">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
<span style="font-size:13px;font-weight:600;color:#303133">macOS 客户端</span>
<span style="font-size:11px;color:#909399">macOS 10.13+</span>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
<a href="/files/remlink-macos-amd64.dmg" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">Intel 芯片</a>
<a href="/files/remlink-macos-arm64.dmg" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">Apple 芯片</a>
</div>
</div>

<div style="background:#fff;border:1px solid #edf1f7;border-left:3px solid #f15a24;border-radius:6px;padding:10px 14px;margin-bottom:8px">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
<span style="font-size:13px;font-weight:600;color:#303133">Linux 客户端</span>
<span style="font-size:11px;color:#909399">主流发行版</span>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
<a href="/files/remlink-linux-amd64.tar.gz" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">x64 安装包</a>
<a href="/files/remlink-linux-arm64.tar.gz" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">ARM64 安装包</a>
</div>
</div>

<div style="background:#fff;border:1px solid #edf1f7;border-left:3px solid #3ddc84;border-radius:6px;padding:10px 14px;margin-bottom:8px">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
<span style="font-size:13px;font-weight:600;color:#303133">Android 客户端</span>
<span style="font-size:11px;color:#909399">Android 5.0+</span>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
<a href="/files/remlink-android.apk" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">APK 安装包</a>
</div>
</div>

<div style="background:#fff;border:1px solid #edf1f7;border-left:3px solid #000;border-radius:6px;padding:10px 14px">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
<span style="font-size:13px;font-weight:600;color:#303133">iOS 客户端</span>
<span style="font-size:11px;color:#909399">iPhone / iPad</span>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap">
<a href="https://apps.apple.com/app/cisco-anyconnect/id1135064690" target="_blank" style="padding:4px 12px;background:#ecf5ff;color:#409EFF;border:1px solid #d6e4ff;border-radius:4px;font-size:12px;text-decoration:none;font-weight:500">App Store</a>
</div>
</div>`

type configFieldMeta struct {
	index      int
	name       string
	usage      string
	configType string
	group      string
	restart    bool
	sensitive  bool
	hidden     bool
	readonly   bool
	multiline  bool
	options    map[string]string
}

var (
	configFields      = buildConfigFields()
	configFieldByName = buildConfigFieldByName(configFields)
)

func (m *Config) FieldList() []configFieldMeta {
	return configFields
}

func (m *Config) FieldByName(name string) (configFieldMeta, bool) {
	field, ok := configFieldByName[name]
	return field, ok
}

type ConfigFieldInfo struct {
	Name      string
	Group     string
	Restart   bool
	Sensitive bool
	Hidden    bool
	Readonly  bool
}

func ConfigField(name string) (ConfigFieldInfo, bool) {
	field, ok := configFieldByName[name]
	if !ok {
		return ConfigFieldInfo{}, false
	}
	return ConfigFieldInfo{
		Name: field.name, Group: field.group, Restart: field.restart,
		Sensitive: field.sensitive, Hidden: field.hidden, Readonly: field.readonly,
	}, true
}

// 只给单个配置结构体字段赋值，不负责持久化；持久化统一由 dbdata.SaveConfig 完成
func ApplyRuntimeFields(fields map[string]any) {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)

	UpdateCfg(func(cfg *ServerConfig) {
		for _, name := range names {
			_ = ApplyConfigField(cfg, name, fields[name])
		}
	})

	cfg := GetCfg()
	for _, name := range names {
		switch name {
		case "log_level":
			Log().SetLevel(cfg.LogLevel)
		case "log_path":
			ReinitLog()
		case "files_path":
			config.InitDirs()
		}
	}
}

func ApplyConfigField(cfg *ServerConfig, name string, data any) error {
	field, ok := configFieldByName[name]
	if !ok {
		return fmt.Errorf("未知配置项: %s", name)
	}
	value := reflect.ValueOf(cfg).Elem().Field(field.index)
	if err := setFieldValue(value, data); err != nil {
		return fmt.Errorf("设置配置项 %s 失败: %w", name, err)
	}
	formatListenAddresses(cfg)
	if cfg.AdvertiseDTLSAddr == "" {
		cfg.AdvertiseDTLSAddr = cfg.ServerDTLSAddr
	}
	return nil
}

func (m *Config) SettingFields() []map[string]any {
	return ConfigFields(m.Get())
}

func ConfigFields(cfg *ServerConfig) []map[string]any {
	configValue := reflect.ValueOf(cfg).Elem()

	var items []map[string]any
	for _, field := range configFields {
		if field.hidden {
			continue
		}
		value := configValue.Field(field.index).Interface()

		// 关闭时不在设置页显示，仅命令行可开启
		if field.name == "show_fakedns" && value == false {
			continue
		}
		if field.sensitive {
			value = mask.Placeholder
		}

		item := map[string]any{
			"name":      field.name,
			"usage":     field.usage,
			"type":      field.configType,
			"group":     field.group,
			"restart":   field.restart,
			"sensitive": field.sensitive,
			"readonly":  field.readonly,
			"multiline": field.multiline,
			"data":      value,
		}
		if field.options != nil {
			item["options"] = field.options
		}
		items = append(items, item)
	}
	return items
}

func valueType(kind reflect.Kind) string {
	switch kind {
	case reflect.Int:
		return "int"
	case reflect.Bool:
		return "bool"
	default:
		return "string"
	}
}

func buildConfigFields() []configFieldMeta {
	configType := reflect.TypeFor[ServerConfig]()
	fields := make([]configFieldMeta, 0, configType.NumField())
	for i := 0; i < configType.NumField(); i++ {
		fields = append(fields, buildFieldMeta(configType.Field(i), i))
	}
	return fields
}

func buildConfigFieldByName(fields []configFieldMeta) map[string]configFieldMeta {
	result := make(map[string]configFieldMeta, len(fields))
	for _, field := range fields {
		result[field.name] = field
	}
	return result
}

// 校验配置字段与元数据一一对应且均为值类型
func ValidateConfigMetas() {
	configType := reflect.TypeFor[ServerConfig]()
	structNames := make(map[string]bool, configType.NumField())
	for field := range configType.Fields() {
		name := field.Tag.Get("json")
		structNames[name] = true
		if _, ok := configMetas[name]; !ok {
			panic("configMetas 缺少字段元数据: " + name)
		}
	}
	for name := range configMetas {
		if !structNames[name] {
			panic("configMetas 存在多余字段(在 ServerConfig 中不存在): " + name)
		}
	}

	// 依赖浅拷贝，字段必须是值类型
	for field := range configType.Fields() {
		switch field.Type.Kind() {
		case reflect.String, reflect.Bool,
			reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
			reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		default:
			panic("ServerConfig 含非值类型字段 " + field.Name +
				" (" + field.Type.Kind().String() + ")，会破坏 update 的无锁并发安全：请改用值类型或实现深拷贝")
		}
	}

}

func ValidateJwtSecret() error {
	secret := GetCfg().JwtSecret
	if len(secret) < 32 {
		return fmt.Errorf("JWT 密钥长度不足，至少需要 32 字节，当前 %d 字节", len(secret))
	}
	if entropy := shannonEntropy(secret); entropy < 3.5 {
		return fmt.Errorf("JWT 密钥熵值过低 (%.2f < 3.5)，请使用高随机性密钥", entropy)
	}
	return nil
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[byte]int, len(s))
	for i := range len(s) {
		freq[s[i]]++
	}
	var entropy float64
	l := float64(len(s))
	for _, count := range freq {
		p := float64(count) / l
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func buildFieldMeta(field reflect.StructField, index int) configFieldMeta {
	tag := field.Tag
	name := tag.Get("json")
	meta := configMetas[name]
	return configFieldMeta{
		index:      index,
		name:       name,
		usage:      meta.usage,
		configType: valueType(field.Type.Kind()),
		group:      meta.group,
		restart:    meta.restart,
		sensitive:  meta.sensitive,
		hidden:     meta.hidden,
		readonly:   meta.readonly,
		multiline:  meta.multiline,
		options:    meta.options,
	}
}

func setFieldValue(value reflect.Value, data any) error {
	switch value.Kind() {
	case reflect.String:
		value.SetString(fmt.Sprint(data))
	case reflect.Int:
		switch fieldValue := data.(type) {
		case float64:
			value.SetInt(int64(fieldValue))
		case int:
			value.SetInt(int64(fieldValue))
		default:
			var iv int64
			if _, err := fmt.Sscan(fmt.Sprint(data), &iv); err != nil {
				return err
			}
			value.SetInt(iv)
		}
	case reflect.Bool:
		value.SetBool(fmt.Sprint(data) == "true")
	default:
		return fmt.Errorf("不支持的配置类型")
	}
	return nil
}
