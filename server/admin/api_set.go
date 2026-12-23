package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/cpu"
	"github.com/shirou/gopsutil/disk"
	"github.com/shirou/gopsutil/host"
	"github.com/shirou/gopsutil/load"
	"github.com/shirou/gopsutil/mem"
	"github.com/vishvananda/netlink"
	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/mask"
	"github.com/wsczx/remlink/pkg/utils"
	"xorm.io/xorm"
)

// 进程启动时间，用于计算运行时长
var serverStartTime = time.Now()

func (a *Api) SetHome(w http.ResponseWriter, r *http.Request) {
	data := make(map[string]any)

	sess := a.SessionManager.ListOnline("", "", false)

	data["counts"] = map[string]int{
		"online": len(sess),
		"user":   a.DB.Users.Count(),
		"group":  a.DB.Groups.Count(),
		"ip_map": a.DB.IpMaps.Count(),
	}

	data["show_fakedns"] = base.GetCfg().ShowFakeDNS

	RespSuccess(w, data)
}

func (a *Api) SetSystem(w http.ResponseWriter, r *http.Request) {
	data := make(map[string]any)

	m, _ := mem.VirtualMemory()
	data["mem"] = map[string]any{
		"total":   utils.HumanByte(m.Total),
		"free":    utils.HumanByte(m.Free),
		"percent": decimal(m.UsedPercent),
	}

	d, _ := disk.Usage("/")
	data["disk"] = map[string]any{
		"total":   utils.HumanByte(d.Total),
		"free":    utils.HumanByte(d.Free),
		"percent": decimal(d.UsedPercent),
	}

	cc, _ := cpu.Counts(true)
	c, _ := cpu.Info()
	var ci cpu.InfoStat
	if len(c) > 0 {
		ci = c[0]
	}
	cpuUsedPercent, _ := cpu.Percent(0, false)
	var cup float64
	if len(cpuUsedPercent) > 0 {
		cup = cpuUsedPercent[0]
	}
	if cup == 0 {
		cup = 1
	}
	data["cpu"] = map[string]any{
		"core":      cc,
		"modelName": ci.ModelName,
		"ghz":       fmt.Sprintf("%.2f GHz", ci.Mhz/1000),
		"percent":   decimal(cup),
	}

	hi, _ := host.Info()
	l, _ := load.Avg()
	data["sys"] = map[string]any{
		"goOs":         runtime.GOOS,
		"goArch":       runtime.GOARCH,
		"goVersion":    runtime.Version(),
		"goroutine":    runtime.NumGoroutine(),
		"appVersion":   "v" + base.Version(),
		"appCommitId":  base.Commit(),
		"appBuildDate": base.BuildDate(),

		"hostname": hi.Hostname,
		"platform": fmt.Sprintf("%v %v %v", hi.Platform, hi.PlatformFamily, hi.PlatformVersion),
		"kernel":   hi.KernelVersion,

		"load": fmt.Sprint(l.Load1, l.Load5, l.Load15),

		"uptime": int64(time.Since(serverStartTime).Seconds()),
	}

	RespSuccess(w, data)
}

func (a *Api) SetSoft(w http.ResponseWriter, r *http.Request) {
	data := base.ConfigMetaFor(a.DB.ClusterConfigs.Merged())
	if rev, hash, err := a.DB.ClusterConfigs.Version(); err == nil {
		w.Header().Set("X-Config-Revision", fmt.Sprint(rev))
		w.Header().Set("X-Config-Hash", hash)
	}
	// 为 master_dev 注入动态物理网卡选项
	for i, item := range data {
		if item["name"] == "master_dev" {
			ifaces := utils.GetPhysicalInterfaces()
			options := make(map[string]string, len(ifaces)+1)
			for _, iface := range ifaces {
				options[iface] = iface
			}
			// 支持LINK_MASTER_DEV 环境变量
			if cur, ok := item["data"].(string); ok && cur != "" {
				options[cur] = cur
			}
			if len(options) > 0 {
				item["options"] = options
			}
			data[i] = item
			break
		}
	}
	RespSuccess(w, data)
}

type setSoftEditReq struct {
	Name         string `json:"name"`
	Data         any    `json:"data"`
	BaseRevision int64  `json:"base_revision"`
	ConfigHash   string `json:"config_hash"`
}

type setProfileReq struct {
	Content string `json:"content"`
}

func (a *Api) SetSoftStatus(w http.ResponseWriter, r *http.Request) {
	RespSuccess(w, map[string]any{
		"warnings":        base.GetSystemWarnings(),
		"appVersion":      "v" + base.Version(),
		"appBuildDate":    base.BuildDate(),
		"appCommitId":     base.Commit(),
		"serverStartTime": serverStartTime.Unix(),
	})
}

func validClusterModeDB(name string, data any, dbType string) error {
	if name != "cluster_mode" {
		return nil
	}
	enabled, ok := data.(bool)
	if !ok {
		enabled = fmt.Sprint(data) == "true" || fmt.Sprint(data) == "1"
	}
	if enabled && !strings.EqualFold(dbType, "mysql") && !strings.EqualFold(dbType, "postgres") {
		return errors.New("集群模式仅支持 MySQL/PostgreSQL，请先切换数据库")
	}
	return nil
}

func (a *Api) SetSoftEdit(w http.ResponseWriter, r *http.Request) {
	req := &setSoftEditReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.Name == "" {
		RespError(w, RespParamErr, "配置名不能为空")
		return
	}

	// 数据库类型和连接字符串不允许在此接口修改，请使用 /set/db/switch
	if req.Name == "db_type" || req.Name == "db_source" {
		RespError(w, RespParamErr, "数据库配置请通过数据库切换向导修改")
		return
	}

	if req.Name == "admin_pass" {
		RespError(w, RespParamErr, "管理员密码请通过安全设置页面修改")
		return
	}
	if req.Name == "cluster_mode" {
		if row, err := a.DB.ClusterConfigs.Get(); err == nil && row != nil {
			RespError(w, RespParamErr, "集群模式切换需要停机修改配置，不能在运行时关闭")
			return
		}
	}
	if req.Name == "cluster_heartbeat_sec" {
		var seconds int
		if _, err := fmt.Sscan(fmt.Sprint(req.Data), &seconds); err == nil && (seconds <= 0 || seconds > 15) {
			RespError(w, RespParamErr, "心跳间隔必须在 1 到 15 秒之间")
			return
		}
	}
	if req.Name == "node_id" || req.Name == "node_name" || req.Name == "node_admin_addr" {
		RespError(w, RespParamErr, "节点身份请在节点本机 node.json 或集群管理页面修改")
		return
	}
	if err := validClusterModeDB(req.Name, req.Data, base.GetCfg().DbType); err != nil {
		RespError(w, RespParamErr, err)
		return
	}
	// 敏感字段：前端未修改时传占位符，拒绝并提示
	if base.IsFieldSensitive(req.Name) && fmt.Sprint(req.Data) == mask.Placeholder {
		RespError(w, RespParamErr, "敏感配置未修改")
		return
	}
	// 避免写入非法 JWT 密钥导致服务无法启动
	if req.Name == "jwt_secret" {
		if err := base.ValidateJwtSecret(fmt.Sprint(req.Data)); err != nil {
			RespError(w, RespParamErr, err)
			return
		}
	}

	// FakeDNS 只能通过命令行开启，前端仅允许关闭
	if req.Name == "show_fakedns" {
		if val, ok := req.Data.(bool); ok && val {
			RespError(w, RespParamErr, "FakeDNS 功能只能通过命令行开启（remlink --enable-fakedns）")
			return
		}
	}

	// 校验监听地址格式，防止错误配置导致服务重启后不可达
	if err := validateAddressField(req.Name, fmt.Sprint(req.Data)); err != nil {
		RespError(w, RespParamErr, err)
		return
	}

	if base.GetCfg().ClusterMode && dbdata.IsLocalConfigField(req.Name) {
		RespError(w, RespParamErr, "集群模式下本机参数请在启动参数中配置")
		return
	}
	result, err := a.DB.SaveConfig(dbdata.ConfigSaveRequest{
		Fields: map[string]any{req.Name: req.Data}, ExpectedRev: req.BaseRevision,
		ExpectedHash: req.ConfigHash, NodeID: base.GetCfg().NodeID,
		Name: req.Name, ApplyRuntime: true,
	})
	if err != nil {
		respConfigSaveError(w, err)
		return
	}
	// 热加载：IP 白名单/黑名单变更时重新解析
	switch req.Name {
	case "ip_whitelist":
		a.LockManager.LoadIPList(auth.IPWhiteList, base.GetCfg().IPWhiteList)
	case "ip_blacklist":
		a.LockManager.LoadIPList(auth.IPBlackList, base.GetCfg().IPBlackList)
	case "show_sql":
		a.DB.Engine().SetShowSQL(base.GetCfg().ShowSQL)
	}
	a.DB.AdminLogs.AdminLog("系统设置", req.Name, "修改了系统配置: "+req.Name+"="+formatConfigValue(req.Name, req.Data), r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"restart":     result.Restart,
		"revision":    result.Revision,
		"config_hash": result.ConfigHash,
	})
}

// 批量保存 IPv4 网络配置（网段/网关/起始/结束一起提交）
func (a *Api) SetIPv4Config(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ipv4CIDR     string `json:"ipv4_cidr"`
		Ipv4Gateway  string `json:"ipv4_gateway"`
		Ipv4Start    string `json:"ipv4_start"`
		Ipv4End      string `json:"ipv4_end"`
		BaseRevision int64  `json:"base_revision"`
		ConfigHash   string `json:"config_hash"`
	}
	if err := readJSON(w, r, 1<<16, &req); err != nil {
		return
	}

	if err := validateIPv4ConfigAll(req.Ipv4CIDR, req.Ipv4Gateway, req.Ipv4Start, req.Ipv4End); err != nil {
		RespError(w, RespParamErr, err)
		return
	}

	fields := map[string]string{
		"ipv4_cidr":    req.Ipv4CIDR,
		"ipv4_gateway": req.Ipv4Gateway,
		"ipv4_start":   req.Ipv4Start,
		"ipv4_end":     req.Ipv4End,
	}
	values := make(map[string]any, len(fields))
	for name, value := range fields {
		values[name] = value
	}
	result, err := a.DB.SaveConfig(dbdata.ConfigSaveRequest{
		Fields: values, ExpectedRev: req.BaseRevision, ExpectedHash: req.ConfigHash,
		NodeID: base.GetCfg().NodeID, Name: "ipv4_config", ApplyRuntime: true,
	})
	if err != nil {
		respConfigSaveError(w, err)
		return
	}

	a.DB.AdminLogs.AdminLog("系统设置", "ipv4_config", "修改了 IPv4 网络配置", r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"restart":     result.Restart,
		"revision":    result.Revision,
		"config_hash": result.ConfigHash,
	})
}

func (a *Api) SetProfile(w http.ResponseWriter, r *http.Request) {
	profile, err := a.DB.Settings.GetProfile()
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	hash, err := a.DB.Settings.GetProfileHash()
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, map[string]any{
		"content": profile.Content,
		"hash":    hash,
	})
}

func (a *Api) SetProfileEdit(w http.ResponseWriter, r *http.Request) {
	req := &setProfileReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.Content == "" {
		RespError(w, RespParamErr, "profile内容不能为空")
		return
	}
	if err := a.DB.Settings.Save(&dbdata.SettingProfile{Content: req.Content}); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	hash, err := a.DB.Settings.GetProfileHash()
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.DB.AdminLogs.AdminLog("系统设置", "Profile", "修改了Profile配置", r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"hash": hash,
	})
}

var (
	restarting bool
	restartMux sync.Mutex
)

func (a *Api) SetRestart(w http.ResponseWriter, r *http.Request) {
	restartMux.Lock()
	if restarting {
		restartMux.Unlock()
		RespError(w, RespInternalErr, "重启进行中，请稍后再试")
		return
	}
	restarting = true
	restartMux.Unlock()

	a.DB.AdminLogs.AdminLog("系统设置", "系统重启", "触发了系统重启", r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"message": "restart scheduled",
	})
	base.SafeGo(func() {
		time.Sleep(time.Second)
		// 重启前清理所有后端防火墙规则并关闭数据库
		a.SessionManager.CleanupAllNatRules()
		a.SessionManager.StopFakeDNS()
		// 清理残留的 macvtap 网卡，防止重启后撞名
		destroyLvtap()
		if err := a.DB.Close(); err != nil {
			base.Warn("db stop before restart:", err)
		}
		if err := base.RestartProcess(); err != nil {
			base.Error("restart err:", err)
			restartMux.Lock()
			restarting = false
			restartMux.Unlock()
		}
	})
}

// 返回各表行数，供前端展示并决定排除哪些大表
func (a *Api) SetDbTableSizes(w http.ResponseWriter, r *http.Request) {
	sizes := a.DB.Backups.GetTableSizes()
	RespSuccess(w, sizes)
}

type setDbBackupReq struct {
	Type          string   `json:"type"`           // "config" | "full"
	IncludeTables []string `json:"include_tables"` // 全量备份时包含的表（已排除用户未选中的）
}

// 创建备份
func (a *Api) SetDbBackup(w http.ResponseWriter, r *http.Request) {

	req := &setDbBackupReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.Type != "config" && req.Type != "full" {
		RespError(w, RespParamErr, "type 必须为 config 或 full")
		return
	}

	if req.Type == "full" {
		validNames := a.DB.Backups.AllTableNames()
		validSet := make(map[string]bool, len(validNames))
		for _, n := range validNames {
			validSet[n] = true
		}
		for _, t := range req.IncludeTables {
			if !validSet[t] {
				RespError(w, RespParamErr, "未知表名:", t)
				return
			}
		}
	}

	filename, err := a.DB.Backups.Exporter().Create(req.Type, req.IncludeTables)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.DB.AdminLogs.AdminLog("系统设置", filename, "创建了数据库备份", r.RemoteAddr)
	RespSuccess(w, map[string]string{"filename": filename})
}

// 列出备份文件
func (a *Api) SetDbBackups(w http.ResponseWriter, r *http.Request) {
	list, err := a.DB.Backups.ListBackups()
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	if list == nil {
		list = []dbdata.BackupFileInfo{}
	}
	RespSuccess(w, list)
}

type setDbRestoreReq struct {
	File string `json:"file"`
}

// 从备份文件还原
func (a *Api) SetDbRestore(w http.ResponseWriter, r *http.Request) {

	req := &setDbRestoreReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.File == "" {
		RespError(w, RespParamErr, "备份文件名不能为空")
		return
	}

	if err := a.DB.Backups.Restore(req.File); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.DB.AdminLogs.AdminLog("系统设置", req.File, "从备份还原了数据库", r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"message":       "还原成功",
		"needs_restart": true,
	})
}

type setDbBackupDeleteReq struct {
	File string `json:"file"`
}

// 删除备份文件
func (a *Api) SetDbBackupDelete(w http.ResponseWriter, r *http.Request) {

	req := &setDbBackupDeleteReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.File == "" {
		RespError(w, RespParamErr, "备份文件名不能为空")
		return
	}

	if err := a.DB.Backups.DeleteBackup(req.File); err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	a.DB.AdminLogs.AdminLog("系统设置", req.File, "删除了备份文件", r.RemoteAddr)
	RespSuccess(w, map[string]string{"message": "已删除"})
}

func decimal(f float64) float64 {
	i := int(f * 100)
	return float64(i) / 100
}

type setDbTestConnReq struct {
	DbType   string `json:"db_type"`
	DbSource string `json:"db_source"`
}

// 测试新数据库连接是否可达
func (a *Api) SetDbTestConnection(w http.ResponseWriter, r *http.Request) {

	req := &setDbTestConnReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		return
	}
	if req.DbType == "" || req.DbSource == "" {
		RespError(w, RespParamErr, "数据库类型和连接字符串不能为空")
		return
	}

	engine, err := xorm.NewEngine(req.DbType, req.DbSource)
	if err != nil {
		base.Error("数据库连接测试失败:", err)
		RespError(w, RespInternalErr, "连接失败")
		return
	}
	defer engine.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := engine.DB().PingContext(ctx); err != nil {
		base.Error("数据库Ping测试失败:", err)
		RespError(w, RespInternalErr, "数据库不可达")
		return
	}

	a.DB.AdminLogs.AdminLog("系统设置", "数据库切换", "测试了新数据库连接("+req.DbType+")", r.RemoteAddr)
	RespSuccess(w, map[string]string{
		"message": "连接测试成功",
	})
}

type setDbSwitchReq struct {
	DbType    string `json:"db_type"`
	DbSource  string `json:"db_source"`
	Migration string `json:"migration"` // "backup_only" | "auto_migrate" | "none"
}

// 数据库切换向导：测试连接 → 备份/迁移 → 写 db.json → 重启
func (a *Api) SetDbSwitch(w http.ResponseWriter, r *http.Request) {
	restartMux.Lock()
	if restarting {
		restartMux.Unlock()
		RespError(w, RespInternalErr, "正在执行数据库切换或重启，请稍后再试")
		return
	}
	restarting = true
	restartMux.Unlock()

	cleanup := func() {
		restartMux.Lock()
		restarting = false
		restartMux.Unlock()
	}

	req := &setDbSwitchReq{}
	if err := readJSON(w, r, 1<<16, req); err != nil {
		cleanup()
		return
	}
	if req.DbType == "" || req.DbSource == "" {
		cleanup()
		RespError(w, RespParamErr, "数据库类型和连接字符串不能为空")
		return
	}
	if req.Migration != "backup_only" && req.Migration != "auto_migrate" && req.Migration != "none" {
		cleanup()
		RespError(w, RespParamErr, "migration 必须为 backup_only、auto_migrate 或 none")
		return
	}

	testEngine, err := xorm.NewEngine(req.DbType, req.DbSource)
	if err != nil {
		cleanup()
		RespError(w, RespInternalErr, "新数据库连接失败: ", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := testEngine.DB().PingContext(ctx); err != nil {
		cleanup()
		RespError(w, RespInternalErr, "新数据库不可达: ", err)
		return
	}

	switch req.Migration {
	case "backup_only":
		filename, err := a.DB.Backups.Exporter().Create("full", a.DB.Backups.AllTableNames())
		if err != nil {
			testEngine.Close()
			cleanup()
			RespError(w, RespInternalErr, "备份失败: ", err)
			return
		}
		testEngine.Close()
		base.Info("db switch: backup created", filename)

	case "auto_migrate":
		backupFilename, err := a.DB.Backups.Exporter().Create("full", a.DB.Backups.AllTableNames())
		if err != nil {
			testEngine.Close()
			cleanup()
			RespError(w, RespInternalErr, "备份失败: ", err)
			return
		}
		base.Info("db switch: backup created", backupFilename)

		err = testEngine.Sync2(dbdata.TableModels()...)
		if err != nil {
			testEngine.Close()
			cleanup()
			RespError(w, RespInternalErr, "新数据库初始化表结构失败: ", err)
			return
		}

		if err := a.DB.Backups.NewImporter(testEngine).RestoreToEngine(backupFilename); err != nil {
			testEngine.Close()
			cleanup()
			RespError(w, RespInternalErr, "数据迁移到新库失败: ", err)
			return
		}
		testEngine.Close()
		base.Info("db switch: data migrated to new database")

	case "none":
		testEngine.Close()
		base.Info("db switch: skipping data migration")
	}

	// 写入 db.json（在备份/迁移完成之后）
	if err := a.DB.Backups.SaveDbConfig(req.DbType, req.DbSource); err != nil {
		cleanup()
		RespError(w, RespInternalErr, "写入 db.json 失败: ", err)
		return
	}

	a.DB.AdminLogs.AdminLog("系统设置", "数据库切换", "执行了数据库切换", r.RemoteAddr)
	RespSuccess(w, map[string]any{
		"message":       "数据库切换成功，即将重启",
		"needs_restart": true,
	})
	base.SafeGo(func() {
		time.Sleep(time.Second)
		a.SessionManager.CleanupAllNatRules()
		a.SessionManager.StopFakeDNS()
		destroyLvtap()
		if err := a.DB.Close(); err != nil {
			base.Warn("db stop before switch restart:", err)
		}
		if err := base.RestartProcess(); err != nil {
			base.Error("db switch restart err:", err)
			cleanup()
		}
	})
}

// 清理残留的 macvtap 网卡（lvtap 前缀）
func destroyLvtap() {
	its, err := net.Interfaces()
	if err != nil {
		base.Error("destroyLvtap:", err)
		return
	}
	for _, v := range its {
		if strings.HasPrefix(v.Name, "lvtap") {
			link, err := netlink.LinkByName(v.Name)
			if err != nil {
				continue
			}
			netlink.LinkDel(link)
		}
	}
}

// 格式化配置值为审计日志可读字符串，敏感字段脱敏
func formatConfigValue(name string, v any) string {
	if base.IsFieldSensitive(name) {
		return "***"
	}
	s := fmt.Sprint(v)
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return s
}

// 校验监听地址字段，防止错误配置导致服务重启后不可达
func validateAddressField(name, addr string) error {
	// 仅校验地址类字段
	switch name {
	case "admin_addr", "server_addr", "server_dtls_addr":
	default:
		return nil
	}

	addr = base.FormatListenAddr(addr)
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("「%s」地址格式错误，应为 IP:端口 或 :端口 格式，当前值: %s，错误: %w",
			fieldDisplayName(name), addr, err)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("「%s」端口号无效，范围 1-65535，当前值: %s", fieldDisplayName(name), portStr)
	}

	// 校验 IP（可选，允许空 host 表示监听所有接口）
	if host != "" {
		if ip := net.ParseIP(host); ip == nil {
			return fmt.Errorf("「%s」IP 地址格式无效: %s", fieldDisplayName(name), host)
		}
	}

	// admin_addr 与 server_addr 端口冲突检查（两者都监听 TCP）
	cfg := base.GetCfg()
	if name == "admin_addr" {
		serverHost, serverPort, err := net.SplitHostPort(base.FormatListenAddr(cfg.ServerAddr))
		if err == nil && serverPort == portStr {
			// 同端口 + 同 IP 或至少一方监听所有接口 → 冲突
			if host == "" || serverHost == "" || host == serverHost {
				return fmt.Errorf("「管理后台地址」端口 %s 与「VPN 服务地址」(%s) 冲突，请使用不同端口",
					portStr, cfg.ServerAddr)
			}
		}
	}
	if name == "server_addr" {
		adminHost, adminPort, err := net.SplitHostPort(base.FormatListenAddr(cfg.AdminAddr))
		if err == nil && adminPort == portStr {
			if host == "" || adminHost == "" || host == adminHost {
				return fmt.Errorf("「VPN 服务地址」端口 %s 与「管理后台地址」(%s) 冲突，请使用不同端口",
					portStr, cfg.AdminAddr)
			}
		}
	}

	return nil
}

// 校验 IPv4 网络配置
func validateIPv4ConfigAll(cidr, gateway, start, end string) error {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("「IPv4 CIDR」格式错误，应为 x.x.x.x/xx 格式，当前值: %s", cidr)
	}

	ipv4Gateway := net.ParseIP(gateway)
	if ipv4Gateway == nil || ipv4Gateway.To4() == nil {
		return fmt.Errorf("「IPv4 网关」地址格式无效: %s", gateway)
	}

	ipStart := net.ParseIP(start)
	if ipStart == nil || ipStart.To4() == nil {
		return fmt.Errorf("「IPv4 起始地址」格式无效: %s", start)
	}

	ipEnd := net.ParseIP(end)
	if ipEnd == nil || ipEnd.To4() == nil {
		return fmt.Errorf("「IPv4 结束地址」格式无效: %s", end)
	}

	// CIDR 的起始 IP（网络地址，如 192.168.90.0）
	netIP := ipNet.IP.To4()

	// 网关/起始地址/结束地址 必须在 CIDR 网段内
	if !ipNet.Contains(ipv4Gateway) {
		return fmt.Errorf("「IPv4 网关」(%s) 不在 CIDR(%s) 网段内", gateway, cidr)
	}
	if !ipNet.Contains(ipStart) {
		return fmt.Errorf("「IPv4 起始地址」(%s) 不在 CIDR(%s) 网段内", start, cidr)
	}
	if !ipNet.Contains(ipEnd) {
		return fmt.Errorf("「IPv4 结束地址」(%s) 不在 CIDR(%s) 网段内", end, cidr)
	}

	// 网关不能是网络地址
	if ipv4Gateway.Equal(netIP) {
		return fmt.Errorf("「IPv4 网关」(%s) 不能与 CIDR 网络地址相同，请更换", gateway)
	}

	// IP 池范围合法性：起始 <= 结束
	if utils.Ip2long(ipStart) > utils.Ip2long(ipEnd) {
		return fmt.Errorf("「IPv4 起始地址」(%s) 不能大于「IPv4 结束地址」(%s)", start, end)
	}

	return nil
}

// 返回字段的中文显示名
func fieldDisplayName(name string) string {
	switch name {
	case "admin_addr":
		return "管理后台地址"
	case "server_addr":
		return "VPN 服务地址"
	case "server_dtls_addr":
		return "DTLS 服务地址"
	default:
		return name
	}
}

func respConfigSaveError(w http.ResponseWriter, err error) {
	if errors.Is(err, dbdata.ErrConfigConflict) {
		RespError(w, RespParamErr, err)
		return
	}
	RespError(w, RespInternalErr, err)
}
