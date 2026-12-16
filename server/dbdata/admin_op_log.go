package dbdata

import (
	"net/url"
	"strings"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/pkg/utils"
)

var (
	// 管理员操作日志异步写入池
	adminOpLogPool = utils.NewWorkerPool(1, 100)
)

// 管理操作日志的存储入口
type AdminLogs struct{ *table[AdminOpLog] }

// 创建绑定指定 DB 的存储入口
func NewAdminLogs(db *DB) *AdminLogs {
	return &AdminLogs{table: &table[AdminOpLog]{db: db}}
}

// 操作类型中文名
var AdminOpLogTypes = []string{
	"用户管理",
	"用户组管理",
	"策略管理",
	"证书管理",
	"系统设置",
	"安全设置",
	"Provider管理",
	"IP映射管理",
	"WebVPN应用管理",
}

// 异步写入管理员操作日志（安全审计）
// opType: 操作类型, opTarget: 操作目标, detail: 详情, clientIP: 操作者IP
func (st *AdminLogs) AdminLog(opType, opTarget, detail, clientIP string) {
	adminUser := substr(base.GetCfg().AdminUser, 0, 60)

	opType = substr(opType, 0, 60)
	opTarget = substr(opTarget, 0, 255)
	detail = substr(detail, 0, 512)
	clientIP = substr(clientIP, 0, 42)

	logEntry := AdminOpLog{
		AdminUser: adminUser,
		OpType:    opType,
		OpTarget:  opTarget,
		Detail:    detail,
		ClientIp:  clientIP,
	}

	adminOpLogPool.Submit(func() {
		if err := st.Insert(&logEntry); err != nil {
			base.Error("写入管理员操作日志失败:", err)
		}
	})
}

// 清除管理员操作日志
func (st *AdminLogs) ClearAdminOpLog(ts string) (int64, error) {
	affected, err := st.DeleteWhere("created_at < ?", ts)
	return affected, err
}

// 后台筛选管理员操作日志
func (st *AdminLogs) Search(values url.Values, limit, page int) ([]AdminOpLog, int64, error) {
	datas := make([]AdminOpLog, 0)
	session := st.sql().Where("1=1")
	if v := values.Get("op_type"); v != "" {
		session.And("op_type = ?", v)
	}
	if v := values.Get("sdate"); v != "" {
		session.And("created_at >= ?", v+" 00:00:00")
	}
	if v := values.Get("edate"); v != "" {
		session.And("created_at <= ?", v+" 23:59:59")
	}
	if v := values.Get("keyword"); v != "" {
		kw := "%" + strings.TrimSpace(v) + "%"
		session.And("(op_target like ? or detail like ?)", kw, kw)
	}

	session.OrderBy("id desc")
	count, err := FindAndCount(session, &datas, limit, page)
	return datas, count, err
}
