package admin

import (
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
)

// CollectRoutes 枚举 router 注册的全部路由，输出格式与冻结面基线一致：
//   - 固定方法：  "GET,POST /path"
//   - 前缀匹配：  "PathPrefix /path"
//   - 无路径模板（自定义匹配器）："MatcherFunc *"
//
// NotFound 处理器由 mux 内部持有、Walk 不枚举，故不在枚举结果中
func collectRoutes(r *mux.Router) []string {
	var out []string
	_ = r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil {
			out = append(out, "MatcherFunc *")
			return nil
		}
		methods, mErr := route.GetMethods()
		if mErr != nil || len(methods) == 0 {
			if isPrefixRoute(route) {
				out = append(out, "PathPrefix "+path)
			} else {
				// 固定路径但未限定方法：接受任意方法，按约定记为 GET
				out = append(out, "GET "+path)
			}
			return nil
		}
		out = append(out, strings.Join(methods, ",")+" "+path)
		return nil
	})
	sort.Strings(out)
	return out
}

// 前缀路由：mux 为 PathPrefix 生成不以 $ 结尾的正则，固定路径则以 $ 结尾
func isPrefixRoute(route *mux.Route) bool {
	re, err := route.GetPathRegexp()
	if err != nil {
		return false
	}
	return !strings.HasSuffix(re, "$")
}

var adminRouteBaseline = []struct {
	method string
	path   string
}{
	{"GET", "/status.html"},
	{"GET", "/cluster/status"},
	{"GET", "/cluster/nodes"},
	{"GET", "/cluster/sessions"},
	{"GET", "/cluster/overview"},
	{"POST", "/cluster/session/kick"},
	{"GET", "/cluster/syslog/history"},
	{"GET", "/cluster/syslog/ws"},
	{"GET", "/cluster/nodes/options"},
	{"POST", "/cluster/user/kick"},
	{"POST", "/cluster/node/drain"},
	{"POST", "/cluster/node/resume"},
	{"GET", "/cluster/config/revision"},
	{"POST", "/cluster/session/reline"},
	{"GET", "/cluster/locks"},
	{"GET", "/cluster/stats"},
	{"POST", "/cluster/unlock"},
	{"GET", "/cluster/commands"},
	{"POST", "/cluster/rpc/execute"},
	{"POST", "/cluster/node/update"},
	{"POST", "/cluster/restart"},
	{"POST", "/cluster/restart/all"},
	{"POST", "/cluster/upgrade"},
	{"POST", "/cluster/upgrade/all"},
	{"GET", "/"},
	{"PathPrefix", "/ui/"},
	{"GET", "/base/login"},
	{"GET", "/base/login/otp"},
	{"GET", "/base/auth_check"},
	{"GET", "/base/logout"},
	{"GET", "/portal/api/login-config"},
	{"POST", "/set/change_password"},
	{"GET,POST", "/set/otp_qr"},
	{"POST", "/set/otp_generate"},
	{"POST", "/set/otp_confirm"},
	{"POST", "/set/otp_disable"},
	{"GET", "/set/home"},
	{"GET", "/set/system"},
	{"GET", "/set/soft"},
	{"GET", "/set/soft/status"},
	{"POST", "/set/soft/edit"},
	{"POST", "/set/soft/ipv4"},
	{"GET", "/set/profile"},
	{"POST", "/set/profile/edit"},
	{"POST", "/set/restart"},
	{"GET", "/set/upgrade/check"},
	{"POST", "/set/upgrade/start"},
	{"GET", "/set/upgrade/status"},
	{"GET", "/set/db/table_sizes"},
	{"POST", "/set/db/backup"},
	{"GET", "/set/db/backups"},
	{"POST", "/set/db/restore"},
	{"POST", "/set/db/backup/delete"},
	{"GET", "/set/db/test_connection"},
	{"POST", "/set/db/switch"},
	{"GET", "/set/other"},
	{"POST", "/set/other/edit"},
	{"GET", "/set/other/smtp"},
	{"POST", "/set/other/smtp/edit"},
	{"POST", "/set/other/smtp/test"},
	{"GET", "/set/other/sms"},
	{"POST", "/set/other/sms/edit"},
	{"POST", "/set/other/sms/test"},
	{"GET", "/set/other/audit_log"},
	{"POST", "/set/other/audit_log/edit"},
	{"GET", "/set/portal_brand"},
	{"POST", "/set/portal_brand/edit"},
	{"GET", "/set/portal_dashboard"},
	{"POST", "/set/portal_dashboard/edit"},
	{"GET", "/webvpn/domain"},
	{"GET", "/webvpn/app/list"},
	{"GET", "/webvpn/app/detail"},
	{"POST", "/webvpn/app/set"},
	{"POST", "/webvpn/app/del"},
	{"GET", "/webvpn/audit/list"},
	{"GET", "/webvpn/audit/export"},
	{"POST", "/webvpn/session/kick"},
	{"GET", "/set/audit/list"},
	{"GET", "/set/audit/export"},
	{"GET", "/set/audit/act_log_list"},
	{"GET", "/set/audit/admin_op_log_list"},
	{"GET", "/set/syslog/ws"},
	{"GET", "/set/syslog/history_enabled"},
	{"GET", "/set/syslog/history_dates"},
	{"GET", "/set/syslog/history_list"},
	{"POST", "/set/other/createcert"},
	{"GET", "/set/other/getcertset"},
	{"POST", "/set/other/customcert"},
	{"GET", "/set/client_cert/ca_status"},
	{"POST", "/set/client_cert/init_ca"},
	{"POST", "/set/client_cert/generate"},
	{"POST", "/set/client_cert/batch_generate"},
	{"POST", "/set/client_cert/renew"},
	{"GET", "/set/client_cert/download"},
	{"GET", "/set/client_cert/list"},
	{"POST", "/set/client_cert/changecertstatus"},
	{"POST", "/set/client_cert/delete"},
	{"POST", "/set/client_cert/batch_delete"},
	{"GET", "/set/client_cert/batch_download"},
	{"GET", "/set/client_cert/cert_mail_template"},
	{"GET", "/set/client_cert/user_cert_info"},
	{"POST", "/set/client_cert/unbind_device"},
	{"POST", "/set/client_cert/update_max_devices"},
	{"POST", "/set/client_cert/update_device_binding"},
	{"POST", "/set/client_cert/send_mail"},
	{"GET", "/user/list"},
	{"GET", "/user/detail"},
	{"POST", "/user/set"},
	{"POST", "/user/uploaduser"},
	{"GET", "/user/uploaduser_template"},
	{"POST", "/user/del"},
	{"GET", "/user/online"},
	{"POST", "/user/offline"},
	{"POST", "/user/reline"},
	{"POST", "/user/reset_traffic"},
	{"GET", "/user/otp_qr"},
	{"GET", "/user/ip_map/list"},
	{"GET", "/user/ip_map/detail"},
	{"POST", "/user/ip_map/set"},
	{"POST", "/user/ip_map/del"},
	{"POST", "/user/ip_map/batch_del"},
	{"POST", "/user/batch/send_email"},
	{"POST", "/user/batch/delete"},
	{"GET", "/group/list"},
	{"GET", "/group/names"},
	{"GET", "/group/names_ids"},
	{"GET", "/group/detail"},
	{"GET", "/group/ifaces"},
	{"POST", "/group/set"},
	{"POST", "/group/del"},
	{"GET", "/group/auth_login"},
	{"GET", "/group/cert_check"},
	{"GET", "/group/cert_auth_check"},
	{"POST", "/session/impact"},
	{"GET", "/policy/list"},
	{"GET", "/policy/names"},
	{"GET", "/policy/all_names"},
	{"GET", "/policy/detail"},
	{"POST", "/policy/set"},
	{"POST", "/policy/del"},
	{"POST", "/policy/copy"},
	{"GET", "/policy/used_by"},
	{"POST", "/policy/apply_to_groups"},
	{"POST", "/policy/apply_to_users"},
	{"POST", "/policy/remove_from_groups"},
	{"POST", "/policy/remove_from_users"},
	{"GET", "/provider/list"},
	{"GET", "/provider/names"},
	{"GET", "/provider/detail"},
	{"POST", "/provider/set"},
	{"POST", "/provider/del"},
	{"POST", "/provider/test_login"},
	{"POST", "/provider/sync_users"},
	{"POST", "/provider/ldap_directories"},
	{"GET", "/set/secret/status"},
	{"POST", "/set/secret/enable"},
	{"POST", "/set/secret/upload"},
	{"POST", "/set/secret/disable"},
	{"GET", "/statsinfo/list"},
	{"GET", "/locksinfo/list"},
	{"POST", "/locksinfo/unlok"},
	{"GET", "/debug/pprof/cmdline"},
	{"GET", "/debug/pprof/profile"},
	{"GET", "/debug/pprof/symbol"},
	{"GET", "/debug/pprof/trace"},
	{"GET", "/debug/pprof"},
	{"PathPrefix", "/debug/pprof/"},
	{"GET", "/debug/statsviz/ws"},
	{"PathPrefix", "/debug/statsviz/"},
}

func TestAdminRouteBaseline(t *testing.T) {
	router := initRoute(nil, &Api{})
	actual := collectRoutes(router)
	expected := normalizeAdminRoutes()

	extra, missing := diffRoutes(actual, expected)
	assert.Empty(t, extra, "当前 admin 不应新增未登记路由")
	assert.Empty(t, missing, "当前 admin 不应缺少基线路由")
}

func normalizeAdminRoutes() []string {
	out := make([]string, 0, len(adminRouteBaseline))
	for _, route := range adminRouteBaseline {
		out = append(out, route.method+" "+route.path)
	}
	sort.Strings(out)
	return out
}

func diffRoutes(actual, baseline []string) (extra, missing []string) {
	inBaseline := make(map[string]bool, len(baseline))
	for _, route := range baseline {
		inBaseline[route] = true
	}
	inActual := make(map[string]bool, len(actual))
	for _, route := range actual {
		inActual[route] = true
		if !inBaseline[route] {
			extra = append(extra, route)
		}
	}
	for _, route := range baseline {
		if !inActual[route] {
			missing = append(missing, route)
		}
	}
	return
}
