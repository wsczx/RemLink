package dbtest

import (
	"sort"
	"strings"

	"github.com/gorilla/mux"
)

// P0 冻结面基线：handler + admin 的全部 HTTP 路由（方法, 路径）
// 后续每阶段重构后，应以此清单对比验证路由等价，不可遗漏、不可新增未声明的路由
//
// 编写规则：每行一条，格式 `METHOD path`；PathPrefix/MatcherFunc 标记为前缀/动态匹配
// 路由清单以源码 handler/server.go 和 admin/server.go 的注册顺序为准

var HandlerRoutes = []struct {
	Method string
	Path   string
}{
	// 根
	{"GET", "/"},
	{"POST", "/"},
	// 门户（静态注册 + portalLoginEndpoints 动态注册）
	{"GET", "/portal"},
	{"GET", "/portal/"},
	{"POST", "/portal/api/login"},
	{"POST", "/portal/api/verify"},
	{"POST", "/portal/api/sms/send"},
	{"POST", "/portal/api/sms/verify"},
	{"GET", "/portal/api/login-config"},
	{"GET", "/portal/api/me"},
	{"GET", "/portal/api/otp/status"},
	{"GET", "/portal/api/sso"},
	{"GET", "/portal/api/my_groups"},
	{"POST", "/portal/api/change_password"},
	{"POST", "/portal/api/force_change_password"},
	{"POST", "/portal/api/logout"},
	{"POST", "/portal/api/otp/regenerate"},
	{"POST", "/portal/api/forgot_password"},
	{"GET", "/portal/api/reset_password/verify"},
	{"POST", "/portal/api/reset_password"},
	{"GET", "/portal/api/certs"},
	{"POST", "/portal/api/certs/download"},
	{"GET", "/portal/api/devices"},
	{"POST", "/portal/api/devices/offline"},
	// WebVPN 用户侧
	{"GET", "/webvpn/login-config"},
	{"GET", "/webvpn/me"},
	{"GET", "/webvpn/my-apps"},
	{"GET,POST", "/webvpn/logout"},
	// WebAuth
	{"GET", "/web-auth/start"},
	{"POST", "/web-auth/identify"},
	{"POST", "/web-auth/groups"},
	{"POST", "/web-auth/step"},
	{"POST", "/web-auth/sms/resend"},
	{"POST", "/web-auth/continue"},
	{"GET", "/web-auth/sso-callback"},
	{"GET", "/web-auth/complete"},
	{"POST", "/web-auth/change_password"},
	{"GET", "/+CSCOE+/web-auth/sp/login"},
	// 管理后台静态资源（前缀）
	{"PathPrefix", "/ui/"},
	// 隧道
	{"CONNECT", "/CSCOSSLC/tunnel"},
	// OTP
	{"GET", "/otp_qr"},
	{"POST", "/otp-verification"},
	// SAML / AnyConnect
	{"GET", "/+CSCOE+/saml/sp/login"},
	{"GET", "/+CSCOE+/saml_ac_login.html"},
	{"GET", "/+CSCOE+/saml/sp/done"},
	// 强制修改密码
	{"GET", "/+CSCOE+/force-pwd"},
	{"POST", "/+CSCOE+/force-pwd/submit"},
	// SSO 回调
	{"GET", "/WXAuth/callback"},
	{"GET", "/FeishuAuth/callback"},
	{"GET", "/DingtalkAuth/callback"},
	// 企业微信验证（动态匹配文件名）
	{"MatcherFunc", "/WXAuth/verify/{filename}"},
	// Profile XML（动态匹配文件名）
	{"MatcherFunc", "/{ProfileName}.xml"},
	// 静态文件（前缀）
	{"PathPrefix", "/files"},
	// 健康检查
	{"GET", "/status"},
	// 门户兜底（前缀）
	{"GET", "/portal/"},
	{"PathPrefix", "/portal/"},
	// 404 兜底
	{"NotFound", "*"},
}

var AdminRoutes = []struct {
	Method string
	Path   string
}{
	{"GET", "/status.html"},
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
	{"POST", "/set/client_cert/send_mail"},
	{"GET", "/set/client_cert/batch_download"},
	{"GET", "/set/client_cert/cert_mail_template"},
	{"GET", "/set/client_cert/user_cert_info"},
	{"POST", "/set/client_cert/unbind_device"},
	{"POST", "/set/client_cert/update_max_devices"},
	{"POST", "/set/client_cert/update_device_binding"},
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

// 基线计数（供测试断言使用，每阶段重构后应保持不变）
const (
	HandlerRouteCount = 56
	AdminRouteCount   = 144
)

// CollectRoutes 枚举 router 注册的全部路由，输出格式与冻结面基线一致：
//   - 固定方法：  "GET,POST /path"
//   - 前缀匹配：  "PathPrefix /path"
//   - 无路径模板（自定义匹配器）："MatcherFunc *"
//
// NotFound 处理器由 mux 内部持有、Walk 不枚举，故不在枚举结果中
func CollectRoutes(r *mux.Router) []string {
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

// NormalizeHandlerRoutes 返回归一化后的 handler 冻结面基线
func NormalizeHandlerRoutes() []string {
	return normalizeRoutes(HandlerRoutes)
}

// NormalizeAdminRoutes 返回归一化后的 admin 冻结面基线
func NormalizeAdminRoutes() []string {
	return normalizeRoutes(AdminRoutes)
}

// 归一化：自定义匹配器的路径不可从 mux 取回，统一记为 "MatcherFunc *"；
// NotFound 处理器不由 Walk 枚举，直接剔除
func normalizeRoutes(entries []struct {
	Method string
	Path   string
}) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Method == "NotFound" {
			continue
		}
		if e.Method == "MatcherFunc" {
			out = append(out, "MatcherFunc *")
			continue
		}
		out = append(out, e.Method+" "+e.Path)
	}
	sort.Strings(out)
	return out
}

// DiffRoutes 返回仅在实际侧多出（extra）与仅在基线侧多出（missing）的条目
func DiffRoutes(actual, baseline []string) (extra, missing []string) {
	inBaseline := make(map[string]bool, len(baseline))
	for _, b := range baseline {
		inBaseline[b] = true
	}
	inActual := make(map[string]bool, len(actual))
	for _, a := range actual {
		inActual[a] = true
		if !inBaseline[a] {
			extra = append(extra, a)
		}
	}
	for _, b := range baseline {
		if !inActual[b] {
			missing = append(missing, b)
		}
	}
	return
}
