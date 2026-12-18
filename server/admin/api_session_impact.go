package admin

import (
	"net/http"

	"github.com/wsczx/remlink/dbdata"
)

// 保存配置前预估将断开的连接数
func (a *Api) SessionImpact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string         `json:"kind"`
		Policy   *dbdata.Policy `json:"policy"`
		Group    *dbdata.Group  `json:"group"`
		User     *dbdata.User   `json:"user"`
		GroupIds []int          `json:"group_ids"`
		UserIds  []int          `json:"user_ids"`
	}
	if err := readJSON(w, r, 1<<23, &req); err != nil {
		return
	}
	var count int
	switch req.Kind {
	case "policy_save":
		if req.Policy == nil {
			RespError(w, RespParamErr, "缺少策略数据")
			return
		}
		count = a.Service.PolicyImpact(req.Policy)
	case "group_save":
		if req.Group == nil {
			RespError(w, RespParamErr, "缺少组数据")
			return
		}
		count = a.Service.GroupImpact(req.Group)
	case "user_save":
		if req.User == nil {
			RespError(w, RespParamErr, "缺少用户数据")
			return
		}
		count = a.Service.UserImpact(req.User)
	case "apply_groups":
		count = a.Service.ApplyGroupImpact(req.GroupIds)
	case "apply_users":
		count = a.Service.ApplyUserImpact(req.UserIds)
	default:
		RespError(w, RespParamErr, "未知的影响类型")
		return
	}
	RespSuccess(w, map[string]any{"count": count})
}
