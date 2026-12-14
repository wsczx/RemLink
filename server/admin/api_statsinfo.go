package admin

import (
	"errors"
	"net/http"
	"strings"

	"github.com/wsczx/remlink/dbdata"
)

func (a *Api) StatsInfoList(w http.ResponseWriter, r *http.Request) {
	a.statsInfoList(w, r)
}

func (a *Api) statsInfoList(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	action := r.FormValue("action")
	scope := r.FormValue("scope")
	node := strings.TrimSpace(r.FormValue("node"))
	if !dbdata.StatsInfoIns.ValidAction(action) {
		RespError(w, RespParamErr, errors.New("不存在的图表类别"))
		return
	}
	if !dbdata.StatsInfoIns.ValidScope(scope) {
		RespError(w, RespParamErr, errors.New("不存在的日期范围"))
		return
	}
	datas, err := dbdata.StatsInfoIns.GetData(action, scope, node)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, map[string]any{"datas": datas})
}
