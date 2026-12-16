package admin

import (
	"errors"
	"net/http"
	"strings"
)

func (a *Api) StatsInfoList(w http.ResponseWriter, r *http.Request) {
	a.statsInfoList(w, r)
}

func (a *Api) statsInfoList(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	action := r.FormValue("action")
	scope := r.FormValue("scope")
	node := strings.TrimSpace(r.FormValue("node"))
	if !a.StatsInfo.ValidAction(action) {
		RespError(w, RespParamErr, errors.New("不存在的图表类别"))
		return
	}
	if !a.StatsInfo.ValidScope(scope) {
		RespError(w, RespParamErr, errors.New("不存在的日期范围"))
		return
	}
	datas, err := a.StatsInfo.GetData(action, scope, node)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, map[string]any{"datas": datas})
}
