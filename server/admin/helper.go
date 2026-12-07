package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/wsczx/remlink/pkg/utils"

	"github.com/wsczx/remlink/dbdata"
)

func readJSON(w http.ResponseWriter, r *http.Request, maxLen int64, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxLen)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		RespError(w, RespInternalErr, err)
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		RespError(w, RespParamErr, "参数错误")
		return err
	}
	return nil
}

func parseID(w http.ResponseWriter, r *http.Request, errMsg string) (int, bool) {
	_ = r.ParseForm()
	id, _ := strconv.Atoi(r.FormValue("id"))
	if id < 1 {
		RespError(w, RespParamErr, errMsg)
		return 0, false
	}
	return id, true
}

func parsePaging(r *http.Request) (page, pageSize int) {
	page, _ = strconv.Atoi(r.FormValue("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ = strconv.Atoi(r.FormValue("page_size"))
	if pageSize <= 0 {
		pageSize = dbdata.PageSize
	}
	// 防止超大 page_size 把整表载入内存
	const maxPageSize = 200
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	return page, pageSize
}

// 统一分页列表响应：空结果转 []，返回 {count,page_size,datas}
func listResp[T any](w http.ResponseWriter, count, pageSize int, datas []T) {
	if datas == nil {
		datas = []T{}
	}
	RespSuccess(w, map[string]any{
		"count":     count,
		"page_size": pageSize,
		"datas":     datas,
	})
}

// 响应单条查询结果
func detailResp[T any](w http.ResponseWriter, data *T, err error, errMsg string) {
	if err != nil {
		if utils.CheckErrNotFound(err) {
			RespError(w, RespParamErr, errMsg)
			return
		}
		RespError(w, RespInternalErr, err)
		return
	}
	RespSuccess(w, data)
}

// 检查分页查询错误
func checkPageError(w http.ResponseWriter, err error) bool {
	if err != nil && !utils.CheckErrNotFound(err) {
		RespError(w, RespInternalErr, err)
		return false
	}
	return true
}
