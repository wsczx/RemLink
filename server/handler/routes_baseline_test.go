package handler

import (
	"testing"

	"github.com/gorilla/mux"
	"github.com/wsczx/remlink/dbtest"
)

// 路由冻结面：实际注册路由必须与 P0 基线一致（不增、不减、不改）
func TestRoutesMatchBaseline(t *testing.T) {
	r, ok := initRoute(testServices).(*mux.Router)
	if !ok {
		t.Fatal("initRoute 未返回 *mux.Router")
	}

	extra, missing := dbtest.DiffRoutes(
		dbtest.CollectRoutes(r),
		dbtest.NormalizeHandlerRoutes(),
	)
	for _, e := range extra {
		t.Errorf("新增未登记路由: %s", e)
	}
	for _, m := range missing {
		t.Errorf("基线路由缺失: %s", m)
	}
}
