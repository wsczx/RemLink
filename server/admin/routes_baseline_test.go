package admin

import (
	"net/http"
	"testing"

	"github.com/wsczx/remlink/dbtest"
)

// 路由冻结
func TestAdminRoutesMatchBaseline(t *testing.T) {
	r := initRoute(http.NotFoundHandler(), &Api{})

	extra, missing := dbtest.DiffRoutes(
		dbtest.CollectRoutes(r),
		dbtest.NormalizeAdminRoutes(),
	)
	for _, e := range extra {
		t.Errorf("新增未登记路由: %s", e)
	}
	for _, m := range missing {
		t.Errorf("基线路由缺失: %s", m)
	}
}
