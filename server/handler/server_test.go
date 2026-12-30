package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/admin"
	"github.com/wsczx/remlink/dbtest"
)

func TestBusinessPortNotFound(t *testing.T) {
	ast := assert.New(t)
	prevUI := admin.UiData
	t.Cleanup(func() { admin.SetUIData(prevUI) })
	admin.SetUIData(fstest.MapFS{
		"ui/index.html": &fstest.MapFile{
			Data: []byte(`<!doctype html><html><head></head><body>{{BRAND_TITLE}}</body></html>`),
		},
	})

	db := dbtest.SetupDB(t)
	svc := testServices
	svc.DB = db
	svc.Admin = &admin.Api{DB: db}
	svc.SSO = NewSSOHandler(svc)
	router := initRoute(svc)

	for _, path := range []string{"/login", "/admin/home", "/not-exists"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		ast.Equal(http.StatusNotFound, rec.Code, path)
		ast.Contains(rec.Body.String(), "window.__NOT_FOUND__=true", path)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui/", nil))
	ast.Equal(http.StatusOK, rec.Code)
	ast.NotContains(rec.Body.String(), "window.__NOT_FOUND__=true")
}
