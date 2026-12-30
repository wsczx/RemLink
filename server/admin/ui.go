package admin

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/wsczx/remlink/dbdata"
)

// 提供前端静态资源；未知子路径回退 index.html，由前端展示 404 页面
func (a *Api) ServeUI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/ui/")
		if p != "" {
			if _, err := UiData.Open("ui/" + p); err == nil {
				http.FileServer(http.FS(UiData)).ServeHTTP(w, r)
				return
			}
		}
		a.ServeIndex(w, r)
	})
}

// 默认品牌展示，未配置自定义品牌时回退
const defaultBrandTitle = "RemLink"

// 写入前端 index.html；读取失败则返回 404
func (a *Api) ServeIndex(w http.ResponseWriter, r *http.Request) {
	a.serveIndex(w, r, http.StatusOK, false)
}

// 未知路径返回 404 状态码，由前端展示专用 404 页
func (a *Api) ServeNotFound(w http.ResponseWriter, r *http.Request) {
	a.serveIndex(w, r, http.StatusNotFound, true)
}

func (a *Api) serveIndex(w http.ResponseWriter, r *http.Request, status int, notFoundPage bool) {
	data, err := fs.ReadFile(UiData, "ui/index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	brand := dbdata.SettingPortalBrand{}
	// 品牌配置缺失时用零值
	_ = a.DB.Settings.Get(&brand)

	title := brand.Title
	if title == "" {
		title = defaultBrandTitle
	}
	favicon := brand.Favicon

	html := string(data)
	html = strings.ReplaceAll(html, "{{BRAND_TITLE}}", title)
	html = strings.ReplaceAll(html, "{{BRAND_FAVICON}}", favicon)
	if notFoundPage {
		html = strings.Replace(html, "</head>", "<script>window.__NOT_FOUND__=true;</script></head>", 1)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write([]byte(html))
}

// 未知 GET 路径返回 404 并展示前端 404 页
func (a *Api) NotFound() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			a.ServeNotFound(w, r)
			return
		}
		http.NotFound(w, r)
	})
}
