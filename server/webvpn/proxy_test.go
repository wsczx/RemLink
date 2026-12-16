package webvpn

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/dbdata"
)

func TestPathAllowedRejectsDotSegment(t *testing.T) {
	ast := assert.New(t)

	ast.False(pathAllowed("/api/../../admin", "/api"), "含 .. 的路径必须拒绝")
	ast.False(pathAllowed("/api/./admin", "/api"), "含 . 的路径必须拒绝")
	ast.False(pathAllowed("/../etc", "/"), "根前缀同样必须拒绝 ..")
	ast.False(pathAllowed("/..", "/api"), "越出根目录必须拒绝")

	for _, raw := range []string{"/api/%2e%2e/admin", "/api/%2E%2E%2fadmin", "/api/%5cadmin"} {
		u, err := url.Parse(raw)
		ast.NoError(err)
		ast.False(pathAllowed(u.Path, "/api"), "编码后的遍历路径必须拒绝: "+raw)
	}

	ast.True(pathAllowed("/api", "/api"))
	ast.True(pathAllowed("/api/", "/api"), "尾部斜杠应放行")
	ast.True(pathAllowed("/api/users", "/api"))
	ast.True(pathAllowed("/anything/deep", "/"))

	ast.False(pathAllowed("/api", ""))
}

func TestScrubBackendCORSHeaders(t *testing.T) {
	header := make(http.Header)
	header.Set("Access-Control-Allow-Origin", "*")
	header.Set("Access-Control-Allow-Credentials", "true")
	header.Set("Access-Control-Allow-Headers", "Authorization")
	header.Set("Access-Control-Allow-Methods", "GET")
	header.Set("Access-Control-Expose-Headers", "X-Internal")
	header.Set("Access-Control-Max-Age", "3600")
	header.Set("X-Backend", "kept")

	scrubBackendCORSHeaders(header)

	for _, name := range []string{
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
		"Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods",
		"Access-Control-Expose-Headers",
		"Access-Control-Max-Age",
	} {
		assert.Empty(t, header.Values(name), name)
	}
	assert.Equal(t, "kept", header.Get("X-Backend"))
}

func TestStripRemLinkCookiesIsCaseInsensitive(t *testing.T) {
	cookies := []*http.Cookie{
		{Name: "WEBVPN_SESSION", Value: "spoofed"},
		{Name: "Portal_Session", Value: "spoofed"},
		{Name: "JSESSIONID", Value: "backend"},
	}

	assert.Equal(t, "JSESSIONID=backend", StripRemLinkCookies(cookies))
}

func TestScrubSetCookieDomain(t *testing.T) {
	resp := &http.Response{Header: make(http.Header)}
	resp.Header.Add("Set-Cookie", "webvpn_session=spoofed; Path=/")
	resp.Header.Add("Set-Cookie", "PORTAL_SESSION=spoofed; Path=/")
	resp.Header.Add("Set-Cookie", "backend=value; DOMAIN=.backend.example; Path=/; HttpOnly")
	resp.Header.Add("Set-Cookie", "other=value; Domain=public.example; Path=/")
	resp.Header.Add("Set-Cookie", "plain=value; Path=/")

	scrubSetCookieDomain(resp, "backend.example:443")

	assert.Equal(t, []string{
		"backend=value; Path=/; HttpOnly",
		"other=value; Domain=public.example; Path=/",
		"plain=value; Path=/",
	}, resp.Header.Values("Set-Cookie"))
}

func TestPathAllowedRejectsBackslash(t *testing.T) {
	assert.False(t, pathAllowed(`/public\..\secret`, "/public"))
	assert.False(t, pathAllowed(`/public\secret`, "/public"))
}

type fakeAppRecords struct {
	byName map[string]*dbdata.WebVpnApp
	all    []dbdata.WebVpnApp
}

func (f *fakeAppRecords) GetAppByName(name string) (*dbdata.WebVpnApp, error) {
	return f.byName[name], nil
}

func (f *fakeAppRecords) EnabledApps() ([]dbdata.WebVpnApp, error) {
	return f.all, nil
}

func (f *fakeAppRecords) InvalidateAppCache() {}

func (f *fakeAppRecords) UserAllowed(*dbdata.WebVpnApp, *dbdata.User) bool { return true }

func TestAppStoreUsesInjectedRecords(t *testing.T) {
	ast := assert.New(t)
	records := &fakeAppRecords{byName: map[string]*dbdata.WebVpnApp{"test": {Name: "test"}}}
	store := NewAppStore()
	store.SetRecords(records)

	app, err := store.GetByName("test")
	ast.NoError(err)
	ast.Equal("test", app.Name)
}
