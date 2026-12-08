package base

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		v1, v2 string
		want   int
	}{
		{"0.14.3", "0.14.3", 0},
		{"v0.14.3", "0.14.3", 0},

		{"0.15.1", "0.14.3", 1},
		{"0.15.1-beta", "0.14.3", 1},
		{"1.0.0", "0.15.1", 1},
		{"0.15.2", "0.15.1", 1},
		{"0.10.0", "0.9.0", 1},

		{"0.14.3", "0.15.1", -1},
		{"0.14.3", "0.15.1-beta", -1},
		{"0.15.1-alpha", "0.15.1-beta", -1},

		{"0.15.1-beta", "0.15.1", -1}, // 预发布 < 正式版
		{"0.15.1", "0.15.1-beta", 1},  // 正式版 > 预发布
	}

	for _, tt := range tests {
		got := compareVersion(tt.v1, tt.v2)
		if got != tt.want {
			t.Errorf("compareVersion(%q, %q) = %d, want %d", tt.v1, tt.v2, got, tt.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgraderCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.20.0",
			Body:    "release",
			Assets: []githubAsset{
				{Name: "remlink-linux-amd64", BrowserDownloadURL: "https://example.test/linux", Size: 1024},
				{Name: "remlink-linux-amd64.sha256", BrowserDownloadURL: "https://example.test/sha256"},
				{Name: "remlink-windows-amd64", BrowserDownloadURL: "https://example.test/windows"},
			},
		})
	}))
	defer server.Close()

	u := NewUpgrader("0.19.4-beta")
	u.goos, u.goarch = "linux", "amd64"
	u.apiClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		proxied, err := http.NewRequestWithContext(req.Context(), req.Method, server.URL, nil)
		if err != nil {
			return nil, err
		}
		return http.DefaultTransport.RoundTrip(proxied)
	})}

	info, need, err := u.Check("gitee")
	require.NoError(t, err)
	assert.True(t, need)
	assert.Equal(t, "v0.20.0", info.Version)
	assert.Equal(t, "https://example.test/linux", info.URL)
	assert.Equal(t, "gitee", info.UpgradeSource)
}

func TestUpgraderDownloadBinary(t *testing.T) {
	payload := []byte("remlink binary")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	u := NewUpgrader("0.19.4-beta")
	progress := make(chan UpgradeProgress, 16)
	path, err := u.downloadBinary(server.URL, 0, progress)
	require.NoError(t, err)
	defer os.Remove(path)

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, payload, data)

	var last UpgradeProgress
	for len(progress) > 0 {
		last = <-progress
	}
	assert.Equal(t, "downloading", last.Stage)
	assert.Equal(t, 100, last.Progress)
	assert.Equal(t, int64(len(payload)), last.Downloaded)
}
