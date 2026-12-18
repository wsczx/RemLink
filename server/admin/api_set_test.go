package admin

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/dbtest"
)

func TestRejectSQLiteClusterMode(t *testing.T) {
	assert.Error(t, validClusterModeDB("cluster_mode", true, "sqlite3"))
	assert.Error(t, validClusterModeDB("cluster_mode", "true", "sqlite3"))
	assert.NoError(t, validClusterModeDB("cluster_mode", true, "mysql"))
	assert.NoError(t, validClusterModeDB("cluster_mode", false, "sqlite3"))
	assert.NoError(t, validClusterModeDB("node_name", true, "sqlite3"))
}

func TestSyslogHistoryLastPageNumber(t *testing.T) {
	dbtest.SetupDB(t)
	dir := t.TempDir()
	date := "2026-12-14"
	f, err := os.Create(filepath.Join(dir, syslogLogName+"."+date))
	require.NoError(t, err)
	for i := range 4 {
		_, err = fmt.Fprintf(f, "2026/12/14 10:%02d:00 log.go:1: [Info] line-%d\n", i, i)
		require.NoError(t, err)
	}
	require.NoError(t, f.Close())

	old := *base.GetCfg()
	cfg := old
	cfg.LogPath = dir
	base.SetCfgForTest(&cfg)
	t.Cleanup(func() { base.SetCfgForTest(&old) })

	for _, tc := range []struct {
		pageSize int
		want     int
	}{
		{2, 2},
		{4, 1},
		{3, 2},
		{8, 1},
	} {
		r := httptest.NewRequest("GET", "/cluster/syslog/history?date="+date+"&page=-1&page_size="+
			fmt.Sprint(tc.pageSize), nil)
		w := httptest.NewRecorder()
		(&Api{DB: dbtest.DB(t)}).SyslogHistoryList(w, r)

		var resp struct {
			Code int `json:"code"`
			Data struct {
				Page  int `json:"page"`
				Count int `json:"count"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, 0, resp.Code)
		assert.Equal(t, 4, resp.Data.Count)
		assert.Equal(t, tc.want, resp.Data.Page, "pageSize=%d", tc.pageSize)
	}
}
