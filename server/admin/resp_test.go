package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
)

func TestRespSuccess(t *testing.T) {
	assert := assert.New(t)
	w := httptest.NewRecorder()
	RespSuccess(w, "data")
	assert.Equal(w.Code, 200)
	body, _ := io.ReadAll(w.Body)
	res := Resp{}
	err := json.Unmarshal(body, &res)
	assert.Nil(err)
	assert.Equal(res.Code, 0)
	assert.Equal(res.Data, "data")

}

func TestRespError(t *testing.T) {
	assert := assert.New(t)
	w := httptest.NewRecorder()
	RespError(w, 10, "err-msg")
	assert.Equal(w.Code, 200)
	body, _ := io.ReadAll(w.Body)
	res := Resp{}
	err := json.Unmarshal(body, &res)
	assert.Nil(err)
	assert.Equal(res.Code, 10)
	assert.Equal(res.Msg, "err-msg")
}

func TestListHandlersWriteSingleJSON(t *testing.T) {
	dbtest.SetupDB(t)

	db := dbtest.DB()
	api := &Api{
		Users:               dbdata.NewUserStore(db),
		Groups:              dbdata.NewGroupStore(db),
		Policies:            dbdata.NewPolicyStore(db),
		Settings:            dbdata.NewSettingStore(db),
		Providers:           dbdata.NewProviderStore(db),
		Certs:               dbdata.NewCertStore(db),
		IpMaps:              dbdata.NewIpMapStore(db),
		ClusterNodeStore:    dbdata.NewClusterNodeStore(db),
		ClusterSessionStore: dbdata.NewClusterSessionStore(db),
		ClusterLockStore:    dbdata.NewClusterLockStore(db),
	}
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"UserList", api.UserList},
		{"GroupList", api.GroupList},
		{"PolicyList", api.PolicyList},
		{"IpMapList", api.UserIpMapList},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)

			tc.handler(w, r)

			require.Equal(t, http.StatusOK, w.Code)
			dec := json.NewDecoder(w.Body)
			var resp Resp
			require.NoError(t, dec.Decode(&resp), w.Body.String())
			assert.Equal(t, 0, resp.Code)
			data, ok := resp.Data.(map[string]any)
			require.True(t, ok, "data 必须是对象")
			assert.Contains(t, data, "count")
			assert.Contains(t, data, "page_size")
			assert.Contains(t, data, "datas")
			_, err := dec.Token()
			assert.Equal(t, io.EOF, err, "列表接口只允许返回一个 JSON 对象")
		})
	}
}
