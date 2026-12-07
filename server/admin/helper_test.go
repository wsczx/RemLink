package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/pkg/utils"
)

func TestReadJSON(t *testing.T) {
	assert := assert.New(t)

	t.Run("正常解析", func(t *testing.T) {
		body := `{"name":"test","value":42}`
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		w := httptest.NewRecorder()
		var v struct {
			Name  string `json:"name"`
			Value int    `json:"value"`
		}
		err := readJSON(w, r, 1<<16, &v)
		assert.Nil(err)
		assert.Equal("test", v.Name)
		assert.Equal(42, v.Value)
	})

	t.Run("非法JSON返回错误且已写响应", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not-json"))
		w := httptest.NewRecorder()
		var v map[string]any
		err := readJSON(w, r, 1<<16, &v)
		assert.Error(err)
		assert.Equal(http.StatusOK, w.Code) // RespError 写 200 + 错误体
		assert.Contains(w.Body.String(), "code")
	})

	t.Run("超限body被拒绝", func(t *testing.T) {
		big := strings.Repeat("a", 200)
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"x":"`+big+`"}`))
		w := httptest.NewRecorder()
		var v map[string]any
		err := readJSON(w, r, 64, &v) // 上限 64 字节
		assert.Error(err)
	})
}

func TestReadJSONErrorSingleResponse(t *testing.T) {
	assert := assert.New(t)

	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not-json"))
	w := httptest.NewRecorder()
	var v map[string]any
	err := readJSON(w, r, 1<<16, &v)
	assert.Error(err)

	dec := json.NewDecoder(w.Body)
	var resp Resp
	assert.Nil(dec.Decode(&resp))
	assert.Equal(RespParamErr, resp.Code) // JSON 格式错误归为参数错误
	_, err = dec.Token()
	assert.Error(err, "响应体只允许一个 JSON 对象，不允许拼接第二个")
}

func TestReadJSONCallerNoDoubleWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"LoginOTP", (&Api{}).LoginOTP},
		{"UserSet", (&Api{}).UserSet},
		{"GroupSet", (&Api{}).GroupSet},
		{"PolicySet", (&Api{}).PolicySet},
		{"UserBatchDelete", (&Api{}).UserBatchDelete},
		{"UnlockUser", (&Api{}).UnlockUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)

			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not-json"))
			w := httptest.NewRecorder()
			tc.handler(w, r)

			dec := json.NewDecoder(w.Body)
			var resp Resp
			assert.Nil(dec.Decode(&resp))
			assert.Equal(RespParamErr, resp.Code)
			_, err := dec.Token()
			assert.Error(err, "不得出现拼接的第二个 JSON 响应体")
		})
	}
}

func TestParseID(t *testing.T) {
	assert := assert.New(t)

	t.Run("正常id", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Form = url.Values{"id": {"123"}}
		w := httptest.NewRecorder()
		id, ok := parseID(w, r, "Id错误")
		assert.True(ok)
		assert.Equal(123, id)
	})

	t.Run("非法id", func(t *testing.T) {
		for _, bad := range []string{"", "0", "-1", "abc"} {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Form = url.Values{"id": {bad}}
			w := httptest.NewRecorder()
			_, ok := parseID(w, r, "Id错误")
			assert.False(ok, "id=%q 应判非法", bad)
		}
	})
}

func TestParsePaging(t *testing.T) {
	assert := assert.New(t)

	t.Run("正常参数", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/?page=3&page_size=20", nil)
		page, size := parsePaging(r)
		assert.Equal(3, page)
		assert.Equal(20, size)
	})

	t.Run("缺省回退默认", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		page, size := parsePaging(r)
		assert.Equal(1, page)
		assert.Equal(dbdata.PageSize, size)
	})

	t.Run("非法值回退默认", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/?page=0&page_size=-5", nil)
		page, size := parsePaging(r)
		assert.Equal(1, page)
		assert.Equal(dbdata.PageSize, size)
	})
}

func TestDetailRespErrorSemantics(t *testing.T) {
	w := httptest.NewRecorder()
	detailResp(w, &dbdata.User{}, utils.ErrNotFound, "Id错误")
	var resp Resp
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, RespParamErr, resp.Code)

	w = httptest.NewRecorder()
	detailResp(w, &dbdata.User{}, errors.New("db down"), "Id错误")
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, RespInternalErr, resp.Code)
}
