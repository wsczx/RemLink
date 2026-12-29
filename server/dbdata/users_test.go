package dbdata

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/pkg/utils"
)

func TestRemoveGroupFromUsers(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	u0 := User{Type: "local", Username: "rgf-u0", Groups: []string{"todelete", "keep0"}, Status: 1}
	u1 := User{Type: "local", Username: "rgf-u1", Groups: []string{"keep1", "todelete"}, Status: 1}
	u2 := User{Type: "local", Username: "rgf-u2", Groups: []string{"keep2", "todelete"}, Status: 1}
	u3 := User{Type: "local", Username: "rgf-u3", Groups: []string{"other"}, Status: 1}
	for _, u := range []*User{&u0, &u1, &u2, &u3} {
		ast.Nil(testDB(t).Users.Insert(u))
	}

	ast.Nil(testDB(t).Users.RemoveGroupFromUsers("todelete"))

	check := func(username string, want []string) {
		var u User
		ast.Nil(testDB(t).Users.GetByUsername(username, &u))
		ast.Equal(want, u.Groups, username+" 的组关系应被正确清理")
	}
	check("rgf-u0", []string{"keep0"})
	check("rgf-u1", []string{"keep1"})
	check("rgf-u2", []string{"keep2"})
	check("rgf-u3", []string{"other"})
}

// 唯一组被移除后 Groups 为空，delByID 回调据此删除用户而非留空组名残留
func TestRemoveGroupFromUsers_LastGroup(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	u := User{Type: "local", Username: "rgf-solo", Groups: []string{"todelete"}, Status: 1}
	ast.Nil(testDB(t).Users.Insert(&u))

	ast.Nil(testDB(t).Users.RemoveGroupFromUsers("todelete"))

	var got User
	ast.Nil(testDB(t).Users.GetByUsername("rgf-solo", &got))
	ast.Empty(got.Groups, "唯一组被移除后 Groups 应为空")
}

func TestUserGroupFilterSQL(t *testing.T) {
	preIpData(t)
	ast := assert.New(t)

	cases := []struct {
		username string
		groups   []string
	}{
		{"u-default", []string{"default"}},
		{"u-dev", []string{"dev"}},
		{"u-devops", []string{"devops"}},
		{"u-both", []string{"default", "dev"}},
		{"u-dev2", []string{"dev2"}},
	}
	for _, c := range cases {
		u := &User{Username: c.username, Groups: c.groups, Status: 1}
		ast.NoError(testDB(t).Users.Insert(u), "插入测试用户失败: "+c.username)
	}

	groupWhere := func(group string) (string, []any) {
		return getEngine().QuoteIdent("groups") + " LIKE ? ESCAPE ?", []any{"%\"" + utils.EscapeLike(group) + "\"%", "\\"}
	}

	query := func(group string) []string {
		where, args := groupWhere(group)
		var users []User
		ast.NoError(getEngine().FindWhere(&users, 0, 0, where, args...))
		names := make([]string, 0, len(users))
		for _, u := range users {
			names = append(names, u.Username)
		}
		return names
	}

	ast.ElementsMatch([]string{"u-dev", "u-both"}, query("dev"), "dev 不得误中同名前缀的组")

	ast.ElementsMatch([]string{"u-default", "u-both"}, query("default"))

	ast.ElementsMatch([]string{"u-devops"}, query("devops"))
	where, args := groupWhere("dev")
	ast.Equal(2, getEngine().CountWhere(&User{}, where, args...), "计数应与查询结果一致")
}

func TestUserPagingSQL(t *testing.T) {
	preIpData(t)
	ast := assert.New(t)

	const total = 25
	for i := range total {
		u := &User{Username: "pager-" + pad3(i), Groups: []string{"default"}, Status: 1}
		ast.NoError(testDB(t).Users.Insert(u))
	}

	ast.Equal(total, getEngine().CountWhere(&User{}, "username LIKE ?", "pager-%"), "总数应正确")

	seen := map[string]bool{}
	pageSize := 10
	for page := 1; page <= 3; page++ {
		var users []User
		ast.NoError(getEngine().FindWhere(&users, pageSize, page, "username LIKE ?", "pager-%"))
		ast.LessOrEqual(len(users), pageSize)
		for _, u := range users {
			ast.False(seen[u.Username], "不应出现重复记录: "+u.Username)
			seen[u.Username] = true
		}
	}
	ast.Len(seen, total, "分页应完整覆盖全部记录")
}

func pad3(i int) string {
	s := itoa(i)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestUserActLogSessionSearchesByNickname(t *testing.T) {
	preIpData(t)
	defer closeIpdata()

	user := User{Username: "act_log_search_user", Nickname: "活动日志用户"}
	if err := testDB(t).Users.Insert(&user); err != nil {
		t.Fatal(err)
	}
	log := UserActLog{Username: user.Username}
	if err := getEngine().Insert(&log); err != nil {
		t.Fatal(err)
	}

	values := url.Values{}
	values.Set("username", user.Nickname)
	_, count, err := testDB(t).UserActLogs.Search(values, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("nickname search matched %d activity logs, want 1", count)
	}
}

func TestParseBrowserUA(t *testing.T) {
	tests := []struct {
		name     string
		ua       string
		wantName string
		wantVer  string
	}{
		{
			name:     "Chrome Windows",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
			wantName: "Chrome",
			wantVer:  "126.0.0.0",
		},
		{
			name:     "Edge Windows",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
			wantName: "Edge",
			wantVer:  "126.0.0.0",
		},
		{
			name:     "Safari macOS",
			ua:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
			wantName: "Safari",
			wantVer:  "17.5",
		},
		{
			name:     "Firefox Linux",
			ua:       "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
			wantName: "Firefox",
			wantVer:  "127.0",
		},
		{
			name:     "Opera",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 OPR/110.0.0.0",
			wantName: "Opera",
			wantVer:  "110.0.0.0",
		},
		{
			name:     "unknown",
			ua:       "SomeCustomBot/1.0",
			wantName: "",
			wantVer:  "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotName, gotVer := parseBrowserUA(tt.ua)
			if gotName != tt.wantName || gotVer != tt.wantVer {
				t.Errorf("parseBrowserUA() = %q, %q, want %q, %q", gotName, gotVer, tt.wantName, tt.wantVer)
			}
		})
	}
}

func TestParseUserAgent(t *testing.T) {
	type args struct {
		userAgent string
	}
	type res struct {
		os_idx     uint8
		client_idx uint8
		ver        string
	}
	tests := []struct {
		name string
		args args
		want res
	}{
		{
			name: "mac os 1",
			args: args{userAgent: "cisco anyconnect vpn agent for mac os x 4.10.05085"},
			want: res{os_idx: 2, client_idx: 1, ver: "4.10.05085"},
		},
		{
			name: "mac os 2",
			args: args{userAgent: "anyconnect darwin_i386 4.10.05085"},
			want: res{os_idx: 2, client_idx: 1, ver: "4.10.05085"},
		},
		{
			name: "windows",
			args: args{userAgent: "cisco anyconnect vpn agent for windows 4.8.02042"},
			want: res{os_idx: 1, client_idx: 1, ver: "4.8.02042"},
		},
		{
			name: "iPad",
			args: args{userAgent: "anyconnect applesslvpn_darwin_arm (ipad) 4.10.04060"},
			want: res{os_idx: 5, client_idx: 1, ver: "4.10.04060"},
		},
		{
			name: "iPhone",
			args: args{userAgent: "cisco anyconnect vpn agent for apple iphone 4.10.04060"},
			want: res{os_idx: 5, client_idx: 1, ver: "4.10.04060"},
		},
		{
			name: "android",
			args: args{userAgent: "anyconnect android 4.10.05096"},
			want: res{os_idx: 4, client_idx: 1, ver: "4.10.05096"},
		},
		{
			name: "linux",
			args: args{userAgent: "cisco anyconnect vpn agent for linux v7.08"},
			want: res{os_idx: 3, client_idx: 1, ver: "7.08"},
		},
		{
			// 安卓 Chrome 门户 UA 含 AppleWebKit，曾因 "apple" 关键字被误判为 iOS
			name: "android chrome with AppleWebKit",
			args: args{userAgent: "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"},
			want: res{os_idx: 4, client_idx: 0, ver: ""},
		},
		{
			name: "macOS apple silicon darwin_arm64",
			args: args{userAgent: "anyconnect darwin_arm64 4.10.05085"},
			want: res{os_idx: 2, client_idx: 1, ver: "4.10.05085"},
		},
		{
			name: "macOS secure mobility client",
			args: args{userAgent: "cisco anyconnect secure mobility client (macos)"},
			want: res{os_idx: 2, client_idx: 1, ver: ""},
		},
		{
			// 全空格 UA 不能触发 ver[0] 越界 Panic
			name: "whitespace only",
			args: args{userAgent: "   "},
			want: res{os_idx: 0, client_idx: 0, ver: ""},
		},
		{
			// 空 UA 同样不能 Panic
			name: "empty",
			args: args{userAgent: ""},
			want: res{os_idx: 0, client_idx: 0, ver: ""},
		},
		{
			name: "openconnect",
			args: args{userAgent: "openconnect-gui 1.5.3 v7.08"},
			want: res{os_idx: 0, client_idx: 2, ver: "7.08"},
		},
		{
			name: "unknown",
			args: args{userAgent: "unknown 1.4.3 aabcd"},
			want: res{os_idx: 0, client_idx: 0, ver: ""},
		},
		{
			name: "unknown 2",
			args: args{userAgent: ""},
			want: res{os_idx: 0, client_idx: 0, ver: ""},
		},
		{
			name: "anylink",
			args: args{userAgent: "anylink vpn agent for linux v1.0"},
			want: res{os_idx: 3, client_idx: 3, ver: "1.0"},
		},
		{
			name: "toconnect desktop",
			args: args{userAgent: "openconnect toconnect windows_amd64 v1.9.1"},
			want: res{os_idx: 1, client_idx: 2, ver: "1.9.1"},
		},
		{
			name: "toconnect android",
			args: args{userAgent: "anyconnect toconnect/1.9.1 android_arm64 openconnect"},
			want: res{os_idx: 4, client_idx: 2, ver: "1.9.1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if os_idx, client_idx, ver := testDB(t).UserActLogs.ParseUserAgent(tt.args.userAgent); os_idx != tt.want.os_idx || client_idx != tt.want.client_idx || ver != tt.want.ver {
				t.Errorf("ParseUserAgent() = %v, %v, %v, want %v, %v, %v", os_idx, client_idx, ver, tt.want.os_idx, tt.want.client_idx, tt.want.ver)
			}
		})
	}
}

func TestDeleteUsers(t *testing.T) {
	ast := assert.New(t)
	preIpData(t)
	defer closeIpdata()

	var ids []int
	for _, name := range []string{"bd-u0", "bd-u1", "bd-u2", "bd-u3"} {
		u := User{Type: "local", Username: name, Groups: []string{"default"}, Status: 1}
		ast.NoError(testDB(t).Users.Insert(&u))
		ids = append(ids, u.Id)
	}

	affected, err := testDB(t).Users.DeleteUsers(ids[:2])
	ast.NoError(err)
	ast.Equal(int64(2), affected)

	rest, err := testDB(t).Users.ByIDs(ids)
	ast.NoError(err)
	got := make([]string, 0, len(rest))
	for _, u := range rest {
		got = append(got, u.Username)
	}
	ast.ElementsMatch([]string{"bd-u2", "bd-u3"}, got)
}
