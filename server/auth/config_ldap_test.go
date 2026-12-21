package auth

import (
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap"
)

func TestParseDNs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"  ", nil},
		{"ou=users,dc=abc,dc=com", []string{"ou=users,dc=abc,dc=com"}},
		{"ou=users,dc=abc,dc=com;ou=admins,dc=abc,dc=com", []string{"ou=users,dc=abc,dc=com", "ou=admins,dc=abc,dc=com"}},
		{" ou=users,dc=abc,dc=com ; ; ou=admins,dc=abc,dc=com ", []string{"ou=users,dc=abc,dc=com", "ou=admins,dc=abc,dc=com"}},
	}
	for _, tc := range cases {
		if got := parseDNs(tc.in); !slices.Equal(got, tc.want) {
			t.Fatalf("parseDNs(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}

func TestLDAPConfig_ResolvedBaseDN(t *testing.T) {
	cases := []struct {
		name   string
		domain string
		baseDN string
		want   string
	}{
		{"域名推导", "abc.com", "", "DC=abc,DC=com"},
		{"多级域名推导", "sub.abc.com", "", "DC=sub,DC=abc,DC=com"},
		{"域名带空格", " abc.com ", "", "DC=abc,DC=com"},
		{"手动优先", "abc.com", "DC=corp,DC=abc,DC=com", "DC=corp,DC=abc,DC=com"},
		{"只有手动", "", "DC=abc,DC=com", "DC=abc,DC=com"},
		{"都空", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := LDAPConfig{Domain: tc.domain, BaseDn: tc.baseDN}
			if got := c.ResolvedBaseDN(); got != tc.want {
				t.Fatalf("ResolvedBaseDN() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLDAPConfig_Defaults(t *testing.T) {
	c := &LDAPConfig{}
	c.Defaults()
	if c.ObjectClass != "person" {
		t.Fatalf("Defaults() ObjectClass = %q, want \"person\"", c.ObjectClass)
	}

	c2 := &LDAPConfig{ObjectClass: "user"}
	c2.Defaults()
	if c2.ObjectClass != "user" {
		t.Fatalf("Defaults() 覆盖了已设置的 ObjectClass = %q", c2.ObjectClass)
	}
}

func TestLDAPConfig_Validate(t *testing.T) {
	base := LDAPConfig{
		Addr:        "ldap.example.com:389",
		BindName:    "cn=admin,dc=example,dc=com",
		BindPwd:     "secret",
		BaseDn:      "dc=example,dc=com",
		ObjectClass: "person",
		SearchAttr:  "cn",
	}

	if err := base.Validate(); err != nil {
		t.Fatalf("合法配置应校验通过，实得错误: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(c *LDAPConfig)
	}{
		{"地址格式错误(无端口)", func(c *LDAPConfig) { c.Addr = "ldap.example.com" }},
		{"地址格式错误(非主机)", func(c *LDAPConfig) { c.Addr = "999.999.999.999:389" }},
		{"管理员DN为空", func(c *LDAPConfig) { c.BindName = "" }},
		{"管理员密码为空", func(c *LDAPConfig) { c.BindPwd = "" }},
		{"BaseDn格式错误", func(c *LDAPConfig) { c.BaseDn = "example" }},
		{"ObjectClass为空", func(c *LDAPConfig) { c.ObjectClass = "" }},
		{"SearchAttr为空", func(c *LDAPConfig) { c.SearchAttr = "" }},
		{"占位符%(user)s", func(c *LDAPConfig) { c.UserFilter = "(&(sAMAccountName=%(user)s)(memberOf=cn=vpn))" }},
		{"MemberOf格式错误", func(c *LDAPConfig) { c.MemberOf = "not-a-dn" }},
		{"允许的部门DN格式错误", func(c *LDAPConfig) { c.AllowedDepartments = "Users,DC=abc,DC=com" }},
		{"允许的部门不在BaseDN下", func(c *LDAPConfig) { c.AllowedDepartments = "ou=users,dc=other,dc=com" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("场景 %q 应校验失败，但未报错", tc.name)
			}
		})
	}

	ok := base
	ok.MemberOf = "ou=vpn,dc=example,dc=com"
	ok.AllowedDepartments = "ou=users,dc=example,dc=com"
	if err := ok.Validate(); err != nil {
		t.Fatalf("带合法 MemberOf 和允许的部门应校验通过，实得: %v", err)
	}
}

// username 来自未认证的登录请求，进入过滤器前必须转义
func TestLDAPConfig_SearchFilter(t *testing.T) {
	c := &LDAPConfig{
		BaseDn:      "dc=example,dc=com",
		ObjectClass: "person",
		SearchAttr:  "sAMAccountName",
		MemberOf:    "ou=vpn,dc=example,dc=com",
	}

	cases := []struct {
		name     string
		username string
		expected string
	}{
		{"普通用户名原样通过", "zhangsan", `(&(objectClass=person)(sAMAccountName=zhangsan))`},
		{"注入通配符", "*", `(&(objectClass=person)(sAMAccountName=\2a))`},
		{"注入永真条件", "zhangsan)(objectClass=*", `(&(objectClass=person)(sAMAccountName=zhangsan\29\28objectClass=\2a))`},
		{"注入取反条件", "zhangsan)(!(memberOf=x", `(&(objectClass=person)(sAMAccountName=zhangsan\29\28!\28memberOf=x))`},
		{"注入或运算", "a)(|(uid=", `(&(objectClass=person)(sAMAccountName=a\29\28|\28uid=))`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			filter := c.SearchFilter(tc.username)
			if filter != tc.expected {
				t.Fatalf("SearchFilter(%q) = %q, want %q", tc.username, filter, tc.expected)
			}
			if _, err := ldap.CompileFilter(filter); err != nil {
				t.Fatalf("转义后的过滤器应可编译，实得错误: %v", err)
			}
		})
	}

	empty := c.SearchFilter("")
	if want := `(&(objectClass=person)(sAMAccountName=*))`; empty != want {
		t.Fatalf("SearchFilter 空用户名 = %q, want %q", empty, want)
	}
}

func TestLDAPAccess_Allow(t *testing.T) {
	entry := func(id, dn string, groups ...string) *ldap.Entry {
		attrs := []*ldap.EntryAttribute{{Name: "sAMAccountName", Values: []string{id}}}
		if len(groups) > 0 {
			attrs = append(attrs, &ldap.EntryAttribute{Name: "memberOf", Values: groups})
		}
		return &ldap.Entry{DN: dn, Attributes: attrs}
	}
	const groupDN = "CN=vpn,OU=Groups,DC=abc,DC=com"
	const group2DN = "CN=all,OU=Groups,DC=abc,DC=com"
	const userDN = "CN=ZhangSan,OU=Users,DC=abc,DC=com"
	const lowerUserDN = "cn=zhangsan,ou=users,dc=abc,dc=com"
	const deptDN = "ou=users,dc=abc,dc=com"

	cases := []struct {
		name   string
		access LDAPAccess
		entry  *ldap.Entry
		want   bool
	}{
		{"无筛选全放行", LDAPAccess{searchAttr: "sAMAccountName"},
			entry("zhangsan", userDN), true},
		{"允许的用户命中", LDAPAccess{searchAttr: "sAMAccountName", allowedUsers: []string{"zhangsan"}},
			entry("zhangsan", userDN), true},
		{"允许的用户未命中", LDAPAccess{searchAttr: "sAMAccountName", allowedUsers: []string{"lisi"}},
			entry("zhangsan", userDN), false},
		{"允许的部门命中且忽略大小写", LDAPAccess{searchAttr: "sAMAccountName", allowedDepts: []string{deptDN}},
			entry("zhangsan", userDN), true},
		{"允许的部门未命中", LDAPAccess{searchAttr: "sAMAccountName", allowedDepts: []string{"ou=admins,dc=abc,dc=com"}},
			entry("zhangsan", userDN), false},
		{"允许的组命中成员属性", LDAPAccess{
			searchAttr: "sAMAccountName", allowedGroups: []string{groupDN},
			memberDNs: map[string]struct{}{lowerUserDN: {}},
		}, entry("zhangsan", userDN), true},
		{"允许的组命中用户memberOf且忽略大小写", LDAPAccess{
			searchAttr: "sAMAccountName", allowedGroups: []string{groupDN},
		}, entry("zhangsan", userDN, "cn=vpn,ou=groups,dc=abc,dc=com"), true},
		{"多个组命中第二个", LDAPAccess{
			searchAttr: "sAMAccountName", allowedGroups: []string{groupDN, group2DN},
		}, entry("zhangsan", userDN, group2DN), true},
		{"不在任何允许的组", LDAPAccess{searchAttr: "sAMAccountName", allowedGroups: []string{groupDN, group2DN}},
			entry("zhangsan", userDN, "CN=other,OU=Groups,DC=abc,DC=com"), false},
		{"部门过关但组不过关", LDAPAccess{
			searchAttr: "sAMAccountName", allowedDepts: []string{deptDN}, allowedGroups: []string{groupDN},
		}, entry("zhangsan", userDN), false},
		{"组过关但部门不过关", LDAPAccess{
			searchAttr: "sAMAccountName", allowedDepts: []string{"ou=admins,dc=abc,dc=com"},
			allowedGroups: []string{groupDN},
		}, entry("zhangsan", userDN, groupDN), false},
		{"部门组用户三层全过关", LDAPAccess{
			searchAttr: "sAMAccountName", allowedDepts: []string{deptDN},
			allowedGroups: []string{groupDN}, allowedUsers: []string{"zhangsan"},
		}, entry("zhangsan", userDN, groupDN), true},
		{"部门组过关但用户不在允许名单", LDAPAccess{
			searchAttr: "sAMAccountName", allowedDepts: []string{deptDN},
			allowedGroups: []string{groupDN}, allowedUsers: []string{"lisi"},
		}, entry("zhangsan", userDN, groupDN), false},
		{"拒绝名单优先级最高", LDAPAccess{
			searchAttr: "sAMAccountName", blockedUsers: []string{"zhangsan"},
			allowedDepts: []string{deptDN}, allowedGroups: []string{groupDN},
			allowedUsers: []string{"zhangsan"},
		}, entry("zhangsan", userDN, groupDN), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.access.Allow(tc.entry); got != tc.want {
				t.Fatalf("Allow() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLDAPConfig_ParseAllowedGroups(t *testing.T) {
	cases := []struct {
		name string
		cfg  LDAPConfig
		want []string
	}{
		{"新字段优先", LDAPConfig{AllowedGroups: "CN=a,DC=x;CN=b,DC=x", MemberOf: "CN=old,DC=x"},
			[]string{"CN=a,DC=x", "CN=b,DC=x"}},
		{"兼容旧字段", LDAPConfig{MemberOf: "CN=old,DC=x"}, []string{"CN=old,DC=x"}},
		{"都空返回nil", LDAPConfig{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.ParseAllowedGroups(); !slices.Equal(got, tc.want) {
				t.Fatalf("ParseAllowedGroups() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestCheckAccountStatus(t *testing.T) {
	cases := []struct {
		name    string
		uac     string
		shadow  string
		wantErr bool
	}{
		{"正常账号(NORMAL=512)", "512", "", false},
		{"禁用账号(ACCOUNTDISABLE=2)", "2", "", true},
		{"锁定账号(LOCKOUT=16)", "16", "", true},
		{"shadowExpire已停用(1)", "", "1", true},
		{"无状态属性不误杀", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var attrs []*ldap.EntryAttribute
			if tc.uac != "" {
				attrs = append(attrs, &ldap.EntryAttribute{Name: "userAccountControl", Values: []string{tc.uac}})
			}
			if tc.shadow != "" {
				attrs = append(attrs, &ldap.EntryAttribute{Name: "shadowExpire", Values: []string{tc.shadow}})
			}
			err := CheckAccountStatus(&ldap.SearchResult{Entries: []*ldap.Entry{{Attributes: attrs}}})
			if tc.wantErr && err == nil {
				t.Fatalf("场景 %q 应报错但通过", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("场景 %q 应通过但报错: %v", tc.name, err)
			}
		})
	}
}

func TestBuildDirectoryTree(t *testing.T) {
	entry := func(dn, name, typ string) *ldap.Entry {
		attr := "ou"
		if typ == "group" {
			attr = "cn"
		}
		return &ldap.Entry{DN: dn, Attributes: []*ldap.EntryAttribute{
			{Name: attr, Values: []string{name}},
		}}
	}
	sr := &ldap.SearchResult{Entries: []*ldap.Entry{
		entry("CN=研发组,OU=研发,DC=abc,DC=com", "研发组", "group"),
		entry("OU=研发,DC=abc,DC=com", "研发", "ou"),
		entry("OU=行政,DC=abc,DC=com", "行政", "ou"),
		entry("CN=全员组,DC=abc,DC=com", "全员组", "group"),
	}}

	tree := buildDirectoryTree(sr)
	if len(tree) != 3 {
		t.Fatalf("根节点数 = %d, want 3: %#v", len(tree), tree)
	}
	if tree[0].Name != "全员组" || tree[0].Type != "group" {
		t.Fatalf("排序后首节点应为全员组，实得 %#v", tree[0])
	}
	if tree[1].Name != "研发" || len(tree[1].Children) != 1 {
		t.Fatalf("研发节点应有一个子组，实得 %#v", tree[1])
	}
	if tree[1].Children[0].Name != "研发组" || tree[1].Children[0].Type != "group" {
		t.Fatalf("研发的子节点应是研发组，实得 %#v", tree[1].Children[0])
	}
	if tree[2].Name != "行政" {
		t.Fatalf("排序后末节点应为行政，实得 %#v", tree[2])
	}
}

func TestLDAPConfig_UserFilterMutuallyExclusive(t *testing.T) {
	base := LDAPConfig{
		Addr: "127.0.0.1:389", BindName: "cn=admin", BindPwd: "pwd",
		Domain: "example.com", ObjectClass: "person", SearchAttr: "sAMAccountName",
	}
	// 仅 filter：合法
	c := base
	c.UserFilter = "(memberOf=cn=vpn,dc=example,dc=com)"
	if err := c.Validate(); err != nil {
		t.Fatalf("仅填 UserFilter 应合法: %v", err)
	}
	// filter + 任一简单筛选：非法
	for name, mutate := range map[string]func(*LDAPConfig){
		"允许组":  func(x *LDAPConfig) { x.AllowedGroups = "cn=g,dc=example,dc=com" },
		"旧组字段": func(x *LDAPConfig) { x.MemberOf = "cn=g,dc=example,dc=com" },
		"允许部门": func(x *LDAPConfig) { x.AllowedDepartments = "ou=u,dc=example,dc=com" },
		"允许用户": func(x *LDAPConfig) { x.AllowedUserIDs = "alice" },
		"拒绝用户": func(x *LDAPConfig) { x.BlockedUserIDs = "bob" },
	} {
		t.Run(name, func(t *testing.T) {
			x := base
			x.UserFilter = "(memberOf=cn=vpn,dc=example,dc=com)"
			mutate(&x)
			if err := x.Validate(); err == nil {
				t.Fatal("UserFilter 与简单筛选共存应报互斥错误")
			}
		})
	}
	// 无 filter：简单筛选照常合法
	x := base
	x.AllowedUserIDs = "alice"
	if err := x.Validate(); err != nil {
		t.Fatalf("无 filter 时简单筛选应合法: %v", err)
	}
}

func TestLDAPConfig_SearchFilterWithUserFilter(t *testing.T) {
	c := &LDAPConfig{
		ObjectClass: "person", SearchAttr: "sAMAccountName",
		UserFilter: "(memberOf:1.2.840.113556.1.4.1941:=CN=vpn,DC=example,DC=com)",
	}
	want := `(&(objectClass=person)(memberOf:1.2.840.113556.1.4.1941:=CN=vpn,DC=example,DC=com)(sAMAccountName=zhangsan))`
	if got := c.SearchFilter("zhangsan"); got != want {
		t.Fatalf("SearchFilter = %q, want %q", got, want)
	}
	if _, err := ldap.CompileFilter(c.SearchFilter("")); err != nil {
		t.Fatalf("带 UserFilter 的过滤器应可编译: %v", err)
	}
}

func TestExpandGroupMembers(t *testing.T) {
	// 两层嵌套：域本地组 → 全局组 → 用户；含未命中用户、循环引用
	groups := map[string]groupMembers{
		"cn=local,dc=x": {dns: []string{"cn=global,dc=x", "cn=direct,dc=x"}},
		"cn=global,dc=x": {
			dns:  []string{"cn=u1,dc=x", "cn=u2,dc=x"},
			uids: []string{"zhangsan"},
		},
		"cn=posix,dc=x":   {uids: []string{"lisi"}},
		"cn=cycle-a,dc=x": {dns: []string{"cn=cycle-b,dc=x"}},
		"cn=cycle-b,dc=x": {dns: []string{"cn=cycle-a,dc=x"}},
	}
	dns, uids := expandGroupMembers(groups, "cn=local,dc=x")
	got := map[string]bool{}
	for _, dn := range dns {
		got[strings.ToLower(dn)] = true
	}
	for _, want := range []string{"cn=global,dc=x", "cn=direct,dc=x", "cn=u1,dc=x", "cn=u2,dc=x"} {
		if !got[want] {
			t.Fatalf("嵌套展开缺少成员 %s, got=%v", want, got)
		}
	}
	if len(got) != 4 {
		t.Fatalf("嵌套展开成员数应为 4, got=%d %v", len(got), got)
	}
	if len(uids) != 1 || uids[0] != "zhangsan" {
		t.Fatalf("嵌套组的 memberUid 应展开, got=%v", uids)
	}
	// posixGroup 的 memberUid 单独成组时也应拿到
	_, posixUIDs := expandGroupMembers(groups, "cn=posix,dc=x")
	if len(posixUIDs) != 1 || posixUIDs[0] != "lisi" {
		t.Fatalf("posixGroup 的 memberUid 应展开, got=%v", posixUIDs)
	}
	// 循环引用应在有限步内终止
	cyc, _ := expandGroupMembers(groups, "cn=cycle-a,dc=x")
	if len(cyc) != 2 {
		t.Fatalf("循环组展开应终止且含 2 个成员, got=%v", cyc)
	}
}

func TestLDAPConfig_UserFilterSyntax(t *testing.T) {
	c := LDAPConfig{
		Addr: "127.0.0.1:389", BindName: "cn=admin", BindPwd: "pwd",
		Domain: "example.com", ObjectClass: "person", SearchAttr: "sAMAccountName",
		UserFilter: "(memberOf=cn=vpn,dc=example,dc=com)",
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("合法 filter 应通过校验: %v", err)
	}
	c.UserFilter = "(memberOf=cn=vpn,dc=example,dc=com" // 缺右括号
	if err := c.Validate(); err == nil {
		t.Fatal("非法 filter 应在保存时报错")
	}
}

func TestLDAPAccess_CustomFilterStillBlocksDeniedUsers(t *testing.T) {
	access := &LDAPAccess{
		searchAttr:   "sAMAccountName",
		customFilter: true,
		blockedUsers: []string{"banned"},
	}
	entry := ldap.NewEntry("cn=x,dc=example,dc=com", map[string][]string{
		"sAMAccountName": {"banned"},
	})
	if access.Allow(entry) {
		t.Fatal("自定义过滤规则下拒绝名单仍应生效")
	}
}

func TestLDAPAccess_CustomFilterAllowsNormalUser(t *testing.T) {
	access := &LDAPAccess{
		searchAttr:   "sAMAccountName",
		customFilter: true,
		blockedUsers: []string{"banned"},
		allowedUsers: []string{"someone-else"}, // 互斥配置下应为空，此处验证不参与判定
	}
	entry := ldap.NewEntry("cn=x,dc=example,dc=com", map[string][]string{
		"sAMAccountName": {"normal"},
	})
	if !access.Allow(entry) {
		t.Fatal("自定义过滤规则下正常用户应放行")
	}
}

func TestLDAPConfig_CaCertPool(t *testing.T) {
	c := &LDAPConfig{CaCert: string(makeCertPEM("ldap-ca", ""))}
	pool, err := c.caCertPool()
	if err != nil {
		t.Fatalf("合法 PEM CA 应解析成功: %v", err)
	}
	if pool == nil {
		t.Fatal("证书池不应为空")
	}
	// Windows 导出的 Base64 DER（无 PEM 头尾）
	block, _ := pem.Decode(makeCertPEM("ldap-ca-der", ""))
	if block == nil {
		t.Fatal("测试证书生成失败")
	}
	c.CaCert = base64.StdEncoding.EncodeToString(block.Bytes)
	if _, err := c.caCertPool(); err != nil {
		t.Fatalf("Base64 DER 应解析成功: %v", err)
	}
	c.CaCert = "not a pem"
	if _, err := c.caCertPool(); err == nil {
		t.Fatal("非法 CA 证书应报错")
	}
}
