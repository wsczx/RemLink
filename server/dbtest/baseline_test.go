package dbtest

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var updateBaseline = flag.Bool("update", false, "重新生成路由基线文件")

const baselineDir = "../../../testfixture/baseline"

var authTypes = []string{
	"local", "ldap", "radius", "cert", "otp", "sms",
	"forcepwd", "admin", "wxwork", "feishu", "dingtalk",
}

func TestRouteBaseline(t *testing.T) {
	expected := append(NormalizeHandlerRoutes(), NormalizeAdminRoutes()...)
	sort.Strings(expected)
	path := filepath.Join(baselineDir, "routes.txt")

	if *updateBaseline {
		if err := os.MkdirAll(baselineDir, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriter(f)
		for _, r := range expected {
			fmt.Fprintln(w, r)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("已写入 %d 条路由基线", len(expected))
		return
	}

	got, err := readLines(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(expected) {
		t.Fatalf("路由基线数量 = %d，期望 %d", len(got), len(expected))
	}
	for i := range got {
		if got[i] != expected[i] {
			t.Fatalf("第 %d 行 = %q，期望 %q", i+1, got[i], expected[i])
		}
	}
}

func TestAuthCasesBaseline(t *testing.T) {
	lines, err := readLines(filepath.Join(baselineDir, "auth_cases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	for _, typ := range authTypes {
		if !strings.Contains(joined, typ+"|") {
			t.Errorf("认证器 %s 未出现在用例清单中", typ)
		}
	}
	for _, entry := range []string{"native", "webauth", "portal"} {
		if !strings.Contains(joined, "|"+entry+"|") {
			t.Errorf("入口 %s 未出现在用例清单中", entry)
		}
	}
	if n := strings.Count(joined, "断点恢复"); n < len(authTypes) {
		t.Errorf("断点恢复用例 %d 条，少于认证器数量 %d", n, len(authTypes))
	}
	for _, cond := range []string{"enable_webauth", "anyconnect", "!openconnect", "!open_anyconnect"} {
		if !strings.Contains(joined, cond) {
			t.Errorf("WebAuth 放行条件 %s 未出现在用例清单中", cond)
		}
	}
}

func TestPerfBaseline(t *testing.T) {
	lines, err := readLines(filepath.Join(baselineDir, "perf_baseline.txt"))
	if err != nil {
		t.Fatal(err)
	}
	bench := regexp.MustCompile(`^Benchmark\w+`)
	ns := regexp.MustCompile(`\d+(\.\d+)?\s+ns/op`)
	allocs := regexp.MustCompile(`\d+(\.\d+)?\s+allocs/op`)
	count := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if !bench.MatchString(line) || !ns.MatchString(line) || !allocs.MatchString(line) {
			t.Errorf("性能基线行格式不正确: %q", line)
			continue
		}
		count++
	}
	if count < 4 {
		t.Errorf("性能基线仅 %d 条，期望至少 4 条热路径基准", count)
	}
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		lines = append(lines, s.Text())
	}
	return lines, s.Err()
}
