package dbtest

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDependencyGuards(t *testing.T) {
	cases := []struct {
		pkg     string
		forbid  string
		message string
	}{
		{pkg: "github.com/wsczx/remlink/auth", forbid: "remlink/dbdata", message: "auth 不得依赖 dbdata"},
		{pkg: "github.com/wsczx/remlink/session", forbid: "remlink/dbdata", message: "session 不得依赖 dbdata"},
		{pkg: "github.com/wsczx/remlink/tunnel", forbid: "remlink/dbdata", message: "tunnel 不得依赖 dbdata"},
		{pkg: "github.com/wsczx/remlink/tunnel", forbid: "remlink/handler", message: "tunnel 不得依赖 handler"},
	}
	for _, tc := range cases {
		out, err := exec.Command("go", "list", "-deps", tc.pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list %s: %v\n%s", tc.pkg, err, out)
		}
		if strings.Contains(string(out), tc.forbid) {
			t.Errorf("%s: %s 出现在依赖图中", tc.message, tc.forbid)
		}
	}
}
