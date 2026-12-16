package dbdata_test

import (
	"os"
	"testing"

	"github.com/wsczx/remlink/auth"
)

func TestMain(m *testing.M) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	os.Exit(m.Run())
}
