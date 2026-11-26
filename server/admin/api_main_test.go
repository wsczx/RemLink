package admin

import (
	"os"
	"testing"

	"github.com/wsczx/remlink/auth"
)

func TestMain(m *testing.M) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.RegisterProviders(auth.Registry)
	os.Exit(m.Run())
}
