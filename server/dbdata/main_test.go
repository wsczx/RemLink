package dbdata_test

import (
	"github.com/wsczx/remlink/dbdata"
	"github.com/wsczx/remlink/dbtest"
	"os"
	"testing"

	"github.com/wsczx/remlink/auth"
)

func TestMain(m *testing.M) {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.RegisterProviders(auth.Registry)
	dbdata.SetBackups(dbdata.NewBackupManager(dbtest.DB()))
	os.Exit(m.Run())
}
