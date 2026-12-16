package service

import (
	"os"
	"testing"

	"github.com/wsczx/remlink/auth"
	"github.com/wsczx/remlink/session"
)

var testAuthSvc *auth.Service

func init() {
	auth.SetRegistry(auth.NewProviderRegistry())
	auth.Registry.RegisterBuiltin()
	session.SetPayloads(session.NewBufferPool())
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
