package tunnel

import (
	"os"
	"testing"

	"github.com/wsczx/remlink/session"
)

func TestMain(m *testing.M) {
	session.SetPayloads(session.NewBufferPool())
	os.Exit(m.Run())
}
