package dbdata

import (
	"strings"
	"sync"
	"testing"
)

var testStoresByTest sync.Map

func testDB(t *testing.T) *DB {
	t.Helper()
	name := t.Name()
	for {
		if v, ok := testStoresByTest.Load(name); ok {
			return v.(*DB)
		}
		i := strings.LastIndex(name, "/")
		if i < 0 {
			break
		}
		name = name[:i]
	}

	s := NewDB(getEngine())
	testStoresByTest.Store(t.Name(), s)
	t.Cleanup(func() {
		s.Release()
		testStoresByTest.Delete(t.Name())
	})
	return s
}
