package session

import "testing"

func FuzzParseV6Header(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{
		0x60, 0x00, 0x00, 0x00,
		0x00, 0x14, 0x06, 0x40,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
		0x30, 0x39, 0, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0,
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseV6Header(data)
	})
}
