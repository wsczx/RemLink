package tunnel

import (
	"testing"

	"github.com/wsczx/remlink/session"
)

func FuzzParseDNSQuery(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseDNSQuery(data)
	})
}

func FuzzParseAuditPacket(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0,
		10, 0, 0, 1, 10, 0, 0, 2,
		0x30, 0x39, 0, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		pl := session.Payloads.GetPayload()
		defer session.Payloads.PutPayload(pl)
		if len(data) > cap(pl.Data) {
			data = data[:cap(pl.Data)]
		}
		copy(pl.Data, data)
		pl.Data = pl.Data[:len(data)]
		_, _ = parseAuditPacket(pl)
	})
}

func FuzzCSTPDecoder(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{'S', 'T', 'F', 1, 0, 3, 0x07, 0, 1, 2, 3})

	f.Fuzz(func(t *testing.T, data []byte) {
		d := &cstpDecoder{}
		pl := session.Payloads.GetPayload()
		defer session.Payloads.PutPayload(pl)

		if err := d.feed(data); err != nil {
			return
		}
		for {
			_, ok, err := d.nextFrame(pl)
			if err != nil || !ok {
				return
			}
		}
	})
}

func FuzzPayloadFormatDecode(f *testing.F) {
	f.Add([]byte{'S', 'T', 'F', 1, 0, 3, 0x07, 0, 1, 2, 3})
	f.Add([]byte{0x07})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > session.PayloadBufferSize {
			data = data[:session.PayloadBufferSize]
		}
		pl := session.Payloads.GetPayload()
		defer session.Payloads.PutPayload(pl)
		copy(pl.Data, data)

		for _, format := range []*PayloadFormat{cstpFormat, dtlsFormat} {
			_, _ = format.Decode(pl, len(data))
		}
	})
}

func FuzzPayloadFormatDecompress(f *testing.F) {
	f.Add([]byte{0x08, 0x00})
	f.Add([]byte{'S', 'T', 'F', 1, 0, 2, 0x08, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > session.PayloadBufferSize {
			data = data[:session.PayloadBufferSize]
		}
		pl := session.Payloads.GetPayload()
		defer session.Payloads.PutPayload(pl)
		copy(pl.Data, data)

		for _, format := range []*PayloadFormat{cstpFormat, dtlsFormat} {
			_, _ = format.Decompress(session.LzsgoCmp{}, pl, len(data))
		}
	})
}
