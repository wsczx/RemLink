package tunnel

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/wsczx/remlink/session"
)

func TestCSTPDecoderReassemblesStreamFrames(t *testing.T) {
	d := &cstpDecoder{}
	frame := []byte{'S', 'T', 'F', 1, 0, 3, 0x07, 0, 1, 2, 3}

	if err := d.feed(frame[:5]); err != nil {
		t.Fatal(err)
	}
	pl := session.Payloads.GetPayload()
	defer session.Payloads.PutPayload(pl)
	if _, ok, err := d.nextFrame(pl); err != nil || ok {
		t.Fatalf("半帧不应取出: ok=%v err=%v", ok, err)
	}
	if err := d.feed(frame[5:]); err != nil {
		t.Fatal(err)
	}
	n, ok, err := d.nextFrame(pl)
	if err != nil || !ok || n != len(frame) {
		t.Fatalf("完整帧读取失败: n=%d ok=%v err=%v", n, ok, err)
	}
	if !bytes.Equal(pl.Data[:n], frame) {
		t.Fatalf("重组帧内容不一致")
	}

	if err := d.feed(append(append([]byte{}, frame...), frame...)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		n, ok, err := d.nextFrame(pl)
		if err != nil || !ok || n != len(frame) {
			t.Fatalf("粘包拆分失败: n=%d ok=%v err=%v", n, ok, err)
		}
	}
}

func TestCSTPFormatDecode(t *testing.T) {
	tests := []struct {
		name    string
		dataLen uint16
		n       int
		want    bool
	}{
		{"正常完整帧", 100, 108, true},
		{"正常完整帧-最大", 2040, 2048, true},
		{"dataLen为0", 0, 8, false},
		{"超过实际上读长度-截断攻击", 2000, 18, false},
		{"超过实际上读长度-差1字节", 100, 107, false},
		{"刚好等于实际读取", 100, 108, true},
		{"超过缓冲区上限", 2041, 2049, false},
		{"uint16回绕-65528", 65528, 70000, false},
		{"uint16回绕-65535", 65535, 70000, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pl := session.Payloads.GetPayload()
			defer session.Payloads.PutPayload(pl)
			binary.BigEndian.PutUint16(pl.Data[4:6], tt.dataLen)
			if _, ok := cstpFormat.Decode(pl, tt.n); ok != tt.want {
				t.Errorf("cstpFormat.Decode(dataLen=%d, n=%d) ok=%v, want %v", tt.dataLen, tt.n, ok, tt.want)
			}
		})
	}
}

// 复用缓冲区必须清零，防跨会话残留数据泄出（H-1）
func TestPutPayloadZeroesBuffer(t *testing.T) {
	pl := session.Payloads.GetPayload()
	for i := range pl.Data {
		pl.Data[i] = 0xAA
	}
	pl.Data = pl.Data[:100]
	session.Payloads.PutPayload(pl)

	pl2 := session.Payloads.GetPayload()
	defer session.Payloads.PutPayload(pl2)
	if !bytes.Equal(pl2.Data, make([]byte, session.PayloadBufferSize)) {
		t.Error("putPayload 后复用缓冲区未被清零，残留数据可能跨会话泄露")
	}
}

func TestDisconnectFrame(t *testing.T) {
	frame := disconnectFrame(session.DisconnectReasonInvalid)

	assert.Len(t, frame, 9)
	assert.Equal(t, byte('S'), frame[0])
	assert.Equal(t, byte('T'), frame[1])
	assert.Equal(t, byte('F'), frame[2])
	assert.Equal(t, byte(1), frame[3])
	assert.Equal(t, byte(0), frame[4])
	assert.Equal(t, byte(1), frame[5], "载荷长度 1 字节")
	assert.Equal(t, byte(session.PTypeDisconnect), frame[6], "DISCONNECT 类型")
	assert.Equal(t, byte(0), frame[7])
	assert.Equal(t, byte(session.DisconnectReasonInvalid), frame[8], "reason 字节")
}

func TestReconfigureFrame(t *testing.T) {
	frame := reconfigureFrame()

	assert.Len(t, frame, 8)
	assert.Equal(t, byte('S'), frame[0])
	assert.Equal(t, byte('T'), frame[1])
	assert.Equal(t, byte('F'), frame[2])
	assert.Equal(t, byte(1), frame[3])
	assert.Equal(t, byte(0), frame[4])
	assert.Equal(t, byte(0), frame[5], "无载荷")
	assert.Equal(t, byte(session.PTypeReconfigure), frame[6], "RECONFIGURE 类型")
	assert.Equal(t, byte(0), frame[7])
}
