package tunnel

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wsczx/remlink/base"
	"github.com/wsczx/remlink/session"
)

func LinkCSTP(conn net.Conn, bufRW *bufio.ReadWriter, cSess *session.ConnSession) {
	base.Debug("LinkCSTP connect ip:", cSess.IpAddr, "user:", (cSess.Username + "/" + cSess.Nickname), "rip:", conn.RemoteAddr())
	defer func() {
		// 解析畸形报文等异常不应带崩整个进程
		if err := recover(); err != nil {
			base.Error("LinkCSTP panic", cSess.Username, err)
		}
		base.Debug("LinkCSTP return", cSess.Username, cSess.IpAddr)
		// 兜底原因码：读超时/读错误等链路异常。若上面已设置过更具体的原因
		// （如客户端 DISCONNECT），SetLogoutCode 不会覆盖
		cSess.SetLogoutCode(session.UserLogoutLink)
		_ = conn.Close()
		cSess.Close()
	}()

	dead := time.Second * time.Duration(cSess.CstpDpd+5)
	decoder := &cstpDecoder{sess: cSess, conn: conn}
	readFn := func(pl *session.Payload) (int, error) {
		if n, ok, err := decoder.nextFrame(pl); ok || err != nil {
			return n, err
		}
		// 设置超时限制，使空闲/断链能在 DPD 周期内被探知
		if err := conn.SetReadDeadline(time.Now().Add(dead)); err != nil {
			return 0, err
		}
		n, err := bufRW.Read(pl.Data)
		if err != nil {
			return n, err
		}
		// 读侧上行限速；TUN 读侧不限速
		if err = cSess.RateLimit(n, true); err != nil {
			base.Error(err)
		}
		if err = decoder.feed(pl.Data[:n]); err != nil {
			return 0, err
		}
		n, ok, err := decoder.nextFrame(pl)
		if err != nil || !ok {
			return 0, err
		}
		return n, nil
	}
	var writeMu sync.Mutex
	writeFn := func(pl *session.Payload) (int, error) {
		if pl.LType != session.LTypeIPData {
			return 0, nil
		}
		if cstpFormat.Encode(cSess.CstpPickCmp, pl) {
			// 缓冲越界，丢弃（不写）
			base.Warn("cstpWrite 载荷超出缓冲区容量，丢弃:", cSess.Username, cSess.IpAddr)
			return 0, nil
		}
		writeMu.Lock()
		n, err := conn.Write(pl.Data)
		writeMu.Unlock()
		if err == nil && n > 0 {
			_ = cSess.RateLimit(n, false)
		}
		return n, err
	}

	// 关闭连接前同步下发控制帧：
	// - DISCONNECT(0x05)：真下线，标准客户端据此区分被踢与网络故障
	// - RECONFIGURE(0x0A)：仅 RemLink-Client，通知其重连取新配置；标准客户端不识别此类型
	cSess.SetBeforeClose(func(ptype, reason uint8) {
		var frame []byte
		if ptype == session.PTypeReconfigure {
			frame = reconfigureFrame()
		} else {
			frame = disconnectFrame(reason)
		}
		// 连接即将关闭，设短写超时避免对端不读时永久阻塞 Close
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		writeMu.Lock()
		_, err := conn.Write(frame)
		writeMu.Unlock()
		if err != nil {
			base.Warn("下发控制帧失败:", cSess.Username, "type:", ptype, err)
		} else {
			base.Info("下发控制帧:", cSess.Username, "type:", ptype, "reason:", reason)
		}
	})

	go runSessionReadLoop(cSess, readFn, decoder.decode, true)
	go runSessionWriteLoop(cSess, cSess.PayloadOutCstp, cSess.CloseChan, writeFn, session.Payloads.PutPayload, true)
	go runSessionIdleCheck(cSess, cSess.CloseChan)

	// 直到会话关闭才退出并触发 defer 清理
	<-cSess.CloseChan
}

// CSTP DISCONNECT 帧：8 字节头（type=0x05，载荷长度 1）+ reason 字节
func disconnectFrame(reason uint8) []byte {
	frame := make([]byte, 0, len(plHeader)+1)
	frame = append(frame, plHeader...)
	frame[4], frame[5] = 0, 1
	frame[6] = session.PTypeDisconnect
	frame = append(frame, reason)
	return frame
}

// CSTP RECONFIGURE 帧：8 字节头（type=0x0A，无载荷）
// 自定义扩展，仅发给 RemLink-Client；客户端收到后带原 token 重连取新配置
func reconfigureFrame() []byte {
	frame := make([]byte, len(plHeader))
	copy(frame, plHeader)
	frame[6] = session.PTypeReconfigure
	return frame
}

type cstpDecoder struct {
	sess *session.ConnSession
	conn net.Conn
	buf  []byte
}

// 缓存 TCP 流片段，避免按一次 Read 拆帧
func (d *cstpDecoder) feed(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(d.buf)+len(data) > session.PayloadBufferSize*2 {
		return fmt.Errorf("cstp frame buffer overflow")
	}
	d.buf = append(d.buf, data...)
	return nil
}

// 从缓存中取出一帧；不完整返回 ok=false
func (d *cstpDecoder) nextFrame(pl *session.Payload) (int, bool, error) {
	if len(d.buf) < 8 {
		return 0, false, nil
	}
	total := 8 + int(binary.BigEndian.Uint16(d.buf[4:6]))
	if total > session.PayloadBufferSize {
		return 0, false, fmt.Errorf("cstp frame too large: %d", total)
	}
	if len(d.buf) < total {
		return 0, false, nil
	}
	if cap(pl.Data) < total {
		return 0, false, fmt.Errorf("payload buffer too small: %d", total)
	}
	pl.Data = pl.Data[:total]
	copy(pl.Data, d.buf[:total])
	remaining := copy(d.buf, d.buf[total:])
	d.buf = d.buf[:remaining]
	return total, true, nil
}

func (d *cstpDecoder) decode(pl *session.Payload, n int) bool {
	sess, conn := d.sess, d.conn
	if n < 8 {
		session.Payloads.PutPayload(pl)
		return false
	}
	switch pl.Data[6] {
	case session.PTypeKeepalive: // KEEPALIVE
		base.Trace("recv LinkCSTP Keepalive", sess.Username, sess.IpAddr, conn.RemoteAddr())
		if idle := int64(base.GetCfg().IdleTimeout); idle > 0 {
			if isSessionIdle(sess, idle) {
				base.Warn("IdleTimeout", sess.Username, sess.IpAddr, conn.RemoteAddr(), "lastTime", sess.LastDataTime.Load())
				sess.CloseSess(session.UserIdleTimeout)
				return true
			}
		}
	case session.PTypeDisconnect: // DISCONNECT
		sess.SetLogoutCode(session.UserLogoutClient)
		base.Debug("DISCONNECT", (sess.Username + "/" + sess.Nickname), sess.IpAddr, conn.RemoteAddr())
		sess.CloseSess(session.UserLogoutClient)
		return true
	case session.PTypeDPDReq: // DPD-REQ
		base.Trace("recv LinkCSTP DPD-REQ", sess.Username, sess.IpAddr, conn.RemoteAddr(), n, pl.Data[:n])
		pl.PType = session.PTypeDPDResp
		// 控制报文须在原通道应答：CSTP 收到的 DPD-REQ 必须走 CSTP 回 DPD-RESP，
		// 不能经 PayloadOut 路由到 DTLS（握手期 DTLS 会话已存在但链路未通，客户端收不到）
		if sess.CstpPayloadOut(pl) {
			return true
		}
	case session.PTypeDPDResp:
		base.Trace("recv LinkCSTP DPD-RESP", sess.Username, sess.IpAddr, conn.RemoteAddr())
	case session.PTypeCompressed: // COMPRESSED DATA：解压后按 DATA 处理
		var ok bool
		if n, ok = cstpFormat.Decompress(sess.CstpPickCmp, pl, n); !ok {
			return false
		}
		return d.handleData(pl, n)
	case session.PTypeData: // DATA
		return d.handleData(pl, n)
	}
	return false
}

func (d *cstpDecoder) handleData(pl *session.Payload, n int) bool {
	data, ok := cstpFormat.Decode(pl, n)
	if !ok {
		base.Error("recv error dataLen", d.sess.Username, n)
		return false
	}
	pl.Data = append(pl.Data[:0], data...)
	if d.sess.PayloadInbound(pl) {
		return true
	}
	d.sess.LastDataTime.Store(time.Now().Unix())
	return false
}
