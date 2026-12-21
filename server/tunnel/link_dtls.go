package tunnel

import (
	"net"
	"time"

	"github.com/wsczx/remlink/session"

	"github.com/wsczx/remlink/base"
)

func LinkDTLS(conn net.Conn, cSess *session.ConnSession) {
	base.Debug("LinkDTLS connect ip:", cSess.IpAddr, "user:", cSess.Username, "udp-rip:", conn.RemoteAddr())
	dSess := cSess.NewDtlsConn()
	if dSess == nil {
		// 创建失败，直接关闭链接
		_ = conn.Close()
		return
	}

	// 绑定首次握手的远端地址，防止 UDP 伪造注入
	dSess.BindAddr(conn.RemoteAddr())

	defer func() {
		// 解析畸形报文等异常不应带崩整个进程
		if err := recover(); err != nil {
			base.Error("LinkDTLS panic", cSess.Username, err)
		}
		base.Debug("LinkDTLS return", cSess.Username, cSess.IpAddr)
		_ = conn.Close()
		dSess.Close()
	}()

	dead := time.Second * time.Duration(cSess.CstpDpd+5)
	readFn := func(pl *session.Payload) (int, error) {
		if err := conn.SetReadDeadline(time.Now().Add(dead)); err != nil {
			dSess.Close()
			return 0, err
		}
		n, err := conn.Read(pl.Data)
		if err != nil {
			dSess.Close()
			return n, err
		}
		// 读侧上行限速
		if err = cSess.RateLimit(n, true); err != nil {
			base.Error(err)
		}
		return n, nil
	}
	decoder := &dtlsDecoder{sess: cSess, conn: conn, dSess: dSess}
	writeFn := func(pl *session.Payload) (int, error) {
		if pl.LType != session.LTypeIPData {
			return 0, nil
		}
		// 数据报文(0x00/0x08)由 DTLS 承载；DPD-RESP(0x04) 等控制报文也走 DTLS，
		// Frame 对控制类型仅写 1 字节类型头，客户端据此判活（CSTP 收到的 DPD 已改走 CSTP 应答）
		if dtlsFormat.Encode(cSess.DtlsPickCmp, pl) {
			// 缓冲越界，丢弃（不写）
			base.Warn("dtlsWrite 载荷超出缓冲区容量，丢弃:", cSess.Username, cSess.IpAddr)
			return 0, nil
		}
		n, err := conn.Write(pl.Data)
		if err != nil {
			// 写失败需关闭本通道，否则 LinkDTLS 永久等待 CloseChan
			dSess.Close()
			return n, err
		}
		if n > 0 {
			_ = cSess.RateLimit(n, false)
		}
		return n, nil
	}

	go runSessionReadLoop(cSess, readFn, decoder.decode, false)
	go runSessionWriteLoop(cSess, cSess.PayloadOutDtls, dSess.CloseChan, writeFn, session.Payloads.PutPayload, false)
	go runSessionIdleCheck(cSess, dSess.CloseChan)

	// DTLS 通道关闭即返回并触发 defer 清理；主会话不受影响
	<-dSess.CloseChan
}

type dtlsDecoder struct {
	sess  *session.ConnSession
	conn  net.Conn
	dSess *session.DtlsSession
}

func (d *dtlsDecoder) decode(pl *session.Payload, n int) bool {
	sess, conn := d.sess, d.conn

	// 校验 UDP 源地址是否与首次握手一致，防止伪造包注入
	if !d.dSess.VerifyAddr(conn.RemoteAddr()) {
		base.Warn("DTLS 源地址不匹配，拒绝处理:", sess.Username, "got:", conn.RemoteAddr())
		return false
	}

	switch pl.Data[0] {
	case session.PTypeKeepalive: // KEEPALIVE
		base.Trace("recv LinkDTLS Keepalive", sess.Username, sess.IpAddr, conn.RemoteAddr())
	case session.PTypeDisconnect: // DISCONNECT
		sess.SetLogoutCode(session.UserLogoutClient)
		base.Info("DISCONNECT DTLS", (sess.Username + "/" + sess.Nickname), sess.IpAddr, conn.RemoteAddr())
		d.dSess.Close()
		return true
	case session.PTypeDPDReq: // DPD-REQ
		base.Trace("recv LinkDTLS DPD-REQ", sess.Username, sess.IpAddr, conn.RemoteAddr(), n)
		pl.PType = session.PTypeDPDResp
		pl.Data = pl.Data[:n]
		if sess.PayloadOut(pl) {
			return true
		}
	case session.PTypeDPDResp:
		base.Trace("recv LinkDTLS DPD-RESP", sess.Username, sess.IpAddr, conn.RemoteAddr())
	case session.PTypeCompressed: // COMPRESSED DATA：解压后按 DATA 处理
		var ok bool
		if n, ok = dtlsFormat.Decompress(sess.DtlsPickCmp, pl, n); !ok {
			return false
		}
		return d.handleData(pl, n)
	case session.PTypeData: // DATA
		return d.handleData(pl, n)
	}
	return false
}

func (d *dtlsDecoder) handleData(pl *session.Payload, n int) bool {
	data, ok := dtlsFormat.Decode(pl, n)
	if !ok {
		return false
	}
	pl.Data = append(pl.Data[:0], data...)
	if d.sess.PayloadInbound(pl) {
		return true
	}
	d.sess.LastDataTime.Store(time.Now().Unix())
	return false
}
