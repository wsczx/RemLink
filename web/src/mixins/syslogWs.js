/**
 * 系统日志 WebSocket 实时推送混入
 * 用法: 在 Syslog.vue 中混入
 */
export default {
  data() {
    return {
      syslogWs: null,
      syslogWsLive: true,
      syslogWsConnected: false,     // 响应式连接状态
      syslogWsReconnectTimer: null,
      syslogWsReconnectDelay: 3000,
    }
  },

  methods: {
    /** 建立 WebSocket 连接 */
    syslogWsConnect(node) {
      if (node !== undefined) this.syslogWsNode = node
      if (this.syslogWs && (this.syslogWs.readyState === WebSocket.OPEN || this.syslogWs.readyState === WebSocket.CONNECTING)) return
      const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
      const query = node ? `?node=${encodeURIComponent(node)}` : ""
      const wsUrl = `${protocol}//${location.host}/cluster/syslog/ws${query}`
      try {
        this.syslogWs = new WebSocket(wsUrl)
        this.syslogWs.onopen = this.onSyslogWsOpen
        this.syslogWs.onmessage = this.onSyslogWsMessage
        this.syslogWs.onclose = this.onSyslogWsClose
        this.syslogWs.onerror = this.onSyslogWsError
      } catch (e) {
        this.syslogWsScheduleReconnect()
      }
    },

    /** 断开 WebSocket */
    syslogWsDisconnect() {
      if (this.syslogWsReconnectTimer) {
        clearTimeout(this.syslogWsReconnectTimer)
        this.syslogWsReconnectTimer = null
      }
      if (this.syslogWs) {
        this.syslogWs.onclose = null
        this.syslogWs.close()
        this.syslogWs = null
      }
    },

    /** WebSocket 连接建立 */
    onSyslogWsOpen() {
      this.syslogWsConnected = true
      this.syslogWsReconnectDelay = 3000
    },

    /** 收到消息 */
    onSyslogWsMessage(event) {
      if (!this.syslogWsLive) return
      try {
        const msg = JSON.parse(event.data)
        if (msg.type === 'syslog' && msg.data) {
          this.onSyslogEntry(msg.data)
        }
      } catch (e) {
        // 忽略解析失败的消息
      }
    },

    /** 实际处理日志条目（由页面组件覆盖实现） */
    onSyslogEntry(/* entry */) {
      // 页面组件应覆盖此方法
    },

    /** WebSocket 断开，自动重连 */
    onSyslogWsClose(event) {
      this.syslogWsConnected = false
      if (this.syslogWs === event.target) {
        this.syslogWs = null
      }
      this.syslogWsScheduleReconnect()
    },

    /** WebSocket 错误 */
    onSyslogWsError() {
      // onclose 会随后触发，由 onSyslogWsClose 处理重连
    },

    /** 调度重连 */
    syslogWsScheduleReconnect() {
      if (this.syslogWsReconnectTimer) return
      this.syslogWsReconnectTimer = setTimeout(() => {
        this.syslogWsReconnectTimer = null
        if (this.syslogWsLive) {
          this.syslogWsConnect(this.syslogWsNode || '')
        }
      }, this.syslogWsReconnectDelay)
      this.syslogWsReconnectDelay = Math.min(this.syslogWsReconnectDelay * 1.5, 30000)
    }
  },

  beforeDestroy() {
    this.syslogWsDisconnect()
  }
}
