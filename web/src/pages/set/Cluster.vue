<template>
  <div class="cluster-page">
    <el-alert v-if="status && !status.enabled" class="cluster-alert" type="warning" show-icon :closable="false">
      <template slot="title">
        <span>集群模式未启用：请先切换到外部 MySQL/PostgreSQL 并重启，再到“软件配置”开启 cluster_mode，最后重启所有节点。</span>
      </template>
    </el-alert>

    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-icon stat-icon-node"><i class="el-icon-s-platform"></i></div>
        <div class="stat-body">
          <div class="stat-value">{{ nodes.length }}</div>
          <div class="stat-label">注册节点</div>
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-icon stat-icon-online"><i class="el-icon-circle-check"></i></div>
        <div class="stat-body">
          <div class="stat-value">{{ onlineNodes }}</div>
          <div class="stat-label">在线节点</div>
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-icon stat-icon-session"><i class="el-icon-s-operation"></i></div>
        <div class="stat-body">
          <div class="stat-value">{{ commands.length }}</div>
          <div class="stat-label">操作记录</div>
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-icon stat-icon-version"><i class="el-icon-document-copy"></i></div>
        <div class="stat-body">
          <div class="stat-value stat-value-status" :title="configStatusReason">{{ configStatusText }}</div>
          <div class="stat-label">配置状态</div>
        </div>
      </div>
    </div>

    <el-card class="table-card cluster-card" shadow="never" v-loading="loading" element-loading-text="加载集群状态...">
      <div slot="header" class="card-header">
        <span class="card-title"><i class="el-icon-s-platform"></i> 节点列表</span>
        <div class="card-actions">
          <span class="mode-badge" :class="status.enabled ? 'mode-cluster' : 'mode-disabled'">
            <span class="mode-dot"></span>{{ modeLabel }}
          </span>
          <span v-if="status.node_id" class="node-id-tag">{{ status.node_id }}</span>
          <span class="refresh-tip">{{ updatedAt ? '更新于 ' + updatedAt : '尚未刷新' }}</span>
          <el-button size="small" type="warning" plain :disabled="!status.enabled || !nodes.length" @click="restartAll">重启全部</el-button>
          <el-button size="small" type="success" plain :disabled="!status.enabled || !nodes.length" @click="upgradeAll">升级全部</el-button>
          <el-input v-model="nodeKeyword" size="small" prefix-icon="el-icon-search" clearable placeholder="搜索节点"
            class="node-search" />
          <el-button size="small" icon="el-icon-refresh" :loading="loading" @click="load">刷新</el-button>
        </div>
      </div>

      <el-table :data="filteredNodes" stripe border size="small" empty-text="暂无节点"
        :header-cell-style="{ background: '#fafafa', color: '#303133', fontWeight: '600', fontSize: '13px' }">
        <el-table-column prop="node_id" label="节点ID" min-width="150" show-overflow-tooltip>
          <template slot-scope="scope"><span class="mono-cell">{{ scope.row.node_id }}</span></template>
        </el-table-column>
        <el-table-column prop="name" label="名称" min-width="120" show-overflow-tooltip>
          <template slot-scope="scope">{{ scope.row.name || '-' }}</template>
        </el-table-column>
        <el-table-column label="状态" width="110" align="center">
          <template slot-scope="scope">
            <el-tag :type="scope.row.reachable ? 'success' : 'danger'" size="mini" effect="dark">
              {{ scope.row.reachable ? (scope.row.status === 'draining' ? '已暂停接入' : '正常') : '故障' }}
            </el-tag>
            <div v-if="scope.row.needs_restart" class="restart-flag" :title="restartReason(scope.row)">需重启</div>
          </template>
        </el-table-column>
        <el-table-column label="管理地址" min-width="200" show-overflow-tooltip>
          <template slot-scope="scope"><span class="mono-cell">{{ scope.row.admin_addr || scope.row.admin_url || '-' }}</span></template>
        </el-table-column>
        <el-table-column prop="version" label="版本" width="100" align="center"></el-table-column>
        <el-table-column label="资源占用" min-width="140" align="center">
          <template slot-scope="scope">
            <span v-if="scope.row.health">CPU {{ Number(scope.row.health.cpu || 0).toFixed(1) }}% · 内存 {{ Number(scope.row.health.mem || 0).toFixed(1) }}%</span>
            <span v-else class="text-muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="吞吐" min-width="140" align="center">
          <template slot-scope="scope">
            <span v-if="scope.row.throughput">↑ {{ formatBytes(scope.row.throughput.up) }} · ↓ {{ formatBytes(scope.row.throughput.down) }}</span>
            <span v-else class="text-muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="并发" width="90" align="center">
          <template slot-scope="scope">
            <span v-if="scope.row.concurrency">{{ scope.row.concurrency.current || 0 }}<span class="text-muted"> / {{ scope.row.concurrency.max || '-' }}</span></span>
            <span v-else class="text-muted">-</span>
          </template>
        </el-table-column>
        <el-table-column label="运行时长" width="110" align="center">
          <template slot-scope="scope">{{ fmtUptime(scope.row.uptime) }}</template>
        </el-table-column>
        <el-table-column label="在线会话" width="90" align="center">
          <template slot-scope="scope">{{ scope.row.sessions_count || 0 }}</template>
        </el-table-column>
        <el-table-column label="锁定" width="70" align="center">
          <template slot-scope="scope">{{ scope.row.locks_count || 0 }}</template>
        </el-table-column>
        <el-table-column prop="last_seen" label="最后心跳" width="160" align="center">
          <template slot-scope="scope">{{ formatUnix(scope.row.last_seen) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="320" align="center">
          <template slot-scope="scope">
            <el-button v-if="scope.row.status !== 'draining'" size="mini" :disabled="!canManage(scope.row)" @click="drain(scope.row)">暂停接入</el-button>
            <el-button v-else size="mini" type="success" plain :disabled="!canManage(scope.row)" @click="resume(scope.row)">恢复接入</el-button>
            <el-button size="mini" :disabled="!canManage(scope.row)" @click="editNode(scope.row)">编辑</el-button>
            <el-button size="mini" type="warning" plain :disabled="!canManage(scope.row)" @click="restart(scope.row)">重启</el-button>
            <el-button size="mini" type="success" plain :disabled="!canManage(scope.row)" @click="upgrade(scope.row)">升级</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card class="table-card cluster-card" shadow="never">
      <div slot="header" class="card-header">
        <span class="card-title"><i class="el-icon-s-operation"></i> 操作记录</span>
      </div>
      <el-table :data="commands" stripe border size="small" empty-text="暂无操作记录"
        :header-cell-style="{ background: '#fafafa', color: '#303133', fontWeight: '600', fontSize: '13px' }">
        <el-table-column label="节点" width="120" show-overflow-tooltip>
          <template slot-scope="scope">
            <span :title="scope.row.node_id">{{ nodeName(scope.row.node_id) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="command_type" label="操作" min-width="130" show-overflow-tooltip></el-table-column>
        <el-table-column prop="status" label="状态" width="100" align="center">
          <template slot-scope="scope">
            <el-tag :type="commandStatusType(scope.row.status)" size="mini" effect="plain">{{ scope.row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="时间" width="160" align="center">
          <template slot-scope="scope">{{ formatUnix(scope.row.created_at) }}</template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-dialog title="编辑节点信息" :visible.sync="nodeEditVisible" width="480px">
      <el-form label-width="100px" size="small">
        <el-form-item label="节点ID">
          <el-input v-model="nodeEditForm.node_id" :disabled="!nodeEditForm.is_self"></el-input>
          <div v-if="nodeEditForm.is_self" class="text-muted">仅本机可修改，修改后必须重启该节点。</div>
        </el-form-item>
        <el-form-item label="节点名称">
          <el-input v-model="nodeEditForm.name" placeholder="例如：本地节点 A"></el-input>
        </el-form-item>
        <el-form-item label="管理地址">
          <el-input v-model="nodeEditForm.admin_addr" placeholder="https://node.example.com:8800"></el-input>
        </el-form-item>
      </el-form>
      <div slot="footer">
        <el-button size="small" @click="nodeEditVisible = false">取消</el-button>
        <el-button size="small" type="primary" :loading="nodeEditSaving" @click="saveNodeInfo">保存</el-button>
      </div>
    </el-dialog>
  </div>
</template>

<script>
import axios from "axios";
import userLabel from "@/mixins/userLabel";

export default {
  name: "Cluster",
  mixins: [userLabel],
  created() {
    this.$emit('update:route_path', this.$route.path)
    this.$emit('update:route_name', ['系统设置', '集群管理'])
  },
  data() {
    return {
      loading: false,
      nodes: [],
      commands: [],
      overview: {},
      status: {},
      nodeKeyword: "",
      updatedAt: "",
      nodeEditVisible: false,
      nodeEditSaving: false,
      nodeEditForm: { node_id: "", target_node_id: "", name: "", admin_addr: "", is_self: false },
    };
  },
  computed: {
    modeLabel() {
      return this.status.enabled ? "集群模式" : "未启用";
    },
    configPendingNodes() {
      const latest = Number(this.overview.revision || 0)
      const hash = this.overview.config_hash || ''
      return this.nodes.filter(n => {
        if (!!n.needs_restart || Number(n.config_version || 0) < latest) return true
        return !!hash && !!n.config_hash && n.config_hash !== hash
      })
    },
    configStatusText() {
      if (!this.status.enabled) return '-'
      if (!this.nodes.length) return '无节点'
      return this.configPendingNodes.length ? `${this.configPendingNodes.length} 个需重启` : '已同步'
    },
    configStatusReason() {
      if (!this.status.enabled) return ''
      const latest = Number(this.overview.revision || 0)
      const hash = this.overview.config_hash || ''
      if (!this.configPendingNodes.length) return `所有节点已加载配置版本 ${latest}`
      return this.configPendingNodes.map(n => this.restartReason(n)).join('；')
    },
    onlineNodes() {
      return this.nodes.filter(v => v.status === "ready" || v.status === "draining").length;
    },
    filteredNodes() {
      const kw = (this.nodeKeyword || "").trim().toLowerCase();
      if (!kw) return this.nodes;
      return this.nodes.filter(v =>
        (v.node_id || "").toLowerCase().includes(kw) ||
        (v.name || "").toLowerCase().includes(kw) ||
        (v.status || "").toLowerCase().includes(kw)
      );
    },
  },
  mounted() {
    this.load();
    const timer = setInterval(() => this.load(true), 10000);
    this.$once('hook:beforeDestroy', () => clearInterval(timer));
  },
  methods: {
    nodeName(nodeID) {
      const node = this.nodes.find(n => n.node_id === nodeID)
      return node ? (node.name || node.node_id) : (nodeID || '-')
    },
    restartReason(row) {
      const latest = Number(this.overview.revision || 0)
      const loaded = Number(row.config_version || 0)
      const hash = this.overview.config_hash || ''
      const loadedHash = row.config_hash || ''
      if (loaded && latest && loaded < latest) {
        return `节点 ${row.node_id || '?'} 已加载版本 ${loaded}，当前版本 ${latest}`
      }
      if (hash && loadedHash && hash !== loadedHash) {
        return `节点 ${row.node_id || '?'} 配置内容不一致`
      }
      return `节点 ${row.node_id || '?'} 仍需重启后生效`
    },
    load(silent) {
      if (!silent) this.loading = true;
      axios.get("/cluster/status").then(statusResp => {
        this.status = statusResp.data.data || {};
        if (!this.status.enabled) {
          this.nodes = [];
          this.overview = {};
          this.commands = [];
          this.updatedAt = this.nowLabel();
          return null;
        }
        return Promise.all([
          axios.get("/cluster/nodes"),
          axios.get("/cluster/overview"),
          axios.get("/cluster/commands"),
        ]).then(([nodesResp, overviewResp, commandsResp]) => {
          this.nodes = (nodesResp.data.data && nodesResp.data.data.datas) || [];
          this.overview = overviewResp.data.data || {};
          this.commands = (commandsResp.data.data && commandsResp.data.data.datas) || [];
          this.updatedAt = this.nowLabel();
        });
      }).catch(() => {
        if (!silent) this.$message.error("集群状态加载失败");
      }).finally(() => {
        this.loading = false;
      });
    },
    nowLabel() {
      const d = new Date();
      return [d.getHours(), d.getMinutes(), d.getSeconds()].map(v => String(v).padStart(2, "0")).join(":");
    },
    formatBytes(value) {
      const n = Number(value || 0);
      if (!n) return '0 B';
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      let i = 0;
      let v = n;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return v.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
    },
    fmtUptime(value) {
      const sec = Math.max(0, Number(value || 0));
      if (!sec) return '-';
      const d = Math.floor(sec / 86400);
      const h = Math.floor((sec % 86400) / 3600);
      const m = Math.floor((sec % 3600) / 60);
      return d ? `${d}天 ${h}小时` : (h ? `${h}小时 ${m}分` : `${m}分`);
    },
    formatUnix(value) {
      if (!value) return "-";
      const d = new Date(Number(value) * 1000);
      if (isNaN(d.getTime())) return "-";
      const pad = v => String(v).padStart(2, "0");
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    },
    commandStatusType(status) {
      if (status === "done") return "success";
      if (status === "failed" || status === "unreachable") return "danger";
      if (status === "accepted") return "warning";
      return "info";
    },
    canManage(row) {
      return row.status === "ready" || row.status === "draining";
    },
    editNode(row) {
      this.nodeEditForm = {
        node_id: row.node_id,
        target_node_id: row.node_id,
        name: row.name || "",
        admin_addr: row.admin_addr || "",
        is_self: !!row.is_self,
      };
      this.nodeEditVisible = true;
    },
    saveNodeInfo() {
      if (!this.nodeEditForm.node_id) return;
      this.nodeEditSaving = true;
      axios.post("/cluster/node/update", {
        node: this.nodeEditForm.target_node_id,
        node_id: this.nodeEditForm.is_self ? this.nodeEditForm.node_id : "",
        name: this.nodeEditForm.name,
        admin_addr: this.nodeEditForm.admin_addr,
      }).then(() => {
        this.nodeEditVisible = false;
        this.$message.success("节点信息已保存，请重启该节点");
        this.load();
      }).catch(() => this.$message.error("节点信息更新失败"))
        .finally(() => { this.nodeEditSaving = false; });
    },
    drain(row) {
      this.$confirm(`暂停节点 ${row.node_id} 接收新连接？已有连接不会被踢下线。`, "暂停接入", {
        type: "warning", confirmButtonText: "暂停接入", cancelButtonText: "取消",
      }).then(() => axios.post("/cluster/node/drain", { node: row.node_id }))
        .then(() => { this.$message.success("暂停接入命令已提交"); this.load(); })
        .catch(() => {});
    },
    resume(row) {
      axios.post("/cluster/node/resume", { node: row.node_id })
        .then(() => { this.$message.success("恢复接入命令已提交"); this.load(); })
        .catch(() => this.$message.error("恢复接入命令提交失败"));
    },
    restart(row) {
      this.$confirm(`重启节点 ${row.node_id}？`, "重启确认", {
        type: "warning", confirmButtonText: "确定", cancelButtonText: "取消",
      }).then(() => axios.post("/cluster/restart", { node: row.node_id }))
        .then(() => { this.$message.success("重启命令已提交"); this.load(); })
        .catch(() => {});
    },
    restartAll() {
      this.$confirm("重启全部在线节点？", "重启确认", {
        type: "warning", confirmButtonText: "确定", cancelButtonText: "取消",
      }).then(() => axios.post("/cluster/restart/all"))
        .then(() => { this.$message.success("重启命令已提交"); this.load(); })
        .catch(() => {});
    },
    upgrade(row) {
      this.$confirm(`升级节点 ${row.node_id}？`, "升级确认", {
        type: "warning", confirmButtonText: "确定", cancelButtonText: "取消",
      }).then(() => axios.post("/cluster/upgrade", { node: row.node_id }))
        .then(() => { this.$message.success("升级命令已提交"); this.load(); })
        .catch(() => {});
    },
    upgradeAll() {
      this.$confirm("升级全部在线节点？", "升级确认", {
        type: "warning", confirmButtonText: "确定", cancelButtonText: "取消",
      }).then(() => axios.post("/cluster/upgrade/all"))
        .then(() => { this.$message.success("升级命令已提交"); this.load(); })
        .catch(() => {});
    },
  },
};
</script>

<style scoped>
.cluster-page { padding: 4px 0; }
.cluster-alert { margin-bottom: 16px; }
.cluster-card { margin-bottom: 16px; }
.mode-badge { display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 12px; font-size: 12px; line-height: 18px; }
.mode-badge.mode-cluster { color: var(--color-success); background: var(--success-bg); }
.mode-badge.mode-disabled { color: var(--color-info); background: var(--info-bg); }
.mode-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.node-id-tag { max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-secondary); font-size: 12px; font-family: Menlo, Consolas, monospace; }
.refresh-tip { color: var(--text-placeholder); font-size: 11px; }
.node-search { width: 150px; }
.session-filter { width: 110px; }
.session-search { width: 170px; }
.stat-icon-node { background: var(--color-primary-bg); color: var(--color-primary); }
.stat-icon-online { background: var(--success-bg); color: var(--color-success); }
.stat-icon-session { background: var(--warning-bg); color: var(--color-warning); }
.stat-icon-version { background: var(--info-bg); color: var(--color-info); }
.mono-cell { font-family: Menlo, Consolas, monospace; font-size: 12px; color: var(--text-regular); }
.range-cell { font-family: Menlo, Consolas, monospace; font-size: 12px; }
.text-muted { color: var(--text-placeholder); }
.stat-value-status { font-size: 20px; line-height: 28px; white-space: nowrap; }
.restart-flag { margin-top: 4px; color: var(--color-warning); font-size: 11px; }
@media (max-width: 900px) {
  .node-search, .session-search { width: 130px; }
  .refresh-tip { display: none; }
}
</style>
