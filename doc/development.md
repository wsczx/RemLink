# 服务端开发说明

这份文档讲当前代码长什么样、为什么这么组织，以及从 main 分支切过来的人最容易在哪迷路。

先说结论：dev 把原来塞在 `handler` 和全局单例里的东西拆成了几个有明确边界的包。读起来比以前多跳几层，改起来比以前安全。

在改状态、身份、会话、策略、缓存之前，先读 [架构边界、事实源与逻辑链路](/data/docs/architecture-boundaries.md)、[重写检查清单](/data/docs/rewrite-checklist.md) 和 [重构验收文档](/data/docs/refactor-acceptance.md)。前者定义事实源和链路，中间一份定义每轮重构纪律，最后一份是最终验收契约；任何“待验证”项都按未验收处理。

## 从入口看起

`server/main.go` 很短，只做三件事：

1. `app.New(ui)` 造一个 App
2. `app.Init()` 注册认证器、校验配置元数据、启动基础服务
3. `app.Run(ctx)` 开库 → 装配所有对象 → 启动监听 → 等信号 → 关闭

维护命令（改管理员密码、关 OTP、开 FakeDNS）走 `app.RunMaintenance()`，在 `Run` 之前处理完就退出。

App 是进程级单实例。可以 `New()` 多次，但最后一次 `Start()` 的全局绑定生效——`auth.SetRegistry`、`dbdata.SetDB`、`session.SetPayloads` 这些都是包级状态，不是实例状态。

## 包是怎么分的

按依赖方向从下往上说。

**`auth/`** — 认证内核。管道、认证器、挑战状态、防暴力破解都在这。它不 import `dbdata` 也不 import `handler`，取数全走 `Sources` 接口。改认证逻辑先来这里。详细文档看 [auth/README.md](../server/auth/README.md)。

**`session/`** — VPN 会话。会话表、连接限流、IP 池、防火墙、FakeDNS 都由 `SessionManager` 管。以前会话表是包级全局 map，现在是实例字段。数据面只读的 `ConnSettings` 是深拷贝，后台改策略不会影响在线连接。

**`tunnel/`** — 网络数据面。CSTP、DTLS、TUN/TAP、数据包解析和访问审计都从 `handler` 搬到了这里。读循环和写循环抽成了 `runSessionReadLoop`/`runSessionWriteLoop`，几种链路共用。

**`dbdata/`** — 数据库访问。`DB` 对象 + 泛型 `table[T]` + 各种 Store。同时实现 `auth.Sources` 和 `session.Sources` 的适配器，工厂函数 `NewAuthSources(db)` / `NewSessionSources(db)` 也在这。

适配器长这样（`dbdata/sources.go`）：

```go
type AuthUsers struct{ db *DB }

func (a AuthUsers) users() *UserStore {
    if a.db != nil {
        return NewUserStore(a.db)   // 绑定到自己的 DB
    }
    return Users                    // db 为空时回退全局
}

func (a AuthUsers) Get(name string) (auth.LoginUser, error) {
    u := &User{}
    if err := a.users().GetByUsername(name, u); err != nil {
        return auth.LoginUser{}, err
    }
    return auth.LoginUser{...}, nil
}
```

十个适配器都是这个模式：持有 `*DB`，方法里用这个 db 构造 Store，再转成上游域的类型。`NewAuthSources(db)` / `NewSessionSources(db)` 统一组装。传 `nil` 会回退全局 Store，兼容测试里的零值构造。

这套接口有两个用途：单测用 fake 替换数据源；不同 DB 实例各自拿到一套数据源。已经构造好的适配器不会因 `SetDB()` 重绑全局而改变——`dbdata/sources_test.go` 里专门测了这一点。要改契约，改 `auth/sources.go` 或 `session/sources.go` 的接口定义，再改这里的适配器实现。

**`service/`** — 业务编排。用户删除要同时吊销 WebVPN、JWT 和在线会话；策略变更要按字段比对决定哪些连接需要断；门户登录要推导候选组。这些跨聚合的逻辑放在这里，不放 handler。

**`handler/`** — HTTP 入口。解析 XML/JSON、构造 `Flow`、渲染响应。三端（原生客户端 / WebAuth / 门户）都把"跑管道 → 分发 → 锁定计数 → 存断点"交给 `auth_flow.go` 的 `Flow`，自己只提供回调。

**`admin/`** — 管理后台 API。路由集中在 `admin/server.go`，handler 都是 `Api` 的方法。

**`app/`** — 组装。`app.go` 的 `Start()` 是一条装配流水线：先基础域（authSvc、sessions、serviceSvc、audit），再 HTTP 域（SSO、Portal、WebAuth、LinkAuth），最后装进 `handler.Services` 交给 `handler.Start()`。

## 几个容易踩的坑

**App 仍是单实例。** `Sources` 适配器现在能绑定不同 DB，但全局注册表、全局 payload pool 仍是最后一次绑定生效。`app/isolation_test.go` 曾经试图证明两个 App 互不干扰，实际只证明了两个 `SessionManager` 的 map 不同，已经删了。要多个独立 App，还得继续处理那几个全局绑定。

**`SetDB` 和 `Start` 不走 `Run` 的话，库不会自动关。** 关库在 `App.Run()` 的 defer 里。测试或嵌入场景自己调 `SetDB` 时要自己负责关闭。

**OTP 限流和防重放是进程级共享。** `defaultLimiter` 和 `defaultChecker` 是包级单例，不是每个认证器一份。一开始把它做成实例字段，结果每次建管道都新建 checker，同一个 TOTP 码可以无限重放——已经修了，加回归测试盯着。

**停机顺序别乱改。** `App.Stop()` 先取消 context，关监听，再 `handler.Stop()`。`handler.Stop()` 里的顺序是：停后台 → `CloseAll()` 关闭所有 VPN 会话（触发流量结算和登出审计）→ `auditWg.Wait()` 等审计刷盘 → 清理防火墙/FakeDNS。关库在 `App.Run()` 的 defer，最后才发生。把 `auditWg.Wait()` 挪到关库之后就会丢审计。

**恢复操作按会话 ID 串行。** `AuthSessionManager.Lock(sessionID)` 保证同一个会话的 `Authenticate`/`Resume` 不会并发改同一个 `Ctx`。新加恢复入口时别绕过这层锁，也不要把认证状态复制到 `AuthSession` 的新字段里。

## 前端

Vue 管理后台 + 用户门户，代码在 `web/`。前端用 Yarn，仓库里只有 `yarn.lock`，不放 `package-lock.json`。

## 改动前先想清楚放哪

- 改认证步骤、挑战、锁定 → `auth/`
- 改会话生命周期、IP 池、FakeDNS、防火墙 → `session/`
- 改数据帧、协议兼容、访问审计 → `tunnel/`
- 改用户/策略/组删除时的连带动作 → `service/`
- 改 API 请求响应 → `admin/` 或 `handler/`
- 改对象怎么组装 → `app/app.go`
- 改取数契约 → `auth/sources.go` 或 `session/sources.go`，同时改 `dbdata` 里的适配器实现

加新认证器看 `auth/README.md` 的"如何新增一个认证方法"，里面有现成范式。
