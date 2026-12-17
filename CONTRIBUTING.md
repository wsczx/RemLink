# 参与开发

## 环境

- Go：版本见 `server/go.mod`
- 前端：`make web` 通过 Docker `node:22-alpine` 构建，本机无需安装 node/npm
- Docker：构建镜像与本地发布需要

## 常用命令

| 命令 | 用途 |
|------|------|
| `make web` | 构建前端到 `server/ui` |
| `make test` | 后端全部单元测试 |
| `make go` | 编译后端二进制（需先 `make web`） |
| `make local-noupx` | 本地编译，不压缩 |
| `make help` | 查看全部命令 |

后端是独立 Go module，Go 命令在 `server/` 下执行：

```
cd server && go test ./...
```

## 提交前

- `make test` 通过
- 改动 `web/` 后 `make web` 通过
- 用户可见变化同步 `CHANGELOG.md`
- 提交信息写明改动类型与内容，如 `修复：...`、`调整：...`

## 分支

开发在 `dev`，PR 目标分支为 `dev`。
