#!/bin/bash
# 本机一键发布：构建前端 + 推 Docker 镜像 + 发 GitHub Release + 同步 Gitee 镜像
#
# 依赖：docker（已登录或 DOCKERHUB_TOKEN）、gh（已登录或 GH_TOKEN）、jq
# 可选：GITEE_TOKEN 或 git config gitee.token（不配则跳过 Gitee 同步）
#
# 用法：
#   ./scripts/local-release.sh [-l]        # -l 同时打 latest 镜像标签
#   ARCH="linux/amd64" ./scripts/local-release.sh

set -euo pipefail

REPO_PUBLIC="wsczx/RemLink"
GITEE_REMOTE="${GITEE_REMOTE:-RemLink}"
ARCH="${ARCH:-linux/amd64,linux/arm64}"
CN="${CN:-yes}"
LATEST_TAG=0

c_red()    { printf '\033[31m%s\033[0m\n' "$*"; }
c_green()  { printf '\033[32m%s\033[0m\n' "$*"; }
c_yellow() { printf '\033[33m%s\033[0m\n' "$*"; }
c_blue()   { printf '\033[34m==> %s\033[0m\n' "$*"; }

log()  { printf '    %s\n' "$*"; }
die()  { c_red "错误：$*" >&2; exit 1; }
warn() { c_yellow "警告：$*"; }

curl_api() {
  curl -sS --connect-timeout 10 --max-time 60 --retry 3 "$@"
}

# 从 CHANGELOG.md 提取指定版本的段落
extract_changelog() {
  awk -v ver="$1" '
    $0 == "## " ver { f=1; next }
    /^## / && f     { exit }
    f               { print }
  ' CHANGELOG.md
}

for _arg in "$@"; do
  case "$_arg" in
    -l|--latest|latest) LATEST_TAG=1 ;;
    -h|--help)
      awk '!/^#!/ && /^#/ { sub(/^# ?/, ""); print; next } !/^#/ && NR>1 { exit }' "$0"
      exit 0
      ;;
    *) die "未知参数：$_arg（用 -h 查看用法）" ;;
  esac
done

VER="$(tr -d '[:space:]' < version)"
[ -n "$VER" ] || die "version 文件为空"
COMMIT="$(git rev-parse HEAD)"
BRANCH="$(git rev-parse --abbrev-ref HEAD)"

c_blue "发布 v${VER} (${BRANCH}@${COMMIT:0:8})  架构: ${ARCH}"

command -v gh     >/dev/null || die "未安装 gh（apt install gh）"
command -v docker >/dev/null || die "未安装 docker"
command -v jq     >/dev/null || die "未安装 jq（apt install jq）"

gh auth token >/dev/null 2>&1 || die "gh 未登录，请先 'gh auth login' 或设置 GH_TOKEN"
docker info >/dev/null 2>&1   || die "docker daemon 未运行"

if [ -n "$(git status --porcelain)" ]; then
  warn "工作区存在未提交改动，构建内容可能与版本号不一致"
  if [ -t 0 ]; then
    _ans=""
    read -r -p "继续？[y/N] " _ans || die "已取消"
    [ "$_ans" = "y" ] || [ "$_ans" = "Y" ] || die "已取消"
  else
    die "非交互环境，请先提交改动再发布"
  fi
fi

if [ -n "${DOCKERHUB_TOKEN:-}" ]; then
  echo "$DOCKERHUB_TOKEN" | docker login -u wsczx --password-stdin \
    || die "Docker Hub 登录失败"
fi

log "构建前端..."
bash scripts/build_web.sh || die "前端构建失败"

body=$(extract_changelog "v${VER#v}")
[ -z "$body" ] && body=$(extract_changelog "${VER#v}")
body=$(printf '%s\n' "$body" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}' | sed '/./,$!d')
[ -z "$body" ] && body="RemLink v${VER} 发布"

c_blue "构建并推送 Docker 镜像"
docker buildx build --push \
  --platform "$ARCH" \
  --build-arg "appVer=${VER}" \
  --build-arg "commitId=${COMMIT}" \
  --build-arg "CN=${CN}" \
  -f docker/Dockerfile \
  -t "wsczx/remlink:${VER}" . \
  || die "Docker 镜像推送失败"
log "Docker: wsczx/remlink:${VER}"

if [ "$LATEST_TAG" = "1" ]; then
  docker buildx imagetools create \
    -t "wsczx/remlink:latest" "wsczx/remlink:${VER}" \
    || die "latest 标签创建失败"
  log "Docker: wsczx/remlink:latest"
fi

c_blue "提取各架构二进制"
export RELEASE_ARCHES="$(echo "$ARCH" | tr ',' ' ')"
bash scripts/release.sh || die "二进制提取失败"
ls artifact-dist/* >/dev/null 2>&1 || die "artifact-dist 为空，无产物可发布"

c_blue "发布到 GitHub Release"
# 重发同版本时先删旧 release 并清理 tag
if gh release view "v${VER}" -R "$REPO_PUBLIC" >/dev/null 2>&1; then
  gh release delete "v${VER}" -R "$REPO_PUBLIC" -y --cleanup-tag \
    || die "删除已存在的 GitHub Release 失败（网络问题），请稍后重试"
fi

git tag "v${VER}" "${COMMIT}" 2>/dev/null || git tag -f "v${VER}" "${COMMIT}" 2>/dev/null || true
gh release create "v${VER}" -R "$REPO_PUBLIC" \
  --target "$COMMIT" \
  -t "RemLink v${VER}" -n "$body" artifact-dist/* \
  || die "GitHub Release 创建失败"
log "GitHub: https://github.com/${REPO_PUBLIC}/releases/tag/v${VER}"

# Gitee 镜像同步
GITEE_TOKEN="${GITEE_TOKEN:-$(git config --get gitee.token 2>/dev/null || true)}"
gitee_api="https://gitee.com/api/v5/repos/${REPO_PUBLIC}"

sync_gitee() {
  git push "$GITEE_REMOTE" "refs/tags/v${VER}" 2>/dev/null \
    || git push -f "$GITEE_REMOTE" "${COMMIT}:refs/tags/v${VER}" 2>/dev/null \
    || warn "Gitee tag 推送失败，继续尝试创建 Release"

  # 删除同名旧 release
  old_id=$(curl_api "${gitee_api}/releases/tags/v${VER}?access_token=${GITEE_TOKEN}" \
    | jq -r '.id // empty' 2>/dev/null || true)
  if [ -n "$old_id" ]; then
    curl_api -X DELETE \
      "${gitee_api}/releases/${old_id}?access_token=${GITEE_TOKEN}" >/dev/null \
      || warn "Gitee 旧 release 删除失败"
  fi

  # 创建新 release
  resp=$(curl_api -X POST "${gitee_api}/releases" \
    -d "access_token=${GITEE_TOKEN}" \
    -d "target_commitish=${COMMIT}" \
    --data-urlencode "tag_name=v${VER}" \
    --data-urlencode "name=RemLink v${VER}" \
    --data-urlencode "body=${body}")

  release_id=$(echo "$resp" | jq -r '.id // empty' 2>/dev/null || true)
  if [ -z "$release_id" ]; then
    warn "Gitee release 创建失败，跳过。响应: $resp"
    return 0
  fi

  # 上传附件
  shopt -s nullglob
  for f in artifact-dist/*; do
    curl_api -sf -X POST \
      "${gitee_api}/releases/${release_id}/attach_files?access_token=${GITEE_TOKEN}" \
      -F "file=@${f}" >/dev/null \
      || warn "$(basename "$f") 上传 Gitee 失败"
  done
  log "Gitee: https://gitee.com/${REPO_PUBLIC}/releases/tag/v${VER}"
}

if [ -z "${GITEE_TOKEN:-}" ]; then
  c_yellow "提示：未配置 Gitee token，跳过 Gitee 同步"
elif ! git remote get-url "$GITEE_REMOTE" >/dev/null 2>&1; then
  c_yellow "提示：无 ${GITEE_REMOTE} remote，跳过 Gitee 同步"
else
  c_blue "同步 Gitee 镜像"
  sync_gitee
fi

c_green "==> 发布完成 v${VER}"