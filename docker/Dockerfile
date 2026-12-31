# RemLink Dockerfile
# 需要先编译前端（bash scripts/build_web.sh）再执行 docker build
# 编译与依赖阶段固定在构建机架构，Go 交叉编译目标架构

# 编译阶段
FROM --platform=$BUILDPLATFORM golang:1.26-alpine3.22 AS builder

ARG CN="no"
ARG appVer="appVer"
ARG commitId="commitId"
ARG TARGETARCH

ENV TZ=Asia/Shanghai

WORKDIR /server
COPY docker/init_build.sh /tmp/
COPY server/ /server/
COPY web/ui  /server/ui

RUN --mount=type=cache,target=/go --mount=type=cache,target=/root/.cache/go-build sh /tmp/init_build.sh

# 目标架构的 alpine 签名 key
FROM --platform=linux/$TARGETARCH alpine:3.22 AS keys

# 依赖阶段
FROM --platform=$BUILDPLATFORM alpine:3.22 AS deps

ARG CN="no"
ARG TARGETARCH

COPY --from=keys /etc/apk/keys/ /keys/

RUN mkdir -p /out/etc/apk/keys \
  && cp /keys/* /out/etc/apk/keys/ \
  && case "$TARGETARCH" in \
       amd64) APKARCH=x86_64 ;; \
       arm64) APKARCH=aarch64 ;; \
       *) echo "unsupported TARGETARCH=$TARGETARCH" && exit 1 ;; \
     esac \
  && REPO=https://dl-cdn.alpinelinux.org/alpine/v3.22/main \
  && if [ "$CN" = "yes" ]; then REPO=https://mirrors.ustc.edu.cn/alpine/v3.22/main; fi \
  && echo "$REPO" > /out/etc/apk/repositories \
  && apk --root /out --keys-dir /keys --arch "$APKARCH" --no-cache --no-scripts add --initdb bash tzdata iptables

# 运行阶段
FROM alpine:3.22
LABEL maintainer="github.com/wsczx"

ENV TZ=Asia/Shanghai
ENV REMLINK_IN_CONTAINER="on"

WORKDIR /app
COPY --from=builder /server/remlink /app/
COPY --from=deps /out/bin/bash /bin/bash
COPY --from=deps /out/usr/ /usr/
COPY --from=deps /out/etc/ /etc/
COPY docker/docker_entrypoint.sh server/bridge-init.sh /app/

EXPOSE 443 8800 443/udp

ENTRYPOINT ["/app/docker_entrypoint.sh"]
