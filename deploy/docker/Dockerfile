# syntax=docker/dockerfile:1
#
# StellaVC/1 服务端容器镜像（多阶段构建）。
#
# 构建（在仓库根目录执行）：
#   docker build -f deploy/docker/Dockerfile -t stellavc:1.0.0 .
#
# 运行（首次需要初始化 state 卷，详见 docs/10-deployment-cookbook.md §8.2）：
#   docker run --rm -v stellavc-state:/var/lib/stellavc stellavc:1.0.0 \
#     init --state-dir /var/lib/stellavc --server-name vpn.example.com \
#     --policy hybrid-required --admin-origin https://admin.example.com \
#     --admin-rpid vpn.example.com
#   docker run -d --name stellavc -p 8443:8443/udp \
#     -v stellavc-state:/var/lib/stellavc stellavc:1.0.0
#
# 注意：本文件未经本机 Docker 实跑验证（开发机无 Docker），见文档"未实测"标注。

FROM golang:1.27 AS build
WORKDIR /src

# 先复制依赖清单以复用层缓存。
COPY go.mod go.sum ./
RUN go mod download

# modernc.org/sqlite 为纯 Go，CGO 关闭即可。
# 只复制构建所需目录（不 COPY 整个仓库，避免把 .git、state/ 私钥带进构建上下文）。
COPY cmd ./cmd
COPY internal ./internal
ENV CGO_ENABLED=0
RUN set -eux; \
    for cmd in stellavc-server stellavc-client stellavcctl stellavc-bridge; do \
      go build -trimpath -ldflags "-s -w" -o "/out/${cmd}" "./cmd/${cmd}"; \
    done; \
    mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot

# 静态二进制，无 shell/包管理器；以 nonroot（uid/gid 65532）运行。
# 若所用 distroless 变体没有 /usr/local/bin，把下面路径改为 /app/ 并同步 ENTRYPOINT。
COPY --from=build /out/stellavc-server /usr/local/bin/stellavc-server
COPY --from=build /out/stellavc-client /usr/local/bin/stellavc-client
COPY --from=build /out/stellavcctl /usr/local/bin/stellavcctl
COPY --from=build /out/stellavc-bridge /usr/local/bin/stellavc-bridge

# 状态目录：master.key / pki / db / config.yaml / control.sock 都放这里。
# 注意：Dockerfile 的 COPY --chown 只影响镜像内目录；挂载卷时要保证宿主目录
# 对 65532 可写（见文档 §8.3）。
COPY --from=build --chown=65532:65532 /out/state /var/lib/stellavc
VOLUME ["/var/lib/stellavc"]

# 数据面固定 UDP 8443；管理/订阅/指标默认只绑 127.0.0.1（容器内），
# 若要暴露须改配置为 0.0.0.0 并只映射到宿主 127.0.0.1。
EXPOSE 8443/udp

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/stellavc-server"]
# serve 在 --config 为空时读取 <state-dir>/config.yaml。
CMD ["serve", "--state-dir", "/var/lib/stellavc"]
