# Build go
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /app
COPY . .
ENV CGO_ENABLED=0
RUN go mod download
# Release identity is injected so the image binary reports the published
# version instead of falling back to the Go VCS revision. The development
# defaults keep a plain `docker build .` working; release builds pass all four
# arguments.
ARG BUILD_TAG="unknown"
ARG BUILD_COMMIT="unknown"
ARG BUILD_TIME="unknown"
ARG BUILD_DIRTY="unknown"
RUN go build -v -o XrayR -tags with_quic -trimpath -ldflags "-s -w -buildid= \
    -X github.com/Mtoly/XrayRP/internal/buildinfo.BuildTag=${BUILD_TAG} \
    -X github.com/Mtoly/XrayRP/internal/buildinfo.BuildCommit=${BUILD_COMMIT} \
    -X github.com/Mtoly/XrayRP/internal/buildinfo.BuildTime=${BUILD_TIME} \
    -X github.com/Mtoly/XrayRP/internal/buildinfo.BuildDirty=${BUILD_DIRTY}"

# Release
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# 安装必要的工具包
RUN apk --update --no-cache add tzdata ca-certificates \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
RUN mkdir /etc/XrayR/
COPY --from=builder /app/XrayR /usr/local/bin

ENTRYPOINT [ "XrayR", "--config", "/etc/XrayR/config.yml"]
