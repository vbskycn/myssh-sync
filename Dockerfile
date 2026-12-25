# Stage 1: Build static Go binary (zero CGO, includes embedded Web Admin UI)
FROM golang:1.24-alpine AS builder

ARG APP_NAME=MySSH-Sync
ARG APP_VERSION=1.2.16
ARG GIT_COMMIT=dev
ARG BUILD_TIME=unknown

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X 'github.com/vbskycn/myssh-sync/internal/version.AppName=${APP_NAME}' -X 'github.com/vbskycn/myssh-sync/internal/version.Version=${APP_VERSION}' -X 'github.com/vbskycn/myssh-sync/internal/version.Commit=${GIT_COMMIT}' -X 'github.com/vbskycn/myssh-sync/internal/version.BuildTime=${BUILD_TIME}'" \
    -o /myssh-sync ./cmd/server

# Stage 2: Minimal runtime image
FROM alpine:3.21

RUN apk --no-cache add ca-certificates tzdata wget

WORKDIR /app
COPY --from=builder /myssh-sync /usr/local/bin/myssh-sync

ENV PORT=8822 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai

VOLUME ["/data"]
EXPOSE 8822

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:${PORT}/health || exit 1

ENTRYPOINT ["/usr/local/bin/myssh-sync"]
