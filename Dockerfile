# syntax=docker/dockerfile:1

# Build the UI (React, Vite).
FROM --platform=$BUILDPLATFORM node:26-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Cross-compile on the build machine instead of emulating the target platform.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/internal/web/dist/app ./internal/web/dist/app
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/gateway .

# distroless: no shell, no package manager. The process starts as root only to
# take ownership of /data and then switches to RUN_AS_UID.
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/gateway /gateway
ENV DB_PATH=/data/gateway.db LISTEN_ADDR=:8080 RUN_AS_UID=65532
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/gateway", "healthcheck"]
ENTRYPOINT ["/gateway"]
