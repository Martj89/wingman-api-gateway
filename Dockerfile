# syntax=docker/dockerfile:1

# Oberfläche (React, Vite) bauen.
FROM node:26-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/internal/web/dist/app ./internal/web/dist/app
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway .

# distroless: keine Shell, kein Paketmanager. Läuft als root, damit das
# Coolify-Volume unter /data ohne Rechteanpassung beschreibbar ist.
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/gateway /gateway
ENV DB_PATH=/data/gateway.db LISTEN_ADDR=:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/gateway", "healthcheck"]
ENTRYPOINT ["/gateway"]
