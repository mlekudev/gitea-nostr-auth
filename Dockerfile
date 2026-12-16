# Build stage
FROM golang:1.26.12-alpine AS builder

WORKDIR /src

RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/nostr-oauth2-server ./cmd/nostr-oauth2-server

# Runtime stage
FROM alpine:3.23

RUN apk --no-cache add ca-certificates \
    && addgroup -S app \
    && adduser -S -G app -H -h /app app

WORKDIR /app

COPY --from=builder /out/nostr-oauth2-server /usr/local/bin/nostr-oauth2-server

# No config is baked in. Mount one:
#   docker run -v $PWD/config.yaml:/app/config.yaml:ro -p 8080:8080 nostr-oauth2-server
# The server refuses to start with an empty or short client secret.
USER app

EXPOSE 8080

ENTRYPOINT ["nostr-oauth2-server"]
CMD ["-config", "/app/config.yaml"]
