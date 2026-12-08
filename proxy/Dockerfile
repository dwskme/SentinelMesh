FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/sentinel-proxy ./cmd/sentinel-proxy && \
    CGO_ENABLED=0 GOOS=linux go build -o /out/sentinel-verify ./cmd/sentinel-verify

FROM alpine:3.21
RUN adduser -D -u 10001 sentinel
USER sentinel
WORKDIR /app
COPY --from=builder /out/sentinel-proxy /usr/local/bin/sentinel-proxy
COPY --from=builder /out/sentinel-verify /usr/local/bin/sentinel-verify
EXPOSE 8080
ENTRYPOINT ["sentinel-proxy"]
