# syntax=docker/dockerfile:1

FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/vuln-scanner ./cmd/scanner

# Minimal static image with root CA certificates and non-root user
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/vuln-scanner /usr/local/bin/vuln-scanner

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/vuln-scanner"]
