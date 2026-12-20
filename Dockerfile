# GoPilot Master Dockerfile.
#
# Multi-stage build: build stage uses the full Go image, runtime stage uses
# a minimal base. CGO_ENABLED=0 for a static binary.
#
# Build: docker build -t gopilot/master .
# Run:   docker run -p 8443:8443 -p 8444:8444 -v gopilot-data:/var/lib/gopilot gopilot/master

FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# The Agent ships in the image too: "Add server" uploads it over SSH.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gopilot-master ./cmd/master && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gopilot-agent ./cmd/agent

FROM alpine:3.25

RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 gopilot && \
    mkdir -p /var/lib/gopilot && chown gopilot:gopilot /var/lib/gopilot

COPY --from=builder /out/gopilot-master /out/gopilot-agent /usr/local/bin/

USER gopilot
WORKDIR /var/lib/gopilot
VOLUME ["/var/lib/gopilot"]

EXPOSE 8443 8444

ENTRYPOINT ["gopilot-master"]
CMD ["--data-dir", "/var/lib/gopilot", "--web-addr", ":8443", "--agent-addr", ":8444"]
