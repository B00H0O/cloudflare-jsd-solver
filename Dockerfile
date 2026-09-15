FROM golang:1.25-alpine AS builder

WORKDIR /app

# Install CA certificates and tzdata
RUN apk add --no-cache ca-certificates tzdata

# Create an unprivileged user
RUN adduser -D -g '' -u 10001 appuser

# Download dependencies first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source files
COPY . .

# Build statically linked binary with optimizations
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -trimpath \
    -tags netgo \
    -o /jsd_solver .

FROM scratch

WORKDIR /

# Environment variables
# LISTEN_HOST must be 0.0.0.0 to allow incoming connections from outside the container
ENV LISTEN_HOST=0.0.0.0 \
    PORT=8191

# Copy SSL certificates, timezone info, and passwd from builder
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /jsd_solver /jsd_solver

# Run as unprivileged user
USER appuser

EXPOSE 8191

ENTRYPOINT ["/jsd_solver"]
