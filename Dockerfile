# Multi-stage build for Zen Meerkat
# Build from repo root: docker build -f zen-saas/zen-meerkat/Dockerfile -t registry.zen-saas.internal/zen/zen-meerkat:latest .
ARG BASE_IMAGE_REGISTRY="docker.io/library"
FROM ${BASE_IMAGE_REGISTRY}/golang:1.24-alpine AS builder

RUN apk add --no-cache git

WORKDIR /build
# Copy shared directory first (required for go.mod replacement)
COPY shared/ ./shared/
COPY zen-saas/zen-meerkat/ ./zen-saas/zen-meerkat/

WORKDIR /build/zen-saas/zen-meerkat
RUN go mod download || true
RUN go mod tidy || true
RUN CGO_ENABLED=0 GOOS=linux go build -o zen-meerkat ./cmd/main.go

# Final stage
FROM ${BASE_IMAGE_REGISTRY}/alpine:3.19

# Install ca-certificates
RUN apk --no-cache add ca-certificates tzdata

# Create a non-root user
RUN adduser -D -s /bin/sh zenuser

# Set working directory
WORKDIR /home/zenuser

# Copy the binary from builder stage
COPY --from=builder /build/zen-saas/zen-meerkat/zen-meerkat .

# Change ownership to zenuser
RUN chown zenuser:zenuser zen-meerkat
RUN chmod +x zen-meerkat

# Switch to non-root user
USER zenuser

# Expose ports
EXPOSE 8080 9090

# Run the application
CMD ["./zen-meerkat"]

