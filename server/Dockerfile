# syntax=docker/dockerfile:1
# Build context: repository root.
FROM golang:1.27-alpine AS build
ARG VERSION=dev
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod for i in 1 2 3; do go mod download && break; sleep 5; done
COPY server/ ./
RUN --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/xvault ./cmd/xvault
RUN mkdir -p /out/data/attachments

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/xvault /xvault
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s CMD ["/xvault", "healthcheck"]
ENTRYPOINT ["/xvault"]
CMD ["server"]
