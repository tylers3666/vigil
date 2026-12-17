# Builds one of the platform binaries. Works on arm64 and amd64.
#   docker build --build-arg CMD=ingest -t vigil-ingest .
FROM golang:1.24-alpine AS build
ARG CMD=ingest
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/tylers3666/vigil/internal/version.Version=${VERSION}" \
    -o /out/app ./cmd/${CMD}
# Data directories owned by the nonroot user, so named volumes mounted here
# start out writable.
RUN mkdir -p /out/data/logs /out/data/state

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
COPY --from=build --chown=65532:65532 /out/data /var/lib/vigil
USER nonroot
ENTRYPOINT ["/app"]
