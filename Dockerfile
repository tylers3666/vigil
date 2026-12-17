# Builds one of the platform binaries. Works on arm64 and amd64.
#   docker build --build-arg CMD=ingest -t vigil-ingest .
FROM golang:1.24-alpine AS build
ARG CMD=ingest
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/tylers3666/vigil/internal/version.Version=${VERSION}" \
    -o /out/app ./cmd/${CMD}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
USER nonroot
ENTRYPOINT ["/app"]
