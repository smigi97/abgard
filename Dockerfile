# syntax=docker/dockerfile:1
# Build: docker build --build-arg VERSION=$(git describe --tags --always) -t abgard .
# Base images are pinned by digest; update them deliberately.

FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
ARG VERSION=dev
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/abgard ./cmd/abgard \
 && mkdir -p /out/var/lib/abgard/nginx

# distroless static, non-root (uid 65532): no shell, no package manager.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/abgard /abgard
# Writable directory for the deny-file enforcer, owned by the runtime user so
# a named volume mounted here inherits that ownership.
COPY --from=build --chown=65532:65532 /out/var/lib/abgard /var/lib/abgard
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/abgard"]
CMD ["serve", "-config", "/etc/abgard/config.json"]
