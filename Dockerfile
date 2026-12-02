# SPDX-License-Identifier: AGPL-3.0-or-later
# PVE MultiCluster: one static binary with the stock UI files embedded (build tag embedui).
#
#   docker build -t pve-multicluster --build-arg VERSION=1.0.0 .
#   docker buildx build --platform linux/amd64,linux/arm64 …   (the Go stage cross-compiles)
#
# Stage 1 downloads the pinned Proxmox packages and verifies every extracted file against
# upstream/manifest.sha256 (the build fails on any difference); stage 2 builds the hub; the image
# holds only the binary and CA certificates.

FROM --platform=$BUILDPLATFORM python:3.14-slim AS upstream
WORKDIR /src
COPY scripts/upstream-fetch.py scripts/
COPY upstream/lock.json upstream/manifest.sha256 upstream/
RUN python3 -I scripts/upstream-fetch.py

FROM --platform=$BUILDPLATFORM golang:1.27.4 AS build
ARG VERSION=dev
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY upstream/*.go upstream/manifest.sha256 upstream/lock.json upstream/
COPY web web
COPY --from=upstream /src/upstream/.cache/dist upstream/.cache/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags embedui -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/pve-multicluster ./cmd/pve-multicluster
# the data directory, owned by the image's user: a new named volume takes over this owner and mode
# (without it the volume is root-owned and the hub cannot use it)
RUN install -d -m 0700 /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pve-multicluster /usr/local/bin/pve-multicluster
COPY --from=build --chown=65532:65532 /out/data /data
# the database, the secret key and the TLS certificate live here: keep it on a volume
VOLUME /data
ENV PVEMC_DATA=/data PVEMC_LISTEN=:8443 PVEMC_TLS=auto
EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/pve-multicluster"]
