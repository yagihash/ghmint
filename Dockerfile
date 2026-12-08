FROM golang:1.27-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

# renovate: datasource=github-releases depName=upx/upx extractVersion=^v(?<version>.+)$
ARG UPX_VERSION=5.3.1
# sha256 of upx-${UPX_VERSION}-<arch>_linux.tar.xz. Renovate only bumps UPX_VERSION, so update these by hand
# (gh api repos/upx/upx/releases/tags/v<version> --jq '.assets[] | "\(.name) \(.digest)"')
ARG UPX_SHA256_AMD64=a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad
ARG UPX_SHA256_ARM64=e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8
RUN set -eu; \
    case "$(uname -m)" in \
      x86_64) arch=amd64; sha256="${UPX_SHA256_AMD64}" ;; \
      aarch64) arch=arm64; sha256="${UPX_SHA256_ARM64}" ;; \
      *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    name="upx-${UPX_VERSION}-${arch}_linux"; \
    wget -q -O "/tmp/${name}.tar.xz" "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/${name}.tar.xz"; \
    echo "${sha256}  /tmp/${name}.tar.xz" | sha256sum -c -; \
    tar -xJf "/tmp/${name}.tar.xz" -C /usr/local/bin --strip-components=1 "${name}/upx"; \
    rm "/tmp/${name}.tar.xz"

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /ghmint ./cmd/ghmint
RUN upx --best /ghmint

FROM gcr.io/distroless/static-debian12:nonroot@sha256:d093aa3e30dbadd3efe1310db061a14da60299baff8450a17fe0ccc514a16639

COPY --from=builder /ghmint /ghmint

EXPOSE 8080
ENTRYPOINT ["/ghmint"]
