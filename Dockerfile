FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

WORKDIR /app

# Docker buildx 会在构建时自动填充这些变量
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache bubblewrap ca-certificates curl tzdata

COPY deploy/cloudflared/VERSION deploy/cloudflared/SHA256SUMS /tmp/cloudflared-release/
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64|386|arm64|arm) asset="cloudflared-linux-${TARGETARCH}" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cd /tmp/cloudflared-release; \
    version="$(cat VERSION)"; \
    curl -fsSL "https://github.com/cloudflare/cloudflared/releases/download/${version}/${asset}" -o "${asset}"; \
    awk -v asset="$asset" '$2 == asset { print; found++ } END { exit(found != 1) }' SHA256SUMS > selected; \
    sha256sum -c selected; \
    install -m 0755 "${asset}" /usr/local/bin/cloudflared; \
    rm -f "${asset}" selected VERSION SHA256SUMS

COPY komari-${TARGETOS}-${TARGETARCH} /app/komari

RUN chmod +x /app/komari && \
    /usr/bin/bwrap --version && \
    /app/komari plugin-sandbox-files /usr/share/komari-plugin-sandbox

ENV GIN_MODE=release
ENV KOMARI_LISTEN=0.0.0.0:25774
ENV KOMARI_DEPLOYMENT=docker
ENV GODEBUG=disablethp=1

EXPOSE 25774 35938

CMD ["/app/komari", "server"]
