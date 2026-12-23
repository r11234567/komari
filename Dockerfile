FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS downloader

ARG TARGETARCH

RUN apk add --no-cache curl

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
    mkdir -p /out; \
    install -m 0755 "${asset}" /out/cloudflared; \
    rm -f "${asset}" selected VERSION SHA256SUMS

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

WORKDIR /app

# Docker buildx 会在构建时自动填充这些变量
ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache bubblewrap ca-certificates su-exec tzdata && \
    addgroup -g 1000 komari && \
    adduser -u 1000 -D -H -h /app -s /sbin/nologin -G komari komari && \
    mkdir -p /app/data && \
    chmod 0700 /app/data && \
    chown -R komari:komari /app

COPY --from=downloader --chmod=755 /out/cloudflared /usr/local/bin/cloudflared
COPY --chmod=755 deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --chmod=755 --chown=komari:komari komari-${TARGETOS}-${TARGETARCH} /app/komari

RUN /usr/bin/bwrap --version && \
    /app/komari plugin-sandbox-files /usr/share/komari-plugin-sandbox

ENV GIN_MODE=release
ENV KOMARI_LISTEN=0.0.0.0:25774
ENV KOMARI_DEPLOYMENT=docker
ENV GODEBUG=disablethp=1

EXPOSE 25774 35938

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD sh -c 'port="${KOMARI_LISTEN##*:}"; wget -qO- "http://127.0.0.1:${port:-25774}/ping" >/dev/null || exit 1'

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/app/komari", "server"]
