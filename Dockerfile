# KyUI image: Wolfi base, official Node.js 26 LTS binary (bundles OpenSSL 3.5
# LTS, like Kyorux), non-root, no compilers or package manager caches at runtime.
ARG NODE_IMAGE=node:26-bookworm-slim@sha256:5df79989ed685e09f0a98019db4cebfb22fb9df1a53c0161664a011f7ff6b0f1
ARG WOLFI_BASE=cgr.dev/chainguard/wolfi-base@sha256:08fde33c72c0d405d41a7176291e445d12572ce9adc8fe494aa0be6e92f826a5

FROM ${NODE_IMAGE} AS build
WORKDIR /src
COPY package.json package-lock.json tsconfig.base.json ./
COPY server/package.json server/
COPY web/package.json web/
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# Runtime dependencies of the server only: the web app ships prebuilt in web/dist.
FROM ${NODE_IMAGE} AS deps
WORKDIR /src
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY web/package.json web/
RUN npm ci --omit=dev --workspace server --no-audit --no-fund

FROM ${WOLFI_BASE}
# Apple Silicon VMs: Wolfi's apk crashes probing CPU features; build-time only.
ARG OPENSSL_armcap
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="KyUI" \
      org.opencontainers.image.description="Admin console for Kyorux API Gateway" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
# Patch the system libraries inherited from Wolfi. Node keeps its bundled OpenSSL.
RUN apk --repositories-file /dev/null --repository https://packages.wolfi.dev/os \
      add --no-cache libstdc++ libgcc libatomic ca-certificates-bundle tzdata \
      'openssl-4.0-libcrypto>=4.0.4-r0' 'openssl-4.0-libssl>=4.0.4-r0' \
 && adduser -D -H -u 1000 kyui
COPY --from=build /usr/local/bin/node /usr/bin/node
WORKDIR /app
COPY --from=deps /src/node_modules ./node_modules
COPY --from=build /src/server/dist ./server/dist
COPY --from=build /src/server/migrations ./server/migrations
COPY --from=build /src/server/package.json ./server/package.json
COPY --from=build /src/web/dist ./web/dist
ENV NODE_ENV=production KYUI_STATIC_DIR=/app/web/dist KYUI_PORT=8080
USER 1000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["node", "-e", "fetch('http://127.0.0.1:'+process.env.KYUI_PORT+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
ENTRYPOINT ["node", "server/dist/main.js"]
