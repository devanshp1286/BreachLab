FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder

WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY index.html tsconfig.json vite.config.ts ./
COPY src/ ./src/
RUN npm run build

FROM caddy:2.8.4-alpine@sha256:af32e97399febea808609119bb21544d0265c58a02836576e32a2d082c262c17

# Strip cap_net_bind_service file capability so Caddy executes under cap_drop: ALL
# and no-new-privileges: true (serves static assets on unprivileged :8080).
RUN cat /usr/bin/caddy > /usr/local/bin/caddy \
    && chmod 0555 /usr/local/bin/caddy \
    && rm -f /usr/bin/caddy \
    && mkdir -p /srv && chmod 0555 /srv

COPY --from=builder --chmod=0444 /build/dist/ /srv/
RUN find /srv -type d -exec chmod 0555 {} +

USER 1000:1000
EXPOSE 8080
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
