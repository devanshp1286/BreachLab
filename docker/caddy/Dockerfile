FROM caddy:2.8.4-alpine@sha256:af32e97399febea808609119bb21544d0265c58a02836576e32a2d082c262c17

# Strip cap_net_bind_service file capability so Caddy executes under cap_drop: ALL
# and no-new-privileges: true (edge listens on unprivileged :8443 internally).
RUN cat /usr/bin/caddy > /usr/local/bin/caddy \
    && chmod 0555 /usr/local/bin/caddy \
    && rm -f /usr/bin/caddy

USER 1000:1000
EXPOSE 8443
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
