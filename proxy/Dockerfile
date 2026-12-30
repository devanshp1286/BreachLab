FROM python:3.12-slim-bookworm@sha256:34386ef0cb081344d7ec1c103ba398e6e9f64e9ab3a1509accc92a4e24a07258

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /opt/bl_proxy

# Pin mitmproxy==12.3.2 together with egress_guard's protocol stack (hyperframe==6.1.0).
RUN pip install --no-cache-dir \
    "mitmproxy==12.3.2" \
    "h11==0.16.0" \
    "h2==4.4.1" \
    "hpack==4.2.0" \
    "hyperframe==6.1.0" \
    "wsproto==1.3.2" \
    "redis>=5.1.0,<6.0.0" \
    "cryptography>=48.0.0,<=50.0.2"

COPY packages/egress_guard/pyproject.toml /opt/egress_guard/pyproject.toml
COPY packages/egress_guard/src/ /opt/egress_guard/src/
RUN pip install --no-cache-dir --no-deps /opt/egress_guard && rm -rf /opt/egress_guard

COPY proxy/pyproject.toml /opt/bl_proxy/pyproject.toml
COPY proxy/src/ /opt/bl_proxy/src/
RUN pip install --no-cache-dir --no-deps /opt/bl_proxy

COPY --chmod=0444 proxy/addon_loader.py /opt/bl_proxy/addon_loader.py

# Read-only confdir containing ONLY DH parameters (zero CA private keys ever on disk).
RUN mkdir -p /etc/breachlab/mitm_conf && \
    python -c "from pathlib import Path; from mitmproxy import certs; Path('/etc/breachlab/mitm_conf/mitmproxy-dhparam.pem').write_bytes(certs.DEFAULT_DHPARAM)" && \
    chmod 0444 /etc/breachlab/mitm_conf/mitmproxy-dhparam.pem && \
    chmod 0555 /etc/breachlab/mitm_conf

USER 1000:1000
EXPOSE 8888

CMD ["python", "-m", "bl_proxy.main", "--listen-host", "0.0.0.0", "--listen-port", "8888", "--set", "confdir=/etc/breachlab/mitm_conf", "--set", "connection_strategy=lazy", "--set", "upstream_cert=false", "--set", "ssl_insecure=false", "--set", "http2=true", "--set", "websocket=true", "--set", "anticomp=false", "--set", "termlog_verbosity=warn", "--set", "flow_detail=0", "-s", "/opt/bl_proxy/addon_loader.py"]
