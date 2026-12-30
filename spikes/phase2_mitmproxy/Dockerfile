FROM python:3.12-slim-bookworm@sha256:34386ef0cb081344d7ec1c103ba398e6e9f64e9ab3a1509accc92a4e24a07258

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Throwaway Phase 2 Task 0 spike image (never used in production compose.yaml).
# Note: mitmproxy 11.x pins h11<=0.14.0; mitmproxy 12.3.2 matches egress_guard's
# h11==0.16.0, h2==4.4.1, hpack==4.2.0, wsproto==1.3.2 and needs hyperframe==6.1.0.
RUN pip install --no-cache-dir \
    "mitmproxy==12.3.2" \
    "h11==0.16.0" \
    "h2==4.4.1" \
    "hpack==4.2.0" \
    "hyperframe==6.1.0" \
    "wsproto==1.3.2"

COPY packages/egress_guard/pyproject.toml /opt/egress_guard/pyproject.toml
COPY packages/egress_guard/src/ /opt/egress_guard/src/
RUN pip install --no-cache-dir --no-deps /opt/egress_guard && rm -rf /opt/egress_guard

WORKDIR /spike
USER 1000:1000
