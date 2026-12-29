FROM python:3.12-slim-bookworm@sha256:34386ef0cb081344d7ec1c103ba398e6e9f64e9ab3a1509accc92a4e24a07258

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY backend/pyproject.toml /app/pyproject.toml
RUN pip install --no-cache-dir .

COPY packages/egress_guard/pyproject.toml /opt/egress_guard/pyproject.toml
COPY packages/egress_guard/src/ /opt/egress_guard/src/
RUN pip install --no-cache-dir --no-deps /opt/egress_guard && rm -rf /opt/egress_guard

COPY --chmod=0555 backend/app/ /app/app/
COPY --chmod=0555 backend/alembic/ /app/alembic/
COPY --chmod=0444 backend/alembic.ini /app/alembic.ini
COPY --chmod=0444 backend/worker_main.py /app/worker_main.py

USER 1000:1000
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "172.30.11.0/24"]
