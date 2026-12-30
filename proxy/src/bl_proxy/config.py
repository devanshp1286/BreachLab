"""Fail-fast configuration and 0400 secret loader for the isolated mitmproxy service."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit


class ProxyConfigError(RuntimeError):
    """Raised when required proxy config or secret files fail validation."""


def _validate_secret_file(path: Path) -> str:
    if not path.exists():
        raise ProxyConfigError(f"Required secret file is missing: {path.name}")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ProxyConfigError(f"Cannot inspect secret file {path.name}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ProxyConfigError(f"Secret path is not a regular file: {path.name}")
    if (st.st_mode & 0o077) != 0:
        raise ProxyConfigError(
            f"Secret file {path.name} has overly permissive mode ({oct(stat.S_IMODE(st.st_mode))}); group/other must be 0."
        )
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        raise ProxyConfigError(f"Secret file {path.name} is empty.")
    return raw


def _load_b64_token(secrets_dir: Path, name: str) -> str:
    raw = _validate_secret_file(secrets_dir / name)
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProxyConfigError(f"Secret {name} is not valid base64.") from exc
    if len(decoded) < 32 or len(set(decoded)) < 16:
        raise ProxyConfigError(f"Secret {name} has insufficient length or entropy.")
    return raw


def _load_password(secrets_dir: Path, name: str) -> str:
    raw = _validate_secret_file(secrets_dir / name)
    if len(raw) < 32 or len(set(raw)) < 12:
        raise ProxyConfigError(f"Secret {name} has insufficient length or diversity.")
    return raw


def _parse_cidrs(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    out = []
    for item in raw.split(","):
        tok = item.strip()
        if not tok:
            continue
        out.append(ipaddress.ip_network(tok, strict=True))
    return tuple(out)


def _parse_port(name: str, raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as exc:
        raise ProxyConfigError(f"{name} must be an integer port.") from exc
    if not (1 <= port <= 65535):
        raise ProxyConfigError(f"{name} must be between 1 and 65535.")
    return port


@dataclass(frozen=True, slots=True)
class ProxySettings:
    internal_api_host: str
    internal_api_port: int
    proxy_control_token: str
    internal_mtls_ca_cert: Path
    proxy_mtls_client_cert: Path
    proxy_mtls_client_key: Path
    redis_host: str
    redis_port: int
    redis_proxy_username: str
    redis_proxy_password: str
    platform_self_hosts: tuple[str, ...]
    platform_reserved_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    upstream_extra_ca_cert: Path | None = None
    allow_encoded_traversal: bool = True
    auth_cache_ttl_s: float = 15.0
    policy_cache_ttl_s: float = 15.0
    ca_idle_ttl_s: float = 900.0
    max_upload_bytes: int = 10 * 1024 * 1024
    max_capture_bytes: int = 10 * 1024 * 1024
    max_ws_frame_bytes: int = 1 * 1024 * 1024
    history_begin_queue_size: int = 256
    history_complete_queue_size: int = 512
    history_complete_high_water: int = 384
    history_ws_queue_size: int = 512
    history_ws_high_water: int = 384
    history_retry_cap: int = 1024
    history_begin_workers: int = 4
    history_complete_workers: int = 1
    history_ws_workers: int = 2
    history_begin_batch_size: int = 16
    history_complete_batch_size: int = 32
    history_ws_batch_size: int = 32
    history_begin_coalesce_s: float = 0.004
    history_complete_coalesce_s: float = 0.500
    history_shutdown_drain_s: float = 20.0
    history_begin_timeout_s: float = 8.0
    websocket_enabled: bool = True
    passthrough_enabled: bool = True
    lab_dns_overrides: tuple[tuple[str, str], ...] = ()

    def __repr__(self) -> str:
        return f"ProxySettings(internal_api={self.internal_api_host}:{self.internal_api_port}, secrets=<redacted>)"

    @classmethod
    def load(cls, environ: Mapping[str, str] | None = None) -> "ProxySettings":
        env = os.environ if environ is None else environ
        secrets_dir = Path(env.get("SECRETS_DIR", "/run/secrets"))
        if not secrets_dir.is_dir():
            raise ProxyConfigError(f"SECRETS_DIR does not exist: {secrets_dir}")

        raw_url = env.get("INTERNAL_API_URL", "https://internal-api:8001").strip()
        parsed = urlsplit(raw_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise ProxyConfigError("INTERNAL_API_URL must be an https://host:port URL (mTLS required).")
        api_host = parsed.hostname
        api_port = parsed.port or 8001

        control_token = _load_b64_token(secrets_dir, "proxy_control_token")
        ca_cert = secrets_dir / "internal_mtls_ca_cert"
        cli_cert = secrets_dir / "proxy_mtls_client_cert"
        cli_key = secrets_dir / "proxy_mtls_client_key"
        _validate_secret_file(ca_cert)
        _validate_secret_file(cli_cert)
        _validate_secret_file(cli_key)

        redis_host = env.get("REDIS_HOST", "redis").strip()
        redis_port = _parse_port("REDIS_PORT", env.get("REDIS_PORT", "6379"))
        redis_user = env.get("REDIS_PROXY_USERNAME", "breachlab_proxy").strip()
        redis_pw = _load_password(secrets_dir, "redis_proxy_password")
        if not redis_host or not redis_user:
            raise ProxyConfigError("REDIS_HOST and REDIS_PROXY_USERNAME must not be empty.")

        self_hosts = tuple(
            h.strip().lower().rstrip(".")
            for h in env.get("PLATFORM_SELF_HOSTS", "localhost,127.0.0.1,internal-api,backend,postgres,redis,worker,frontend").split(",")
            if h.strip()
        )
        reserved_cidrs = _parse_cidrs(
            env.get(
                "PLATFORM_RESERVED_CIDRS",
                "172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
            )
        )

        extra_ca_raw = env.get("UPSTREAM_EXTRA_CA_CERT", "").strip()
        extra_ca: Path | None = None
        if extra_ca_raw:
            cand = Path(extra_ca_raw)
            if not cand.is_file():
                raise ProxyConfigError("UPSTREAM_EXTRA_CA_CERT file does not exist.")
            extra_ca = cand

        # Optional explicit lab DNS map strictly formatted as "host=ip,host2=ip2" for isolated lab tests.
        lab_dns: list[tuple[str, str]] = []
        raw_dns = env.get("PROXY_LAB_DNS_OVERRIDES", "").strip()
        if raw_dns:
            for item in raw_dns.split(","):
                tok = item.strip()
                if not tok:
                    continue
                if "=" not in tok:
                    raise ProxyConfigError("PROXY_LAB_DNS_OVERRIDES entries must be host=ip.")
                h, ip_s = tok.split("=", 1)
                h_clean = h.strip().lower().rstrip(".")
                ipaddress.ip_address(ip_s.strip())
                lab_dns.append((h_clean, ip_s.strip()))

        return cls(
            internal_api_host=api_host,
            internal_api_port=api_port,
            proxy_control_token=control_token,
            internal_mtls_ca_cert=ca_cert,
            proxy_mtls_client_cert=cli_cert,
            proxy_mtls_client_key=cli_key,
            redis_host=redis_host,
            redis_port=redis_port,
            redis_proxy_username=redis_user,
            redis_proxy_password=redis_pw,
            platform_self_hosts=self_hosts,
            platform_reserved_cidrs=reserved_cidrs,
            upstream_extra_ca_cert=extra_ca,
            lab_dns_overrides=tuple(lab_dns),
            websocket_enabled=True,
            passthrough_enabled=True,
        )
