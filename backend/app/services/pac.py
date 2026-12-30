"""Injection-safe per-project PAC (Proxy Auto-Config) generator (SPEC.md §5.2 #10 & §10.7)."""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from typing import Any, Sequence

from sqlalchemy import Engine

from app.schemas.errors import AppError
from app.services.projects import _load_project_and_role
from app.services.scope import _load_passthrough_rows, _load_scope_rows
from app.services.sessions import ActiveSession

_SAFE_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z")
_SAFE_SCHEME_RE = re.compile(r"^(?:http|https|ws|wss)\Z")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%@!$&'()*+,;=:\-]*\Z")
_PAC_ALLOWED_ROLES = frozenset({"project_owner", "tester"})


def _js_str(value: str) -> str:
    """Serialize a string as a strictly escaped JS literal (cannot break out of quotes or tags)."""
    escaped = json.dumps(value, ensure_ascii=True)
    return (
        escaped.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("/", "\\u002f")
        .replace("'", "\\u0027")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _validate_proxy_endpoint(proxy_host: str, proxy_port: int) -> str:
    clean_host = proxy_host.strip().lower().rstrip(".")
    port = int(proxy_port)
    if not (1 <= port <= 65535):
        raise AppError(422, "VALIDATION_ERROR", "Invalid proxy port.")
    try:
        addr = ipaddress.ip_address(clean_host)
        if addr.version == 6:
            return f"[{addr.compressed}]:{port}"
        return f"{addr.compressed}:{port}"
    except ValueError:
        if not _SAFE_HOST_RE.fullmatch(clean_host):
            raise AppError(422, "VALIDATION_ERROR", "Invalid proxy host.")
        return f"{clean_host}:{port}"


def _validate_host_or_wildcard(raw_pattern: str) -> tuple[str, bool]:
    if not isinstance(raw_pattern, str) or raw_pattern != raw_pattern.strip():
        raise AppError(422, "VALIDATION_ERROR", "Invalid host pattern for PAC generation.")
    pat = raw_pattern.lower().rstrip(".")
    if not pat or any(ch in pat for ch in ("'", '"', "\\", ";", "(", ")", "{", "}", "<", ">", "\r", "\n", "\x00", " ")):
        raise AppError(422, "VALIDATION_ERROR", "Unsafe host pattern rejected for PAC generation.")
    if pat.startswith("*."):
        base = pat[2:]
        if not _SAFE_HOST_RE.fullmatch(base) or "." not in base:
            raise AppError(422, "VALIDATION_ERROR", "Invalid wildcard host pattern for PAC generation.")
        return base, True
    try:
        addr = ipaddress.ip_address(pat)
        return addr.compressed, False
    except ValueError:
        if not _SAFE_HOST_RE.fullmatch(pat):
            raise AppError(422, "VALIDATION_ERROR", "Invalid host pattern for PAC generation.")
        return pat, False


def _validate_cidr(raw_cidr: str) -> dict[str, Any]:
    try:
        net = ipaddress.ip_network(raw_cidr.strip(), strict=True)
    except ValueError as exc:
        raise AppError(422, "VALIDATION_ERROR", "Invalid CIDR for PAC generation.") from exc
    if net.version == 4:
        return {"v": 4, "net": int(net.network_address), "mask": int(net.netmask)}
    return {"v": 6, "net": format(int(net.network_address), "032x"), "prefix": int(net.prefixlen)}


def _validate_ports(ports: Sequence[int], *, allow_empty: bool) -> list[int]:
    out: list[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
            raise AppError(422, "VALIDATION_ERROR", "Invalid port in PAC rule.")
        if p not in out:
            out.append(p)
    if not out and not allow_empty:
        raise AppError(422, "VALIDATION_ERROR", "Rule ports must not be empty.")
    return sorted(out)


def _normalize_scope_entry(row: Any) -> dict[str, Any]:
    rule_type = str(row.rule_type)
    if rule_type not in {"include", "exclude"}:
        raise AppError(422, "VALIDATION_ERROR", "Unsupported scope rule type.")
    scheme = str(row.scheme).lower()
    if not _SAFE_SCHEME_RE.fullmatch(scheme):
        raise AppError(422, "VALIDATION_ERROR", "Unsupported scheme in PAC rule.")
    ports = _validate_ports(list(row.ports or ()), allow_empty=(rule_type == "exclude"))
    path_prefix = str(row.path_prefix or "/")
    if not _SAFE_PATH_RE.fullmatch(path_prefix):
        raise AppError(422, "VALIDATION_ERROR", "Unsafe path prefix rejected for PAC generation.")
    if path_prefix != "/" and path_prefix.endswith("/"):
        path_prefix = path_prefix.rstrip("/")

    cidr_raw = row.cidr
    if cidr_raw is not None:
        return {
            "scheme": scheme,
            "kind": "cidr",
            "cidr": _validate_cidr(str(cidr_raw)),
            "ports": ports,
            "path": path_prefix,
        }
    host_val, is_wc = _validate_host_or_wildcard(str(row.host_pattern))
    return {
        "scheme": scheme,
        "kind": "wildcard" if is_wc else "exact",
        "host": host_val,
        "ports": ports,
        "path": path_prefix,
    }


def _normalize_passthrough_entry(row: Any) -> dict[str, Any]:
    host_val, is_wc = _validate_host_or_wildcard(str(row.host_pattern))
    ports = _validate_ports(list(row.ports or ()), allow_empty=False)
    return {
        "kind": "wildcard" if is_wc else "exact",
        "host": host_val,
        "ports": ports,
    }


def render_pac_script(
    *,
    proxy_host: str,
    proxy_port: int,
    scope_rows: Sequence[Any],
    passthrough_rows: Sequence[Any],
) -> str:
    """Render deterministic, injection-safe PAC JavaScript matching scope & pass-through rules.

    Never embeds credentials, session tokens, user IDs, or secrets.
    Uses no DNS lookups (dnsResolve avoided) so client browsers never leak DNS for non-target hosts.
    """
    proxy_ep = _validate_proxy_endpoint(proxy_host, proxy_port)
    excludes = [_normalize_scope_entry(r) for r in scope_rows if str(r.rule_type) == "exclude"]
    includes = [_normalize_scope_entry(r) for r in scope_rows if str(r.rule_type) == "include"]
    passthroughs = [_normalize_passthrough_entry(r) for r in passthrough_rows]

    def _encode_json_safe(obj: Any) -> str:
        raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
        return (
            raw.replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("/", "\\u002f")
            .replace("'", "\\u0027")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )

    proxy_directive = _js_str(f"PROXY {proxy_ep}")
    excludes_js = _encode_json_safe(excludes)
    includes_js = _encode_json_safe(includes)
    pt_js = _encode_json_safe(passthroughs)

    return f"""// BreachLab generated Proxy Auto-Config (PAC). Contains no credentials.
var BL_PROXY = {proxy_directive};
var BL_EXCLUDES = {excludes_js};
var BL_INCLUDES = {includes_js};
var BL_PASSTHROUGH = {pt_js};

function blParseUrl(url) {{
  var m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\\/\\/([^\\/?#]+)([^?#]*)?/.exec(String(url || ""));
  if (!m) return null;
  var scheme = m[1].toLowerCase();
  if (scheme !== "http" && scheme !== "https" && scheme !== "ws" && scheme !== "wss") return null;
  var authority = m[2];
  if (authority.indexOf("@") !== -1) return null;
  var host = "";
  var port = (scheme === "https" || scheme === "wss") ? 443 : 80;
  if (authority.charAt(0) === "[") {{
    var closeIdx = authority.indexOf("]");
    if (closeIdx === -1) return null;
    host = authority.slice(1, closeIdx).toLowerCase();
    var rest = authority.slice(closeIdx + 1);
    if (rest.length > 0) {{
      if (rest.charAt(0) !== ":" || !/^:\\d+$/.test(rest)) return null;
      port = parseInt(rest.slice(1), 10);
    }}
  }} else {{
    var colonIdx = authority.lastIndexOf(":");
    if (colonIdx !== -1 && authority.indexOf(":") === colonIdx) {{
      var pStr = authority.slice(colonIdx + 1);
      if (!/^\\d+$/.test(pStr)) return null;
      host = authority.slice(0, colonIdx).toLowerCase();
      port = parseInt(pStr, 10);
    }} else if (colonIdx === -1) {{
      host = authority.toLowerCase();
    }} else {{
      return null;
    }}
  }}
  if (port < 1 || port > 65535) return null;
  host = host.replace(/\\.+$/, "");
  if (!host) return null;
  var path = m[3] || "/";
  if (path.charAt(0) !== "/") path = "/" + path;
  return {{ scheme: scheme, host: host, port: port, path: path }};
}}

function blIpv4ToInt(host) {{
  var parts = host.split(".");
  if (parts.length !== 4) return null;
  var out = 0;
  for (var i = 0; i < 4; i++) {{
    if (!/^\\d+$/.test(parts[i])) return null;
    var n = parseInt(parts[i], 10);
    if (n < 0 || n > 255) return null;
    out = (out * 256) + n;
  }}
  return out >>> 0;
}}

function blExpandIpv6Hex(host) {{
  if (host.indexOf(":") === -1 || host.indexOf("%") !== -1) return null;
  var halves = host.split("::");
  if (halves.length > 2) return null;
  var left = halves[0] ? halves[0].split(":") : [];
  var right = (halves.length === 2 && halves[1]) ? halves[1].split(":") : [];
  if (right.length > 0 && right[right.length - 1].indexOf(".") !== -1) {{
    var v4 = blIpv4ToInt(right.pop());
    if (v4 === null) return null;
    right.push(((v4 >>> 16) & 0xffff).toString(16));
    right.push((v4 & 0xffff).toString(16));
  }}
  var missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;
  var groups = left.slice();
  for (var i = 0; i < missing; i++) groups.push("0");
  groups = groups.concat(right);
  if (groups.length !== 8) return null;
  var hex = "";
  for (var j = 0; j < 8; j++) {{
    if (!/^[0-9a-fA-F]{{1,4}}$/.test(groups[j])) return null;
    hex += ("0000" + groups[j].toLowerCase()).slice(-4);
  }}
  return hex;
}}

function blMatchCidr(host, cidr) {{
  if (cidr.v === 4) {{
    var h = blIpv4ToInt(host);
    if (h === null) return false;
    return ((h & cidr.mask) >>> 0) === (cidr.net >>> 0);
  }}
  if (cidr.v === 6) {{
    var hhex = blExpandIpv6Hex(host);
    if (hhex === null) return false;
    var fullNibbles = Math.floor(cidr.prefix / 4);
    var remBits = cidr.prefix % 4;
    if (hhex.slice(0, fullNibbles) !== cidr.net.slice(0, fullNibbles)) return false;
    if (remBits === 0) return true;
    var shift = 4 - remBits;
    var hn = parseInt(hhex.charAt(fullNibbles), 16) >> shift;
    var nn = parseInt(cidr.net.charAt(fullNibbles), 16) >> shift;
    return hn === nn;
  }}
  return false;
}}

function blMatchHost(host, rule) {{
  if (rule.kind === "cidr") return blMatchCidr(host, rule.cidr);
  if (rule.kind === "exact") return host === rule.host;
  if (rule.kind === "wildcard") {{
    return host.length > rule.host.length + 1 &&
      host.slice(-(rule.host.length + 1)) === "." + rule.host;
  }}
  return false;
}}

function blMatchPort(port, ports) {{
  if (!ports || ports.length === 0) return true;
  for (var i = 0; i < ports.length; i++) {{
    if (ports[i] === port) return true;
  }}
  return false;
}}

function blMatchPath(path, prefix) {{
  if (!prefix || prefix === "/") return true;
  return path === prefix || path.slice(0, prefix.length + 1) === prefix + "/";
}}

function FindProxyForURL(url, host) {{
  var parsed = blParseUrl(url);
  if (!parsed) return "DIRECT";
  var h = parsed.host;
  for (var i = 0; i < BL_EXCLUDES.length; i++) {{
    var ex = BL_EXCLUDES[i];
    if (ex.scheme === parsed.scheme && blMatchPort(parsed.port, ex.ports) && blMatchHost(h, ex) && blMatchPath(parsed.path, ex.path)) {{
      return "DIRECT";
    }}
  }}
  for (var j = 0; j < BL_PASSTHROUGH.length; j++) {{
    var pt = BL_PASSTHROUGH[j];
    if (blMatchPort(parsed.port, pt.ports) && blMatchHost(h, pt)) {{
      return BL_PROXY;
    }}
  }}
  for (var k = 0; k < BL_INCLUDES.length; k++) {{
    var inc = BL_INCLUDES[k];
    if (inc.scheme === parsed.scheme && blMatchPort(parsed.port, inc.ports) && blMatchHost(h, inc)) {{
      return BL_PROXY;
    }}
  }}
  return "DIRECT";
}}
"""


def generate_project_pac(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    proxy_host: str,
    proxy_port: int,
) -> tuple[str, str]:
    """Generate the per-project PAC script and safe download filename."""
    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role != "admin" and project_role not in _PAC_ALLOWED_ROLES:
            raise AppError(403, "FORBIDDEN", "Insufficient permissions to download the proxy PAC file.")
        scope_rows = _load_scope_rows(conn, project_id)
        pt_rows = _load_passthrough_rows(conn, project_id)
    script = render_pac_script(
        proxy_host=proxy_host,
        proxy_port=proxy_port,
        scope_rows=scope_rows,
        passthrough_rows=pt_rows,
    )
    return script, f"breachlab-{proj.slug}.pac"
