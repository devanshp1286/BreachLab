"""Entrypoint installing BreachLab egress_guard & read-only CertStore hooks BEFORE mitmdump starts."""

from __future__ import annotations

import logging
import sys

from bl_proxy.egress_adapter import install_adapter_hooks


def _configure_logging() -> None:
    bl_log = logging.getLogger("bl_proxy")
    if not bl_log.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(logging.WARNING)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        bl_log.addHandler(handler)
    bl_log.setLevel(logging.WARNING)
    bl_log.propagate = False


def main(argv: list[str] | None = None) -> None:
    _configure_logging()
    # Must execute before DumpMaster / TlsConfig.configure() so CertStore.from_store
    # and ConnectionHandler.open_connection are replaced from the very first tick.
    install_adapter_hooks()
    from mitmproxy.tools.main import mitmdump

    if argv is None:
        mitmdump()
    else:
        orig_argv = sys.argv
        try:
            sys.argv = ["mitmdump", *argv]
            mitmdump()
        finally:
            sys.argv = orig_argv


if __name__ == "__main__":
    main()
