"""Entrypoint installing BreachLab egress_guard & read-only CertStore hooks BEFORE mitmdump starts."""

from __future__ import annotations

import sys

from bl_proxy.egress_adapter import install_adapter_hooks


def main(argv: list[str] | None = None) -> None:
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
