"""Entry point: python3 -m fw  |  fwgate"""
from __future__ import annotations

import argparse
import sys


def main() -> int:
    ap = argparse.ArgumentParser(prog="fwgate", description="FWGate firewall appliance")
    ap.add_argument("--host", default=None, help="bind address (default 0.0.0.0)")
    ap.add_argument("--port", type=int, default=None, help="port (default 8080)")
    ap.add_argument("--apply", action="store_true", help="apply config at startup")
    args = ap.parse_args()

    from . import config
    from .web import APP, serve

    if args.host:
        config.HTTP_HOST = args.host
    if args.port:
        config.HTTP_PORT = args.port

    APP.start_background()
    if args.apply:
        res = APP.apply_all()
        print("[fwgate] startup apply:", {k: v[1] for k, v in res.items()})

    cred = config.DATA_DIR / "initial-credentials.txt"
    if cred.exists():
        print("[fwgate] initial credentials:")
        print("  " + cred.read_text().replace("\n", "\n  "))

    httpd = serve(config.HTTP_HOST, config.HTTP_PORT)
    print(f"[fwgate] listening on http://{config.HTTP_HOST}:{config.HTTP_PORT} "
          f"(nft={APP.nft.mode}, tc={APP.tc.mode}, wg={APP.vpnm.mode}, ppp={APP.isp.mode})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[fwgate] bye")
    return 0


if __name__ == "__main__":
    sys.exit(main())
