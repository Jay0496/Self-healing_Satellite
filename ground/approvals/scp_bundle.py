"""Transfer an approved bundle's archive and manifest over a Tailscale SCP path."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ground.approvals.scp_transfer import (
    BundleTransferError,
    transfer_approved_bundle,
)
from shared.security.keystore import KeyMaterialError, load_verify_key


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SCP a signed approved recovery bundle to the Pi staging directory"
    )
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--tailscale-host", required=True, help="Tailnet IPv4 or *.ts.net name")
    parser.add_argument("--username", default="pi")
    parser.add_argument("--secrets", default=None)
    parser.add_argument("--scp-executable", default="scp")
    args = parser.parse_args(argv)
    try:
        result = transfer_approved_bundle(
            args.bundle_dir,
            tailscale_host=args.tailscale_host,
            username=args.username,
            verify_key=load_verify_key(args.secrets),
            scp_executable=args.scp_executable,
        )
    except (BundleTransferError, KeyMaterialError) as exc:
        reason = getattr(exc, "reason", type(exc).__name__)
        print(f"[BUNDLE SCP] BLOCKED {reason}", file=sys.stderr, flush=True)
        return 2
    print(
        f"[BUNDLE SCP] Transferred bundle={result.bundle_id} "
        f"sha256={result.package_sha256[:16]}... bytes={result.bytes_transferred} "
        f"tailnet={result.tailscale_host}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
