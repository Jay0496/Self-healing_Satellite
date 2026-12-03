# Ground Approvals

Generated recovery packages require a person to approve the exact sandbox-tested
bytes. A successful model or sandbox run is **not** approval, and these tools
never install or execute code on the Pi.

## Review and sign

```bash
python -m ground.approvals.approve_bundle \
  --candidate ground/diagnosis/candidates/<incident_id>/<bundle_id> \
  --operator "<operator name>"
```

The CLI displays the incident evidence, sensor/fault target, FSM rules, source,
sandbox report/image digest, and archive SHA-256. Approval requires typing the
bundle ID and the first 12 hex characters of that exact package hash. It signs
the manifest with the ground-only Ed25519 key from `~/.g29_secrets`, records
the operator decision in the ground audit chain, and writes only
`bundle.tar.gz` plus `manifest.json` under
`ground/diagnosis/approved/<incident_id>/<bundle_id>/`.

There is no `--yes` or implicit approval path. Rejecting creates no signed
package. Candidate and approved directories are Git-ignored.

## SCP transfer

The destination staging directory must already exist on the Pi. Transfer only
to a Tailscale IPv4 address or MagicDNS `*.ts.net` name:

```bash
python -m ground.approvals.scp_bundle \
  --bundle-dir ground/diagnosis/approved/<incident_id>/<bundle_id> \
  --tailscale-host <pi-tailnet-ip-or-name> \
  --username pi
```

The helper re-verifies the manifest signature and archive hash, then runs SCP
for the archive and sidecar manifest only. It never issues SSH remote commands;
the Pi-side installer performs signature, path, compatibility, and sandbox
report checks before activation. SSH uses batch mode and strict host-key
checking, so the Pi must already be in the operator's SSH/Tailscale trust
configuration.
