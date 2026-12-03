# AIM Data gateway

SPDX-License-Identifier: Apache-2.0

AIM Data is a small, self hosted gateway for sellers who keep data on their own infrastructure. It will describe files to ai.market, serve purchased files directly to buyers through the seller's HTTPS door, and report deliveries. File bytes do not pass through ai.market.

Listing management, pricing, licences, samples, earnings and payouts remain on the ai.market website. This repository does not provide a management UI, cloud SDK, relay, or auto update path.

## Prepare your machine

Files stay on your infrastructure. Buyers receive copies. ai.market receives only the information you approve about your files. Use a dedicated folder containing only files you intend to sell.

Use your own HTTPS address by default. Your IT team needs a stable public hostname, a valid certificate and permission to accept secure web connections. A provider that terminates HTTPS can see file bytes. Before using a provider, confirm that you understand this access and separately confirm that its plan permits this delivery. Use a Cloudflare named tunnel only when it is listed in the signed kit and both confirmations are complete. [Preparation guide](docs/release-runbook.md#prepare-pair-and-serve)

The target hosts are Linux servers, Linux cloud VMs and Windows 11 Home with WSL2 and Docker in Linux-container mode. Exact supported versions and architectures depend on clean-host receipts and the promoted kit’s signed compatibility matrix.

On Windows, the PC must stay awake with Docker running. After a reboot, downloads may wait until you sign in and Docker starts. Your company may need a paid Docker Desktop licence. IT must confirm the licence and availability plan before installation. See [Docker's licence terms](https://docs.docker.com/subscription-billing/desktop-license/).

1. Ask IT to read the guide and run the local preparation check below.
2. Resolve each reported issue. An unknown result needs a separate check by IT.
3. Keep the saved connection and web address during repairs or upgrades. Follow the released installation guide for an existing connection.

With automatic verification active, the gateway serves a 4 KB test every two minutes and about 200 KB of full checks at setup, reconnect, address change and recovery. Setup acceptance also requires a distinct real buyer download.

The check does not install, start or upload anything by default. Share only its short report if you choose to do so. A handoff to IT can include the platform, chosen connection, kit version and checklist status. Send it yourself. Keep passwords, private paths and connection secrets out of that handoff.

## Technical details for your IT team

Use these local commands to check preparation. Python 3.9 or newer is needed for the Linux check. Windows also needs the Linux check inside the serving WSL2 distribution.

```sh
sh install-kit/preflight.sh --report
# For a cloud VM, add --platform linux_cloud.
# From PowerShell on Windows:
# .\install-kit\preflight.ps1 -Report -ServingDistro Ubuntu
# Then inside WSL2:
# sh install-kit/preflight.sh --report --platform windows_wsl2 --serving-distro Ubuntu
```

On a clean Windows PC, execution policy or the downloaded-file mark may block the
PowerShell script. Ask IT to review the downloaded kit and its signature first,
then use `Unblock-File -LiteralPath .\install-kit\preflight.ps1` if approved.
If company policy permits, IT can use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` in that PowerShell session; this changes only the
session policy. Group Policy may prevent it. Do not bypass company policy.
A 32-bit PowerShell session on x64 Windows is recognized too.

Exit 1 means a failure. Exit 2 means checks remain unknown. The report contains bounded check codes, outcomes and UTC timestamps. Linux prints helper status in local diagnostics. IT applies firmware, WSL, power, startup and licence changes under company policy. [Release verification and evidence procedure](docs/release-runbook.md#verify-before-executing-the-kit)

### Signed installation with Compose

Verify the archive, tag-bound Sigstore bundle, manifest and checksums from your selected release before running the installer. Use `sh kit/install-kit/install.sh pair` with the verified release and local options to stop the gateway and invoke `docker compose run --rm -it aim-gateway pair`. Enter the code only at the masked prompt. Then use `up` and `restart` with the same options. An existing paired volume can proceed directly to `up`. Platform and profile availability follow the promoted kit and its acceptance receipts. [Release, verification and installation commands](docs/release-runbook.md#s1964-signed-installation-kit)

Keep the exact state volume, saved identity, pins, and hostname during recovery. For rollback, stop the current kit, restore the release pointer to a compatible signed kit, verify it, and bring it up with the retained settings. Never run `docker compose down -v`. [Rollback and uninstall commands](docs/release-runbook.md#restart-rollback-and-uninstall)

The gateway loads `/config/gateway.toml`, keeps identity and pins under `/state`, and resumes the control connection and ledger on start. `aim-gateway preview <file-id>` computes the local phase 1 and phase 2 payloads without sending them. On the running gateway, use `docker compose exec aim-gateway /aim-gateway approve <file-id>` with the verified Compose configuration when local offer approval is enabled.

The container runs as UID 65532 with a read-only root filesystem, zero capabilities, no new privileges, no Docker socket, and no host network or host process namespace. Its only writable mount is `/state`. The gateway checks these controls before reading configuration or state and refuses to start if any is loosened. The customer must restrict outbound access to `api.ai.market:443` with an allowlisting CONNECT proxy or firewall and restricted DNS. The canary checks direct DNS, direct TCP, and the configured proxy on each channel connection and hourly; an open result blocks publishing and new permissions at ai.market.

Release Compose assets pin the signed image by digest. See the [security policy](SECURITY.md), [threat model](docs/threat-model.md), [data flow and egress statement](docs/data-flow.md), and [outbound message examples](docs/outbound-messages.md).

### Audit log recovery

At startup, a line without a terminating newline at the end of the last audit file is treated as an interrupted write. The fragment is preserved as `audit/torn-<unix-nanos>.fragment`, the file is truncated to the last valid line and synced, and one recovery line is logged to stderr. A newline-terminated invalid line or damage anywhere earlier still stops startup. Audit entries are synced before transmission, so the recovered fragment was never sent.

### Seller-requested verification

The gateway has four functions: describe seller-selected sources, serve signed purchased-file deliveries, report delivery, and run seller-requested verification probes/scans in place. Verification uses the shared open-source `verification` package. It sends only the approved aggregate facts and signed control records; raw values, samples, paths and parser errors stay local.

Use the website to request a free probe and review the quote. Paid scans are not open yet: ai.market refuses to start one until its final payment and data-handling sign-offs are complete, and this note will be removed when they open. Once open, you start a paid scan deliberately from the website. The gateway independently checks signed consent, the retained published member set, effective offer ceiling, and column rules. A configured rename (including a no-op rename) or drop affecting an original column refuses verification: “Some columns of this data are hidden in your gateway settings, so it can't be verified.” Rules for nonexistent columns do not affect eligibility. An admitted refusal still consumes authorization and the listing's daily quota of ten probes/scans combined.

`verification_enabled` defaults true on scanner-capable builds and can be set false locally. Released Compose assets provide their pinned image digest automatically. Existing paired volumes accept a one-time listing-key-signed scan-key bootstrap; receipt/commitment keys are generated locally. No hand-set key or re-pairing is needed. Unregistered development builds cannot accept work.

```sh
aim-gateway preview --verify <32-hex-file-id> [--spec-id <id>]
```

Preview selects a retained signed scan for the whole listing, never just that file. Completed work prints the exact saved report; pending work prints a labelled deterministic fact manifest and policy without invented receipt times/signatures. Multiple matching scans require `--spec-id`. It makes no network request, consumes no consent/quota, and writes no ledger or audit record. Ordinary D9 preview remains available.

Keep the seller-owned state volume. `gateway.db` retains consent, nonce, quota, clock high-water, exact specs/snapshots and the report outbox; `verification-audit.jsonl` is a local-only signed event chain. Restart interrupts admitted unfinished work and emits a paid terminal failure instead of rerunning it. Never erase replay state to retry. Removing the verifier stops new verification while historical findings and ordinary gateway delivery remain separate.
