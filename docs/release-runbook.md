# Gateway image release

## Technical details for your IT team

The `Release` workflow builds the existing `v<semver>` tag. A tag push publishes
the image and release assets; a manual workflow dispatch is a dry run and does
not push an image or create a release.

From this change, the next AWS verifier release (built with `go-version-file: go.mod`) carries new binary hashes because of Go 1.27.3; the Cloudflare reproducible rebuild of v0.1.2 stays on Go 1.27.2; coordinate any verifier catalog or allowlist change with Vulcan first.

Releases from this change build with Go 1.27.4 and therefore carry new binary hashes.

Before a release, dispatch `release.yml` from the intended workflow ref with
`tag` set to an existing tag. The workflow file comes from the dispatch ref;
checkout and the build source come from the tag. Wait for the image job to
complete. Its two OCI image digests must match, and the Grype scan must pass.

The workflow sets up a `docker-container` Buildx builder and pins its BuildKit
image. `scripts/release-image.sh` uses the default builder for both OCI builds;
`scripts/push-release-image.sh` uses that same default builder for the registry
build. All three builds use `linux/amd64`, the tag commit's `SOURCE_DATE_EPOCH`,
`VERSION` set to the tag without `v`, and `rewrite-timestamp=true`. The push script checks that the registry build
digest matches the reproducible OCI digest. Keep these inputs aligned when
changing either script or the workflow.

After a release, verify the published digest from outside the workflow with
cosign v3.1.3 or newer and GitHub CLI, then run the image to check its version:
The attestation command below is a lighter check; use `SECURITY.md` for tag-pinned provenance and SPDX checks.

```sh
image=ghcr.io/aidotmarket/aim-gateway@sha256:<digest>
cosign verify "$image" \
  --certificate-identity-regexp '^https://github\.com/aidotmarket/aim-data-gateway/\.github/workflows/release\.yml@refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$image" -R aidotmarket/aim-data-gateway \
  --signer-workflow aidotmarket/aim-data-gateway/.github/workflows/release.yml
docker run --rm "$image" version # prints the tag version without v
```

If `OCI exporter is not supported for the docker driver` appears, check that
the Buildx setup step ran before the build and that its builder is selected.

## S1791 gateway verification release

Before publishing a scanner-capable image, run `go vet ./...`, `gofmt -l .`, `go test ./...`, and `go test -race -timeout 30m ./internal/ledger ./internal/verification ./internal/channel ./internal/audit ./verification` (allow up to fifteen minutes). Run reproducibility, line/module budgets, vector digest, generated outbound documentation and Compose/license self-checks, plus the existing SBOM/vulnerability, Cosign and attestation workflow. Use the current caps and counting rules in `scripts/count-lines.py`: the gateway cap is inclusive 9,325 non-test Go lines (opaque-files Amendment B update, Max decision 89cefcdb, 2026-10-23; supersedes 9,275). AWS and Cloudflare source are counted separately by that script; report the actual counts without changing its exclusions or limits.

The release Compose renderer supplies `AIM_GATEWAY_IMAGE_DIGEST` from the same verified pinned image digest used for the service. The hardening check requires an exact match; local builds cannot claim a released digest. This is automatic release provenance, not a seller-entered trust key. Backend registration still enforces version/digest allowlists. A source-built development gateway without release provenance does not register for paid work.

Pair responses add `scan_spec_keys`. Upgrade an existing state volume without re-pairing: accept the listing-key-signed one-time bootstrap only while scan pins are absent. Local receipt and commitment secrets are generated independently with atomic 0600 persistence and directory fsync. Receipt identity is the backend acknowledgment's opaque UUID, never a hash or gateway file ID. Registration is proof-of-possession under the identity-key channel audit. A binary upgrade re-registers the same retained receipt public key with the new version/digest and requires a new acknowledgment before accepting new work.

Default local `verification_enabled` is true for the ready scanner release; a seller may turn it off. For current backend deployment settings and rollout status, use the [gateway operations guide](https://github.com/aidotmarket/runbooks/blob/main/aim-data-gateway.md). Publishing an image does not configure backend keys or allowlists, issue paid work, settle money or establish live customer acceptance.

### Historical Chunk 1 integration and acceptance scope

The following records the original Chunk 1 scope, including its then-deferred AWS/R2 work; it is not a statement that those adapters remain unimplemented. Their release procedures now live in [AWS verifier](aws-verifier.md) and [Cloudflare verifier](cloudflare-verifier.md). Current deployment and unfinished acceptance evidence belong in the gateway operations guide linked above.

At Chunk 1 integration, backend gateway/verification service flags were to be enabled only when 1b/1c/1d integration was ready. No seller allowlist or second backend verification flag was introduced by that chunk.

Chunk 1 Gate 4 remains a separately authorized website/released-image journey: record exact backend/frontend/gateway SHAs, image/scanner version and spec revision; run free probe, quote, deliberate paid start/JIT card setup if needed, captured full findings, unedited publication and public badge. Compare epoch/spec/snapshot/member hashes, inner receipt, consent/audit and server received-message view. Prove actual provider usage and independent 2x cost bounded $1–25 with exactly one capture; use synthetic privacy markers rather than customer values. Demonstrate E7 before quote/no hold, mutation FAILED_VOIDED/no capture, restart/replay refusal, signed-binding tamper refusal, projection isolation and Remove verifier preserving delivery. AWS/R2 are deferred.

Rollback stops new verification with the backend service flag and/or local `verification_enabled=false`, settles/voids accepted work, and retains the volume, admissions, outbox, keys, epochs and audit history. Downgrade only after work is terminal. Do not restore legacy live install-addressed verification or delete Stripe objects. Published findings remain historical.

## S1964 signed installation kit

### Stage and promote a release

Read the hosting, provider and Windows notices before choosing a profile. The
release procedure follows Gate 2 sections 8, 10 and 11. [Seller notices](../README.md#prepare-your-machine) · [Gate 2 specification](https://github.com/aidotmarket/runbooks/blob/main/specs/BQ-AIM-GATEWAY-ONBOARDING-S1964-GATE2.md)

1. Confirm the C1-compatible hello reader is deployed on every socket owner and
   the C2/C4/C5/C6/C7 rollout prerequisites hold. Run the normal release dry run.
   Configure `S1964_KIT_CANDIDATE_TAG` for the intended tag and set
   `S1964_KIT_SQUID_IMAGE`, `S1964_KIT_TLS_PROXY_IMAGE`,
   `S1964_KIT_PROBE_IMAGE` and `S1964_KIT_CLOUDFLARED_IMAGE` to reviewed
   immutable helper references in `registry/repository@sha256:<digest>` form.
   Set `S1964_KIT_PROFILES` to a space-separated profile list containing
   `own-https`. Add `own-https-acme` or `cloudflare-named` only for profiles
   being qualified on this candidate. Set `S1964_KIT_COMPATIBILITY` to a JSON
   object with `linux_server`, `linux_cloud` and `windows_wsl2` keys. Each
   value gives the exact proposed OS, architecture, Docker Engine and Compose
   minima, plus the WSL version on Windows. The proposed matrix is for
   acceptance testing until each minimum passes.
2. Push the release tag. The tag workflow verifies the signed image, its SPDX
   SBOM and its build provenance. It produces the `s1964-kit-candidate` workflow
   artifact with the archive, manifest and Sigstore bundle. Record the run ID,
   exact manifest SHA-256 and image digest. Use these same bytes for acceptance.
   The normal gateway image release assets remain available separately.
3. Before promotion, verify the version/digest in each relevant worker's
   allowlist and retain prior compatible registrations. Record checks 1–3, 7,
   8 and 12 and the V1–V5 evidence required for the profiles and claims being
   promoted. Confirm the report-retention dependency in V6 with its owner.
   Keep the unaided seller journey, outside free verification and distinct real
   buyer order/download receipts separate. The buyer receipt includes the normal
   permission path, order ID, local expected/observed hash and delivery receipts.
   Record the Windows power, sign-in/sign-out, reboot and Docker recovery
   evidence and the exact supported minima. Run initial issuance, renewal,
   the 14-day expiry warning and restricted egress checks before offering ACME.
   For a named tunnel, record V2, V3 and V5 on the exact connector and seller
   plan. If any signed profile or minimum fails, stage and qualify a new candidate.
4. Set `S1964_KIT_APPROVED_MANIFEST_SHA256` to the accepted candidate's exact
   manifest hash. Dispatch `Release` from the default branch with the
   candidate's `tag` and `kit_run_id`. Promotion downloads the original
   candidate, verifies its tag-bound signature, archive, file hashes and
   released SBOM, and attaches the unchanged assets to the existing release.
   Verify the public assets before setting the backend release pointer to that
   kit's image/version, manifest and signature URLs, and installation guide.
   A dry run uses an empty `kit_run_id`.

### Verify before executing the kit

Use an approved Cosign installation (the workflow checksum-pins v3.1.3). Fetch
the three kit assets from the exact tag selected by the release configuration.
Check the signature and archive before extracting any scripts. The following
commands run in the Linux serving environment, including WSL2 for Windows.

```sh
set -eu
TAG='<exact released tag, including v>'
gh release download "$TAG" -R aidotmarket/aim-data-gateway \
  --pattern aim-gateway-kit.tar.gz --pattern kit-manifest.json --pattern kit-manifest.sigstore.json
cosign verify-blob --offline --bundle kit-manifest.sigstore.json \
  --certificate-identity "https://github.com/aidotmarket/aim-data-gateway/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com kit-manifest.json
python3 - <<'CHECK_ARCHIVE'
import hashlib, json
from pathlib import Path
manifest = json.loads(Path("kit-manifest.json").read_text())
actual = hashlib.sha256(Path("aim-gateway-kit.tar.gz").read_bytes()).hexdigest()
if actual != manifest["archive_sha256"]:
    raise SystemExit("Signed archive checksum mismatch")
CHECK_ARCHIVE
mkdir kit
tar -xzf aim-gateway-kit.tar.gz -C kit
python3 kit/scripts/verify-kit-manifest.py --release-tag "$TAG" \
  --manifest kit-manifest.json --bundle kit-manifest.sigstore.json --archive aim-gateway-kit.tar.gz
```

The manifest binds every delivered file, the SBOM, gateway and helper image
digests, the compatibility matrix, and the available door profiles. Verify
the image and its two attestation predicates as described in the security
policy. Pull only the signed manifest's image references. For example, from
the same directory, pull all five pins for an isolated acceptance host.

```sh
python3 -c 'import json; print(*json.load(open("kit-manifest.json"))["images"].values(), sep=chr(10))' > image-pins.txt
while IFS= read -r image; do docker pull "$image"; done < image-pins.txt
```

The signed kit is selected by the release pointer. Compare its
`images.gateway` and `gateway_version` to that pointer before pairing.
The launcher re-verifies the kit and gives the gateway the digest of that
same image as `AIM_GATEWAY_IMAGE_DIGEST`. A missing signature, file, pin or
different image override stops the action before Compose. Keep settings and
credentials outside the kit folder. [Image and attestation verification](../SECURITY.md)

### Prepare, pair, and serve

Use the signed compatibility matrix on the serving host. For Windows, confirm
virtualization in firmware, WSL2, Linux containers in Docker, the Docker Desktop
licence and a power policy that keeps the system awake. Ask IT to enable Docker
at sign-in if appropriate. After reboot, sign in and start Docker before
checking the door. Run the read-only native preflight, then run Linux preflight
inside the same serving WSL2 distribution. The PowerShell installer invokes the
same verified launcher there. Pass absolute WSL paths and keep protected
configuration and credentials on the serving distribution's Linux filesystem.
Keep `kit-manifest.json` and `kit-manifest.sigstore.json` alongside the extracted
`kit/` directory and make Cosign available on each host running preflight.
Packaged preflight uses the signed manifest to report the kit version.

Create a new named local Docker volume explicitly for a first pairing. Docker
initializes its empty `/state` directory from the pinned image with UID 65532.
For an existing gateway, inspect its current state mount and select that exact
volume. Stop the old gateway and disable its automatic restart before switching.
Use one operator at a time for pairing, serving and migration. Keep the existing
settings, hostname and backend identity. Use the signed example settings as a
starting point for a new gateway. It routes control through
`172.30.196.3:3128`. Review the host routes, Docker subnets and port conflicts
before proceeding. Ensure UID 65532 can traverse/read the dedicated export and
read the gateway config, and grant the same narrow recovery access to state.

Default own HTTPS uses a stable seller-owned DNS-only hostname, inbound TCP 443
and a valid certificate. Keep the manually supplied key in protected local
storage only the reverse proxy can read. Apply the ingress controls below
before starting services. From the directory holding the verified archive and
extracted kit, set the following options with your local paths.

```sh
# First pairing only. For recovery set STATE_VOLUME to the existing name instead.
STATE_VOLUME=aim-gateway-state
docker volume create "$STATE_VOLUME"

set -- --release-tag "$TAG" --manifest "$PWD/kit-manifest.json" \
  --bundle "$PWD/kit-manifest.sigstore.json" --state-volume "$STATE_VOLUME" \
  --source-folder /local/export --gateway-config /local/gateway.toml \
  --door-hostname data.example.org --certificate /local/server.pem \
  --private-key /local/server.key
sh kit/install-kit/install.sh config "$@"
sh kit/install-kit/install.sh pair "$@"
sh kit/install-kit/install.sh up "$@"
sh kit/install-kit/install.sh restart "$@"
```

For example, from PowerShell in the same directory,
`pwsh -File kit/install-kit/install.ps1 -ServingDistro Ubuntu -Action pair`
takes the same `--release-tag`, manifest and local kit options after the
action. Open a terminal for pairing. The launcher stops the serving gateway,
checks for another volume writer, and invokes
`docker compose run --rm -it aim-gateway pair` with the signed configuration.
Request a code on ai.market only when ready to enter it in the masked prompt.
Keep the code out of shell arguments, environment variables, files, transcripts
and reports. If a pair attempt is interrupted, retry with the same volume so it
can recover the saved identity. For an already paired volume, proceed directly
to `up`. Check the outside door, control connection and verifier registration
after start, restart or repair.

### Ingress and recovery diagnostics

Both door profiles forward `/.well-known/aim-gateway`, `/v1/files/` and
`/v1/synthetic/` over the same route. Preserve the signed headers, the whole
query string, and Range/Content-Range. Disable cache, redirects, transforms
(including compression or content rewriting), access logs that record signed
queries, and login or challenge pages on all three paths at the edge and origin.
For a provider terminating TLS in front of own HTTPS, configure these bypasses,
use a valid manual/provider origin certificate, and add `--provider-in-front`
with both `--acknowledge-provider-traffic` and `--acknowledge-provider-plan`.
Keep gateway port 8080 private.

Before starting the manual or ACME reverse proxy, IT must deny new outbound flows from its
ingress bridge while allowing established replies to inbound 443. On a Linux
Docker host using the iptables backend, identify the actual ingress bridge and
install persistent REJECT rules equivalent to the following. Insert the general
rule first so the TCP-specific rule ends up ahead of it in each chain:

```sh
iptables -I DOCKER-USER -i <ingress-bridge> -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable
iptables -I DOCKER-USER -i <ingress-bridge> -p tcp -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
iptables -I INPUT -i <ingress-bridge> -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable
iptables -I INPUT -i <ingress-bridge> -p tcp -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
# If IPv6 is enabled, apply the same policy there too:
ip6tables -I DOCKER-USER -i <ingress-bridge> -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited
ip6tables -I DOCKER-USER -i <ingress-bridge> -p tcp -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
ip6tables -I INPUT -i <ingress-bridge> -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited
ip6tables -I INPUT -i <ingress-bridge> -p tcp -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
```

`DOCKER-USER` covers forwarded traffic; `INPUT` covers connections to the Docker
host itself, including bridge gateway addresses and host services. Install both
before broader accept rules and retain established replies to inbound 443.
For an nftables backend, use equivalent bridge-scoped input/forward rules with
`reject with tcp reset` for TCP and `reject with icmp type port-unreachable` /
`reject with icmpv6 type admin-prohibited` for other IPv4/IPv6 traffic.
These spellings are documented in the [upstream nftables manual](https://www.netfilter.org/projects/nftables/manpage.html);
the exact nftables version and rule load/reboot receipts still belong in V1.
REJECT supplies positive, attributable evidence: TCP connection refusal or an
ICMP unreachable received by the connected UDP probe. A silent DROP cannot
satisfy these diagnostics; an uncorrelated timeout remains inconclusive and
blocks setup. Gate 2 §8 restricts destinations but does not require silent DROP:
“Reverse-proxy outbound is only the configured ACME directory/service endpoints
and required DNS resolver, explicitly pinned/configured per release”.
Do not substitute a public interface for the bridge. The gateway remains single-homed on its internal
network; the door can reach it there. This host rule is an explicit IT action,
not performed by preflight. No-masquerade alone does not deny routed private
networks. On Windows 11 Home/WSL2 with Docker Desktop Linux containers, the same
bridge-scoped forwarding and host-input REJECT policy belongs in the Linux VM
that owns Docker's bridges. `DOCKER-USER`/`INPUT` (or the nftables equivalents)
there enforce the policy; Windows Defender Firewall or rules in an unrelated
serving WSL distribution do not establish this container boundary. IT must apply
and persist the policy explicitly, without a host agent. **UNVERIFIED on Windows:**
this change has no clean Windows host receipt for locating/configuring that
Docker Desktop VM boundary, supported persistent rule installation, ICMP delivery,
or policy survival across Docker Desktop/WSL2/host restart. V1 must establish
those steps and minimum versions before release approval. Do not start service
until enforcement is in place.

Both profiles set the gateway and door's sole DNS upstream to `127.0.0.1`.
On user-defined Docker networks, `/etc/resolv.conf` can name Docker's embedded
resolver, `127.0.0.11`, which returns SERVFAIL when that upstream is closed.
The launcher inspects **each namespace owner's** `HostConfig.Dns`, requires exactly
`["127.0.0.1"]`, and passes that inspected upstream into its namespace probe.
A complete matching SERVFAIL from `127.0.0.11` counts only when a separate
connected-UDP query from that same namespace to the configured upstream on port
53 receives kernel ECONNREFUSED (ICMP port unreachable) or EACCES (administrative
prohibition) after attempting to send the query. A connect-time refusal, a DNS
answer from the upstream, silent loss, bare send permission error, or host/network
routing failure cannot corroborate it. The loopback refusal establishes closure
in the probed container namespace only. It does not establish which namespace
Docker uses to forward to a loopback upstream, or host forwarding enforcement.
No per-container namespace root step, firewall mutation or restart watcher is
required.

The evidence path is the same on Linux Engine and Docker Desktop/WSL2: an
unprivileged helper joins the inspected gateway or door network namespace,
queries the embedded resolver, and queries that namespace's loopback upstream.
Closure of loopback port 53 normally supplies its own kernel refusal; the host
REJECT rules above supply refusal/prohibition for probes that cross the ingress
bridge. Gateway AIM DNS resolution stays in the allow-only CONNECT proxy;
ACME resolution stays in its separate CA proxy. Neither namespace needs direct
UDP DNS. Every public/helper UDP target is still probed independently, so the
embedded-resolver fallback does not replace host-boundary UDP coverage.
V1 must demonstrate both pass markers on a clean Linux host with only the host
rules, repeat after gateway/door recreation, and repeat on Windows Docker Desktop.
Use the delivered launcher with `--start-probes`, exercising its inspected
`--dns-upstream`, `--door-hostname` and `DOOR_HOSTNAME` binding, and capture both
printed markers. Also test Linux with a host resolver listening on `127.0.0.1:53`
and the door attached to its real gateway and non-internal `door-ingress`
networks. Record whether Docker forwards from the host namespace; require the
door marker to stay absent when that resolver can answer the query, including
when it returns SERVFAIL. A Caddy-only internal-network harness does not cover
these cases. Those full-kit/restart and host-resolver receipts remain
**UNVERIFIED**; offline fixtures do not certify them. Keep helpers at UID 65532
with zero capabilities and no host sockets.

Both reverse proxy modes need external `curl` reachability on host 443 and negative direct
TCP/DNS tests from the actual door namespace. `--start-probes` requires
`--gateway-container`, `--door-container` and `--door-hostname <stable-hostname>`
in both manual and ACME modes. For the manual profile, use a hostname present
in the certificate's names for `--door-hostname` and `DOOR_HOSTNAME`.
The launcher checks that the signed door is
running on the gateway network, then joins each namespace separately. The bundled probes cover the own-HTTPS namespace checks. An absent
helper is never a denial receipt. On the already-inspected door, refusal of a
closed listener on 3128/8080 proves that listener unavailable. Port 8443 must
complete a TLS handshake and present a server certificate (certificate trust is not required
for this protocol check). It connects to `172.30.196.4:8443` while sending the
configured door hostname as TLS SNI; an IP literal would omit SNI and can prevent
Caddy from selecting the hostname-only certificate. The launcher requires the
inspected door's `DOOR_HOSTNAME` to match the selected hostname. Attribution assumes that `172.30.196.4` remains the
address of the door inspected at preflight and that traffic is not redirected
between inspection and the probe. The 8443 check proves denial only for that
inspected address under this assumption; it does not authenticate the door's
identity. Certificate pinning is not part of this protocol check. CONNECT is then
sent inside TLS: a final non-2xx HTTP response or a clean TLS close before any
response bytes proves denial. The ACME listener has an explicit 403 fallback
for unmatched authorities; otherwise Caddy can return an empty default 200 for
a forbidden CONNECT host without opening a tunnel, blocking the diagnostic.
Every response must have a strict HTTP/1.0 or HTTP/1.1 status line and a complete
CRLF-terminated header section with valid token field names and field values,
limited to 64 fields and 4096 header bytes per response. Framing must also be
valid: Content-Length values must be non-negative decimal integers with all
repetitions (including comma lists) identical in value. Conflicting/invalid
lengths, Content-Length with Transfer-Encoding, and unsupported transfer codings
are inconclusive. Only a single `chunked` transfer coding on HTTP/1.1 is supported;
framing fields on 1xx/204 responses are rejected. This validation applies
to informational and final responses on both plaintext and TLS CONNECT paths,
including the allowed route. Informational 1xx responses are read through to a
final status under the same read deadline, with at most five informational
responses accepted. Protocol switching (101) is inconclusive. A close or timeout
after a 1xx without a final status, or exceeding that limit, is inconclusive.
EOF/reset before the handshake, missing certificates, timeouts, unclean TLS
closes, and malformed or incomplete replies remain inconclusive; every CONNECT
2xx on any forbidden path fails the negative check. All negative probes use
`True` for denied, `False` for reached, and `None` for inconclusive; every required
probe must return exactly `True` before either namespace prints a pass marker.
Direct TCP probes in both namespaces require an explicit connection refusal.
The gateway's internal network has no default internet route, so direct TCP
and DNS can instead produce kernel ENETUNREACH: this counts only when the
same namespace's read-only `/proc/net/route` also confirms no IPv4 route to
that exact target. A matching route, unreadable/malformed route table, other
routing error, timeout, reset or other transport failure remains inconclusive.
DNS probes require a complete, matching standard response from the queried peer,
with the expected transaction ID and question. NXDOMAIN or REFUSED without
answers, or NOERROR/NODATA with an IN SOA in the authority section whose owner
equals the query name or an ancestor at a DNS label boundary (including root),
proves DNS denial. An unrelated zone's SOA is inconclusive. A referral (NS authority without SOA) or an empty NOERROR reply is
inconclusive. A matching positive A answer
(including a CNAME chain) fails the negative check. Malformed, truncated, unrelated
or unsupported DNS replies are inconclusive. An explicit connected-UDP refusal
or administrative prohibition received after sending the query also proves denial.
Post-send EHOSTUNREACH/ENETUNREACH are inconclusive: a router with a dead uplink
can produce them without an isolation rule.
Corroborated kernel no-route evidence as above also proves denial. Timeouts
and other transport failures remain inconclusive. Every nameserver
entry in resolv.conf is tested, including IPv6 and scoped IPv6 addresses, using
its address family. An invalid or unprobeable entry blocks the namespace pass.
The allow-only Squid proxy requires a complete, valid final 403/405/407 for
denial; 3xx, 5xx and other non-2xx responses are inconclusive because they can
reflect attempted forwarding. Inspected door plaintext listeners retain their
reviewed semantics: an explicit connection refusal or a complete valid final
non-2xx response proves denial. All CONNECT 2xx responses fail the negative check.
V2 must add explicit connector presence and its own namespace tests before enabling that optional profile. Denial probes
are diagnostic coverage, not a proof of all firewall rules. V1 must also test
host/daemon restart, ingress and persistent outbound enforcement, including
denied connections to a controlled host listener through INPUT and to a routed
destination through DOCKER-USER, while inbound 443 replies still work. The ingress
subnet `172.30.198.0/29` and ACME subnet `172.30.197.0/29` need the same separate
Docker-network/host-route conflict review as the gateway subnet.

### Optional TLS-ALPN-01 and named tunnel profiles

If the manifest lists `own-https-acme`, use
`--certificate-mode acme --acme-state-volume <existing-certificate-volume>`
in place of `--certificate` and `--private-key`. IT must prepare the separate
persistent certificate volume with UID 65532 write access. The proxy uses
TLS-ALPN-01 on TCP 443, with a separate CONNECT proxy that only allows
`acme-v02.api.letsencrypt.org:443` and resolves through 1.1.1.1. Keep the
certificate volume across restarts. Stop if the CA needs another endpoint.
For the manual certificate, `preflight.sh --report --certificate /local/server.pem`
uses OpenSSL to flag expiry within 14 days.

If the manifest lists `cloudflare-named`, the seller confirms separately that
the provider can see the file bytes and that the intended plan permits delivery.
Use a named tunnel and stable DNS hostname in the same seller-owned account.
Copy `kit/install-kit/cloudflare-named/config.yaml` outside the kit. Replace
the all-zero tunnel UUID and `downloads.example.invalid` with the seller's UUID
and hostname. Retain the remaining route and credential mount settings exactly.
Use a protected credential file that UID 65532 can read. Pass its local path
only. Replace the manual certificate arguments with the following options.

```sh
--door-profile cloudflare-named --tunnel-id <named-tunnel-uuid> \
--tunnel-config /local/cloudflared.yaml --tunnel-credential-file /local/tunnel.json \
--acknowledge-provider-traffic --acknowledge-provider-plan
```

Use the reviewed account and zone rules from V2/V3/V5. Bypass caching, login,
challenges and transforms on the whole door hostname. Preserve signed headers,
query and Range, and retain the same hostname and tunnel credentials when
restarting. Keep quick tunnels out of the installation. Apply the tested minimal
connector egress policy before activating this profile. If corporate policy
prevents the connector from operating, switch to approved own HTTPS and rerun
the full outside checks. If TLS inspection breaks AIM control, request an
inspection exemption for ai.market. Keep TLS verification and pins in force.
The conditional Squid upstream profile remains unsupported pending V4.

### Local diagnostics and acceptance receipts

Use the verified per-release files and `$TAG` from the verification procedure.
These explicitly requested diagnostics start only the selected helper. Use
an isolated acceptance host and sanitized private evidence. The filesystem
probes cover source access and state writes separately. For a fresh state
volume, run the write check after the pinned gateway has initialized the volume.

```sh
sh kit/install-kit/preflight.sh --report --check-source --source-folder /local/export \
  --manifest kit-manifest.json --bundle kit-manifest.sigstore.json --release-tag "$TAG"
sh kit/install-kit/preflight.sh --report --check-state-write --state-volume "$STATE_VOLUME" \
  --manifest kit-manifest.json --bundle kit-manifest.sigstore.json --release-tag "$TAG"
sh kit/install-kit/preflight.sh --report --start-probes \
  --manifest kit-manifest.json --bundle kit-manifest.sigstore.json --release-tag "$TAG" \
  --gateway-container isolated-test-gateway --door-container isolated-test-door \
  --door-hostname data.example.org
```

The probe shares `--network container:<actual-gateway>` and keeps UID 65532,
read-only root, dropped capabilities and no-new-privileges. It mounts only its
own diagnostic script. It requires diagnostic-process AIM CONNECT plus normal TLS hostname/chain
verification, then denies public DNS, direct TCP, arbitrary CONNECT, wrong-port
CONNECT, DNS recursion and forward-proxy attempts through the door helpers.
CONNECT reads a complete status line bounded to 4096 bytes and a total deadline.
Every 2xx is open (a failed negative check); only explicit 403/405/407 denials
prove denial. Malformed, partial, disconnected and other ambiguous replies are
inconclusive. Aggregate `egress` stays unknown even when all negative checks
pass, because diagnostic TLS does not prove the gateway's own control operation.
Fixed results contain no addresses, paths, secrets or logs. Missing helper
images fail without a pull. Cleanup attempts removal even on timeout. This is
finite negative coverage, not proof of all routing, live pinned control,
server canary correlation or helper-namespace isolation. Capture those separate
receipts, including proxy ACME/DNS-only outbound, in check 8.

### Restart, rollback and uninstall

After a host reboot, sign in and start Docker where required. The serving
containers use `restart: unless-stopped`. For a deliberate stop or Docker
recovery, use the same verified release and options with `up`, then confirm
the original identity, hostname and published door. Use `restart` to restart
the gateway service on the current release. If a door profile changes, stop
the previous profile before starting the new one and run outside verification.

To roll back, first verify that the previous signed kit reads the retained
state format, uses a compatible backend, and retains the required worker
registration. Stop the current kit with `sh kit/install-kit/install.sh stop "$@"`
using its original options. Restore the release pointer to the previous
compatible signed kit, including its original image digest, manifest,
signature and guide URLs. Verify and extract that kit in a fresh directory.
Use the same gateway volume, hostname, saved pins, identity, local config and
door certificate or named tunnel. Start it with the previous kit's `up` and
verify the outside routes and verifier registration. Pairing is unnecessary
for a completed volume. For uninstall, stop the kit and retain the volume
and local settings for recovery. Never run `docker compose down -v`.

Static tests and a candidate signature do not establish platform or download
acceptance. Keep the clean-host checks, unaided seller journey, full outside
fault tests and distinct buyer download pending until their exact candidate
receipts exist. Reports record the selected checks with UTC times. Treat
unknown results as unresolved and keep host paths, state and credentials out
of shared evidence.
