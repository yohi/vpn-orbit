# Tokyo VPN E2E — sing-box / Verified Pool

Goal: turn on sing-box MT on iPhone/iPad without selecting a VPN server and obtain a Tokyo-classified IPv4 exit. No separate design/review loop is required to try this path.

This is an additive implementation, not a replacement or resolution of Issue #9 or PR #12. The legacy fixed-pair Worker, approval pins, deployment workflow, and privileged Stage 1 remain unchanged. Use a separate Worker and KV namespace for this experiment. No live probe, deployment, or device test is authorized by this commit.

## Flow

```mermaid
flowchart TD
    A[VPN Gate JP CSV] --> B[Rank ingress GeoIP]
    B --> C[Unprivileged sing-box internal stack]
    C --> D[Authenticated loopback SOCKS HTTPS]
    D --> E[Observed Tokyo egress]
    E --> F[Compatible 2-5 distinct remotes]
    F --> G[Private profile.json and pool.json]
    G --> H[Dedicated Workers KV]
    H --> I[Read-only authenticated Worker]
    I --> J[sing-box MT Remote Profile]
```

## Environment (Owner prepares)

- Linux dedicated disposable VM or equivalent isolated test host; unprivileged user, no existing VPN, stable direct IPv4. No root, host route modifications, system proxy changes or privileged namespace setup in this CLI.
- sing-box 1.14+ build supporting openvpn-client, Python 3.11+, curl, Node.js 20+ for Worker tests.
- IPAPI_IS_API_KEY supplied privately in environment; never commit it. Confirm free-plan limits separately.
- One operator/producer at a time. Approval applies to the new bounded candidate batch, not a replay of the unknown legacy attempt in Issue #9.
- Separate Worker/KV and scoped Cloudflare credentials, if publishing. Do not reuse/overwrite existing production resources. Do not put credentials or generated profiles in CI logs, GitHub, or chat.
- Approve publication of the exact public shared VPN Gate key material before enabling it. Do not use personal client certificates/keys or credentials.

## Offline first

```sh
python3 -m unittest discover -s tests -v
(cd worker && npm test)
sing-box version
```

## One explicitly approved live batch

From the repo root, after environment preparation and a new explicit Owner decision for live probes:

```sh
umask 077
read -rsp 'GeoIP API key: ' IPAPI_IS_API_KEY; echo
export IPAPI_IS_API_KEY
python3 -m vpn_orbit.tokyo_e2e --live \
  --max-candidates 20 --max-servers 5 --timeout 60 \
  --output-dir "$HOME/vpn-orbit-e2e-$(date +%s)"
unset IPAPI_IS_API_KEY
```

Use a new directory outside the repository. Ingress Tokyo only prioritizes candidates; actual exit IP must be observed through the authenticated loopback proxy, differ from the direct baseline, and GeoIP must return Tokyo. The stopped-proxy negative control must fail, and the direct baseline must remain the same before profile generation. This proves neither general leak prevention nor device-level routing. A candidate timeout includes the config check and connection attempts; short cleanup and GeoIP calls may add time. At most 30 distinct candidates, sequentially. The first 60 distinct catalog IPs are GeoIP-ranked. The existing strict converter and exact TLS compatibility group are reused. No CA union. No automatic direct fallback or profile output from fewer than two compatible verified remotes.

The output JSON is checked with sing-box and saved with mode 0600. Linux verification uses the internal stack, not the iOS TUN. A successful check is not proof of iOS connection or failover. One successful candidate is PARTIAL and produces no multi-remote profile.

## Remote Profile preparation and delivery

For an approved publishing batch, add --prepare-publication to the same CLI invocation. If selected profiles contain inline shared keys, also add --allow-public-client-keys only after confirming all selected key material is public and authorizing its distribution. A refusal does not invalidate the local profile. The local pool.json contains the full profile (including any public shared keys) and per-remote observed egress/time. It must stay private. The oldest observation determines the snapshot age; failed batches must never refresh its timestamp.

The new Worker src/verified-pool.mjs is read-only. It trusts the restricted KV writer to produce genuine observations; it checks schema, age, matching remotes, key policy, exact iOS config shape and authentication. It does not independently measure GeoIP or sign observations. Missing, expired, or invalid pool returns 503. The old fixed-pair Worker and profile-v1 key are unchanged.

Prepare a new deployment from worker/wrangler.pool.example.jsonc (a nonfunctional template). Use a separate manual GitHub Actions deployment for the new Worker after environment setup and approval; this change intentionally contains no deploy workflow or dispatch. Bind a dedicated VERIFIED_POOL_KV namespace and separate PROFILE_ACCESS_TOKEN secret (64 hex). ALLOW_PUBLIC_CLIENT_KEYS defaults to false and must be explicitly enabled only for approved public material. Do not enable request URL logging for token-bearing profile URLs.

For an authorized initial KV publication from the external producer, using the dedicated namespace and scoped credential:

```sh
# POOL_FILE is the new private pool.json; POOL_KV_ID is the dedicated namespace ID.
# Set ALLOW_PUBLIC_CLIENT_KEYS=true only if approved and configured on Worker.
node worker/scripts/validate-pool.mjs "$POOL_FILE" &&
  npx --yes wrangler@4.161.0 kv key put verified-tokyo-pool-v1 \
    --path "$POOL_FILE" --namespace-id "$POOL_KV_ID" --remote
```

No HTTP upload endpoint. No failed/partial batch overwrites the previous pool. Use a single writer; KV is eventually consistent. The snapshot expires after 2 hours, and cached profiles on iOS are not revoked by a 503. Later schedule the producer in the prepared environment, with no overlapping executions, retaining last valid snapshot only until expiry. Scheduling, automated deployment, and credential provisioning are not implemented in this change.

## Device acceptance (Owner)

1. Import the authenticated Remote Profile URL in sing-box MT: https://YOUR-NEW-WORKER.workers.dev/profile.json?token=YOUR-TOKEN. Keep URL private.
2. Switch VPN ON without choosing a server; confirm observed IPv4 is Tokyo using the target app and an IP check.
3. Test initial connection retry with an unavailable first candidate in a separately controlled test profile. Distinguish startup retry from recovery of a previously established connection.
4. Record actual results for refresh while connected, network transition, IPv6/DNS and direct leakage independently. Never infer from Linux proxy verification.

Stop at Human Owner Checkpoint after this acceptance attempt. No automatic review cycle, merge, production deployment, or follow-on task. If the result is not verified, report the observed stage and limitations. Real success depends on the live catalog and sing-box/iOS behavior.

References: https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/ ; https://sing-box.sagernet.org/configuration/inbound/mixed/ ; https://developers.cloudflare.com/kv/reference/kv-commands/
