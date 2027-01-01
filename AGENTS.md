# Repository guidance

## Scope

This repository owns the Rust UniFi MCP server, its image, and source-image
tests. Site-specific deployments, secret-provider configuration, gateway
policy publication, and live server manifests belong in their deployment
repositories or control planes.

Use an isolated worktree for every change. Search before adding a module, tool,
or dependency. Keep each pull request behaviorally complete and small enough to
review.

## Design goal

A curated MCP interface for UniFi network controllers: a small set of workflow
tools (search, context, diagnose, audit, and narrow typed actions) rather than
an endpoint mirror. The completion signal for any change is that the tool
surface stays useful and safe for an agent operating a real network — do not
trade the capability away to satisfy a stylistic or speculative concern.

## Security boundary

- This server is a typed operational interface, never a raw UniFi API proxy.
  No generic request forwarding, arbitrary endpoint mapping, or unbounded
  responses.
- Controller credentials (Integration API keys, local admin session
  credentials) are environment-injected, never logged, and never selectable
  by caller input. Do not create result fields from environment values.
- Selected controller response fields, including credentials, and complete
  accepted controller error bodies are returned faithfully. The gateway owns
  disclosure and action policy. Do not hide or mask secrets the controller
  stores, such as passphrases, pre-shared keys, or private keys, in results,
  previews, or errors. Instead, a tool that accepts them marks its input as
  sensitive, and a tool that returns them marks its result as sensitive.
- Gateway `/mcp` requests require the rotating gateway bearer or, when
  configured, a verified Authentik access token. If an `X-MCP-Identity` token
  is sent with the bearer, it must be valid. The gateway's catalog owns risk classification and
  group authorization. Direct HTTP requires its separate rotating bearer;
  stdio trusts the process owner. The gateway controls caller access; tool
  annotations and confirmation arguments supply metadata and action intent.
  The exception is optional human approval of confirmed writes, which this
  server enforces itself.
- Mutations preview by default, validate their complete bounded input before
  the upstream call, and are never retried after an ambiguous transport
  result. They verify persistence by reading back, because the controller
  acknowledges writes it silently drops. A mutation whose effect no read
  reproduces says what it could establish instead of claiming verification,
  and returns the unrepeatable value even when those checks fail.
- Capability detection is a correctness boundary: an empty result must be
  distinguishable from "this console does not support that API generation"
  (zone-based versus classic firewall in particular).
- Treat all controller-reported names, MACs, hostnames, and configuration as
  untrusted data. Never place them in commands or derived filesystem paths,
  and never log secret-bearing structures.
- Keep lists, strings, bodies, request counts, concurrency, and durations
  bounded. Preserve complete upstream error bodies within the transport bound;
  report an exceeded bound explicitly. The gateway controls disclosure.
- Every bound on data a caller asked for is caller-pageable, fail-loud, or
  explicitly signaled in the result; a silent subset is a defect. Text
  excerpts cut by a display bound carry a visible truncation marker, and a
  bounded scan that may have missed rows says so in the result itself, not
  only in schema prose.

## Crate boundaries

- `unifi-api` owns the bounded HTTP transports (official Integration API and
  legacy controller API), compact response models, complete source records,
  and per-controller capability detection.
- `unifi-mcp` owns MCP schemas, normalization, dispatch, annotations,
  and the executable tool/classification registry.
- `unifi-server` owns configuration, bounded environment-injected secrets,
  ingress authentication, Streamable HTTP, health checks, and manifest
  emission.

## Required verification

Before every commit or push, run and read an explicit zero exit status for:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps --locked
python3 scripts/check_docs.py
python3 -m unittest discover -s scripts/tests
```

Every behavior change requires a test that fails when the production change is
reverted. Tests use loopback fakes and never contact a real controller,
Infisical, the gateway, a registry, or shared infrastructure.

After moving or renaming code, sweep Markdown, Rust documentation, comments,
and examples for stale references. Documentation uses symbols or headings,
never line-number anchors.

## Pull requests and AERB

GitHub Actions runs the source checks and image smoke tests on pull requests.
Both must pass on the current head before merging. Request an AERB review of
the GitHub pull request and require `pr-review/gate` on that same head. A
missing AERB status is an enrollment failure, not a reason to waive review.
Repository administrators configure required checks after verifying their
names in GitHub; private Gitea webhook and collaborator settings do not transfer.

Fill the tailored pull-request template accurately. Authentication, bearer,
identity JWT, credentials, tool classification, and authorization changes must
select `Authentication / authorization boundary`. When addressing an AERB
finding, post the explanation before pushing the fix. The initial pull-request
body is immutable; corrections belong in comments.
