# Configuration

The server reads environment variables at startup; restart it to change them.
It does not load `.env` itself. The examples show how to supply a protected
file through a shell or Docker Compose. Missing required values and numbers below
their minimum fail startup. Controller connections are lazy, so liveness does not
prove that a controller is reachable.

Controller credentials are environment-injected and never selected by tool
input. Selected controller response
fields and error details are returned faithfully. See
[Connecting a client](transports.md#access-and-limits).

## Runtime and listener

| Variable | Default | Accepted values or meaning |
| --- | --- | --- |
| `UNIFI_MCP_SURFACE` | `network` | `network` or `protect`; one application per process |
| `UNIFI_MCP_HOST` | Gateway: `0.0.0.0`; direct HTTP: `127.0.0.1` | Bind address; ignored by stdio |
| `UNIFI_MCP_PORT` | `8000` | Integer from 1 to 65535 |
| `UNIFI_MCP_LOG_LEVEL` | `info` | Tracing filter; logs go to stderr. At `debug` and `trace` the MCP library logs complete requests and results |
| `UNIFI_MCP_REQUEST_TIMEOUT_SECONDS` | `30` | Request/tool deadline in seconds |
| `UNIFI_MCP_MAX_CONCURRENT_REQUESTS` | `32` | Concurrent request/tool work, including approval page requests |
| `UNIFI_MCP_MAX_BODY_BYTES` | `1048576` | Request bytes; includes newline framing in stdio |
| `UNIFI_MCP_EVENT_SCAN_ROWS` | `1000` | Newest system-log rows that `events_search` and `clients_context` read in one call |
| `UNIFI_MCP_MAX_RESPONSE_BYTES` | `8388608` | Largest controller answer the server holds in memory. A larger one is refused with an error that names this setting. It is also the highest `maxBytes` of `protect_updates` |

Every number must be at least 1. For what a tool result can leave out,
see [response bounds](architecture.md#response-bounds). A confirmed mutation can
have taken effect before a timeout; check controller state before another action.
The healthcheck reads only listener coordinates and needs no credentials.

## Independent clients

| Variable | Default | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_HTTP_BEARER_CURRENT` | Required for direct HTTP | Dedicated bearer, at least 32 bytes, no whitespace; never reuse a controller key |
| `UNIFI_MCP_HTTP_BEARER_PREVIOUS` | Unset | Optional old bearer during rotation |
| `UNIFI_MCP_ALLOWED_HOSTS` | Direct HTTP: localhost, 127.0.0.1 and [::1], with and without the configured port | Comma-separated exact Host values; configure the proxy hostname for remote access |
| `UNIFI_MCP_ALLOWED_ORIGINS` | Empty | Comma-separated trusted Origin values; any supplied Origin is rejected unless listed |

Stdio requires no incoming bearer. Direct HTTP uses fixed, preconfigured
bearer authentication; it has no OAuth discovery endpoint. Its local socket is
plaintext: remote access needs HTTPS termination and a restricted proxy-to-server
connection. See [HTTP setup](transports.md#direct-streamable-http).

## Controller

A Network process reads these variables; a Protect process ignores them.
Obtain an application Integration API key and a dedicated local account as
explained in [compatibility](compatibility.md#connection-and-permission-requirements).

| Variable | Default or requirement | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_CONTROLLER_URL` | Required | Console origin, such as `https://console.example.net` |
| `UNIFI_MCP_CONTROLLER_API_KEY` | Required | Network Integration key, sent as `X-API-KEY` |
| `UNIFI_MCP_CONTROLLER_USERNAME` | Required | Dedicated local account for the legacy API |
| `UNIFI_MCP_CONTROLLER_PASSWORD` | Required | Local account password |
| `UNIFI_MCP_CONTROLLER_NAME` | `unifi` | Operator label in results |
| `UNIFI_MCP_CONTROLLER_SITE` | `default` | Legacy site short name; no `/`, `.` or `..` path segments |
| `UNIFI_MCP_CONTROLLER_TIMEOUT_SECONDS` | `15` | Each upstream request in seconds |
| `UNIFI_MCP_CONTROLLER_TLS` | `system` | `system`, `custom-ca`, `pinned`, or `accept-invalid` |
| `UNIFI_MCP_CONTROLLER_CA_FILE` | Required with `custom-ca` | Readable PEM bundle |
| `UNIFI_MCP_CONTROLLER_CERT_SHA256` | Required with `pinned` | Comma-separated SHA-256 certificate fingerprints |

## Protect

A Protect process reads these variables; a Network process ignores them.
The URL may be the same physical console as Network, but the key must belong
to Protect. Its TLS settings are configured separately.

| Variable | Default or requirement | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_PROTECT_URL` | Required | Protect console origin |
| `UNIFI_MCP_PROTECT_API_KEY` | Required | Protect Integration key, sent as `X-API-Key` |
| `UNIFI_MCP_PROTECT_USERNAME` | Unset | Optional dedicated local account for enrichment and historical events |
| `UNIFI_MCP_PROTECT_PASSWORD` | Required with username | The account password; supplying only one of the pair fails startup |
| `UNIFI_MCP_PROTECT_NAME` | `protect` | Operator label in results |
| `UNIFI_MCP_PROTECT_TIMEOUT_SECONDS` | `15` | Each upstream request in seconds |
| `UNIFI_MCP_PROTECT_TLS` | `system` | Same TLS modes as Network |
| `UNIFI_MCP_PROTECT_CA_FILE` | Required with `custom-ca` | Readable PEM bundle |
| `UNIFI_MCP_PROTECT_CERT_SHA256` | Required with `pinned` | Fingerprints of the Protect console certificate |

The key alone supports basic camera and recorder inventory. A local account
adds hardware, firmware, recording, connection, recorder health and storage
facts where available, and enables `protect_events` and
`protect_event_thumbnail`. Without that session,
unsupported enrichment filters fail explicitly instead of returning a partial
match. See the [tool reference](tool-surface.md).

## Controller URL rules

Supply only an origin: scheme, hostname or IP, and optional port. API paths
are built by the clients. Paths other than `/`, query strings, fragments and
userinfo are rejected. HTTPS is required except for loopback HTTP, which is
used by local test fakes. A cloud Site Manager URL is not a substitute for the
local application API.

## TLS modes

| Mode | Behavior |
| --- | --- |
| `system` | Validate the certificate chain and hostname against system roots |
| `custom-ca` | Validate with the supplied PEM bundle; the certificate must still cover the requested hostname/IP |
| `pinned` | Require HTTPS and an exact SHA-256 fingerprint of the presented certificate; replaces chain/hostname validation |
| `accept-invalid` | Disable certificate validation; an intercepted connection can disclose controller credentials |

Prefer a trusted certificate or custom CA. For a self-signed certificate whose
name does not match the address, pinning can identify the certificate directly.
An unknown mode fails startup. Pinning requires the digest of the certificate,
not its public key. Colons and whitespace in the fingerprint are accepted.

To inspect the certificate presented by a console, replace `HOST` with its
address:

```sh
openssl s_client -connect HOST:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2
```

This command alone does not establish trust: an interceptor can present a
different certificate. Compare the fingerprint with the console through an
already trusted administrative session or a trusted physical/local path before
configuring it. A second untrusted network observation is not independent proof.
If the readings disagree, resolve that difference before accepting a pin.

A legitimate certificate replacement requires a new pin. You can list old and
new fingerprints during a planned rotation, then remove the old one. For Docker
`custom-ca`, add a read-only mount for the bundle and set the corresponding
`*_CA_FILE` to its path inside the container; the Compose examples do not mount
host trust files automatically.

Compose forwards only the environment settings listed in its service block.
Add an entry there when overriding another setting from the tables above.

## Gateway ingress

These settings apply only to `--transport gateway`, which remains the default.
Every `/mcp` request in gateway mode requires either the gateway's shared
key (the rotating bearer) or, when [Authentik tokens](#authentik-tokens-optional)
are enabled, a verified Authentik access token. Network membership alone does
not grant access.

| Variable | Requirement | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_GATEWAY_BEARER_CURRENT` | Required | Gateway service bearer, at least 32 bytes and no whitespace |
| `UNIFI_MCP_GATEWAY_BEARER_PREVIOUS` | Optional | Previous bearer during rotation |

All requests that use the shared key count as a single caller named
`shared-key`, including for human approval.

Each accepted request logs one `gateway login accepted` event at the `info`
level. The event includes `user` (the verified `sub`, or `shared-key`) and, for
an Authentik token that has one, `program` (the token's `act.act.sub`).

Each refused request logs one `gateway login refused` warning with its
`reason`, and the 401 body carries the same `reason`: a missing or unreadable
header, a host or origin that is not listed, a wrong shared key, or the failed
token check, such as an expired token, a wrong audience or actor, or a signing
key that could not be fetched and why. The token itself is never included.

Each failed tool call logs a `tool call failed` warning with the tool name and the
full error. Each request that the controller rejects or that does not reach it logs
a warning with the status and body or the cause, also when the tool call succeeds.

Gateway Host defaults are the selected service name (`unifi-mcp` or
`unifi-protect-mcp`), that name with port 8000, localhost, and 127.0.0.1. Override
`UNIFI_MCP_ALLOWED_HOSTS` when the Host header differs. The Origin allowlist is
empty by default in both HTTP modes.

### Authentik tokens (optional)

A gateway such as Tyk can exchange the caller's token at Authentik and send the
resulting access token as the bearer. Set all four variables to accept such
tokens, or none of them to keep only the shared key path. A partial set, a value with surrounding
whitespace, or an unreadable value stops the server at startup. The
same variables apply to both surfaces; each deployment sets its own values.

| Variable | Requirement | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_AUTHENTIK_ISSUER` | Optional | Exact `iss`, including any trailing slash |
| `UNIFI_MCP_AUTHENTIK_JWKS_URL` | Optional | Authentik provider JWKS URL; HTTPS only, with no user information, query, or fragment |
| `UNIFI_MCP_AUTHENTIK_AUDIENCE` | Optional | Value the token's `aud` must contain: the Authentik provider's client ID, which the intended setup sets to this deployment's canonical MCP URL |
| `UNIFI_MCP_AUTHENTIK_ACTOR` | Optional | Exact outermost `act.sub` |

A bearer that exactly matches a configured gateway bearer is accepted as the
shared key. Any other bearer is accepted only when it is an RS256 token signed
by an RSA key from the Authentik JWKS, has the exact issuer, an audience
containing the configured value, an unexpired `exp` (with thirty seconds of
clock allowance; `nbf` is checked when present), a nonempty `sub`, and the
configured outermost `act.sub`. The verified `sub` becomes the caller.

Requests never fetch Authentik keys. When the four settings are present, a
background task loads the Authentik JWKS at startup and refreshes it every five
minutes, with a three-second timeout. If a fetch
fails, the server keeps running with the last key set it has (none before the first success), retries with delays doubling from one second
up to five minutes, and the static bearer path is unaffected. A key set more
than fifteen minutes old is no longer trusted, so if fetches keep failing for
fifteen minutes after the last success, the Authentik path refuses tokens until a fetch
succeeds. A token that
names an unknown key is refused and asks for one early refresh; early refreshes
start at least thirty seconds after the previous fetch attempt, and while
fetches are failing only the retry schedule starts a fetch.

### Human approval (optional)

With these settings, confirmed writes require a named person's approval on a
page served by this server at `/approval`; see
[human approval](architecture.md#human-approval). Incomplete or invalid
settings stop startup. Stdio and direct HTTP ignore these settings.

| Variable | Requirement | Meaning |
| --- | --- | --- |
| `UNIFI_MCP_HUMAN_APPROVAL_ENABLED` | Optional | `true` enables approval; default `false` |
| `UNIFI_MCP_APPROVAL_PUBLIC_URL` | Required when enabled | Public origin without a path; HTTPS, or HTTP on loopback |
| `UNIFI_MCP_APPROVAL_PROXY_BEARER` | Required when enabled | Secret added by the sign-in proxy; at least 32 visible ASCII characters |
| `UNIFI_MCP_APPROVAL_APPROVER_USERS` | Required when enabled | Comma-separated usernames allowed to decide |
| `UNIFI_MCP_APPROVAL_TRUSTED_PROXY_IPS` | Optional | Exact proxy addresses; default `127.0.0.1,::1` |
| `UNIFI_MCP_APPROVAL_PENDING_TTL_SECONDS` | Optional | Time to decide; default 900 |
| `UNIFI_MCP_APPROVAL_MAX_DURATION_SECONDS` | Optional | Longest period an approver can choose; default 86400 (1 day) |
| `UNIFI_MCP_APPROVAL_ONCE_TTL_SECONDS` | Optional | Single-approval TTL; default 300 |
| `UNIFI_MCP_APPROVAL_MAX_HELD_BYTES` | Optional | Memory all held requests may use together; default 4194304 |

Place the page behind a sign-in proxy that admits humans only, strips any
client-sent `Authorization` and `X-Authentik-Username` headers, and sets
`Authorization: Bearer <approval proxy bearer>` and the verified
`X-Authentik-Username`. It must preserve the public `Host` and browser
`Origin`. Route only `/approval` and subpaths, never `/mcp`.

Operators own deployment-specific gateway policy and secret-provider settings.
This repository supplies the executable, examples, and the manifest scaffold
from `mcp-unifi-rs --emit-gateway-manifest`. The scaffold is not a published
gateway policy; the gateway operator must complete its behavior approvals.

## Optional traffic collection

See [retained traffic collection](traffic-collection.md) for the opt-in worker,
its environment settings, persistent state, InfluxDB setup, and Grafana queries.
Collection is disabled by default and does not require a model or MCP caller.
