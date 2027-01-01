# Controller compatibility

This page describes the APIs this implementation uses. It does not claim that
other APIs lack equivalent operations. Ubiquiti continues to expand its
[application APIs](https://developer.ui.com/), including documented
[Wi-Fi Broadcast reads](https://developer.ui.com/network/v10.1.84/getwifibroadcastdetails).
Those reads do not by themselves establish support for the writes implemented here.

## Connection and permission requirements

| Deployment | Required access | Current behavior and evidence |
| --- | --- | --- |
| UniFi OS console running Network | Network Integration API key and a dedicated local account for legacy routes | Uses `/proxy/network/integration/v1` and the Network application session API; both must be available for the full Network tool set |
| Standalone or self-hosted Network application | Depends on its Integration API route and local account support | Legacy login/route detection is covered by fake tests, but the Integration client still uses the UniFi OS proxy prefix; this is not a verified end-to-end standalone deployment |
| UniFi OS console running Protect | Protect Integration API key | Basic camera and recorder inventory works without a local session |
| Protect with local-session enrichment | Protect key plus a dedicated local account allowed to read the relevant application data | Adds hardware/firmware/recording/recorder details and historical events; those routes are not the public Integration API contract |
| Controller accounts requiring MFA or cloud SSO | Interactive login | Not implemented; use a dedicated local account |
| Site Manager cloud API or UniFi Access | Separate API credentials and endpoints | Not implemented |

Network and Protect may share a physical console, but each process selects one
application and reads only its credentials. Create the key for that application,
not a Site Manager cloud key. Follow Ubiquiti's application API instructions for
your installed version. The local session client accepts username/password
login; use a dedicated account and restrict its controller permissions where
possible. The gateway decides which gateway callers may invoke each tool.
The controller account's own permissions determine which upstream operations
succeed.

## Supported versions

The published route and request-schema baseline is Network v10.4.57 and Protect
v7.3.70. Loopback fixtures cover those Integration API contracts and the fixed
legacy routes. The table records earlier live read checks separately; it does
not establish that every current tool is available on those installed versions.
Standalone end-to-end deployment remains unverified. Retired event and alarm
routes are not used as fallbacks.

| Application | Version observed | Live evidence |
| --- | --- | --- |
| UniFi Network | 10.6.106 | Application version, local login, subsystem health, connected-client reads, and system-log reads/count filters checked on 2026-09-25 |
| UniFi Protect | 7.2.105 | `protect_overview` with public inventory and local-session enrichment checked on 2026-09-25 |

These checks exercise the named reads. They do not claim that every tool or
mutation has been exercised against a live controller. Automated regression
tests use loopback fakes and never change a production network.

Automated tests use loopback fakes, not live consoles. Protect fixtures record
the 7.1.87 response shape with synthetic identifiers. This verifies parsing of
that shape, not every behavior of that release or a promise about later releases.
The [Protect API documentation](https://developer.ui.com/protect/v7.2.105/gettingstarted)
and the Network API catalog are references for public endpoints. Local-session
routes require separate testing when a console upgrade changes them.

The server reports application versions and checks capabilities such as the
firewall generation. The upstream response determines route availability.
An absent endpoint, authentication failure, malformed response, and an empty
inventory are different outcomes; failures are not converted into an empty
list. File a compatibility issue with the application version, tool, and
controller error if the documented setup does not work.

## Traffic counter evidence

Traffic normalization has isolated fixtures for flat DPI application records,
legacy `by_app` tables, and wired and wireless client counters. Field contracts
are corroborated by [Unpoller's DPI models](https://github.com/unpoller/unifi/blob/master/dpi.go)
and [aiounifi's client model](https://github.com/Kane610/aiounifi/blob/master/aiounifi/models/client.py).
Bounded read-only checks on Network 10.6.106 on 2026-09-27 confirmed that
wired clients supplied `wired-tx_bytes` and `wired-rx_bytes` without the generic
byte fields. Wireless clients supplied `tx_bytes` and `rx_bytes`. A
[synthetic fixture](../crates/unifi-mcp/tests/fixtures/README.md) preserves these
field shapes with synthetic identifiers and numeric values.

The same controller returned `{"meta":{"rc":"ok"},"data":[{}]}` from
`stat/sitedpi` with `type: "by_app"`, while its DPI setting reported enabled.
The tool therefore reports unrecognized coverage, excludes the object, and
does not invent a zero-traffic application. No nonempty application response
was observed on this controller; synthetic tests cover the independently
sourced flat and `by_app` contracts without claiming live validation of them.

The legacy DPI source supplies no verified common measurement window, counter
reset interval, or WAN-only classification coverage. Empty or malformed data
cannot establish whether traffic identification is enabled. Missing fields are
never converted into measured zero traffic. The tool returns explicit coverage,
including excluded records, alongside the bounded ranking.

[Art of WiFi's client](https://github.com/Art-of-WiFi/UniFi-API-client/blob/master/src/Client.php)
exposes `stat_hourly_user` through `stat/report/hourly.user` with `rx_bytes` and
`tx_bytes`, conditional on historical retention settings. That contract does
not establish WAN-only scope. The server therefore does not substitute this
report or current connection counters for historical per-client WAN usage.
Live one-hour queries of `stat/report/hourly.user` on Network 10.6.106 returned
hourly `time`, `rx_bytes`, and `tx_bytes` values for sampled wired and wireless
clients, including fractional byte values. The requested general counters
establish historical client reporting, not WAN-only attribution. The v2
`aggregated-dashboard` response also contained client rankings and site WAN
totals, but no verified contract connected the client totals to WAN-only use;
it did not contain a `traffic_identification` report in this check.

Further read-only discovery found the Network Activity view's v2 `traffic`
endpoint, with explicit `start`, `end`, and `includeUnidentified` parameters.
It returned useful per-client and application receive/transmit counters on
Network 10.6.106. The UI describes this view as Internet activity and labels
received bytes as download and transmitted bytes as upload. `stats_query`
now uses that source for `clientWanHistory` and `dpiApplications`.

The Activity response supplies no per-client collection timestamps or retention
completeness. Its site graph is separate evidence, and its totals differ from
site WAN counters. The server reports these limitations and signed differences
without replacing missing measurements or forcing totals to agree. Legacy DPI
normalization remains available when the Activity endpoint is absent.
See [traffic source evidence](traffic-history.md) for tested requests, prerequisites,
remaining unknowns, and the distinction between useful attribution and complete
accounting. No controller configuration was changed during discovery.

## Switch port diagnostics

`devices_ports` reads one device's record from the legacy `stat/device/{mac}`
route. The official Integration API reports only each port's index, state,
connector, and speed, so it cannot supply error counters, PoE power, or optical
module readings. The field names (`port_table[].poe_power`,
`port_table[].sfp_rxpower`, and the related fields, plus the device-level
`total_max_power` and `total_used_power`) follow the long-standing legacy device
record that
[Unpoller's switch model](https://github.com/unpoller/unifi/blob/master/device.go)
and other open-source clients also read. The controller sends the measurements
as decimal strings, which the server parses to numbers.

Optical readings depend on the module and the device. Some modules and some
gateways report presence and fault flags only, and a port with no module
reports none. The tool omits what is not reported. Route availability, field
names, and units are controller results; fixtures here establish the parsing,
not a promise for every controller version.

## Backend used by each capability

| Capability | Backend used here |
| --- | --- |
| Network version, sites, device inventory/detail/statistics | Network Integration API |
| Guest authorization and its client ID resolution | Network Integration API |
| Device restart and port power cycle | Network Integration API |
| Zone-based firewall zones/policies and hotspot vouchers | Network Integration API, plus native v2 for firewall device selections |
| Official client and device inventory, networks, Wi-Fi broadcasts, ACL/DNS/traffic lists and lifecycle | Network Integration API |
| Health, connected-client context and complete diagnostic source records | Network legacy API |
| Wireless updates, client block/unblock/reconnect, device locate | Network legacy API |
| Port forwards, traffic rules/routes, historical statistics, neighboring APs | Network legacy API |
| VPN create, update, and delete (`vpn_configure`) | Network legacy API (`rest/networkconf`, and the v2 WireGuard user list for delete previews), with optional Network Integration API reads to find the record's origin and the firewall policies that reference it |
| Network event search, recent client events, overview event counts | Network v2 system-log API, using the local session |
| Protect application/recorder, cameras, other devices, users, live views, settings, actions and live updates | Protect Integration API |
| Protect hardware/firmware/recording and recorder/storage enrichment | Optional Protect local session |
| Historical Protect detections | Protect local session |

The legacy client detects UniFi OS login (`/api/auth/login`) versus standalone
login (`/api/login`). Network routes are then `/proxy/network/api/s/{site}` or
`/api/s/{site}` respectively. Rate limits and server errors do not establish a
route family. This detection applies to the legacy client only; it does not
change the Integration API prefix.

Both clients use typed, bounded responses. Neither exposes arbitrary endpoint
forwarding. See the [tool reference](tool-surface.md) for the available actions.

## Network 10.6 system logs

Network 10.6.106 returned HTTP 404 with `api.err.NotFound` for both
`stat/alarm` and `stat/event` during the live checks. `network_overview` failed
at its alarm read even though version, login, health, and client reads worked.
`list/alarm` was also rejected and is not a fallback.

The replacement is `POST /proxy/network/v2/api/site/{site}/system-log/all`.
Its request uses `timestampFrom`, `timestampTo`, `pageNumber`, `pageSize`,
and optional `severities`. Its response uses `data`, `page_number`,
`total_element_count`, and `total_page_count`. This local-session endpoint
is not part of the public Integration API contract. The live checks verified
the response shape, one-row total queries, HIGH/VERY_HIGH filtering, and
client identifiers under `parameters.CLIENT.id`. That identifier is a MAC
address for ordinary network clients, but VPN events can use other identifiers.
Event rows populate `clientMac` only for valid unicast client MAC addresses;
other events remain visible without `clientMac`.
[Unpoller's implementation](https://github.com/unpoller/unifi/blob/master/system_log.go)
provided the initial route and field reference; the installed controller's
bounded responses were the compatibility evidence.

This changes the tool contract: `network_overview` replaces `activeAlarms`
and `activeAlarmsSaturated` with `recentEvents`, containing 24-hour totals
and the counting window. High-severity history is not an outstanding alarm
count. `events_search` replaces `kind` with optional `severity`; rows expose
`category` and `severity` instead of `kind` and `subsystem`. `clients_context`
uses system logs for recent events. Retired routes are not retried.

System-log failures identify the operation in the tool error. The API logger
records the fixed endpoint name `network.system_log` and the HTTP status for
controller rejections, without response bodies, credentials, or event text.
These records use the existing process logging pipeline and can be queried
in Loki where the deployment collects the server's logs.

## Firewall generations

Ubiquiti introduced zone-based firewalling in Network 9.0 and documents a
[migration for existing configurations](https://help.ui.com/hc/en-us/articles/28223082254743-Migrating-to-Zone-Based-Firewalls-in-UniFi).
Its [requirements](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi)
include a supported gateway and Network 9.0 or later. The version alone does
not prove that migration has happened.

This server reads and updates zone-based policies. Before a generation-dependent
operation, it probes the zone endpoint. Success identifies zone-based mode; the
specific documented rejection naming zone-based firewalling identifies classic
mode. Other failures remain errors. The result is not cached across calls.

A generation-dependent read, update or delete returns the original controller
rejection when the zone-based API is unavailable.
On either generation, a narrowed `firewall_read` can still read `portForwards`,
`trafficRules`, or `trafficRoutes`. It never represents unsupported classic
rules as an empty zone-based policy list.

## Firewall writes and concurrent edits

Logging-only changes use the official PATCH route. Changing policy evaluation
uses PUT with the full policy as read and only the requested flags changed.
Unknown properties survive that round trip. An external edit between the read
and replacement can be overwritten; this implementation uses no conditional
update. The preview warns about that window. Readback reports what persisted.
Full policy authoring is available through `firewall_policies_configure`.
For device membership the server uses the [native policy interface](https://github.com/ubiquiti-community/go-unifi/blob/main/unifi/firewall_policy.generated.go)
and preserves [device selection](https://github.com/ubiquiti-community/terraform-provider-unifi/issues/575)
through `source.client_macs`. A MAC replacement requires a verified source mode.

| Selector | Source | Destination |
|---|---|---|
| Any, network, IP host, range, subnet or list, IPv6 interface id, region | Yes | Yes |
| Site-to-site VPN tunnel, VPN servers | Yes | Yes |
| Selected devices or raw MAC addresses | Yes | No verified support |
| Application and application category | No | Yes |
| Domain | [Network 11.1 schema](https://developer.ui.com/network/v11.1.61/openapi.json) | Yes |
| Ports, ranges, list or any | Yes | Yes |

The [Network 10.6 schema](https://developer.ui.com/network/v10.6.109/openapi.json)
allows inversion on IP, interface id, network, VPN server and port filters.
Source IP, network and interface id filters can also bind one MAC.
The controller decides zone and protocol compatibility. A native enum value
alone does not establish support for DEVICE or client groups.

Ordinary raw MAC edits use Integration and its public IDs. Device edits,
switches between devices and MACs, and direct membership edits use the native
route to retain controller settings. Confirmed native updates verify both
records. Creating a device policy uses a single native POST.
On native writes, changed zone, network and IP or port list references require unique matching
names in both APIs and a complete official inventory within 200 entries.
Native edits preserve unchanged VPN destinations and IPsec settings. Changing
a VPN destination or setting unencrypted-only IPsec on that route is refused
because no equivalent native representation has been verified.
Integration verifies VPN identity. For VPN destinations, a known conflicting
native selector prevents verification. An unfamiliar native selector does
not establish an equivalent VPN mapping.
Native edits can clear an IPsec restriction only when both APIs identify
encrypted-only matching.

## VPN configuration

The [official Network API](https://developer.ui.com/network/v11.1.61/openapi.json)
(checked through v11.1.61) can read VPN servers (`vpn/servers`) and site-to-site
tunnels (`vpn/site-to-site-tunnels`), but it does not support VPN writes.
Because of this, `vpn_configure` reads and writes VPN records through the local
session API: `POST rest/networkconf` to create, `PUT rest/networkconf/{id}` to
update, and `DELETE rest/networkconf/{id}` to delete. The same collection also
stores LAN and WAN networks, so the tool only creates, modifies, or deletes
records whose `purpose` is `site-vpn`, `remote-user-vpn`, or `vpn-client`.

The controller does not generate WireGuard keys: its web interface makes the
key pair in the browser and sends both `x_wireguard_private_key` and
`wireguard_public_key`, and a WireGuard server created without a key is
refused, as the
[Terraform provider documents](https://github.com/ubiquiti-community/terraform-provider-unifi/blob/main/docs/resources/vpn_server.md).
`vpn_configure` therefore generates the pair for a new WireGuard server or
client, or derives the public key from a caller's private key. Whether this
controller returns a VPN client's `wireguard_public_key` on read is not
confirmed; the create readback reports it as dropped if it does not.

Deleting a VPN record can leave records that reference it behind. A
[firsthand report from June 2026](https://www.reddit.com/r/Ubiquiti/comments/1u4uy1f/)
describes WireGuard peers that could no longer be removed after their server
was deleted, and a
[community report](https://uisp.community.ui.com/questions/9cffb9a2-f8f0-43f6-83eb-e01748b9932a)
describes policy-based routes that could no longer be edited or deleted after
their VPN client was. The official network references endpoint does not list
firewall policies or WireGuard peers, so a delete preview reads the v2
WireGuard user list (`/v2/api/site/{site}/wireguard/{id}/users`, the route the
web interface uses), the official firewall policies, and the legacy traffic
routes itself. The controller may also refuse a deletion while other records
refer to the VPN; the tool returns its complete error.

Create and delete have not yet been checked against a live controller. The
readback reports what the controller stored, and a deletion counts as
confirmed only when the controller answers the read with an empty record
list.

Each update sends a partial `PUT rest/networkconf/{id}` body containing only the
fields the caller named. Whether the controller accepts a partial body for VPN
records without clearing or defaulting other properties is still pending live
verification. The readback compares every stored property before and after the
write, so any property the controller cleared or reset is reported as an
unrequested change rather than missed.

To check whether the controller generated a record, the tool reads the official
site-to-site tunnel list (for `site-vpn`) or VPN server list (for
`remote-user-vpn`) and looks for the official record whose `id` matches the
`networkconf` record's `external_id`. On the controller checked so far, those
two values are equal. That record's `metadata.origin` is `USER_DEFINED` or
`DERIVED`, and a derived record can also name its `source`, such as `SDWAN`.
Because the official API has no VPN client list, a `vpn-client` record's origin
is always unknown.

The origin lookup scans at most 1000 official records and has at most three
seconds to finish, never more than the call has left after reserving time for
the response. A preview looks it up before answering; a confirmed update looks
it up only after the write and its readback, so it never takes time the
verification needs. It checks each page as it arrives, so a match is kept even
if a later page fails, and it stops with a reason if a page does not start at
the offset it asked for. If it fails, times out, or finds no match, the result
reports that the origin is unknown and why, and the update is still allowed. A
record is also marked as controller-generated if its `vpn_type` is `auto`,
`uid-server`, or starts with `sdwan-`.

The controller's own field definitions, published in
[go-unifi](https://github.com/ubiquiti-community/go-unifi/blob/main/unifi/network.generated.go),
serve as the reference for typed field names, not as lists of allowed values.
A live IPsec record had no `ipsec_profile` at all while holding explicit IKE
and ESP values, and it held both the generic `ipsec_dh_group` and
`ipsec_ike_dh_group`. Older records can hold only the generic
`ipsec_encryption`, `ipsec_hash`, and `ipsec_dh_group`. The tool writes each
value to the exact field the caller names.

## Sites

One Network process addresses one configured legacy site name, defaulting to
`default`. Integration calls resolve the corresponding opaque site ID by its
internal reference. If no reference matches and the controller reports exactly
one site, the Integration client uses that sole site. Legacy calls continue to
use the configured name. Consequently, a wrong name can fail legacy reads even
when an Integration read succeeds. On a multi-site controller, no matching site
is an error. See [configuration](configuration.md#controller).
