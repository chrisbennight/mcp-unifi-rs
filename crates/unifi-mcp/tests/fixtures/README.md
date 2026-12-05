# Test fixtures

`network_10_6_106_traffic.json` preserves selected traffic field names, types,
and absence from bounded read-only checks of Network 10.6.106 on 2026-09-27.
MAC addresses and all client numeric values are synthetic. Unrelated fields
are omitted. The fixture is a projection, not a complete controller response.

The wired sample has only `wired-tx_bytes` and `wired-rx_bytes`; the wireless
sample has `tx_bytes` and `rx_bytes`. The observed DPI response was exactly
`{"meta":{"rc":"ok"},"data":[{}]}`. A separate read reported DPI enabled,
so the empty object is not evidence that traffic identification is disabled.
No nonempty application response was observed; the other diagnostic tests
cover independently sourced flat and `by_app` contracts with synthetic data.

Tests serve these fixtures on loopback and never query a live controller.

`network_10_6_106_activity.json` projects the v2 Activity response observed on
2026-09-27. Client names, MAC addresses, and byte values are synthetic. It
preserves the separate client/application tables, numeric classification IDs,
and directional byte fields. Tests also preserve the graph timestamp shape and
the official taxonomy's filtered response whose total still names the full
catalog. Compact attribution uses the modeled fields. Complete traffic source
reads retain unknown fingerprints and configuration reported by the selected API.
See [traffic history](../../../../docs/traffic-history.md) for the live source
evidence and remaining accounting limitations.

`vpn-networkconf.json` holds synthetic `rest/networkconf` VPN records modeled
on real ones, with every identifier, address, and key replaced: an IPsec
tunnel without `ipsec_profile` that holds both generic and IKE fields (the
property set of a current Network release), an IPsec tunnel with
`ipsec_profile` set, a WireGuard server with `setting_preference` `auto`, and
an older record after the one published in the Art of WiFi UniFi API browser
issue 91. That published record holds the generic encryption and hash fields
with no IKE or ESP encryption or hash, but it does hold `ipsec_ike_dh_group`
and `ipsec_esp_dh_group`, so the fixture keeps them. Tests that need a record
with only generic IPsec fields remove every IKE and ESP field from it.
