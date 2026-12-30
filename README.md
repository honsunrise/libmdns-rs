# libmdns-rs

Pure-Rust Multicast DNS ([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762)) and DNS-SD ([RFC 6763](https://www.rfc-editor.org/rfc/rfc6763)) service advertisement, browsing, and one-shot resolution engine, shipped with its Native Shell (`nshm`) module wrapper (`nsh-mdns`).

Repository: <https://github.com/honsunrise/libmdns-rs>

## Workspace Layout

- Root crate (`libmdns-rs`): Pure-Rust mDNS / DNS-SD daemon management, validation, browsing, and resolution engine (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`) with zero `nsh-*` dependencies.
- `crates/nsh-mdns` (`nsh-mdns`): Native Shell module (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`) re-exporting all public `libmdns-rs` APIs and exposing `Mdns`, `MdnsBrowser`, and `MdnsAdvertiser` with NSH capability and connection enforcement.
- `crates/nsh-mdns/examples/service-discovery`: Standalone TSX mDNS service discovery application verified headless via `nsh-testing`.

## Features

- Advertise DNS-SD services (`DaemonHandle::register`, `MdnsAdvertiser`, `Mdns.register`) with custom ports, addresses (or auto-detected local interfaces), and RFC 6763 TXT records.
- Browse and resolve services (`DaemonHandle::browse`, `resolve_once_on_port`, `MdnsBrowser`, `Mdns.browse`, `Mdns.resolveOnce`) with engine-thread event callbacks (`CallCx::start` + `Callback::post`), preserving IPv6 link-local interface scopes and raw/valueless TXT properties (`txtRaw`). Each `MdnsBrowser` permits one active subscription per normalized service type (`EINVAL` on duplicate active browse).
- Strict RFC 6763 validation and case-insensitive normalization of service types (`_<name>._tcp.local.` / `_<name>._udp.local.`), instance names, and TXT records.
- NSH capability and connection enforcement (`System::check_connection` and `capabilities.network.sockets`) in `nsh-mdns`.

## NSH Capabilities & Metadata

- For sandboxed apps (`!sys.access.is_unrestricted()`), `nsh-mdns` requires `capabilities.network.sockets` to include `"224.0.0.251:5353"` or `"[ff02::fb]:5353"`.
- Standalone apps (`sys.access.is_unrestricted()`) are allowed unless `System::refuse_connections` rejects the target.
- `[package.metadata.nsh]` in `crates/nsh-mdns/Cargo.toml` declares `NSLocalNetworkUsageDescription` on iOS/macOS and `CHANGE_WIFI_MULTICAST_STATE` + `INTERNET` permissions on Android.

## Usage

### Pure Rust (`libmdns-rs`)

```rust
use std::collections::HashMap;
use std::time::Duration;

use libmdns_rs::{DaemonHandle, MDNS_PORT, MdnsRegisterConfig, resolve_once_on_port};

let advertiser = DaemonHandle::bind_port(MDNS_PORT)?;
let mut txt = HashMap::new();
txt.insert("version".to_owned(), "1".to_owned());

let info = advertiser.register(&MdnsRegisterConfig {
    service_type: "_http._tcp.local.".to_owned(),
    instance_name: "my-rust-node".to_owned(),
    port: 8080,
    host_name: None,
    addresses: None,
    txt: Some(txt),
})?;

let services = resolve_once_on_port("_http._tcp.local.", MDNS_PORT, Duration::from_secs(2)).await?;
advertiser.unregister(&info.fullname)?;
advertiser.close();
```

### Native Shell TSX (`nsh-mdns`)

```tsx
import { Mdns, MdnsAdvertiser } from "nsh-mdns";

const stop = Mdns.browse("_http._tcp.local.", (event) => {
  if (event.kind === "resolved" && event.service) {
    console.log(event.service.instanceName, event.service.port);
  }
});

const advertiser = new MdnsAdvertiser();
const info = advertiser.register({
  serviceType: "_http._tcp.local.",
  instanceName: "my-nsh-node",
  port: 8080,
  txt: { version: "1", proto: "ws" },
});
```

## Examples

A standalone Native Shell (`0.12.0`) TSX example application lives under [`crates/nsh-mdns/examples/`](crates/nsh-mdns/examples/README.md):

- [`crates/nsh-mdns/examples/service-discovery`](crates/nsh-mdns/examples/service-discovery): Advertise a local `_nshdemo._tcp.local.` service with TXT records via `MdnsAdvertiser`, resolve peers with `Mdns.resolveOnce`, subscribe to live discovery events via `Mdns.browse`, and cleanly tear down on stop or unmount.

## Platform Support

| Platform | Status | Notes |
|---|---|---|
| Linux | Supported | Multicast UDP via `mdns-sd` |
| macOS | Supported | Multicast UDP via `mdns-sd`; `NSLocalNetworkUsageDescription` metadata |
| Windows | Supported | Multicast UDP via `mdns-sd` |
| iOS | Supported (host entitlement required) | Requires `NSLocalNetworkUsageDescription` **and** Apple's `com.apple.developer.networking.multicast` entitlement in the signed provisioning profile |
| Android | Supported (host `MulticastLock` required) | Declares `CHANGE_WIFI_MULTICAST_STATE` and `INTERNET`; host must hold `WifiManager.MulticastLock` on Wi-Fi devices with multicast filtering |

### Mobile Host Requirements

- **iOS**: `libmdns-rs` / `nsh-mdns` uses raw UDP multicast sockets via `mdns-sd` rather than system Bonjour APIs. In addition to the `NSLocalNetworkUsageDescription` Info.plist entry declared in `crates/nsh-mdns/Cargo.toml`, physical iOS 14+ builds must request, configure, and sign Apple's `com.apple.developer.networking.multicast` entitlement in the app's provisioning profile.
- **Android**: `crates/nsh-mdns/Cargo.toml` declares `android.permission.CHANGE_WIFI_MULTICAST_STATE` and `android.permission.INTERNET` for the host manifest, but `libmdns-rs` / `nsh-mdns` does not automatically call `WifiManager.createMulticastLock()`. Android host applications targeting Wi-Fi devices with multicast filtering enabled must acquire and release a `WifiManager.MulticastLock` around active mDNS browsing and resolution sessions.

## Known Upstream Limitations

The constraints below stem from `mdns-sd 0.23.1` (the latest release on crates.io):

- **Incoming wire PTR service-type casing**: `libmdns-rs` normalizes all local service types to ASCII lowercase per RFC 4343/6763 across `register`, `browse`, `stop_browse`, and `resolve_once`. However, `mdns-sd 0.23.1` matches incoming PTR owner names in its internal querier map and cache using case-sensitive string comparison. Third-party responders transmitting uppercase or mixed-case PTR service-type labels on the wire (for example `_HTTP._TCP.LOCAL.`) are not matched by `mdns-sd 0.23.1` until upstream supports ASCII case-insensitive PTR matching.
- **Shared-host `unregister` TTL-0 goodbye under 1000ms multicast rate limiting**: `mdns-sd 0.23.1` unconditionally sends TTL-0 A/AAAA goodbye records (plus a +120ms retransmission) for a service's hostname on `unregister`, even when sibling services on the same daemon share that hostname, and enforces a 1000ms per-record multicast rate limit. `libmdns-rs` mitigates this by running serialized, generation-checked sibling re-announcements at +220ms, +770ms, and +1150ms. If an `unregister` occurs within roughly 100ms of an immediately preceding normal host announcement, upstream's 1000ms rate limit can suppress the +220ms and +770ms taps before peers' 1-second goodbye TTL expires, causing a brief removal until the +1150ms tap restores the sibling.
- **Name-conflict numeric suffix overflow at `u32::MAX`**: During probe name-conflict resolution, `mdns-sd 0.23.1`'s internal `name_change` and `hostname_change` parse trailing counters as `u32` and compute `parsed + 1`, which overflows (panicking in debug builds with overflow checks, or wrapping in release builds) on conflicting names such as `node (4294967295)` or `node-4294967295.local.`.
- **Unregistering immediately after a probing service update**: When an already-announced service is re-registered with changed SRV data, `mdns-sd 0.23.1` replaces the service entry with a `Probing` record; calling `unregister` or `close` before probing completes skips sending a goodbye for the previously announced record, so peers retain the old record until its TTL expires.
- **Second proactive announcement dropped for mixed-case instance names**: `mdns-sd 0.23.1` indexes `my_services` using `fullname.to_lowercase()`, while its `Command::RegisterResend` handler looks up the original-cased fullname without lowercasing, dropping the second proactive announcement (~1.1s after initial announce) for instance names containing uppercase letters.
- **Zero-length TXT entries truncate subsequent TXT properties**: `mdns-sd 0.23.1`'s `decode_txt` breaks out of TXT RDATA decoding when it encounters a zero-length string (`0x00`) instead of skipping it per RFC 6763 §6.4, dropping any properties encoded after the zero-length entry.
- **Case-sensitive SRV, TXT, and host cache matching**: Even when a PTR service-type owner matches in lowercase, `mdns-sd 0.23.1` indexes SRV and TXT cache records by exact raw instance fullname and performs case-sensitive host reverse lookups (`dns_srv.host() == host`). Responses whose PTR alias and SRV/TXT owner differ in ASCII casing, or whose SRV target host and A/AAAA owner differ in ASCII casing, may deliver `Found` without `Resolved`.
- **Non-ASCII TXT key collision during upstream deduplication**: `mdns-sd 0.23.1`'s `decode_txt_unique` accepts arbitrary UTF-8 TXT keys and deduplicates them with Unicode `str::to_lowercase()` before exposing `TxtProperties`. An invalid non-ASCII key that Unicode-folds to a valid ASCII key (for example `Key` with U+212A followed by `key`) causes upstream to drop the later valid property before `libmdns-rs` can filter the invalid key.
- **Independent TXT record expiration emits no updated `ServiceResolved`**: When a service's TXT record TTL expires while its PTR, SRV, and address records remain valid, `mdns-sd 0.23.1` evicts the TXT record from its internal cache without emitting a refreshed `ServiceResolved` event.
- **Missing TXT RR vs explicit empty (`0x00`) TXT RR**: `mdns-sd 0.23.1`'s `resolve_service_from_cache` projects both an absent/expired TXT record and an explicit single-byte `0x00` empty TXT record into an identical empty `TxtProperties` collection without exposing a TXT-presence flag. Because `libmdns-rs` cannot distinguish the two in upstream events, an explicit TXT-only clear (`0x00`) for an already-superseded case-variant spelling with unchanged host/port is treated the same as an expired TXT refresh and does not reactivate the superseded spelling unless the SRV target/port changes, a non-empty TXT update arrives, or a new `ServiceFound` occurs.
- **Multi-interface IPv6 link-local address advertisement**: `mdns-sd 0.23.1` stores both auto-detected (`enable_addr_auto()`) and explicitly passed IP addresses in a single unscoped `HashSet<IpAddr>` and filters outgoing AAAA records per interface solely by network prefix (`fe80::/64`). On hosts with multiple IPv6-enabled interfaces, link-local addresses (`fe80::...`) from one interface can be advertised onto other interfaces regardless of whether auto-detection or explicit unscoped link-local addresses are used (and scoped `fe80::1%eth0` strings are not accepted as `IpAddr`). Deterministic per-interface isolation requires non-link-local, interface-unique addresses (such as IPv4 or ULA/global IPv6 addresses) until upstream binds link-local addresses by interface index.
- **Single-family socket binding lifetime**: `mdns-sd 0.23.1` exposes only dual-stack daemon constructors (`ServiceDaemon::new` / `new_with_port`), and `disable_interface(IfKind::IPv4 / IfKind::IPv6)` disables interface addresses and multicast group memberships without closing the other address family's UDP socket. For single-family authorizations (IPv4-only or IPv6-only), `libmdns-rs` synchronously runs `disable_interface` and verifies via a `status()` barrier that the authorized socket is bound (returning `EIO` if not) before any browse or register runs, preventing queries, announcements, and received events on the unauthorized family; however, the unauthorized family's UDP port remains bound for the lifetime of the daemon until upstream adds a single-family daemon constructor.

## Development

This repository uses [devenv](https://devenv.sh/) (native 2.x workflow) with:

- Pinned Rust toolchain in `rust-toolchain.toml` (`1.99.1`, MSRV `1.97`) via `oxalica/rust-overlay`
- Nightly `rustfmt` (`RUSTFMT`) and `taplo` for Rust and TOML formatting
- Native Shell CLI (`nsh 0.12.0`) via [`honsunrise/nsh-nix`](https://github.com/honsunrise/nsh-nix)

Enter the shell or run project commands directly (works identically in CI without direnv):

```sh
# Enter interactive development shell
devenv shell

# Verify tools provided by the environment
devenv shell -- nsh --version

# Format TOML and Rust sources
devenv shell -- taplo format
devenv shell -- cargo fmt --all

# Run the full check suite (taplo, rustfmt, clippy, tests, and docs)
devenv shell rust-check
```

## Verification

```bash
taplo format --check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

## License

Apache-2.0
