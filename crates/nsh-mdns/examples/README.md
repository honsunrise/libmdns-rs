# nsh-mdns Examples

Standalone [Native Shell (NSH)](https://nsh.dev) (`0.11.1`) TSX application demonstrating local-network mDNS / DNS-SD service advertisement, one-shot resolution, and live browsing with `nsh-mdns`.

| Example | APIs Demonstrated | Capabilities |
| --- | --- | --- |
| [`service-discovery`](./service-discovery) | `MdnsAdvertiser` (`register`, `unregister`, `close`), `Mdns.resolveOnce`, `Mdns.browse` (`stop`) | `windows`, `network.sockets` |

## Integrating `nsh-mdns` into Your NSH App

Add `nsh-mdns` to your app's `nsh.json` via the NSH CLI:

```sh
nsh add --path /path/to/libmdns-rs/crates/nsh-mdns
```

Sandboxed apps must declare the mDNS multicast UDP socket target(s) in `capabilities.network.sockets`:

```json
{
  "capabilities": {
    "windows": true,
    "network": {
      "sockets": ["224.0.0.251:5353", "[ff02::fb]:5353"]
    }
  },
  "dependencies": {
    "nsh-mdns": {
      "path": "../.."
    }
  }
}
```

## Running the Example

Launch the interactive example with the NSH CLI:

```sh
devenv shell -- nsh run crates/nsh-mdns/examples/service-discovery
```

## Automated Headless Verification

The example application (`App.tsx` and `App.test.tsx`) is verified end-to-end by the integration test suite:

```sh
devenv shell -- cargo test -p nsh-mdns --test examples_e2e
```
