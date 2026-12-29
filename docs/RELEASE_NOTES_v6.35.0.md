# YuKKi-OS v6.35.0 — Interactive exposure topology

The native browser now shows which targets contain affected inventory assets and which vulnerabilities match those assets. [PR #345](https://github.com/rakshas-oss/YuKKi-OS/pull/345) adds a read-only **Alerts** tab. No watcher starts until you configure a local file.

## Set up the map

1. Build the browser from this tag with `cargo build --release --manifest-path browser-runtime/Cargo.toml --bin yukki-browser`.
2. Use [Stovecoil v0.3.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.3.0) on the same workstation. Follow the [snapshot setup](https://github.com/rakshas-oss/Stovecoil/blob/v0.3.0/docs/ASSET_INVENTORY.md#yukki-browser-topology) to export into a private directory.
3. Set `YUKKI_STOVECOIL_ALERTS` to the full snapshot path before starting the browser. Open **Alerts** and select a node to focus the map. Search identifiers, filter by priority or sort by column.

## Read the indicator

| Indicator | Meaning |
| --- | --- |
| Alerts ! | At least one active asset matched an affected criterion. Verify the installed version. |
| Alerts | The last successful report contained no affected matches. |
| Alerts ? | The report is missing, invalid, failed or older than 24 hours. Check the publisher. |

The browser reads the file every five seconds. Stovecoil must run separately to refresh it. Report time measures triage age, not feed age. Eight pairs appear per page, with up to 100 available. Lines show inventory relationships. They cannot establish physical routes or exploitability.

## Other changes

[PR #339](https://github.com/rakshas-oss/YuKKi-OS/pull/339) adds [review-first maintenance tooling](PATCH_PRODUCTION.md). Alert selection never runs a probe, applies a patch or requests deployment.

The root package, lockfile entry and OCI label move to 6.35.0. The browser runtime package stays at 0.1.0. This source release does not install a browser, schedule reports or publish registry packages.
