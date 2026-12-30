# luci-app-ps5blu

A LuCI app for running [`ps5-blu-point`](https://github.com/Gl0ttis/ps5-blu-point) on OpenWrt 24.10 / 25.12. Project page: [`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu), packages in [Releases](https://github.com/h1z1z1h16584/openwrt-ps5blu/releases). It performs DHCPv6 injection only for a specified PS5 (exact MAC match); after a successful jailbreak, it waits a configurable period (giving the PS5 time to sign in / reach the home screen) before automatically sending ELFs via `elfldr`, and you can also trigger it manually from the UI while waiting. It bundles Payload Manager, supports automatic standby or injection based on `pldmgr` / `elfldr` port states, and checks for updates to the app, Payload Manager, and upstream `ps5-blu-point`.

> For use only on devices you own and trusted LANs. Upstream exploits carry a risk of crashing or rebooting the PS5.

## 1.4.3 Changelog

- Added **Minimum Cumulative Startup Time** (`payload_min_total`, default 15s, range 0–600, `0` disables): waits at least this long from receiving the first DHCPv6 Solicit until sending the first ELF. The daemon parses `Exploit time: X.Xs` from upstream `exploit.py` output, so actual wait = `max(payload_start_delay, payload_min_total - exploit_time)`. The 15s default comes from on-device 13.60 testing: with `payload_start_delay=1`, `kstuff` starts normally with ~3s perceived lag.
- Rationale: after syncing upstream `ps5-blu-point` in 1.4.0 (`v1.2.0` timing optimizations), `Exploit time` in this setup dropped from ~10s to ~4s. A fixed 5s wait totaled ~9s, so `pldmgr` could launch while the PS5 was still auto-signing in / entering the home screen and then get backgrounded; a fixed 8s wait (~12s total) was stable. This option keeps total wait from shrinking as upstream gets faster, without forcing a permanent 60s wait.
- Removed the old UI note recommending a fixed 60s for `kstuff-ng`, replacing it with the minimum cumulative time field; `kstuff-ng` failures at `core_main.c:162` on 13.60 remain an upstream issue (see below).

## 1.4.2 Changelog

- Fixed `RSTRIP` mistakenly stripping the bundled `pldmgr.elf` during packaging: OpenWrt strips ELFs in the staging/package tree by default, producing a file 1,244 bytes smaller than upstream (2,843,900 bytes, SHA-256 `167abf…`). 1.4.2 disables `STRIP`/`RSTRIP` in the package `Makefile` so the packaged binary matches the official v0.5.2 release byte-for-byte (2,845,144 bytes, SHA-256 `43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43`).
- Restart running services after install/upgrade so new files are no longer shadowed by a daemon still running old code; UCI `enabled=0` still prevents startup.
- Reversed runtime log order so newest entries appear at the top; preserved scroll/reading position on status refreshes.
- Throttled "waiting for target PS5" log lines to at most one every 60s and deduplicated repeated IP/MAC entries.
- Updated the "Pre-payload wait" UI hint to recommend 60s+ (or manual send after reaching the home screen) when `pldmgr` Autoload includes early payloads like `kstuff-ng`. (From 1.4.3 onward, minimum cumulative time is calculated via `payload_min_total`, and the old fixed-60s hint is removed.)
- Bundled `pldmgr.elf` is the unmodified, uncompressed official v0.5.2 binary (SHA-256 `43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43`). 1.4.0's gzip was store-level compression decompressed before sending, with no modification or stripping; `external/` payloads remain gzip-compressed.
- Added notes on known upstream `kstuff-ng` startup errors under *Payload Manager & Autoload* below.

## 1.4.0 Changelog

- Synced upstream `ps5-blu-point` `main` to `563a404` (including `v1.2.0` speed optimizations and follow-up fixes): improved DHCPv6 receive polling/retransmission, TCP pivot connection retries, KASLR/Relapse waits, and smaller Relapse reload chunks; preserved this app's `AF_PACKET` target MAC filtering, RA policy, and RA withdrawal adaptations.
- Added **Upstream `ps5-blu-point` update check**: queries the latest `main` commit on GitHub via the router's `curl` (cached for 6 hours), showing the synced tag/commit and whether newer commits exist. Advisory only—never overwrites adapted upstream scripts on the router; upstream syncs ship with app releases.
- Added **App update check**: queries GitHub Releases for the latest app version and displays the current version (cached for 6 hours), linking to the releases page when an update is available.
- Improved raw socket permission checks/diagnostics: daemon checks root and `CAP_NET_RAW` at startup and surfaces exact reasons in the UI; exploit errors distinguish non-root from missing `NET_RAW` in containers/sandboxes.
- Flash and tmpfs optimizations: 1.4.0 stored bundled `pldmgr.elf` and `external/` binary payloads gzip-compressed (auto-decompressed on send/load), saving ~2MB installed; starting in 1.4.2, `pldmgr.elf` is uncompressed upstream and packaging strip is disabled. Python runs with `-B` (no `.pyc` writes), and each runtime log file is capped at 512KB with 1 rotated backup.
- Upstream offsets added 14.00 userland entries; this app still lists only 2.00–13.60 where full jailbreak support exists (14.00 is userland-only).

## 1.3.1 Changelog

- Synced upstream `ps5-blu-point` GOT leak fix (`87255d2`): extended exploit packet length to cover `FreeChunk` backward-coalescing reads at `BUF+0x710`, fixing repeated GOT leak failures during KASLR probing.
- Fixed `timer_mgr`, `session_head`, and `build_request` offsets for PS5 2.00–2.50.

## 1.3.0 Changelog

- Added Payload Manager update check: queries GitHub's latest Release via `curl` on the router (cached for 6 hours), showing bundled vs. latest version, a manual check button, and a release link.
- Changed default "Pre-payload wait" from 45s to **20s**; UI notes **5s** is recommended if PS5 auto-sign-in is enabled.
- Added source links for the project, upstream exploit, `elfldr`, and Payload Manager in the footer and README.
- Added GitHub Actions build workflows for OpenWrt 24.10 (`ipk`) and 25.12 (`apk`), published to GitHub Releases.
- Added `curl` dependency (for update checks only). APKs are per-package signed with the project key; OpenWrt 25.12's built-in installer requires importing the public key first (see *Installing Release Packages*).
- Adaptive packaging: no native binaries are compiled for the router (`ipk` is `all`, `apk` is `noarch`), so one package fits ARM / MIPS / x86 / x86_64 routers (dependencies resolve per architecture). `ipk` targets OpenWrt 24.10.8; `apk` targets OpenWrt 25.12.2.

## 1.2.0 Changelog

- Added **Pre-payload wait** (`payload_start_delay`, default 45s in 1.2.0, 20s since 1.3.0, range 0–600): after exploit success, the daemon waits before sending the first ELF—useful when you still need to press the PS button, pick a profile, and enter the home screen so `pldmgr` doesn't start too early and fail Autoload payloads.
- Added **Send Payloads Now** button in the status card (shown only during payload wait) to skip remaining wait time once on the home screen.
- UI shows the payload-wait stage and countdown logs; supported in both one-shot and standby modes.
- Note: the app cannot reliably detect over the network whether the PS5 is signed in / on the home screen, so it relies on configurable wait + manual trigger. For full automation, enable PS5 auto-sign-in or increase the delay.
- 1.1.0 standby monitoring and bundled `pldmgr.elf` are unchanged; upgrading from 1.1.0 without `payload_start_delay` uses the current default (20s since 1.3.0) and writes it on save.

## 1.1.0 Changelog

- Added **Standby Monitor** mode (enabled by default): continuously probes PS5 `pldmgr` (TCP 8084) and `elfldr` (TCP 9021).
  - Either port open: stay in standby; no RA, no injection.
  - Both ports closed and target reachable: inject; after success, send checked ELFs, then return to standby.
  - After returning to standby, open ports prevent re-injection; if they close later (e.g., PS5 reboot) and cooldown elapses, injection waits again.
  - Keeps UCI `enabled=1` across PS5 reboots; disabling it reverts to one-shot injection (auto-disables on completion).
- Bundled `pldmgr.elf` v0.5.2 (checkbox only, no upload needed), checked by default.
- Retained low-impact RA, target MAC filtering, and network-impact controls; turning off standby reverts to one-shot mode (auto-disables on completion/failure).

> When manually upgrading from 1.0.0 or earlier, existing `/etc/config/ps5blu` files may lack `standby`, `payloads`, `payload_start_delay`, and `payload_min_total`. Enable `pldmgr.elf` and **Standby Monitor**, set the wait fields, and save in LuCI—or run over SSH:
>
> ```sh
> uci set ps5blu.main.standby='1'
> uci add_list ps5blu.main.payloads='pldmgr.elf'
> uci set ps5blu.main.payload_start_delay='20'
> uci set ps5blu.main.payload_min_total='15'
> uci commit ps5blu
> ```
>
> Do not add `pldmgr.elf` twice if it is already in `payloads`.

## Features

- LuCI page: **Services → PS5 Exploit** (Chinese UI).
- Master toggle and two modes:
  - **Standby Monitor** (`standby=1`, default): keeps the service running and only probes; port state controls standby vs. injection. See *Behavior*.
  - **One-shot Injection** (`standby=0`): waits for target and injects; sets UCI `enabled=0` immediately when the exploit finishes (success, timeout, or failure).
- Target selection:
  - Supports IPv4, MAC, or both.
  - When both are provided, strictly verifies via ARP table that they belong to the same host; refuses to start on mismatch.
  - Layer-2 filtering by target MAC keeps other devices' DHCPv6 requests out of the exploit.
  - Waits if the target is not yet in ARP; periodically pings IP-only targets to populate ARP.
- Automatic ELF delivery:
  - After exploit success, waits `max(payload_start_delay, payload_min_total - exploit_time)`, connects to PS5 `elfldr` (TCP 9021), and sends checked ELFs top-to-bottom.
  - Bundles unmodified `pldmgr.elf` (v0.5.2), checked by default; usually no upload is needed. Uncompressed and unstripped since 1.4.2 (matches official release SHA-256).
  - Once started, Payload Manager runs its own Autoload entries; see *Payload Manager & Autoload*.
  - If `elfldr` is not ready, the payload stage fails and is logged/shown in status. One-shot does not retry the exploit after exploit success; standby retries after ports close and cooldown expires.
- Timing: `payload_start_delay` (extra post-exploit wait, default 20s) and `payload_min_total` (minimum cumulative time from first Solicit to first ELF, default 15s) govern the wait, alongside upstream `Exploit time`. Status shows a countdown and **Send Payloads Now** to skip remaining wait once signed in.
- Network impact controls:
  - No RA until target resolution succeeds.
  - Starts with low-impact RA (`M=1`, `O=1`, router lifetime `0`, no prefix); switches to upstream full RA only after 20s without a Solicit.
  - Sends RA withdrawal (router lifetime `0`, prefix lifetime `0`) after injection.
  - Optional `odhcpd` pause during injection (enabled by default) to avoid DHCPv6/RA contention; brief IPv6 disruption may occur on LANs actively using IPv6.
  - Standby monitor only checks ARP, pings (when both ports are closed), and probes TCP ports—no RA/DHCPv6.
- UI displays runtime logs, stage, target, per-ELF send results, port standby reasons, and "failed to auto-disable" warnings.
- Update checks (6h cache, advisory only—no auto-overwrite/replacement): Payload Manager release, app release, and upstream `ps5-blu-point` commit (with diff link).
- Footer displays app version and source links for the project, upstream exploit, `elfldr`, and Payload Manager.
- Payload directory: `/etc/ps5-blu-point/payloads/` (preserved across upgrades via `keep.d`).
- Optional verbose logging: passes `-v` to `exploit.py`.

## Firmware Support

The UI lists only firmwares with full jailbreak support upstream (**2.00–13.60**, 56 versions):

- **14.00**: userland-only; omitted.
- **14.42**: patched; omitted.

Match the PS5 system firmware before starting; mismatches cause offset errors.

## Requirements & Notes

- OpenWrt 25.12 (other releases with `procd`, `rpcd`/`ucode`, and LuCI should build).
- Router LAN interface must have an IPv6 link-local address (`fe80::/64`). Upstream IPv6 can be down; LAN link-local and NDP are what matter.
- Dependencies: `luci-base`, `python3-light`, `python3-logging`, `cgi-io`, `curl`.
- Other DHCPv6/RA daemons (typically `odhcpd`) may answer first if left active on the target interface; keeping `odhcpd` pause enabled usually avoids this.
- Firewall must allow LAN IPv6 neighbor discovery / ICMPv6; do not block link-local ICMPv6.
- Run a network connection test (or reconnect) on the PS5 to trigger DHCPv6 Solicit. Standby retries on the router side, but whether the PS5 re-sends Solicits depends on PS5 behavior.
- Target PS5 must respond to ICMP ping (upstream `exploit.py` liveness checks rely on it).

## Permission Troubleshooting

- If logs or UI show `Raw socket denied`, `CAP_NET_RAW`, or `PermissionError`, start via `/etc/init.d/ps5blu start` or the LuCI toggle—do not run `python3 exploit.py` manually as a non-root user.
- Since 1.4.0, the daemon checks `euid` and raw socket capability at startup and displays `euid`, `CapEff`, and the failure reason in the UI.
- In restricted environments (Docker, LXC, `proot`), `CAP_NET_RAW` can be missing even under `id=0` (e.g., Docker needs `--cap-add NET_RAW` and a real LAN network); app code cannot bypass this.
- On real OpenWrt, `procd` starts the service as root with this capability by default.

## Resource Usage

- The background process is Python `daemon.py` (~10–20MB RAM while Standby Monitor is active). In one-shot mode, the daemon exits after completion.
- Since 1.4.0, `external/` payloads are stored gzipped and streamed/decompressed without writing back to flash; `pldmgr.elf` is uncompressed upstream since 1.4.2. Python runs with `-B` (no `.pyc`).
- Logs live at `/tmp/ps5blu/run.log` (tmpfs), capped at ~512KB with 1 rotated file to prevent unbounded growth during long standbys.
- Lowering RAM further would require rewriting the daemon/exploit as native code; current optimizations focus on flash, tmpfs, and avoiding duplicate allocations.

## Building

The repo root is not the package directory; `luci-app-ps5blu/` is. Copy it into an OpenWrt source tree or SDK under `package/` (with the LuCI feed installed so `luci-base` resolves):

```sh
cp -r luci-app-ps5blu package/
./scripts/feeds update luci && ./scripts/feeds install -a -p luci   # if not already installed
make menuconfig
# Select LuCI -> 3. Applications -> luci-app-ps5blu
make package/luci-app-ps5blu/compile V=s
```

Artifacts land under `bin/packages/<arch>/base/` (or `luci/`); OpenWrt 25.12 uses `apk` (older releases use `ipk`). GitHub Actions uses the same `Makefile` to build 24.10.8 `ipk` and 25.12.2 `apk` as universal `all`/`noarch` packages. You can also copy `luci-app-ps5blu/files/` manually for testing:

```sh
# On the router (files copied from host)
cp -r luci-app-ps5blu/files/etc/* /etc/
cp -r luci-app-ps5blu/files/usr/* /usr/
cp -r luci-app-ps5blu/files/www/* /www/
cp -r luci-app-ps5blu/files/lib/* /lib/
chmod 0755 /etc/init.d/ps5blu
/etc/init.d/ps5blu enable
chmod 0644 /usr/share/rpcd/ucode/luci.ps5blu /usr/share/rpcd/acl.d/luci-app-ps5blu.json /usr/share/luci/menu.d/luci-app-ps5blu.json /www/luci-static/resources/view/ps5blu/main.js
mkdir -p /etc/ps5-blu-point/payloads
/etc/init.d/rpcd restart
rm -f /tmp/luci-indexcache*
```

When upgrading a manual install, back up `/etc/config/ps5blu` first, overwrite from `files/`, and restart `rpcd`. Do **not** set `0666` on `rpcd` files or `rpcd` will skip them (keep `0644`).

## Installing Release Packages

GitHub Releases provides universal packages for OpenWrt 24.10.8 (`ipk` / `opkg`) and 25.12.2 (`apk` / `apk`), no architecture selection required:

- `luci-app-ps5blu_1.4.3-r1_all.ipk`: OpenWrt 24.10.8 (`opkg`). Upload in LuCI → System → Software → Upload Package, or run `opkg install /tmp/ps5blu.ipk`.
- `luci-app-ps5blu-1.4.3-r1.apk`: OpenWrt 25.12.2 (`apk`). The built-in uploader does not pass `--allow-untrusted` to `apk add`, so trust the project's APK public key once first:

  ```sh
  mkdir -p /etc/apk/keys
  curl -fsSL -o /etc/apk/keys/ps5blu-apk.pem \
    https://raw.githubusercontent.com/ssfly33/openwrt-ps5blu/main/keys/ps5blu-apk.pem
  ```

  If `curl` is not installed yet, use `uclient-fetch -O /etc/apk/keys/ps5blu-apk.pem <URL above>`. After importing, upload the `.apk` in LuCI or install via CLI:

  ```sh
  apk add /tmp/luci-app-ps5blu-1.4.3-r1.apk
  ```

  The key is also attached to the Release; without it, the installer reports `UNTRUSTED signature`.

Packages contain only Python scripts, `ucode`/JS UI files, config, and PS5 ELFs—no router-compiled binaries—so one package covers all architectures (`Architecture: all` / `noarch`), with dependencies resolved from the router's feeds. APKs are signed per-package with the project private key (unrelated to official OpenWrt signing). Releases also include `SHA256SUMS`, `README.md`, `LICENSE`, and `NOTICE.md`.

The 25.12.2 universal APK has been tested on an `aarch64_generic` router; the 24.10.8 IPK was SDK-built and metadata-checked, not yet hardware-tested on 24.10.

## Usage

1. Open **LuCI → Services → PS5 Exploit**.
2. Confirm `pldmgr.elf` is checked in the payload list (default); upload and check extra ELFs only if you want them sent directly.
   - Uploads append to the end of the list.
   - List order is send order.
3. Enter the target PS5 IP and/or MAC, and select the interface and firmware version.
   - Entering both IP and MAC lets the router cross-check them in the ARP table.
   - Target must be on the same L2 segment as the selected interface.
4. Leave **Standby Monitor** checked (default), or uncheck it for one-shot mode.
5. Toggle the master switch to start waiting for the target.
6. Run **Test Internet Connection** on the PS5 to trigger DHCPv6 Solicit.
7. After injection succeeds, the app enters payload wait (by default enforcing ~15s cumulative from Solicit via `payload_min_total`, at least `payload_start_delay`). Sign in and reach the PS5 home screen, or click **Send Payloads Now** to skip remaining wait. Increase **Minimum Cumulative Startup Time** if payloads still fire too early.
8. Check status and logs. After the wait or click, payloads are sent to port `9021`; one-shot then stops automatically, while standby returns to port monitoring.
9. If Payload Manager has Autoload configured, it runs those ELFs after `pldmgr.elf` is sent.

## Behavior

- **Standby Monitor**: probes every 5s—`8084` (`pldmgr`) first, then `9021` (`elfldr`) only if `8084` is closed. If either port is open, status is standby (no RA, no injection). When both are closed, it pings the target and injects only if reachable. Waits at least 15s after each success or failure before retrying.
- **One-shot Mode**: with `standby=0`, as soon as `exploit.py` exits (success, timeout, or failure), the daemon sets UCI `enabled=0`, then still finishes RA withdrawal, `odhcpd` restore, and payload delivery.
- **Manual Stop**: stopping from the UI sets `enabled=0` before stopping the service. If already in payload delivery, the active ELF finishes writing and remaining ones are skipped; if in `payload_wait`, sending does not start. Stopping standby directly does not touch UCI (the UI stop path sets `0` first).
- **Wait Stage**: no RA is sent before ARP resolution succeeds; wait time is excluded from the single-injection timeout. Standby checks ports before deciding to inject.
- **Pre-payload Wait**: after exploit success with ≥1 payload configured, the daemon enters `payload_wait` for `max(payload_start_delay, payload_min_total - exploit_elapsed)` (zero wait only when both are `0`). No RA is sent; one-shot already set `enabled=0` at exploit exit, while standby stays `1`. Clicking **Send Payloads Now** skips the rest. Network state cannot reliably prove the PS5 is signed in; increase `payload_min_total` or send manually after sign-in if `pldmgr` still gets backgrounded.
- **Timeout**: measured from `exploit.py` start (default 900s), covering Solicit wait, post-trigger retries, and `9020`/`9021` connections; `payload_wait` is excluded. Standby retries after 15s on timeout without disabling the switch.
- **Failure Handling**: one-shot auto-disables on config error, target conflict, exploit failure, timeout, or `elfldr` failure; standby keeps the switch enabled and retries. UI stop always sets `enabled=0` first. If one-shot fails to auto-disable UCI, a warning appears in status—disable manually.
- **RA Mode**: fixed `auto` (not exposed in UI): low-impact RA for 20s → full RA. Other IPv6 hosts may still see RAs during the injection window; standby sends none.
- **`odhcpd`**: paused only during injection (default on), never during target wait or standby.
- **Port Probing Note**: probing `9021` connects and immediately closes without sending ELF data; `elfldr` may log a premature-EOF `recv` error, which does not trigger any payload. `9021` is skipped when `8084` is open.
- **PS5 Reboots**: standby keeps `enabled=1` (and `init.d` restarts the service on router reboot), so it waits and re-injects when ports disappear. One-shot requires manual re-enable each time.
- **Logs**: `/tmp/ps5blu/run.log` (overwritten per start; UI shows last 32KB, newest first). State file: `/tmp/ps5blu/state.json`.

## Payload Manager & Autoload

The package bundles unmodified Payload Manager v0.5.2 (`itsPLK/ps5-payload-manager`, GPL-3.0; official release SHA-256 `43817f3d8bc7ab7fde0d38b042b16bd5593999ffca00cbcceef0d9efde087e43`) and sends `pldmgr.elf` to `elfldr` after injection. Once started:

- With Autoload enabled and non-empty on the PS5, it runs Autoload automatically on every launch without opening the browser manually.
- By default it opens the PS5 browser (`auto_browser_open=1`). For quieter behavior, disable auto-open (`AUTO_BROWSER_OPEN=0`) in `pldmgr` settings; it falls back to headless execution and still runs Autoload.
- Complete silence cannot be guaranteed by this app: PS5 system notifications (e.g., launch or `autoload_delay` countdown) can still come from `pldmgr`. Setting delay to `0` skips countdowns, though launch notifications may remain.
- Those settings live in `pldmgr`'s PS5-side config; this app only sends ELFs and cannot edit them remotely.
- 1.2.0's pre-payload wait / **Send Payloads Now** avoids launching `pldmgr` on the profile picker, where Autoload can fail early entries like `kstuff`. Sign in to the home screen first. If an ELF still doesn't start afterward, check `pldmgr`'s Autoload logs (`pldmgr` only skips itself, not `kstuff`).
- **`kstuff-ng` `problem encountered on core_main.c line 125/162`**: upstream `kstuff-ng` issue, not a stripped `pldmgr` or corrupted ELF. `core_main.c:162` is `die()` after 32 failed `kmalloc_add_block()` allocations; see [EchoStretch/kstuff-ng#100](https://github.com/EchoStretch/kstuff-ng/issues/100) (same `ps5-blu-point` + 13.60 report, tied to early memory pressure/timing) and [kstuff-ng v1.06 release notes](https://github.com/EchoStretch/kstuff-ng/releases/tag/v1.06) (13.60 `kstuff.elf` untested there; v1.05 is a common fallback). 1.4.3 uses `payload_min_total` to avoid premature `pldmgr` startup, not to alter `kstuff-ng`'s allocator. If `kstuff` v1.05 still fails around ~15s cumulative, report upstream with version and `klog`.

## Verification

Tested on a test router (ImmortalWrt 25.12.2 r38135, `aarch64`, Linux 6.12.103, `python3-light` 3.13.18, LuCI 26.249 + nginx/uwsgi):

- LuCI view loads cleanly; menu, ACL, save, master toggle, ELF upload/delete, and log refresh work with no console errors or failed requests.
- Target IP/MAC parsing, strict ARP matching, offline wait, and manual stop work as expected.
- 1.1.0 standby verified with a `dummy0` mock target: standby on `8084`, injects when `8084` closes, stays in standby with 15s cooldown after timeout, stands by on `9021`, resets `enabled=0` on stop; low-impact/full RA switch, RA withdrawal, and logs clean.
- `elfldr` delivery verified against a local TCP listener: 150,000-byte ELF transferred intact with matching SHA-256; closed port fails payload stage.
- 1.1.0 UI checks passed (standby checkbox, default `pldmgr.elf`, persistence).
- 1.2.0 local checks passed (`payload_start_delay=0`, natural countdown, manual skip, stop during wait, repeated `pldmgr.elf` SHA-256).
- 1.2.0 router checks (`dummy0`): 6s one-shot wait, RPC manual trigger, standby return, and `enabled` states all matched expectations.
- 1.2.0 UI checks passed (delay field save, conditional **Send Payloads Now**, status refresh, no console/request errors).
- 1.3.0 GitHub Actions built universal `all`/`noarch` 24.10.8 `ipk` and 25.12.2 `apk` packages; APKs were per-package signed and verified with `apk verify`.
- 1.3.0 hardware check (`aarch64_generic` universal APK): `apk verify` passed after importing `ps5blu-apk.pem`; install via `/usr/libexec/package-manager-call install <apk>` succeeded, service auto-started, and `/etc/config/ps5blu` + payloads were preserved.
- 1.4.0 offline checks passed (Python syntax/imports, all 56 firmware GOT leak packets, LuCI JS syntax, Release/commit lookups, `CAP_NET_RAW` self-check, gzip round-trip SHA-256, log rotation). Synced upstream `main` `563a404`; full live re-injection on the test router was not re-run for 1.4.0.
- 1.4.2 checks passed: GitHub Actions built universal 24.10.8 `ipk` and 25.12.2 `apk`; on `aarch64_generic`, `pldmgr.elf` matched upstream v0.5.2 SHA-256 (`43817f...`), upgrades restarted the daemon, and reversed logs, throttling, and UI hints verified.
- 1.4.3 checks passed: daemon parses `Exploit time` and computes `max(payload_start_delay, payload_min_total - exploit_elapsed)`; Python/JS syntax and 7 wait-calculation tests passed; UI shows the new field. Local 13.60 hardware test (`payload_start_delay=1`, `payload_min_total=15`) booted `kstuff` with ~3s perceived lag. GitHub defaults remain `payload_start_delay=20` and `payload_min_total=15`.

DHCPv6 jailbreak and ELF delivery are confirmed on real PS5 hardware; 1.1.0 feedback showed sending `pldmgr.elf` on the profile screen triggers Autoload too early. 1.2.0/1.3.0's wait and manual trigger mitigate this; test on real hardware per *Usage* and accept upstream offset risks across 2.00–13.60.

## File Layout

```text
openwrt-ps5blu/
├── .github/workflows/build.yml
├── LICENSE
├── NOTICE.md
├── README.md
├── keys/ps5blu-apk.pem
└── luci-app-ps5blu/
    ├── LICENSE
    ├── Makefile
    └── files/
        ├── etc/config/ps5blu
        ├── etc/init.d/ps5blu
        ├── etc/ps5-blu-point/payloads/pldmgr.elf
        ├── lib/upgrade/keep.d/luci-app-ps5blu
        ├── usr/libexec/ps5blu/          # upstream exploit + daemon + firmwares.json + upstream.json (version generated at build)
        ├── usr/share/luci/menu.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/acl.d/luci-app-ps5blu.json
        ├── usr/share/rpcd/ucode/luci.ps5blu
        ├── usr/share/licenses/luci-app-ps5blu/{NOTICE,pldmgr-LICENSE,pldmgr-v0.5.2-source.tar.gz}
        └── www/luci-static/resources/view/ps5blu/main.js
```

## Upstream & Credits

- This project (OpenWrt app, service scripts, and build/release files): [`ssfly33/openwrt-ps5blu`](https://github.com/ssfly33/openwrt-ps5blu), GPL-3.0-only.
- Exploit & Python code: [Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point) (`exploit.py`, `poc.py`, `chains/`, `external/`, etc., with OpenWrt adaptations: `AF_PACKET` MAC filtering, RA cleanup/low-impact mode, BusyBox `ping` compatibility, `/proc` link-local lookup, removing `getaddrinfo` from the Linux RA path). Current snapshot is recorded in `upstream.json` (`main` `563a404`, corresponding to `v1.2.0` plus two follow-up commits).
- ELF loader protocol: [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) (default port `9021`).
- Payload Manager: [itsPLK/ps5-payload-manager](https://github.com/itsPLK/ps5-payload-manager) v0.5.2, GPL-3.0. License and source archive install to `/usr/share/licenses/luci-app-ps5blu/`.
- Added by this package: `daemon.py`, `firmwares.json`, `rpcd`/`ucode` backend, LuCI view, standby monitor, pre-payload wait/manual trigger, bundled `pldmgr`, and RA/port adaptations.

The upstream `ps5-blu-point` repository does not include a license file; this package is an integration/adaptation—read upstream notes and use at your own risk.
