# ADR-0004: Migrate Malware Scanning Engine from C-YARA to YARA-X

> We migrate the Wazuh YARA malware scanning engine from legacy C-YARA (4.5.x) to YARA-X (Rust-based `yr` CLI), packaged through `ADORSYS-GIS/wazuh-plugins` for Linux and macOS and official VirusTotal releases for Windows, with pre-compiled `.yarc` rulesets for fast endpoint active-response scans.

## Metadata

| Field             | Value                                                                                                              |
| :---------------- | :----------------------------------------------------------------------------------------------------------------- |
| **Document ID**   | ADR-0004                                                                                                           |
| **Status**        | `Proposed`                                                                                                         |
| **Date**          | 2026-12-15                                                                                                         |
| **Deciders**      | Wazuh maintainers                                                                                                  |
| **Governs**       | `scripts/linux/*`, `scripts/macos/*`, `scripts/windows/*`, `rules/`, `ADORSYS-GIS/wazuh-plugins` (`builders/yara`) |
| **Amends**        | N/A                                                                                                                |
| **Amended by**    | N/A                                                                                                                |
| **Supersedes**    | N/A                                                                                                                |
| **Superseded by** | N/A                                                                                                                |

## Context

The `wazuh-yara` integration currently runs VirusTotal's legacy C-based YARA (`4.5.5` on Linux/macOS via `ADORSYS-GIS/wazuh-plugins`, `4.5.2` on Windows) as a Wazuh FIM active-response scanner across Linux, macOS, and Windows endpoints.

Four forces motivate moving away from C-YARA:

1. **Upstream lifecycle:** VirusTotal has placed legacy C-YARA into maintenance-only mode (bug fixes only, no new features or modules). Active development, performance engineering, and new language/module capabilities now happen exclusively in **YARA-X** (`VirusTotal/yara-x`).
2. **Memory safety and reliability:** Legacy YARA is written in C/C++ with manual memory management, exposing endpoints to memory-safety risks (buffer overflows, use-after-free, crashes on malformed files). YARA-X is written in Rust, eliminating those classes of memory bugs at compile time.
3. **Scan performance and resource control on endpoints:** `rules/yara_rules.yar` contains 237,654 lines (7,382 YARA-Forge Core rules). Complex regexes and nested loops in C-YARA can bottleneck single-file scans for seconds or tens of seconds. YARA-X executes complex regexes and loops 5x to 10x faster, supports pre-compiled `.yarc` rulesets, and provides `--cpu-limit <PERCENTAGE>` to bound endpoint CPU impact.
4. **Packaging and endpoint build fragility:** Building C-YARA in `wazuh-plugins` requires `autoconf`, `automake`, `libtool`, `openssl`, `pcre2`, `libmagic`, `jansson`, `protobuf-c`, and `LD_LIBRARY_PATH` wrappers. On Intel macOS endpoints, Homebrew dependencies have also failed due to dropped Tier 3 Intel build support. YARA-X ships self-contained binaries (`yr` / `yr.exe`) with no runtime shared-library dependencies.

A live compatibility test with `yara-x-cli v1.25.0` against `rules/yara_rules.yar` (237,654 lines) confirmed:

- `yr compile` succeeds with exit code `0` (only `duplicate_import` warnings, no syntax errors).
- `yr scan -w` (raw `.yar`) scans `/etc/hosts` in `1.385s` real time.
- `yr scan -C` (compiled `.yarc`) scans `/etc/hosts` in `0.165s` real time (roughly 8x faster per FIM event).
- Default `yr scan` output format is `<rule_name> <file_path>` with exit code `0` on match, matching the existing parser in `yara.sh`, `yara-server.sh`, and `yara.bat`.

## Decision

1. **Adopt YARA-X (`yr`, starting at `v1.25.0`)** as the scanning binary across Linux, macOS, and Windows.
2. **Package `yr` in `ADORSYS-GIS/wazuh-plugins` (`builders/yara`)** using pre-built/static `yr` binaries for Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`), preserving `.deb`, `.rpm`, and macOS packages plus CycloneDX SBOM generation while removing the C toolchain and shared-library dependencies (`autoconf`, `libtool`, `openssl`, `pcre2`, `libmagic`, `jansson`, `protobuf-c`). Windows continues downloading the official `VirusTotal/yara-x` release archive (`yr.exe`) with checksum verification.
3. **Pre-compile `yara_rules.yar` to `yara_rules.yarc`** (via `yr compile`) during packaging/installation, and invoke `yr scan -w -C yara_rules.yarc <file>` in active-response scripts (with fallback to `yr scan -w yara_rules.yar <file>` if `.yarc` is absent).
4. **Update active-response scripts (`yara.sh`, `yara-server.sh`, `yara.bat`)** to invoke `yr scan -w` (and optionally `--cpu-limit` / `--output-format=ndjson` in follow-up hardening), and clean up legacy `yara` / `yara64.exe` binaries during upgrades.

## Options considered

| Option                                                                       | Verdict  | Why (one line)                                                                                                  |
| :--------------------------------------------------------------------------- | :------- | :-------------------------------------------------------------------------------------------------------------- |
| Stay on C-YARA 4.5.x                                                         | Rejected | Upstream is in maintenance-only mode, carries C memory-safety risk, and keeps heavy C build dependencies.       |
| Download `VirusTotal/yara-x` directly in `wazuh-yara` only                   | Rejected | Simplifies scripts, but loses `.deb`/`.rpm`/macOS package tracking and CycloneDX SBOMs in `wazuh-plugins`.      |
| Migrate to YARA-X (`yr`) packaged via `wazuh-plugins` + compiled `.yarc`     | Adopted  | Gains Rust memory safety, 8x faster `.yarc` FIM scans, zero endpoint compilation, and keeps `wazuh-plugins` packages and SBOMs. |

## Consequences

**Not part of this decision:** Switching active-response parsing from text lines to `--output-format=ndjson` (can be done incrementally after `yr` is rolled out) and modifying `wazuh-agent-installer` UI flows beyond binary path validation compatibility.

### Impact

**Benefits**

- Memory-safe Rust scanner (`yr`) on all endpoints, eliminating C-YARA buffer-overflow and use-after-free exposure.
- ~8x faster per-file FIM scans (`0.165s` with compiled `.yarc` vs `1.385s` raw `.yar` on 7,382 rules), reducing Wazuh active-response queue latency.
- Single static binary with no `LD_LIBRARY_PATH` wrapper or Homebrew C-library builds on macOS Intel/Apple Silicon.
- Stricter compile-time rule validation (`yr compile`) catches invalid regexes, escapes, and misspelled module fields before deployment.
- Ability to cap scanner CPU usage (`--cpu-limit`) and emit structured NDJSON (`--output-format=ndjson`) in future updates.

**Costs**

- Compiled `.yarc` files are tied to the YARA-X compiler version and are not interchangeable with C-YARA `yarac` binaries; rule updates must re-run `yr compile`.
- Stricter YARA-X rule syntax means future upstream ruleset updates (YARA-Forge) must pass `yr compile` in CI before release.
- Requires coordinated updates in both `ADORSYS-GIS/wazuh-plugins` (`builders/yara`) and `ADORSYS-GIS/wazuh-yara`, plus checking whether `wazuh-agent-installer` validates `/opt/wazuh/yara/bin/yara` vs `yr`.

### Done when

- [ ] `ADORSYS-GIS/wazuh-plugins` (`builders/yara`) packages `yr` (`v1.25.0`) for Linux and macOS with SBOM and passes CI tests.
- [ ] `wazuh-yara` Linux, macOS, and Windows installers download/verify `yr`, compile `.yarc` (or install pre-compiled `.yarc`), and remove legacy C-YARA binaries on upgrade.
- [ ] `yara.sh`, `yara-server.sh`, and `yara.bat` execute `yr scan -w` and pass fixture/EICAR detection tests.
- [ ] `checksums.sha256` and docs (`docs/operations/`, `docs/architecture/`) are updated.
- [ ] `ADR-0004` status is updated to `Accepted` and indexed in `docs/adr/README.md`.

### Revisit when

- YARA-X introduces a breaking `.yarc` serialization format change on a minor/major bump (requires rebuilding `.yarc` alongside the `yr` version bump).
- Active-response scripts are refactored to consume `--output-format=ndjson` and `--cpu-limit`.

## Rollback

Pin `wazuh-yara` installers back to the previous `wazuh-plugins` `yara-v0.5.2` release tag and restore the `yara -w -r` invocation in `yara.sh`, `yara-server.sh`, and `yara.bat`.

## Evidence

| Claim                                                                                              | Where                                                                |
| :------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------- |
| Current Linux/macOS installers pin C-YARA `4.5.5` and `wazuh-plugins` `yara-v0.5.2`                | `scripts/linux/install.sh`, `scripts/macos/install.sh`               |
| Current Windows installer pins C-YARA `4.5.2`                                                      | `scripts/windows/install.ps1`                                        |
| `yr compile` and `yr scan -C` (`0.165s` vs `1.385s`) verified against `rules/yara_rules.yar` (`v1.25.0`) | Local verification run on `rules/yara_rules.yar` (237,654 lines)     |
| VirusTotal YARA-X `v1.25.0` pre-built release assets for Linux, macOS, and Windows                 | `https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0`          |
