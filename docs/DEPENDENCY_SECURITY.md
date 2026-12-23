# Dependency security maintenance

The November/December 2026 refreshes update the locked HTTP, TLS trust, JWT, HTML
selector, image-processing, file-locking (`filelock >= 4.3.3` resolving
`CVE-2026-144333`–`CVE-2026-144405`) and development-tool packages. Python
**3.11.5 or newer** is required because fixed Soup Sieve releases no longer support
earlier 3.11 patch versions. Python 3.11, 3.12 and 3.13 remain in the CI matrix.

`pyproject.toml` records minimum safe versions for direct dependencies and uv
constraints for affected transitive packages. Constraints do not install unused
extras. Use the committed lock for reproducible installations; uv constraints
are project settings and are not exported as wheel dependency metadata.

After changing dependencies, regenerate `uv.lock`, audit every locked registry
package version, run tests and rebuild the isolated service runtime from the
updated Runner production lock. Updating source checkouts alone does not update
services installed under `/opt/hecate`.

## December 2026 runtime changes

Core no longer requires LangChain Core. No Hecate code uses its API. Removing
that dependency also removes LangSmith and orjson from the lock. When changing
this dependency graph, check downstream imports in Runner as well.

The [critical orjson advisory](https://github.com/advisories/GHSA-x24x-6cph-g679)
lists no patched version. Check the built environment as well as the lock before
installing a new runtime. An existing installation retains its old packages.

## Remaining upstream advisories

**Pillow.** The ATT&CK library requires Pillow. Its use of version metadata and
font handling does not require [ImageMath](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9).
Keep untrusted images out of ImageMath operations. Recheck this constraint when
adding image processing or upgrading the ATT&CK library. No patch is listed
for CVE-2026-137940. Keep the advisory visible until it can be resolved.

**DiskCache.** Version 5.6.4 has the same `diskcache/core.py` as 5.6.3.
The [upstream changes](https://github.com/grantjenks/python-diskcache/compare/v5.6.3...v5.6.4)
affect publishing and version metadata. Keep pySigma caches under private
service homes. Never share or restore cache state across trust boundaries.


DiskCache 5.6.3 remains affected by unsafe pickle deserialization:
[GHSA-w8v5-vhqr-4h9v](https://github.com/advisories/GHSA-w8v5-vhqr-4h9v)
(`PYSEC-2026-2447`).
The advisory lists no patched release.
Current pySigma 1.x requires it for ATT&CK/D3FEND caching. pySigma 2 uses the
separate `diskcache-community` distribution, but the current Kusto and CrowdStrike
backends still require pySigma below 2. Forcing incompatible dependencies would
bypass those supported backend requirements.

The advisory remains visible and is not ignored. A full dependency audit will
continue to report it; PR checks reject new package/version/advisory matches.
Do not load cache databases supplied by other users or use an untrusted writable
cache directory. Dedicated service homes and restricted workspace permissions
limit who can write local state, but do not remove the vulnerable dependency.
Revisit removal when compatible upstream backends are available.
