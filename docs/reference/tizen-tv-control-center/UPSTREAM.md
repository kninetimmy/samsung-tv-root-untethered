# Upstream snapshot: tizen-tv-control-center

Pinned upstream repository: <https://github.com/woo-jobradovic/tizen-tv-control-center>

Pinned commit: `1563e38066e92bef39459dfc27a1b19133cd3613` (2026-11-12)

License: MIT (see [LICENSE](LICENSE)). The upstream license excludes the
third-party logos and icons embedded in `tv/control-center/index.html` and
shown in the screenshots.

Copied into this tree on 2026-12-18 for local reference alongside
[the review note](../../research-notes/TIZEN_TV_CONTROL_CENTER_REVIEW.md).
Text files are byte-for-byte upstream copies with line endings normalized to
LF, except: upstream `AGENTS.md` is stored as `UPSTREAM-AGENTS.md` so agent
tools do not load it as this repository's instructions, and the example TV
address in `tools/config.sh` was changed to the documentation range
`198.51.100.50` to pass this repository's release audit. Nothing here is
executed or installed by samtv.

## Included

- `LICENSE`, `README.md`, `UPSTREAM-AGENTS.md` (upstream `AGENTS.md`)
- `docs/` (all upstream research and guides)
- `blocklist/`
- `tools/`
- `tv/opt-etc/`
- `tv/register/pkgmgr-cc.sql`
- `tv/control-center/config.xml`

## Deliberately not copied

- `tv/control-center/index.html`: embeds third-party streaming-app logos that
  the upstream MIT license explicitly excludes.
- `screenshots/` and `art/`: rendered images, some showing third-party logos.
- `tv/control-center/*.png`: binary icon images, not needed for the technical
  reference.
- `.github/` and `.gitignore`: upstream issue template and ignore rules.

Fetch the full upstream tree at the pinned commit if any excluded file is
needed.
