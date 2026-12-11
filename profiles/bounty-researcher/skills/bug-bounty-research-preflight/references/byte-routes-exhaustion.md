# Pricing registry routes before declaring a source-only lane unreadable

A researcher proxy usually allowlists *package registries* and nothing else. When the pinned file
is core PHP/Go/Rust source, walk every registry to exhaustion before blocking, and record the
result as a table (template: a case's `logs/byte_availability_<date>.json`). A block that says
"downloaded the only package that could carry the tree and it strips PHP" is answered; a block
that says "GitHub is 403" gets retried forever.

## Measured 2026-12-02 (WordPress 7.1.5 kses.php, source-only case)

| route | outcome |
|---|---|
| raw.githubusercontent / github / api.github / codeload / jsDelivr / downloads.wordpress.org / core.svn / Docker Hub / gitlab / bitbucket / archive.org / web.archive.org / wordpress.org | 403, 61 B `denied by scope proxy: active HTTP testing is not authorized` |
| npm `@wp-playground/wordpress-builds` | the only npm package with whole core trees; 158.5 MB tarball, 11,971 entries, **0** `wp-includes/*.php`, 1 `.php` total (build tooling). Playground ships static assets only |
| npm `@wordpress/*` | JS only (`interactivity`, `core-data`, ...). There is no `@wordpress/wordpress` (404) |
| Packagist `johnpbloch/wordpress-core` | 7.1.x listed, but every `dist.url` is `api.github.com/.../zipball/<sha>`; `packagist.org/dists/...` 404s, so Packagist does not host archives |
| PyPI | `wordpress` is a client lib, `wordpress-core` 404s |
| Go proxy | `github.com/!word!press/!word!press/@v/list` -> 200 with an **empty body**: that means "module exists in name, no versions", i.e. no `go.mod`. Empty list + 200 is not a repo read |

## Rules that follow

- **A package name is not a payload.** Download the tarball and list it (`tar tzf | grep '\.php$'`)
  before claiming a registry carries the tree. Whole-app bundles routinely strip the server language.
- **Packagist is metadata-only.** Any WordPress-core composer package resolves to a GitHub
  zipball, so it is a denied host wearing a registry's clothes.
- **Go proxy needs `go.mod`.** Non-Go repos cannot be fetched through it, however convenient.
- **Empty 200 is a valid negative**, and it is cheaper than a 403 (which only proves the host gate).
- **Check the case dir before probing.** In this case four scout helper scripts (`fetch.py`,
  `scope_client.py`, `fixability.py`, `fix_guard.py`; byte sizes matched the scout workspace)
  appeared mid-run while `src/` and `lead_settlement.md` did not — a shallow host-side copy. Say
  exactly what landed and what did not; "provision the source" is less actionable than "copy the
  `src/` subdirectory".

## What does NOT count as a route

Re-implementing the pinned function from a transcription and running that. It tests your
re-implementation, not the target, and a differential it produces is not reportable. Transcription
is enough to *narrow* a hypothesis (which payload classes matter) and never enough to *conclude* one.
