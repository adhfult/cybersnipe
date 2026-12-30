# Contributing to CyberSnipe

Small fixes to the desktop experience, case comparisons, accessibility,
documentation and recovery procedures are welcome. Use fictional cases so
anyone can reproduce your results offline.

## Pick the right channel

- For an ordinary bug or a feature request, [check existing issues](https://github.com/adhfult/cybersnipe/issues).
  Describe what you wanted to do, where you got stuck and what you expected.
- For a vulnerability, leaked credential or private-data exposure, follow
  [SECURITY.md](SECURITY.md). Keep sensitive details out of public issues,
  forks, screenshots and pull requests.
- To propose a substantial design change, explain the user problem, tradeoffs
  and compatibility impact in an issue before investing in a large patch.

## Prepare a change

1. Work on a branch in your fork. Keep unrelated changes separate.
2. Use a disposable workspace. Tests must use temporary directories, mocks or
   loopback fixtures. Never use a real account, program, target or board.
3. Add a regression test that fails without the fix. For a visual change,
   include the platform, window size, scaling and a sanitized screenshot.
4. Keep dispatch disabled, schedules paused and public submission subject
   to independent review and explicit owner approval. Include failure cases
   for any change affecting authorization or recovery.

## Verify locally

Use a trusted checkout on Linux with Python 3.11+ and uv. The initial sync
downloads the locked tools. Subsequent checks use local fixtures.

```sh
uv sync --locked --extra dev --no-install-project
bash tools/check_offline.sh --tests-only
python3 -m tools.privacy_audit --check-current
git diff --check
```

Run the checks in the repository's [agent instructions](https://github.com/adhfult/cybersnipe/blob/main/AGENTS.md)
before committing. For packaging changes, follow [offline development](docs/OFFLINE.md)
and [release verification](docs/RELEASE.md). Review each changed entry in
`release.sha256` against its source. Check new dependencies against the
[license inventory](docs/THIRD_PARTY_NOTICES.md).

The README gallery uses real UI captures with synthetic examples. Inspect the
visible content and file metadata before updating an image digest in
`tools/privacy_audit.py`. Gallery files stay outside the source export.

## Open a pull request

Summarize the user-visible result, how to reproduce it and which checks ran.
Call out changes to saved data, network behavior, dependencies and permissions.
PRs run the credential scan, Linux offline checks and Windows recovery checks.
See [CI scope](docs/RELEASE.md#ci-scope) for the wider release matrix.

Submit only work you have the right to contribute under
[MIT or Apache-2.0](LICENSE). Identify any third-party material and preserve
its copyright and license notices.
