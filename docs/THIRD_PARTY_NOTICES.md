# Third-party software and notices

The [CyberSnipe license](../LICENSE) covers the project's own work. A dependency
keeps its upstream terms even if it appears inside a CyberSnipe download.
The contents depend on the platform and type of distribution. In the desktop
beta, open **Licenses** to read the notices included with that build.

## Source and desktop components

| Component | Terms and evidence | Desktop notice |
| --- | --- | --- |
| CyberSnipe | [MIT or Apache-2.0](../LICENSE), including the prior MIT copyright notice | `notices/CyberSnipe.txt` |
| Geist Latin variable font | [SIL Open Font License 1.1 and attribution](../src/bounty_hunter/Geist-OFL.md) | `notices/Geist.txt` |
| Vendored PyYAML | [MIT and copyright holders](../vendor/yaml/LICENSE.md) | `notices/PyYAML.txt` |
| Go runtime in the launcher | [Go license](https://go.dev/LICENSE), BSD-style terms | `notices/Go.txt` |
| CPython, Tcl/Tk and runtime components | [Python license history](https://docs.python.org/3/license.html) and component-specific notices from the pinned runtime | `notices/Runtime.txt` |
| [AccessKit Python](https://pypi.org/project/accesskit/0.7.0/) | Apache-2.0 or MIT, with BSD-3-Clause components | Optional Linux source dependency. See the license files in the wheel. |

## Browser components by platform

**Linux x64 and macOS Intel and Apple silicon** include Lightpanda 1.0.11.
See the [GNU Affero General Public License v3](licenses/Lightpanda.md),
[upstream source for 1.0.11](https://github.com/lightpanda-io/browser/tree/1.0.11)
and `notices/Lightpanda.txt`. Before redistributing a binary, verify that
recipients have access to the complete corresponding source for the exact
build, including applicable patches and build scripts, as required by the
AGPL. A tag link alone does not establish compliance.

**Windows x64 and ARM64** include Chromium Headless Shell 159.0.8154.112 from
[Chrome for Testing](https://github.com/GoogleChromeLabs/chrome-for-testing).
ARM64 uses the x64 binary under emulation. The [source attribution](licenses/ChromiumHeadlessShell.md)
summarizes BSD-3-Clause and additional component terms. Retain the archive's
full `notices/ChromiumHeadlessShell.txt` when redistributing.

## Dependency review

The [license inventory](locked-licenses.json) records evidence for each locked
Python package and version. This includes development and optional packages.
Use the actual distribution's component list to determine which terms apply.
For example, `tokenizers` 0.23.3 reports an Apache classifier, which still
needs verification against its binding's license text.

Before publishing a build, compare the actual files to its bill of materials,
check upstream copyrights and any NOTICE files, and retain required texts
and source offers. Resolve gaps before distribution. Follow the
[release review](RELEASE.md) when a component or pin changes.
