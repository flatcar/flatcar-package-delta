<div style="text-align: center">

[![Flatcar OS](https://img.shields.io/badge/Flatcar-Website-blue)](https://www.flatcar.org/)
[![Discord](https://img.shields.io/badge/Discord-Chat%20with%20us!-5865F2?logo=discord)](https://discord.gg/PMYjFUsJyq)
[![Slack](https://img.shields.io/badge/Slack-Chat%20with%20us!-4A154B?logo=slack)](https://kubernetes.slack.com/archives/C03GQ8B5XNJ)
[![Twitter Follow](https://img.shields.io/twitter/follow/flatcar?style=social)](https://x.com/flatcar)
[![Mastodon Follow](https://img.shields.io/badge/Mastodon-Follow-6364FF?logo=mastodon)](https://hachyderm.io/@flatcar)
[![Bluesky](https://img.shields.io/badge/Bluesky-Follow-0285FF?logo=bluesky)](https://bsky.app/profile/flatcar.org)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/10926/badge)](https://www.bestpractices.dev/projects/10926)

> File bugs and feature requests in the
> [central Flatcar issue tracker](https://github.com/flatcar/Flatcar/issues).
> Report vulnerabilities through the [security policy](SECURITY.md), not public issues.

</div>

# flatcar-package-delta

[![Tests](https://github.com/flatcar/flatcar-package-delta/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/flatcar/flatcar-package-delta/actions/workflows/tests.yml)
[![Lint](https://github.com/flatcar/flatcar-package-delta/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/flatcar/flatcar-package-delta/actions/workflows/lint.yml)
[![Release](https://github.com/flatcar/flatcar-package-delta/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/flatcar/flatcar-package-delta/actions/workflows/release.yml)
[![License](https://img.shields.io/github/license/flatcar/flatcar-package-delta)](LICENSE)

### A Flatcar Container Linux project

**Draft implementation of the [pipeline proposal](https://github.com/flatcar/vex-automation/pull/30).**
Input/output formats remain provisional until `security-schemas` exists.
Commands use local inputs and make no network requests.
The CLI uses [rich-click](https://github.com/ewels/rich-click) for Rich-rendered
help and diagnostics; exported JSON and Markdown remain plain text.

`package-delta packages | security | notes` compares explicit releases A and B.
`packages` reports installed package changes. `security` compares scanner verdicts
and applicable decisions. `notes` combines package changes and confirmed CVE fixes
into a Markdown draft. The library implements the behavior; the CLI only handles
files and options.

## Install and development

Requires Python 3.12 or later and POSIX (Portage). Dependencies and development
tools are managed by [uv](https://docs.astral.sh/uv/).
From the project directory, `uv sync --group dev` installs the tool and development
dependencies; `uv run package-delta --help` lists its commands.
`make check` checks formatting, lint, types and tests without fixing source files;
`make fix` applies formatter and lint fixes.
`make build` builds the wheel and source archive.

### Standalone CLI with pipx

Install [pipx](https://pipx.pypa.io/stable/how-to/install-pipx.html), then install
the CLI and its dependencies in an isolated environment:

```bash
pipx install --python python3 "git+https://github.com/flatcar/flatcar-package-delta.git"
pipx ensurepath
```

Requires Git and a `python3` interpreter meeting the requirements above.
If `ensurepath` changes `PATH`, open a new terminal before checking the
installation:

```bash
pipx list
package-delta --help
```

No checkout, uv or environment activation is needed. The installed package is
`flatcar-package-delta`; its executable is `package-delta`. Use the package
name for pipx management commands, and each command's `--help` for full usage.

The Git URL follows the default branch. Append `@<tag>` to select a release,
or `@<full-commit-SHA>` to pin the exact source. Upgrades and reinstalls reuse
the recorded URL.

#### Upgrade or reinstall

Upgrade from the source used during installation:

```bash
pipx upgrade flatcar-package-delta
```

If Git code changed without a package version bump, or the environment needs
repair, rebuild it from the recorded installation source:

```bash
pipx reinstall --python python3 flatcar-package-delta
```

#### Uninstall

```bash
pipx uninstall flatcar-package-delta
```

This removes the isolated environment and command, not your input files or
generated reports. `pipx list` shows the remaining installed tools.

### Using it in GitHub Actions

This repository is also a setup action. Use a published release tag or commit SHA
to select the tool's source:

```yaml
- uses: flatcar/flatcar-package-delta@v1.0.0
- run: package-delta packages --old A.json --new B.json
```

The action uses uv to install that revision in an isolated environment and adds
`package-delta` to `PATH`. It supports Linux and macOS runners, does not require
a checkout of this repository, and needs no separate CLI download or PyPI
release. The optional `python-version` input selects the interpreter.
The first release must be published before its tag can be used.

## Inputs and commands

Each `--old` or `--new` names an SPDX JSON SBOM or a scoped inventory. Repeat the
option for more architectures/components. A side must contain one release and
cannot repeat an architecture/component. Missing components are additions or
removals, not silently ignored.

SPDX parsing uses [spdx-tools](https://github.com/spdx/tools-python), and PURLs use
[packageurl-python](https://github.com/package-url/packageurl-python). For SPDX inputs,
`--old-release`/`--new-release` override the document names; `--arch` and
`--component` set their scope. Inventories carry their own scope:

```json
{
  "schema_version": "0.1.0",
  "release": "A",
  "arch": "amd64",
  "component": "image",
  "packages": [
    "pkg:ebuild/sys-libs/zlib@1.3.1",
    {"purl": "pkg:golang/stdlib@1.27rc1", "version": "go1.27rc1", "spdx_id": "SPDXRef-Go"}
  ]
}
```

An object preserves the original installed version when it differs from its
PURL. Packages without a PURL fail rather than disappearing from the comparison;
the SPDX-described root directory (purpose `FILE`) is not a software package.
An ebuild PURL takes precedence over language PURLs attached to the same SPDX
package. Go PURL subpaths become module-path suffixes for identity comparison.
Multiple installed versions and distinct SPDX copies are retained.

```bash
package-delta packages --old A.json --new B.json
```

`package-delta --help` lists the commands. Each command's `--help` contains
the full usage, input requirements and runnable examples, including multiple
findings files and release-directory comparisons.

JSON goes to stdout unless `-o` is given. Invalid inputs exit nonzero before
writing output. Package changes use [Portage](https://github.com/gentoo/portage)'s
`vercmp` for ebuilds,
`semantic-version` for Go modules/Cargo, and `packaging.version` for Go toolchain
release spellings. Unorderable changes are reported as `changed`, with a reason,
never guessed to be upgrades or downgrades. All installed versions are listed;
`downgraded` means the highest installed version went down, matching the existing
VEX package-diff convention. Go language-only versions (`go1.21` and later)
are unorderable here because their prerelease ordering differs from PEP 440.

### Package lists and release directories

`packages` also accepts `qlist -Iv` text files (`category/package-version`,
optionally followed by `::repository`) and directories containing
`<component>_packages.txt` and/or `<component>_sbom.json`. Portage parses the
package atoms; repeated entries are deduplicated and multiple installed versions
are retained. Invalid lines fail with their file and line number.

Without release overrides, directories use their directory names and standalone
text files use their filename stems. Two standalone files use `--component`;
against a directory, a file's name determines its component. Directory component
names come from the filename prefix. The architecture is supplied by `--arch`;
inventories retain their embedded scope.

`--format changelog` writes package-helpers-style `removed`, `added` and `updated`
lists. Identical changes are grouped across components (`base`, `dev`, `SDK`,
`sysext-*`, `oem-*`); downgrades carry an explicit warning. Packages inside added
and removed components are always listed, not replaced by a component-only line.
Colliding package names use PURLs to distinguish ecosystems and qualifiers.
Multiple architectures have separate headings. `--format markdown` retains the
more detailed per-scope draft.

For a component with both file kinds, packages are merged without duplicating
ebuild versions already represented by the SBOM. If the two releases provide
different kinds, only shared kinds are compared, with a warning. Without a shared
kind, only ebuilds are compared; package lists cannot establish whether a compiled
Go or Cargo module was added or removed. All discovered inputs are validated.

`--ignore-missing-components` compares only scopes present on both sides, useful
for comparing architecture-specific release directories. It fails if no scopes
overlap. It does not filter packages missing inside a shared component.
Security and combined notes still require SPDX/inventory JSON plus scanner
findings, not package-list directories or VEX documents.

## Findings

Supply one findings document per source and scope on each side, repeating
`--old-findings` and `--new-findings` as needed. The input is the existing
Gentoo/OSV `schema_version: "0.1.0"` findings envelope: `source`, `advisories`,
`matches`. A source/match identifies its release, arch and component; omitted
scope fields are accepted only when the supplied inventories make them
unambiguous. Bugzilla's `source.component` is query metadata, not inventory
scope; the inventory component comes from matches or unambiguous inventories.

Both sides must use the same source set and advisory snapshots. A snapshot is
identified by `source.snapshot` (an immutable dataset identifier),
`source.glsa_commit` or `source.snapshot_sha256`; a Bugzilla source URL must
also agree. Overlapping advisory records must be identical. A query timestamp
alone is not a snapshot. Existing live OSV output without a pinned dataset is
therefore deliberately rejected, not treated as equivalent data.

Matches must reference an included advisory and an exact installed package
copy. Source verdicts are consumed directly; no advisory ranges are evaluated.
CVE aliases are grouped across sources without treating a GLSA's bundled CVEs
as equivalent vulnerabilities. Non-CVE alias links are followed transitively. Evaluated evidence can
resolve a candidate only for the same installed copy and vulnerability.

Security buckets are `fixed`, `removed`, `introduced`, `still_affected` and
`review`. A missing finding is **not** a fix: an installed copy without an
explicit verdict is unchecked. Scanners must emit resolved findings for known
advisories, as required by the proposal. An unchecked copy blocks a confirmed
fix. JSON includes unevaluated inventory copies under `not_checked`.

Markdown security notes include only confirmed fixes, retain arch/component
scope and keep Go stdlib/toolchain names separate: a verdict for one does not
establish a fix for the other. Advisory text is not interpolated into Markdown.

## Applicable decisions

`--decisions` accepts resolver-produced decisions bound to an exact release,
arch and component:

```json
{
  "schema_version": "0.1.0",
  "release": "B",
  "arch": "amd64",
  "component": "image",
  "decisions": [{
    "cve": "CVE-2026-1234",
    "purl": "pkg:ebuild/sys-libs/zlib",
    "version": "1.3.1",
    "advisory_id": "GLSA-202612-01",
    "fingerprint": "sha256:<advisory fingerprint>",
    "status": "not_affected",
    "rationale": "Maintainer-reviewed evidence"
  }]
}
```

The fingerprint is computed by `findings.fingerprint`: SHA-256 of compact,
sorted-key UTF-8 JSON containing the advisory's present `affected`, `severity`,
`summary` and `details` fields. A decision changes only its named CVE, not every
CVE bundled in the advisory. Duplicate, stale or unmatched decisions fail.
Decisions matching multiple installed copies also fail: the provisional envelope
has no copy discriminator.

This tool does not verify build evidence, inspect Git tags or decide whether a
raw decision carries forward. That remains the VEX resolver's job. Raw
`security-decisions` records are not accepted as already-applicable decisions.
The resolver-output envelope above is provisional, not an implemented external
resolver integration.

### Reviewed release-note fixes

Use `notes --reviewed-fixes FILE` to include a maintainer-verified fix not
confirmed by scanner output. This does not change `security` results.
Review each advisory for the installed package and architecture; a Bugzilla
alias or a dependency bundled in a binary is not sufficient evidence.

```json
{
  "schema_version": "0.1.0",
  "old_release": "A",
  "release": "B",
  "arch": "amd64",
  "component": "image",
  "fixes": [{
    "id": "CVE-2026-1234",
    "purl": "pkg:ebuild/sys-libs/zlib",
    "old_version": "1.3.1",
    "new_version": "1.3.2",
    "evidence": "Reference to the reviewed fix and applicability evidence"
  }]
}
```

Both inventories must match the release, scope and exact version change. An
additional installed version or an affected verdict for the new version
rejects the review file. The tool checks the binding, not the evidence itself.

## Library

`inventory.load` reads inputs, `packages.compare` returns package changes,
`findings.load` validates scanner output, `security.compare` computes security
transitions, and `notes.render` renders a draft. Models expose Pydantic's
`model_dump(mode="json")` for serialization. Input failures raise `DeltaError`
or Pydantic `ValidationError`; unreadable files raise `OSError`.

The implementation was scaffolded from
[cookiecutter-uv-python](https://github.com/John15321/cookiecutter-uv-python).
It is independent of the existing tools' source trees and uses no copied
Gentoo comparator.

## Community & Project Documentation

- [Contributing Guidelines](CONTRIBUTING.md): development and pull requests.
- [Code of Conduct](CODE_OF_CONDUCT.md): community participation.
- [Security Policy](SECURITY.md): private vulnerability disclosure.
- [Maintainers](MAINTAINERS.md) and [Codeowners](CODEOWNERS): maintenance and reviews.
- [Flatcar Project Maintainers](https://github.com/flatcar/Flatcar/blob/main/MAINTAINERS.md): project-wide responsibilities.
- [Governance](GOVERNANCE.md): decision-making and roles.
- [License](LICENSE): Apache-2.0.
