# Instructions for AI coding agents

flatcar-package-delta compares installed packages and scanner findings between
Flatcar releases. Read README.md and CONTRIBUTING.md first; this file only adds
what they don't say.

## Rules

- Library first. Behaviour lives in `src/flatcar_package_delta`; `cli.py`
  only parses options, calls the library and writes output. Rich renders CLI
  help and diagnostics, never exported JSON or Markdown.
- Reuse Portage, spdx-tools and packageurl-python for package semantics and
  parsing. Do not reimplement upstream version comparison or SBOM parsing.
- Consume scanner findings, not VEX documents. Scanners evaluate advisory
  ranges; this tool compares their results. Missing findings are not fixes.
- Preserve packages inside added or removed components. Inputs are compared
  by architecture and component, not only package name.
- Output must be deterministic. Do not add timestamps or network lookups.
- Input failures use `errors.DeltaError`, Pydantic validation errors or
  `OSError`; the CLI reports them without tracebacks.
- Python via `uv` only. Releases manage the version in `pyproject.toml`;
  never bump it by hand.

## Checks

Run `make check` before every commit; `make fix` applies formatter and lint
fixes. Tests stay offline and use the fixtures in `tests/conftest.py`.

After CLI or behaviour changes, check the root and affected commands' `--help`
against their implemented options, defaults, inputs and examples. Execute
documented examples with test inputs. Full CLI usage belongs in `--help`;
keep README CLI examples minimal and point readers there.

## Style

- Comments say why, not what. Docs are short paragraphs, no em dashes.
- Commit messages and PR titles follow Conventional Commits; PRs are
  squash-merged and released by semantic-release.
