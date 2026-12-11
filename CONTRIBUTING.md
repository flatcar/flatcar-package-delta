# Contributing

Follow the [Flatcar contribution guide](https://github.com/flatcar/Flatcar/blob/main/CONTRIBUTING.md),
including its commit sign-off and AI-assisted contribution requirements.
Use the [central Flatcar issue tracker](https://github.com/flatcar/Flatcar/issues)
for bugs and feature requests.

The [README](README.md) documents the library/CLI boundary, input contracts and
development commands. Keep tests offline and deterministic, and run the existing
checks before submitting changes. Use [the security policy](SECURITY.md) for
vulnerability disclosures.

## Releases

PR titles follow [Conventional Commits](https://www.conventionalcommits.org/).
The repository requires squash merges so each merged PR contributes one release
message. The matching settings and the `flatcar-infra` branch-protection bypass
are managed in [safe-settings-admin](https://github.com/flatcar/safe-settings-admin)
and must be applied before automated releases can push.

[The release workflow](.github/workflows/release.yml) runs checks and
semantic-release after pushes to `main`. It uses the organization secret
`BOT_PR_TOKEN` to push the release commit and tag as `flatcar-infra`, then attaches
the wheel and source archive to a GitHub Release. It does not publish to PyPI.

Do not bump the version manually. `pyproject.toml` is its source; the release
configuration updates it and the lockfile. The installed package reads its
version from package metadata. Changes with non-releasing commit types wait for
the next releasable change.
