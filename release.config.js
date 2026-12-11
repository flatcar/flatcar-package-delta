const parserOpts = {
  breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/,
};

module.exports = {
  branches: ['main'],
  plugins: [
    ['@semantic-release/commit-analyzer', { parserOpts }],
    ['@semantic-release/release-notes-generator', { parserOpts }],
    [
      '@semantic-release/changelog',
      {
        changelogFile: 'CHANGELOG.md',
        changelogTitle:
          '# Changelog\n\n' +
          'All notable changes to this project will be documented in this file.\n\n' +
          'The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),\n' +
          'and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).',
      },
    ],
    [
      '@semantic-release/exec',
      {
        prepareCmd: 'uv version ${nextRelease.version} && uv build',
      },
    ],
    [
      '@semantic-release/git',
      {
        assets: ['CHANGELOG.md', 'pyproject.toml', 'uv.lock'],
        message:
          'chore(release): ${nextRelease.version} [skip ci]\n\n${nextRelease.notes}',
      },
    ],
    [
      '@semantic-release/exec',
      {
        // GitHub can reject the tag until the preceding release commit is visible.
        // Match the propagation delay used by the other Flatcar release workflows.
        prepareCmd: 'sleep 10',
      },
    ],
    [
      '@semantic-release/github',
      {
        assets: [
          { path: 'dist/*.whl', label: 'Python Wheel' },
          { path: 'dist/*.tar.gz', label: 'Source Distribution' },
        ],
        successComment: false,
        failComment: false,
        releasedLabels: false,
      },
    ],
  ],
};
