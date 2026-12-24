# Secrets Scanner

Finds API keys, passwords and other secrets in files and Git history before someone else does. It runs on the command line or as a GitHub Action, and has no dependencies besides Python and Git.

**Project history:** The commits here date from December 2026, but I started this project well before that. I have maintained all of its files since I started it.

```text
config.py:12 (commit 4f1c9a02be)
  AWS access key: AKIA********  [aws-access-key]
Found 1 possible secret. If one is real, cancel it with the service that issued it. Deleting the line is not enough, because Git keeps old versions.
```

Secrets are always masked in the output, so the scanner does not leak them into your logs.

## Use it on GitHub

Add `.github/workflows/secrets.yml` to a repository:

```yaml
name: secrets
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ismacilgalony/secrets-scanner@main
```

It scans only the new commits, marks the lines it finds, and fails the check.

## Use it on your computer

Requires Python 3.11 or later and Git.

```sh
pip install git+https://github.com/ismacilgalony/secrets-scanner
```

| Command | What it scans |
| --- | --- |
| `secrets-scanner files` | Files in the current folder, except ignored ones |
| `secrets-scanner git` | Every commit on every branch |
| `secrets-scanner git main..HEAD` | Commits that are not on `main` yet |
| `secrets-scanner git --staged` | Changes you are about to commit |

Put `--json` before the command for JSON output. The exit code is 0 when nothing is found, 1 when something is found, and 2 when the scan could not finish.

## What it looks for

1. **Known keys.** AWS, GitHub, GitLab, Anthropic, OpenAI, Google, Slack, Stripe, SendGrid, npm and PyPI keys, plus private keys and passwords inside URLs.
2. **Assigned secrets.** Values given to names like `password` or `api_key`, when they contain letters and digits and look random enough.
3. **Random strings.** Quoted strings of 32 or more characters with high entropy, which is a measure of how unpredictable the characters are.

To keep false alarms down, it skips placeholders such as `your-key-here`, environment lookups, checksums, version names, and passwords for databases on localhost. Lockfiles and minified files are checked for known keys only.

The patterns are in [`secrets_scanner/rules.py`](secrets_scanner/rules.py). Adding a key type takes one line.

## Allowing a finding

Add a comment containing `secrets-scanner: allow` on the same line, or list the path in `.secrets-scanner.toml`:

```toml
[[allow]]
path = "tests/fixtures/*"
rule = "aws-access-key"
reason = "Fake keys for tests"
```

Leave out `rule` to allow every rule for that path. A pull request can change this file, so review edits to it.

## Comparison with Gitleaks

[Gitleaks](https://github.com/gitleaks/gitleaks) is a mature scanner with far more rules. `benchmark.py` runs both tools with default settings on 900 generated lines, 50 of each kind:

| Secrets caught | This tool | Gitleaks 8.30.1 |
| --- | --- | --- |
| AWS access key | 50 of 50 | 50 of 50 |
| AWS secret key | 50 of 50 | 49 of 50 |
| GitHub token | 50 of 50 | 50 of 50 |
| GitLab token | 50 of 50 | 50 of 50 |
| Google API key | 50 of 50 | 50 of 50 |
| Slack token | 50 of 50 | 50 of 50 |
| Stripe live key | 50 of 50 | 50 of 50 |
| npm token | 50 of 50 | 50 of 50 |
| Password in a URL | 50 of 50 | 0 of 50 |
| Assigned password | 45 of 50 | 12 of 50 |
| Unnamed random string | 50 of 50 | 0 of 50 |

Neither tool raised a false alarm on the 350 harmless lines, which cover UUIDs, commit ids, checksums, lockfiles, environment lookups, placeholders and setting names.

This is a small test written by the author of this tool, using only kinds of secrets this tool supports, so it does not show which scanner is better overall. Gitleaks recognizes many services that this one does not.

## Limits

- It cannot tell whether a key is real or still active.
- It misses passwords made only of words, such as `correct-horse`, and secrets split across lines.
- It does not scan commit messages, binary files, or files over 5 MB in `files` mode.

## Development

```sh
pip install -e '.[dev]'
pytest
ruff check .
python benchmark.py
```
