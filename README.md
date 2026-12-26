<h1 align="center">
  AOSP CVE PATCHER
</h1>
<p align="center">
A C++ / Go tool that tracks linux cves to push for android gki
</p>

## Usage

| Flag | Description |
|------|-------------|
| `-f`, `--file <path>` | Remotes JSONL file (default: `remotes.jsonl`) |
| `-b`, `--base <rev>` | Target base tag or commit (auto-detected from `common/Makefile` if omitted with `-k` or `--init-gki`) |
| `-k`, `--kernel-root <dir>` | Path to GKI workspace containing `common/` and `tools/bazel` |
| `--init-gki <branch>` | Initialize/sync an ACK GKI manifest branch (defaults workspace root to `gki-workspace`) |
| `--manifest-url <url>` | GKI manifest URL (default: `https://android.googlesource.com/kernel/manifest`) |
| `--jobs <N>` | Parallel jobs for `repo sync` (default: CPU count) |
| `--branch <name>` | Create or checkout a local branch inside `<gki_root>/common` before applying commits |
| `--target <bazel_target>` | Kleaf target (default: `//common:kernel_aarch64_abi_dist`) |
| `--bot-config <path>` | Bot credentials JSON file (default: `./bot.json`) |
| `--maintainer-config <path>` | Maintainer JSON file (default: `./maintainer.json`) |
| `--max-push <N>` | Max commits applied/pushed in auto-push modes (default: `5`) |
| `--no-auto-push` | Default: keep verified commits local unless accepted interactively |
| `--auto-push-critical` | Auto-push verified `CRITICAL` commits and prompt for non-critical ones |
| `--auto-push-all` | Auto-push all verified commits without prompting |
| `--non-interactive` | Skip interactive push prompts |
| `--skip-verify` | Skip `./tools/bazel` Kleaf ABI/build verification |
| `--include-stable` | Include CVEs already reachable in `linux-stable` (`linux-6.6.y` / `linux-6.12.y`) |
| `--push-remote <remote>` | Remote name to push verified branch |
| `--push-refspec <spec>` | Refspec to push (automatically appends `%topic=cvechecker-auto,cc=<maintainer>` for `refs/for/` if missing) |
| `-h`, `--help` | Show help |

## Examples

Sync remotes, auto-detect base version from an existing GKI checkout, triage, cherry-pick onto a local branch, and stay local (no push):

```bash
./cvechecker -k gki-workspace --branch local-cve --skip-verify
```

Bootstrap and sync a GKI workspace from scratch:

```bash
./cvechecker --init-gki common-android15-6.6 --branch local-cve --skip-verify
```

Run with explicit base tag and no workspace (prints actionable candidates):

```bash
./cvechecker -b v6.6.65
```

## Features

> [!CAUTION]
> Compilation only avaliable for linux now, for windows compile manually
- Checks against a gki base cve commits that are still not merged into stable
- Support for auto push on critical commits or all cve commits
- Windows and Linux
- Env or json secrets format
- Git commit signing
- Support for github actions
- Uses jsonl for remotes file
- Verifies lint and commit messages

## Building

Dependencies: `g++`, `go`, `libgit2`, `libcurl`, `openssl`, Boost.JSON headers, `pkg-config`, and `python3` (for checks/tooling).

```bash
make build
```

Other targets:

```bash
make check
make clean
```

## Remotes File

- Uses jsonl format
```jsonl
// For one branch
{"name": "mainline", "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git", "branch": "master"}
// For multiple branches
{"name": "stable", "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git", "branches": ["linux-6.12.y", "linux-6.6.y"]}
```

## GitHub Actions

[.github/workflows/cvechecker.yml](.github/workflows/cvechecker.yml) runs on `schedule` (`0 */6 * * *`) and `workflow_dispatch` only (never `pull_request`), reclaims runner disk space, caches `vuln/` and `repo/kernel.git`, supports fast shallow `kernel/common` checkouts or full Kleaf runs, decodes base64 secrets into `${{ runner.temp }}` with `chmod 600`, and shreds them in an `if: always()` step.

Required secrets:
- `CVECHECKER_BOT_JSON_B64`
- `CVECHECKER_MAINTAINER_JSON_B64`
- `CVECHECKER_SIGNING_KEY_B64`
- `GERRIT_GITCOOKIES_B64` (optional)

> [!CAUTION]
> The secrets must be encoded in base 64

## Credits

- Jsonl team for the base of the [go jsonl parser](https://jsonltools.com/jsonl-parser)
- Kernel team for [vulns.git](https://git.kernel.org/pub/scm/linux/security/vulns.git)
- Android team for [GKI](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image)

## Disclaimer

- Push: Only auto push changes to repositories where you have explicit permission
- Ai: Some forms of gen ai have been used in this project, specially on debugging and planning and even on some files like [backport.cc](backport.cc) 
