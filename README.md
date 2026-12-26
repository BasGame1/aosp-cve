<h1 align="center">
  AOSP CVE PATCHER
</h1>
<p align="center">
A C++20 / Go cgo tool that tracks upstream Linux kernel CVEs, filters GKI-reachable fixes, deduplicates against ACK and Android Gerrit, cherry-picks with signed ACK trailers, and verifies with checkpatch and Kleaf.
</p>

## Building

Dependencies: `g++` (C++20), `go`, `libgit2`, `libcurl`, `openssl`, Boost.JSON headers, `pkg-config`, and `python3` (for checks/tooling).

```bash
make build
```

Other targets:

```bash
make check
make clean
```

Direct compile command (after `go build -buildmode=c-archive -o libparser.a parser.go`):

```bash
g++ -std=c++20 -O2 -Wall -Wextra backport.cc clone.cc config.cc error.cc gerrit.cc gki.cc gki_filter.cc main.cc utils.cc verify.cc vulns.cc libparser.a -o cvechecker -lcurl -lcrypto $(pkg-config --cflags --libs libgit2) -lpthread
```

## CLI Options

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

## Pipeline Overview

1. **Mirror & Vulns Sync**: Syncs upstream remotes from [remotes.jsonl](remotes.jsonl) into `repo/kernel.git` and updates `vuln/` from `https://git.kernel.org/pub/scm/linux/security/vulns.git`.
2. **4-Stage CVE Gating**:
   - **GKI compiled-surface filter** (`gki_filter.cc`): uses `compile_commands.json` when available, otherwise falls back to `gki_defconfig` + `Makefile` rules.
   - **ACK history check** (`vulns.cc`, `backport.cc`): skips fixes already reachable in `HEAD` or indexed in `(cherry picked from commit ...)` trailers.
   - **`linux-stable` check** (`vulns.cc`): skips fixes already in `refs/remotes/stable/linux-6.6.y` or `linux-6.12.y` unless `--include-stable` is passed.
   - **Android Gerrit check** (`gerrit.cc`): queries `android-review.googlesource.com` for matching open CLs (with timeout, cache, and fail-open behavior).
3. **Severity Scoring** (`vulns.cc`): classifies each CVE into `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` using CVSS score/severity and core GKI attack-surface keywords.
4. **Cherry-Pick, Signing & Trailers** (`backport.cc`):
   - Prefixes subject with `UPSTREAM:` or `FROMGIT:`.
   - Signs commits via `libgit2` buffer API + `ssh-keygen -Y sign` (default) or `gpg`.
   - Appends `Bug:`, `(cherry picked from commit <sha>)`, `Auto-Picked-By:` (when auto-picked), `Maintained-By:`, `Signed-off-by:`, and deterministic `Change-Id:`.
5. **Verification** (`verify.cc`): runs `scripts/checkpatch.pl --strict --gki` after each cherry-pick (hard-resetting `HEAD~1` on failure) and Kleaf ABI/build verification with `abi.report.short` / `abi_stgdiff` parsing on failure.

## Credentials & `.env`

Credential lookup order for each field:
1. JSON files (`--bot-config` / `./bot.json`, `--maintainer-config` / `./maintainer.json`)
2. Process environment variables
3. Local `./.env` file
4. Global Git config (`user.name`, `user.email`, `user.signingkey`, `gpg.format`)

Copy [.env.example](.env.example) to `.env` (gitignored) and fill in your values:

```bash
cp .env.example .env
chmod 600 .env
```

Keys:
- `BOT_NAME`, `BOT_EMAIL`, `BOT_SIGNING_KEY_PATH`, `BOT_SIGNING_FORMAT` (`ssh` or `gpg`), `BOT_REPO_URL`, `GERRIT_HTTP_COOKIE_FILE`
- `MAINTAINER_NAME`, `MAINTAINER_EMAIL`

Private signing keys must have mode `0600` on Linux. Never commit `.env`, `bot.json`, `bot_credentials.json`, `maintainer.json`, signing keys, or `.gitcookies`.

## Remotes File

[remotes.jsonl](remotes.jsonl) uses one JSON object per line:

```jsonl
{"name": "mainline", "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git", "branch": "master"}
{"name": "stable", "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git", "branches": ["linux-6.12.y", "linux-6.6.y"]}
```

## GitHub Actions

[.github/workflows/cvechecker.yml](.github/workflows/cvechecker.yml) runs on `schedule` (`0 */6 * * *`) and `workflow_dispatch` only (never `pull_request`), reclaims runner disk space, caches `vuln/` and `repo/kernel.git`, supports fast shallow `kernel/common` checkouts or full Kleaf runs, decodes base64 secrets into `${{ runner.temp }}` with `chmod 600`, and shreds them in an `if: always()` step.

Required secrets (encoded with `base64 -w 0`):
- `CVECHECKER_BOT_JSON_B64`
- `CVECHECKER_MAINTAINER_JSON_B64`
- `CVECHECKER_SIGNING_KEY_B64`
- `GERRIT_GITCOOKIES_B64` (optional)

## Disclaimer

- Only push changes to repositories where you have explicit permission.
- Do not commit secrets, keys, or generated workspace directories to public repositories.

## Credits

- [jsonltools.com](https://jsonltools.com/jsonl-parser) for the base Go JSONL parser
- Kernel team for [vulns.git](https://git.kernel.org/pub/scm/linux/security/vulns.git)
- Android team for [GKI](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image)
