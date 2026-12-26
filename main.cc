#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include "backport.h"
#include "config.hh"
#include "gerrit.hh"
#include "gki.hh"
#include "gki_filter.hh"
#include "main.h"
#include "verify.h"

namespace {

enum class PushMode {
  NO_AUTO_PUSH,
  AUTO_PUSH_CRITICAL,
  AUTO_PUSH_ALL
};

bool prompt_accept(const PatchCandidate& c) {
  std::cout << "Push " << c.cve_id << " " << c.fixing_sha.substr(0, 12)
            << " " << c.title << "? [y/N] " << std::flush;
  std::string ans;
  if (!std::getline(std::cin, ans)) {
    return false;
  }
  return !ans.empty() && (ans[0] == 'y' || ans[0] == 'Y');
}

}  // namespace

int main(int argc, char* argv[]) {
  std::string remotes_file = "remotes.jsonl";
  std::string ack_base_rev = "";
  std::string gki_root_dir = "";
  std::string manifest_branch = "";
  std::string manifest_url = "https://android.googlesource.com/kernel/manifest";
  unsigned int jobs = std::max(1u, std::thread::hardware_concurrency());
  std::string target_branch = "";
  std::string push_remote = "";
  std::string push_refspec = "";
  std::string bazel_target = "//common:kernel_aarch64_abi_dist";
  std::string bot_config_path = "./bot.json";
  std::string maintainer_config_path = "./maintainer.json";
  PushMode push_mode = PushMode::NO_AUTO_PUSH;
  int max_push = 5;
  bool skip_verify = false;
  bool include_stable = false;
  bool non_interactive = false;
  bool dry_run = false;

  message::info("start");

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if ((arg == "-f" || arg == "--file") && i + 1 < argc) {
      remotes_file = argv[++i];
    } else if ((arg == "-b" || arg == "--base") && i + 1 < argc) {
      ack_base_rev = argv[++i];
    } else if ((arg == "-k" || arg == "--kernel-root") && i + 1 < argc) {
      gki_root_dir = argv[++i];
    } else if (arg == "--init-gki" && i + 1 < argc) {
      manifest_branch = argv[++i];
    } else if (arg == "--manifest-url" && i + 1 < argc) {
      manifest_url = argv[++i];
    } else if (arg == "--jobs" && i + 1 < argc) {
      int parsed = std::atoi(argv[++i]);
      jobs = parsed > 0 ? static_cast<unsigned int>(parsed) : 1u;
    } else if (arg == "--branch" && i + 1 < argc) {
      target_branch = argv[++i];
    } else if (arg == "--target" && i + 1 < argc) {
      bazel_target = argv[++i];
    } else if (arg == "--bot-config" && i + 1 < argc) {
      bot_config_path = argv[++i];
    } else if (arg == "--maintainer-config" && i + 1 < argc) {
      maintainer_config_path = argv[++i];
    } else if (arg == "--max-push" && i + 1 < argc) {
      int parsed = std::atoi(argv[++i]);
      max_push = parsed > 0 ? parsed : 5;
    } else if (arg == "--no-auto-push") {
      push_mode = PushMode::NO_AUTO_PUSH;
    } else if (arg == "--auto-push-critical") {
      push_mode = PushMode::AUTO_PUSH_CRITICAL;
    } else if (arg == "--auto-push-all") {
      push_mode = PushMode::AUTO_PUSH_ALL;
    } else if (arg == "--non-interactive") {
      non_interactive = true;
    } else if (arg == "--skip-verify") {
      skip_verify = true;
    } else if (arg == "--include-stable") {
      include_stable = true;
    } else if (arg == "--push-remote" && i + 1 < argc) {
      push_remote = argv[++i];
    } else if (arg == "--push-refspec" && i + 1 < argc) {
      push_refspec = argv[++i];
    } else if (arg == "--dry-run") {
      dry_run = true;
    } else if (arg == "-h" || arg == "--help") {
      utils::help();
      return 0;
    } else {
      message::error(("bad arg " + arg).c_str());
      utils::help();
      return 1;
    }
  }

  config::AppConfig app_cfg = config::load(bot_config_path, maintainer_config_path);

  if (!manifest_branch.empty() && gki_root_dir.empty()) {
    gki_root_dir = "gki-workspace";
  }

  if (mirror::sync(remotes_file) != 0) {
    message::error("mirror sync failed");
    return 1;
  }
  vuln::sync_repo();

  if (!manifest_branch.empty()) {
    if (!gki::workspace(gki_root_dir, manifest_url, manifest_branch, "repo/kernel.git", jobs)) {
      return 1;
    }
  }

  if (!gki_root_dir.empty() && ack_base_rev.empty()) {
    std::string ack_common_path = (std::filesystem::path(gki_root_dir) / "common").string();
    ack_base_rev = gki::detect_version(ack_common_path);
  }

  std::filesystem::path published_dir =
      std::filesystem::path(vuln::VULN_PATH) / "cve" / "published";
  std::vector<vuln::CveRecord> cves = vuln::load_published_cves(published_dir, 2024);
  message::info(("cves " + std::to_string(cves.size())).c_str());

  if (ack_base_rev.empty()) {
    message::info("sync complete");
    return 0;
  }

  std::vector<PatchCandidate> raw_candidates;
  size_t non_gki_count = 0;
  size_t in_ack_count = 0;
  size_t in_stable_count = 0;
  size_t on_gerrit_count = 0;

  gkifilter::GkiSurfaceFilter surface_filter(gki_root_dir);
  gerrit::Client gerrit_client(true);

  git_libgit2_init();
  git_repository* mirror_repo = nullptr;
  git_repository* ack_repo = nullptr;
  std::unordered_set<std::string> ack_picked_shas;

  if (!gki_root_dir.empty()) {
    std::string ack_common_dir = (std::filesystem::path(gki_root_dir) / "common").string();
    if (git_repository_open(&ack_repo, ack_common_dir.c_str()) == 0) {
      ack_picked_shas = patcher::index_existing_ack_picks(ack_repo);
    } else {
      ack_repo = nullptr;
    }
  }

  if (git_repository_open_bare(&mirror_repo, "repo/kernel.git") == 0) {
    for (const auto& cve : cves) {
      vuln::CveResolution res = vuln::resolve_cve_for_base(
          mirror_repo, cve, ack_base_rev, "",
          ack_repo, ack_picked_shas.empty() ? nullptr : &ack_picked_shas);

      if (res.status == vuln::CveStatus::UNAFFECTED) {
        continue;
      }
      if (res.status == vuln::CveStatus::ALREADY_MERGED_ACK) {
        ++in_ack_count;
        continue;
      }
      if (res.status == vuln::CveStatus::IN_LINUX_STABLE) {
        ++in_stable_count;
        if (!include_stable) {
          continue;
        }
      }
      if (!gki_root_dir.empty() && !surface_filter.is_cve_reachable(cve)) {
        ++non_gki_count;
        continue;
      }
      if (gerrit_client.has_open_cl(cve.cve_id, res.fixing_sha, cve.title)) {
        ++on_gerrit_count;
        continue;
      }

      raw_candidates.push_back(PatchCandidate{
          .cve_id = cve.cve_id,
          .fixing_sha = res.fixing_sha,
          .title = cve.title,
          .program_files = cve.program_files,
          .commit_time = 0,
          .severity = vuln::classify_cve_importance(cve),
          .cvss_score = cve.cvss_score
      });
    }
    raw_candidates = patcher::prepare_candidates(mirror_repo, std::move(raw_candidates));
    git_repository_free(mirror_repo);
  } else {
    message::error("mirror open failed");
    if (ack_repo) git_repository_free(ack_repo);
    git_libgit2_shutdown();
    return 1;
  }
  if (ack_repo) git_repository_free(ack_repo);
  git_libgit2_shutdown();

  message::info(("CVE triage: " + std::to_string(raw_candidates.size()) + " actionable, " +
                 std::to_string(non_gki_count) + " non-GKI, " +
                 std::to_string(in_ack_count) + " in ACK, " +
                 std::to_string(in_stable_count) + " in linux-stable, " +
                 std::to_string(on_gerrit_count) + " on Gerrit").c_str());

  if (gki_root_dir.empty()) {
    for (const auto& c : raw_candidates) {
      std::cout << c.cve_id << " " << c.fixing_sha.substr(0, 12) << " "
                << vuln::severity_name(c.severity) << " " << c.title << "\n";
    }
    return 0;
  }

  std::string ack_common_path = (std::filesystem::path(gki_root_dir) / "common").string();
  if (!target_branch.empty() && !dry_run) {
    if (!patcher::checkout_branch(ack_common_path, target_branch)) {
      return 1;
    }
  }

  bool auto_picked = (push_mode == PushMode::AUTO_PUSH_CRITICAL ||
                      push_mode == PushMode::AUTO_PUSH_ALL);
  std::vector<PatchCandidate> to_apply = raw_candidates;
  if (auto_picked && static_cast<int>(to_apply.size()) > max_push) {
    to_apply.resize(static_cast<size_t>(max_push));
  }

  ApplyReport report = patcher::apply_candidates(
      ack_common_path, "repo/kernel.git", to_apply, dry_run, target_branch,
      &app_cfg, auto_picked, true);

  message::info(("applied " + std::to_string(report.applied_count) +
                 " skipped " + std::to_string(report.skipped_count) +
                 " conflicts " + std::to_string(report.conflict_count) +
                 " lintfail " + std::to_string(report.lint_failed_cves.size())).c_str());

  if (dry_run || report.applied_count == 0) {
    return 0;
  }

  if (!skip_verify) {
    if (!verify::run_kleaf_abi_and_build(gki_root_dir, bazel_target)) {
      return 2;
    }
  } else {
    message::info("verify skipped");
  }

  if (push_remote.empty() || push_refspec.empty()) {
    std::string label = target_branch.empty() ? "HEAD" : target_branch;
    message::info(("local branch " + label).c_str());
    return 0;
  }

  std::vector<PatchCandidate> approved;
  for (const auto& c : report.applied_candidates) {
    if (push_mode == PushMode::AUTO_PUSH_ALL) {
      approved.push_back(c);
    } else if (push_mode == PushMode::AUTO_PUSH_CRITICAL &&
               c.severity == vuln::SeverityTier::CRITICAL) {
      approved.push_back(c);
    } else if (!non_interactive && prompt_accept(c)) {
      approved.push_back(c);
    }
  }

  if (approved.empty()) {
    message::info("no commits approved");
    return 0;
  }

  if (approved.size() < report.applied_candidates.size()) {
    std::string push_br = (target_branch.empty() ? "cvechecker" : target_branch) + "_push";
    if (!patcher::checkout_branch(ack_common_path, push_br)) {
      return 3;
    }
    ApplyReport push_report = patcher::apply_candidates(
        ack_common_path, "repo/kernel.git", approved, false, push_br,
        &app_cfg, auto_picked, false);
    if (push_report.applied_count == 0) {
      message::error("push branch empty");
      return 3;
    }
  }

  if (!patcher::push_branch(ack_common_path, push_remote, push_refspec,
                            app_cfg.maintainer.email)) {
    return 3;
  }
  return 0;
}
