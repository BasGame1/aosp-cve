#ifndef BACKPORT_H_
#define BACKPORT_H_

#include <string>
#include <unordered_set>
#include <vector>

#include "config.hh"
#include "main.h"

struct PatchCandidate {
  std::string cve_id;
  std::string fixing_sha;
  std::string title;
  std::vector<std::string> program_files;
  git_time_t commit_time = 0;
  vuln::SeverityTier severity = vuln::SeverityTier::LOW;
  double cvss_score = 0.0;
};

struct ApplyReport {
  size_t applied_count = 0;
  size_t conflict_count = 0;
  size_t skipped_count = 0;
  std::vector<std::string> applied_shas;
  std::vector<std::string> conflicted_cves;
  std::vector<std::string> lint_failed_cves;
  std::vector<PatchCandidate> applied_candidates;
};

namespace patcher {

std::vector<PatchCandidate> prepare_candidates(git_repository* mirror_repo,
                                               std::vector<PatchCandidate> candidates);

bool checkout_branch(const std::string& ack_repo_path,
                     const std::string& target_branch);

std::unordered_set<std::string> index_existing_ack_picks(git_repository* ack_repo,
                                                         size_t max_commits = 25000);

std::string compute_change_id(const std::string& target_branch,
                              const std::string& fixing_sha);

std::string format_gerrit_refspec(const std::string& refspec,
                                  const std::string& maintainer_email = "");

ApplyReport apply_candidates(const std::string& ack_repo_path,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates,
                             bool dry_run = false,
                             const std::string& target_branch = "",
                             const config::AppConfig* app_cfg = nullptr,
                             bool auto_picked = false,
                             bool run_checkpatch = true);

bool push_branch(const std::string& ack_repo_path,
                 const std::string& remote_name,
                 const std::string& refspec,
                 const std::string& maintainer_email = "");

}  // namespace patcher

#endif  // BACKPORT_H_
