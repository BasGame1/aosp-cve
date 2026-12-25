#ifndef __BACKPORT_H
#define __BACKPORT_H

#include "main.h"

struct PatchCandidate {
   std::string cve_id;
   std::string fixing_sha;
   std::string title;
   std::vector<std::string> program_files;
   git_time_t commit_time = 0;
};

struct ApplyReport {
   size_t applied_count = 0;
   size_t conflict_count = 0;
   size_t skipped_count = 0;
   std::vector<std::string> applied_shas;
   std::vector<std::string> conflicted_cves;
};

namespace patcher {

// Resolves commit timestamps from the bare mirror and sorts candidates chronologically
std::vector<PatchCandidate> prepare_candidates(git_repository* mirror_repo,
                                               std::vector<PatchCandidate> candidates);

// Cherry-picks candidates into `ack_repo_path` (e.g., "common") using `mirror_repo_path`
// as a local object source, formatting commit messages per ACK rules.
ApplyReport apply_candidates(const std::string& ack_repo_path,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates,
                             bool dry_run = false);

// Pushes `local_refspec` (e.g., "refs/heads/main:refs/heads/autopatch") to `remote_name`
bool push_branch(const std::string& ack_repo_path,
                 const std::string& remote_name,
                 const std::string& refspec);

} // namespace patcher

#endif // __BACKPORT_H
