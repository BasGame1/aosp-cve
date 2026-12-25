#include "main.h"
#include "verify.h"
#include "backport.h"

int main(int argc, char* argv[]) {
   std::string remotes_file = "remotes.jsonl";
   std::string ack_base_rev = "";
   std::string gki_root_dir = "";
   std::string push_remote = "";
   std::string push_refspec = "";
   std::string bazel_target = "//common:kernel_aarch64_abi_dist";
   bool dry_run = false;

   message::info("Starting Automated GKI Upstream Patch & CVE Pipeline...");

   for (int i = 1; i < argc; ++i) {
      std::string arg = argv[i];
      if ((arg == "-f" || arg == "--file") && i + 1 < argc) {
         remotes_file = argv[++i];
      } else if ((arg == "-b" || arg == "--base") && i + 1 < argc) {
         ack_base_rev = argv[++i];
      } else if ((arg == "-k" || arg == "--kernel-root") && i + 1 < argc) {
         gki_root_dir = argv[++i];
      } else if ((arg == "--target") && i + 1 < argc) {
         bazel_target = argv[++i];
      } else if ((arg == "--push-remote") && i + 1 < argc) {
         push_remote = argv[++i];
      } else if ((arg == "--push-refspec") && i + 1 < argc) {
         push_refspec = argv[++i];
      } else if (arg == "--dry-run") {
         dry_run = true;
      } else if (arg == "-h" || arg == "--help") {
         utils::help();
         return 0;
      } else {
         message::error(("Unknown or incomplete argument: " + arg).c_str());
         utils::help();
         return 1;
      }
   }
   if (mirror::sync(remotes_file) != 0) {
      message::error("Failed to sync upstream kernel remotes");
      return 1;
   }
   vuln::sync_repo();

   std::filesystem::path published_dir = std::filesystem::path(vuln::VULN_PATH) / "cve" / "published";
   std::vector<vuln::CveRecord> cves = vuln::load_published_cves(published_dir, 2024);
   message::info(("Loaded " + std::to_string(cves.size()) + " published CVE records").c_str());

   if (ack_base_rev.empty()) {
      message::info("No --base revision specified; stopping after sync.");
      return 0;
   }
   std::vector<PatchCandidate> raw_candidates;
   git_libgit2_init();
   git_repository* mirror_repo = nullptr;
   if (git_repository_open_bare(&mirror_repo, "repo/kernel.git") == 0) {
      for (const auto& cve : cves) {
         if (auto fix_sha = vuln::resolve_cve_for_base(mirror_repo, cve, ack_base_rev)) {
            raw_candidates.push_back(PatchCandidate{
               .cve_id = cve.cve_id,
               .fixing_sha = *fix_sha,
               .title = cve.title,
               .program_files = cve.program_files,
               .commit_time = 0
            });
         }
      }
      raw_candidates = patcher::prepare_candidates(mirror_repo, std::move(raw_candidates));
      git_repository_free(mirror_repo);
   } else {
      message::error("Could not open bare mirror at repo/kernel.git");
      git_libgit2_shutdown();
      return 1;
   }
   git_libgit2_shutdown();

   message::success(("Prepared " + std::to_string(raw_candidates.size()) + " GKI-relevant CVE fixes").c_str());

   if (gki_root_dir.empty()) {
      for (const auto& c : raw_candidates) {
         std::cout << "[CANDIDATE] " << c.cve_id << " -> " << c.fixing_sha.substr(0, 12) << " | " << c.title << "\n";
      }
      message::info("Pass -k <gki_root_dir> (containing common/ and tools/bazel) to apply, verify, and push.");
      return 0;
   }
   std::string ack_common_path = (std::filesystem::path(gki_root_dir) / "common").string();
   ApplyReport report = patcher::apply_candidates(ack_common_path, "repo/kernel.git", raw_candidates, dry_run);

   message::info(("Patch summary: " + std::to_string(report.applied_count) + " applied, " +
                  std::to_string(report.skipped_count) + " already present, " +
                  std::to_string(report.conflict_count) + " conflicts").c_str());

   if (dry_run || report.applied_count == 0) {
      return 0;
   }
   if (!verify::run_kleaf_abi_and_build(gki_root_dir, bazel_target)) {
      return 2;
   }
   if (!push_remote.empty() && !push_refspec.empty()) {
      if (!patcher::push_branch(ack_common_path, push_remote, push_refspec)) {
         return 3;
      }
   }

   return 0;
}
