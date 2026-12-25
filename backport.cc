#include "backport.h"
#include <algorithm>
#include <regex>

namespace {

bool is_gki_relevant_file(const std::string& path) {
   static const std::vector<std::string> excluded_prefixes = {
      "arch/x86/", "arch/powerpc/", "arch/s390/", "arch/riscv/",
      "arch/mips/", "arch/arm/", "arch/loongarch/", "arch/parisc/",
      "drivers/gpu/drm/amd/", "drivers/gpu/drm/nouveau/", "drivers/gpu/drm/i915/"
   };
   for (const auto& prefix : excluded_prefixes) {
      if (path.rfind(prefix, 0) == 0) {
         return false;
      }
   }
   return true;
}

bool touches_gki_surface(const std::vector<std::string>& files) {
   if (files.empty()) {
      return true;
   }
   for (const auto& f : files) {
      if (is_gki_relevant_file(f)) {
         return true;
      }
   }
   return false;
}

// Indexes 12-char upstream SHAs already referenced in ACK commit messages
std::unordered_set<std::string> index_existing_ack_picks(git_repository* ack_repo, size_t max_commits = 25000) {
   std::unordered_set<std::string> existing;
   git_revwalk* walk = nullptr;
   if (git_revwalk_new(&walk, ack_repo) != 0) {
      return existing;
   }
   git_revwalk_sorting(walk, GIT_SORT_TIME);
   if (git_revwalk_push_head(walk) != 0) {
      git_revwalk_free(walk);
      return existing;
   }

   std::regex cherry_re(R"(cherry picked from commit ([0-9a-fA-F]{12,40}))");
   git_oid oid;
   size_t count = 0;

   while (count < max_commits && git_revwalk_next(&oid, walk) == 0) {
      ++count;
      git_commit* commit = nullptr;
      if (git_commit_lookup(&commit, ack_repo, &oid) == 0) {
         const char* msg = git_commit_message(commit);
         if (msg != nullptr) {
            std::string body(msg);
            std::smatch match;
            auto search_start = body.cbegin();
            while (std::regex_search(search_start, body.cend(), match, cherry_re)) {
               existing.insert(match[1].str().substr(0, 12));
               search_start = match.suffix().first;
            }
         }
         git_commit_free(commit);
      }
   }

   git_revwalk_free(walk);
   return existing;
}

// Ensures `mirror_repo_path` is registered as a local remote in `ack_repo` and fetches candidate SHAs
bool fetch_from_local_mirror(git_repository* ack_repo,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates) {
   std::string abs_mirror = std::filesystem::weakly_canonical(mirror_repo_path).string();
   const char* remote_name = "autopatch_mirror";

   git_remote* remote = nullptr;
   if (git_remote_lookup(&remote, ack_repo, remote_name) == GIT_ENOTFOUND) {
      if (git_remote_create_anonymous(&remote, ack_repo, abs_mirror.c_str()) != 0) {
         return false;
      }
   } else if (remote == nullptr) {
      return false;
   }

   std::vector<std::string> sha_storage;
   std::vector<char*> refspec_ptrs;
   sha_storage.reserve(candidates.size());
   refspec_ptrs.reserve(candidates.size());

   for (const auto& c : candidates) {
      sha_storage.push_back(c.fixing_sha);
      refspec_ptrs.push_back(sha_storage.back().data());
   }

   git_strarray refspecs{
      .strings = refspec_ptrs.data(),
      .count = refspec_ptrs.size()
   };

   git_fetch_options opts = GIT_FETCH_OPTIONS_INIT;
   int err = git_remote_fetch(remote, &refspecs, &opts, nullptr);
   git_remote_free(remote);
   return err == 0;
}

void abort_and_clean_state(git_repository* repo) {
   git_checkout_options opts = GIT_CHECKOUT_OPTIONS_INIT;
   opts.checkout_strategy = GIT_CHECKOUT_FORCE;
   git_checkout_head(repo, &opts);
   git_repository_state_cleanup(repo);
}

int cred_acquire_cb(git_credential** out,
                    const char* url,
                    const char* username_from_url,
                    unsigned int allowed_types,
                    void* payload) {
   (void)url;
   (void)payload;
   const char* user = username_from_url ? username_from_url : "git";
   if (allowed_types & GIT_CREDENTIAL_SSH_KEY) {
      return git_credential_ssh_key_from_agent(out, user);
   }
   return GIT_PASSTHROUGH;
}

} // namespace

namespace patcher {

std::vector<PatchCandidate> prepare_candidates(git_repository* mirror_repo,
                                               std::vector<PatchCandidate> candidates) {
   std::vector<PatchCandidate> filtered;
   filtered.reserve(candidates.size());

   for (auto& c : candidates) {
      if (!touches_gki_surface(c.program_files)) {
         continue;
      }
      git_oid oid;
      git_commit* commit = nullptr;
      if (git_oid_fromstrp(&oid, c.fixing_sha.c_str()) == 0 &&
          git_commit_lookup(&commit, mirror_repo, &oid) == 0) {
         c.commit_time = git_commit_time(commit);
         git_commit_free(commit);
         filtered.push_back(std::move(c));
      }
   }

   // Sort chronologically so earlier fixes apply before dependent later fixes
   std::sort(filtered.begin(), filtered.end(), [](const PatchCandidate& a, const PatchCandidate& b) {
      return a.commit_time < b.commit_time;
   });

   return filtered;
}

ApplyReport apply_candidates(const std::string& ack_repo_path,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates,
                             bool dry_run) {
   ApplyReport report;
   if (candidates.empty()) {
      message::info("No candidate patches to apply.");
      return report;
   }

   git_libgit2_init();
   git_repository* ack_repo = nullptr;
   if (git_repository_open(&ack_repo, ack_repo_path.c_str()) != 0) {
      message::error(("Failed to open target ACK repository at: " + ack_repo_path).c_str());
      git_libgit2_shutdown();
      return report;
   }

   message::info("Indexing existing cherry-picks in target ACK history...");
   auto already_picked = index_existing_ack_picks(ack_repo);
   message::info(("Indexed " + std::to_string(already_picked.size()) + " existing ACK backports").c_str());

   if (!dry_run) {
      message::info("Fetching candidate commit objects from local mirror into ACK repo...");
      if (!fetch_from_local_mirror(ack_repo, mirror_repo_path, candidates)) {
         message::error("Failed to fetch objects from local mirror into ACK repository");
         git_repository_free(ack_repo);
         git_libgit2_shutdown();
         return report;
      }
   }

   git_signature* committer = nullptr;
   if (git_signature_default(&committer, ack_repo) != 0) {
      git_signature_now(&committer, "GKI AutoPatch", "autopatch@localhost");
   }

   for (const auto& c : candidates) {
      std::string short_sha = c.fixing_sha.substr(0, 12);
      if (already_picked.count(short_sha) > 0) {
         ++report.skipped_count;
         continue;
      }

      if (dry_run) {
         message::info(("[DRY-RUN] Would cherry-pick " + c.cve_id + " (" + short_sha + "): " + c.title).c_str());
         ++report.applied_count;
         continue;
      }

      git_oid target_oid;
      git_commit* target_commit = nullptr;
      if (git_oid_fromstrp(&target_oid, c.fixing_sha.c_str()) != 0 ||
          git_commit_lookup(&target_commit, ack_repo, &target_oid) != 0) {
         message::error(("Could not resolve commit " + short_sha + " in ACK repo").c_str());
         ++report.conflict_count;
         continue;
      }

      git_cherrypick_options cp_opts = GIT_CHERRYPICK_OPTIONS_INIT;
      if (git_cherrypick(ack_repo, target_commit, &cp_opts) != 0) {
         abort_and_clean_state(ack_repo);
         git_commit_free(target_commit);
         ++report.conflict_count;
         report.conflicted_cves.push_back(c.cve_id + " (" + short_sha + ")");
         continue;
      }

      git_index* idx = nullptr;
      if (git_repository_index(&idx, ack_repo) != 0 || git_index_has_conflicts(idx)) {
         if (idx) git_index_free(idx);
         abort_and_clean_state(ack_repo);
         git_commit_free(target_commit);
         ++report.conflict_count;
         report.conflicted_cves.push_back(c.cve_id + " (" + short_sha + ")");
         message::error(("[CONFLICT] " + c.cve_id + " (" + short_sha + ") - aborted cleanly").c_str());
         continue;
      }

      // Write merged index tree and create ACK-formatted commit
      git_oid tree_oid;
      git_tree* tree = nullptr;
      git_oid head_oid;
      git_commit* head_commit = nullptr;

      if (git_index_write_tree(&tree_oid, idx) == 0 &&
          git_tree_lookup(&tree, ack_repo, &tree_oid) == 0 &&
          git_reference_name_to_id(&head_oid, ack_repo, "HEAD") == 0 &&
          git_commit_lookup(&head_commit, ack_repo, &head_oid) == 0) {

         std::string orig_msg = git_commit_message(target_commit);
         std::string formatted_msg = (orig_msg.rfind("UPSTREAM:", 0) == 0)
                                        ? orig_msg
                                        : ("UPSTREAM: " + orig_msg);
         if (!formatted_msg.empty() && formatted_msg.back() != '\n') {
            formatted_msg += "\n";
         }
         formatted_msg += "\nBug: " + c.cve_id + "\n";
         formatted_msg += "(cherry picked from commit " + c.fixing_sha + ")\n";

         const git_signature* author = git_commit_author(target_commit);
         git_oid new_commit_oid;
         const git_commit* parents[] = { head_commit };

         if (git_commit_create(&new_commit_oid, ack_repo, "HEAD", author, committer,
                               nullptr, formatted_msg.c_str(), tree, 1, parents) == 0) {
            ++report.applied_count;
            report.applied_shas.push_back(c.fixing_sha);
            already_picked.insert(short_sha);
            message::success(("[APPLIED] " + c.cve_id + " (" + short_sha + "): " + c.title).c_str());
         } else {
            abort_and_clean_state(ack_repo);
            ++report.conflict_count;
         }
      } else {
         abort_and_clean_state(ack_repo);
         ++report.conflict_count;
      }

      git_repository_state_cleanup(ack_repo);
      if (head_commit) git_commit_free(head_commit);
      if (tree) git_tree_free(tree);
      git_index_free(idx);
      git_commit_free(target_commit);
   }

   if (committer) git_signature_free(committer);
   git_repository_free(ack_repo);
   git_libgit2_shutdown();
   return report;
}

bool push_branch(const std::string& ack_repo_path,
                 const std::string& remote_name,
                 const std::string& refspec) {
   git_libgit2_init();
   git_repository* repo = nullptr;
   if (git_repository_open(&repo, ack_repo_path.c_str()) != 0) {
      git_libgit2_shutdown();
      return false;
   }

   git_remote* remote = nullptr;
   if (git_remote_lookup(&remote, repo, remote_name.c_str()) != 0) {
      message::error(("Push remote not found: " + remote_name).c_str());
      git_repository_free(repo);
      git_libgit2_shutdown();
      return false;
   }

   std::string spec_copy = refspec;
   char* spec_ptr = spec_copy.data();
   git_strarray specs{ .strings = &spec_ptr, .count = 1 };

   git_push_options push_opts = GIT_PUSH_OPTIONS_INIT;
   push_opts.callbacks.credentials = cred_acquire_cb;

   message::info(("Pushing " + refspec + " to " + remote_name + "...").c_str());
   int err = git_remote_push(remote, &specs, &push_opts);
   if (err != 0) {
      const git_error* e = git_error_last();
      message::error(("Push failed: " + std::string(e ? e->message : "unknown")).c_str());
   } else {
      message::success(("Successfully pushed " + refspec + " to " + remote_name).c_str());
   }

   git_remote_free(remote);
   git_repository_free(repo);
   git_libgit2_shutdown();
   return err == 0;
}

} // namespace patcher
