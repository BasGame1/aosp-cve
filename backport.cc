#include "backport.h"

#include <openssl/sha.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

#include "verify.h"

namespace {

namespace fs = std::filesystem;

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

bool is_oid_reachable_from_ref(git_repository* repo,
                               const char* ref_name,
                               const git_oid& target_oid) {
  git_object* obj = nullptr;
  if (git_revparse_single(&obj, repo, ref_name) != 0) {
    return false;
  }
  git_object* peeled = nullptr;
  int err = git_object_peel(&peeled, obj, GIT_OBJECT_COMMIT);
  git_object_free(obj);
  if (err != 0) {
    return false;
  }
  git_oid tip_oid;
  git_oid_cpy(&tip_oid, git_object_id(peeled));
  git_object_free(peeled);
  return git_oid_equal(&tip_oid, &target_oid) ||
         git_graph_descendant_of(repo, &tip_oid, &target_oid) == 1;
}

const char* pick_subject_prefix(git_repository* mirror_repo, const git_oid& target_oid) {
  if (mirror_repo == nullptr) {
    return "UPSTREAM: ";
  }
  bool in_mainline =
      is_oid_reachable_from_ref(mirror_repo, "refs/remotes/torvalds/master", target_oid) ||
      is_oid_reachable_from_ref(mirror_repo, "refs/remotes/mainline/master", target_oid);
  if (!in_mainline) {
    bool in_subsys =
        is_oid_reachable_from_ref(mirror_repo, "refs/remotes/net/main", target_oid) ||
        is_oid_reachable_from_ref(mirror_repo, "refs/remotes/bpf/master", target_oid);
    if (in_subsys) {
      return "FROMGIT: ";
    }
  }
  return "UPSTREAM: ";
}

bool fetch_from_local_mirror(git_repository* ack_repo,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates) {
  std::string abs_mirror = fs::weakly_canonical(mirror_repo_path).string();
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

void reset_to_prev_head(git_repository* repo) {
  git_object* prev = nullptr;
  if (git_revparse_single(&prev, repo, "HEAD~1") == 0) {
    git_reset(repo, prev, GIT_RESET_HARD, nullptr);
    git_object_free(prev);
  }
  git_repository_state_cleanup(repo);
}

bool run_exec_quiet(const std::vector<std::string>& args) {
  if (args.empty()) {
    return false;
  }
  pid_t pid = fork();
  if (pid < 0) {
    return false;
  }
  if (pid == 0) {
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO) {
        close(devnull);
      }
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) {
      argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    execvp(argv[0], argv.data());
    _exit(127);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      return false;
    }
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool write_all(int fd, const char* ptr, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, ptr + off, len - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    off += static_cast<size_t>(n);
  }
  return true;
}

std::string sign_commit_buffer(const char* ptr, size_t len, const config::BotConfig& bot) {
  if (!config::validate_key(bot.signing_key_path)) {
    return "";
  }
  std::string tmpl = (fs::temp_directory_path() / "cvechecker_sign_XXXXXX").string();
  std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
  tmpl_buf.push_back('\0');
  char* created = mkdtemp(tmpl_buf.data());
  if (created == nullptr) {
    return "";
  }
  fs::path tmp_dir(created);
  fs::path tmp_in = tmp_dir / "commit_buf";
  int fd = open(tmp_in.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    return "";
  }
  bool wrote = write_all(fd, ptr, len);
  if (close(fd) != 0 || !wrote) {
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    return "";
  }

  fs::path sig_file;
  bool ok = false;
  if (bot.signing_format == "gpg") {
    sig_file = tmp_dir / "commit_buf.asc";
    ok = run_exec_quiet({"gpg", "--batch", "--yes", "-bsau", bot.signing_key_path,
                         "-o", sig_file.string(), tmp_in.string()});
  } else {
    sig_file = tmp_dir / "commit_buf.sig";
    ok = run_exec_quiet({"ssh-keygen", "-Y", "sign", "-f", bot.signing_key_path,
                         "-n", "git", tmp_in.string()});
  }

  std::string sig;
  if (ok) {
    std::ifstream in(sig_file);
    if (in) {
      std::ostringstream ss;
      ss << in.rdbuf();
      sig = ss.str();
    }
  }
  std::error_code ec;
  fs::remove_all(tmp_dir, ec);
  return sig;
}

std::string build_commit_message(git_repository* mirror_repo,
                                 const git_oid& target_oid,
                                 git_commit* target_commit,
                                 const PatchCandidate& c,
                                 const std::string& target_branch,
                                 const config::AppConfig* app_cfg,
                                 bool auto_picked) {
  std::string orig_msg = git_commit_message(target_commit);
  bool has_prefix = (orig_msg.rfind("UPSTREAM:", 0) == 0 ||
                     orig_msg.rfind("FROMGIT:", 0) == 0);
  std::string prefix = has_prefix ? "" : std::string(pick_subject_prefix(mirror_repo, target_oid));
  std::string msg = prefix + orig_msg;
  if (!msg.empty() && msg.back() != '\n') {
    msg += "\n";
  }
  msg += "\nBug: " + c.cve_id + "\n";
  msg += "(cherry picked from commit " + c.fixing_sha + ")\n";
  if (auto_picked) {
    std::string repo_url = (app_cfg != nullptr && !app_cfg->bot.repo_url.empty())
                               ? " (" + app_cfg->bot.repo_url + ")"
                               : "";
    msg += "Auto-Picked-By: cvechecker" + repo_url + "\n";
  }
  if (app_cfg != nullptr && !app_cfg->maintainer.name.empty() &&
      !app_cfg->maintainer.email.empty()) {
    msg += "Maintained-By: " + app_cfg->maintainer.name + " <" +
           app_cfg->maintainer.email + ">\n";
  }
  if (app_cfg != nullptr && !app_cfg->bot.name.empty() && !app_cfg->bot.email.empty()) {
    msg += "Signed-off-by: " + app_cfg->bot.name + " <" + app_cfg->bot.email + ">\n";
  }
  msg += "Change-Id: " + patcher::compute_change_id(target_branch, c.fixing_sha) + "\n";
  return msg;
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

}

namespace patcher {

std::unordered_set<std::string> index_existing_ack_picks(git_repository* ack_repo,
                                                         size_t max_commits) {
  std::unordered_set<std::string> existing;
  if (ack_repo == nullptr) {
    return existing;
  }
  git_revwalk* walk = nullptr;
  if (git_revwalk_new(&walk, ack_repo) != 0) {
    return existing;
  }
  git_revwalk_sorting(walk, GIT_SORT_TIME);
  if (git_revwalk_push_head(walk) != 0) {
    git_revwalk_free(walk);
    return existing;
  }

  static const std::regex cherry_re(R"(cherry picked from commit ([0-9a-fA-F]{12,40}))");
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

std::string compute_change_id(const std::string& target_branch,
                              const std::string& fixing_sha) {
  std::string input = target_branch + fixing_sha;
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(41);
  out.push_back('I');
  for (int i = 0; i < 20; ++i) {
    out.push_back(kHex[(digest[i] >> 4) & 0x0f]);
    out.push_back(kHex[digest[i] & 0x0f]);
  }
  return out;
}

std::string format_gerrit_refspec(const std::string& refspec,
                                  const std::string& maintainer_email) {
  if (refspec.find("refs/for/") == std::string::npos ||
      refspec.find("%topic=") != std::string::npos) {
    return refspec;
  }
  std::string suffix = "%topic=cvechecker-auto";
  if (!maintainer_email.empty()) {
    suffix += ",cc=" + maintainer_email;
  }
  return refspec + suffix;
}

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

  std::sort(filtered.begin(), filtered.end(),
            [](const PatchCandidate& a, const PatchCandidate& b) {
              return a.commit_time < b.commit_time;
            });

  return filtered;
}

bool checkout_branch(const std::string& ack_repo_path,
                     const std::string& target_branch) {
  git_libgit2_init();
  git_repository* repo = nullptr;
  if (git_repository_open(&repo, ack_repo_path.c_str()) != 0) {
    message::error(("repo open failed " + ack_repo_path).c_str());
    git_libgit2_shutdown();
    return false;
  }

  git_reference* branch_ref = nullptr;
  int lookup_err = git_branch_lookup(&branch_ref, repo, target_branch.c_str(), GIT_BRANCH_LOCAL);
  if (lookup_err == GIT_ENOTFOUND) {
    git_oid head_oid;
    git_commit* head_commit = nullptr;
    if (git_reference_name_to_id(&head_oid, repo, "HEAD") != 0 ||
        git_commit_lookup(&head_commit, repo, &head_oid) != 0) {
      message::error("HEAD lookup failed");
      if (head_commit) git_commit_free(head_commit);
      git_repository_free(repo);
      git_libgit2_shutdown();
      return false;
    }

    if (git_branch_create(&branch_ref, repo, target_branch.c_str(), head_commit, 0) != 0) {
      message::error(("branch create failed " + target_branch).c_str());
      git_commit_free(head_commit);
      git_repository_free(repo);
      git_libgit2_shutdown();
      return false;
    }
    git_commit_free(head_commit);
    message::info(("branch created " + target_branch).c_str());
  } else if (lookup_err != 0) {
    message::error(("branch lookup failed " + target_branch).c_str());
    git_repository_free(repo);
    git_libgit2_shutdown();
    return false;
  }

  std::string full_ref = "refs/heads/" + target_branch;
  git_object* treeish = nullptr;
  git_checkout_options co_opts = GIT_CHECKOUT_OPTIONS_INIT;
  co_opts.checkout_strategy = GIT_CHECKOUT_SAFE;

  bool ok = false;
  if (git_revparse_single(&treeish, repo, full_ref.c_str()) != 0) {
    message::error(("revparse failed " + target_branch).c_str());
  } else if (git_checkout_tree(repo, treeish, &co_opts) != 0) {
    message::error(("checkout failed " + target_branch).c_str());
  } else if (git_repository_set_head(repo, full_ref.c_str()) != 0) {
    message::error(("HEAD update failed " + target_branch).c_str());
  } else {
    message::info(("branch " + target_branch).c_str());
    ok = true;
  }

  if (treeish) git_object_free(treeish);
  if (branch_ref) git_reference_free(branch_ref);
  git_repository_free(repo);
  git_libgit2_shutdown();
  return ok;
}

ApplyReport apply_candidates(const std::string& ack_repo_path,
                             const std::string& mirror_repo_path,
                             const std::vector<PatchCandidate>& candidates,
                             bool dry_run,
                             const std::string& target_branch,
                             const config::AppConfig* app_cfg,
                             bool auto_picked,
                             bool run_checkpatch) {
  ApplyReport report;
  if (candidates.empty()) {
    message::info("no patches");
    return report;
  }

  git_libgit2_init();
  git_repository* ack_repo = nullptr;
  if (git_repository_open(&ack_repo, ack_repo_path.c_str()) != 0) {
    message::error(("repo open failed " + ack_repo_path).c_str());
    git_libgit2_shutdown();
    return report;
  }

  git_repository* mirror_repo = nullptr;
  if (git_repository_open_bare(&mirror_repo, mirror_repo_path.c_str()) != 0) {
    mirror_repo = nullptr;
  }

  auto already_picked = index_existing_ack_picks(ack_repo);
  message::info(("existing " + std::to_string(already_picked.size())).c_str());

  if (!dry_run) {
    message::info("fetching mirror objects");
    if (!fetch_from_local_mirror(ack_repo, mirror_repo_path, candidates)) {
      message::error("mirror fetch failed");
      if (mirror_repo) git_repository_free(mirror_repo);
      git_repository_free(ack_repo);
      git_libgit2_shutdown();
      return report;
    }
  }

  git_signature* committer = nullptr;
  if (app_cfg != nullptr && !app_cfg->bot.name.empty() && !app_cfg->bot.email.empty()) {
    git_signature_now(&committer, app_cfg->bot.name.c_str(), app_cfg->bot.email.c_str());
  } else if (git_signature_default(&committer, ack_repo) != 0) {
    git_signature_now(&committer, "GKI AutoPatch", "autopatch@localhost");
  }

  bool has_signing_key = app_cfg != nullptr && !app_cfg->bot.signing_key_path.empty();

  for (const auto& c : candidates) {
    std::string short_sha = c.fixing_sha.substr(0, 12);
    if (already_picked.count(short_sha) > 0) {
      ++report.skipped_count;
      continue;
    }

    if (dry_run) {
      message::info((c.cve_id + " " + short_sha + " " + vuln::severity_name(c.severity)).c_str());
      ++report.applied_count;
      continue;
    }

    git_oid target_oid;
    git_commit* target_commit = nullptr;
    if (git_oid_fromstrp(&target_oid, c.fixing_sha.c_str()) != 0 ||
        git_commit_lookup(&target_commit, ack_repo, &target_oid) != 0) {
      message::error(("commit missing " + short_sha).c_str());
      ++report.conflict_count;
      continue;
    }

    git_cherrypick_options cp_opts = GIT_CHERRYPICK_OPTIONS_INIT;
    if (git_cherrypick(ack_repo, target_commit, &cp_opts) != 0) {
      abort_and_clean_state(ack_repo);
      git_commit_free(target_commit);
      ++report.conflict_count;
      report.conflicted_cves.push_back(c.cve_id + " " + short_sha);
      continue;
    }

    git_index* idx = nullptr;
    if (git_repository_index(&idx, ack_repo) != 0 || git_index_has_conflicts(idx)) {
      if (idx) git_index_free(idx);
      abort_and_clean_state(ack_repo);
      git_commit_free(target_commit);
      ++report.conflict_count;
      report.conflicted_cves.push_back(c.cve_id + " " + short_sha);
      message::error(("conflict " + c.cve_id + " " + short_sha).c_str());
      continue;
    }

    git_oid tree_oid;
    git_tree* tree = nullptr;
    git_oid head_oid;
    git_commit* head_commit = nullptr;
    bool committed = false;

    if (git_index_write_tree(&tree_oid, idx) == 0 &&
        git_tree_lookup(&tree, ack_repo, &tree_oid) == 0 &&
        git_reference_name_to_id(&head_oid, ack_repo, "HEAD") == 0 &&
        git_commit_lookup(&head_commit, ack_repo, &head_oid) == 0) {
      std::string formatted_msg = build_commit_message(
          mirror_repo, target_oid, target_commit, c, target_branch, app_cfg, auto_picked);
      const git_signature* author = git_commit_author(target_commit);
      const git_commit* parents[] = {head_commit};
      git_oid new_commit_oid;

      if (has_signing_key) {
        git_buf commit_buf = GIT_BUF_INIT;
        if (git_commit_create_buffer(&commit_buf, ack_repo, author, committer, nullptr,
                                     formatted_msg.c_str(), tree, 1, parents) == 0) {
          std::string sig = sign_commit_buffer(commit_buf.ptr, commit_buf.size, app_cfg->bot);
          if (!sig.empty() &&
              git_commit_create_with_signature(&new_commit_oid, ack_repo, commit_buf.ptr,
                                               sig.c_str(), "gpgsig") == 0) {
            git_commit* new_commit = nullptr;
            if (git_commit_lookup(&new_commit, ack_repo, &new_commit_oid) == 0) {
              git_reference* head_ref = nullptr;
              git_reference* updated = nullptr;
              if (git_repository_head(&head_ref, ack_repo) == 0) {
                committed = git_reference_set_target(&updated, head_ref, &new_commit_oid,
                                                     "cvechecker signed commit") == 0;
                if (updated) git_reference_free(updated);
                git_reference_free(head_ref);
              }
              git_commit_free(new_commit);
            }
          }
          git_buf_dispose(&commit_buf);
        }
      }

      if (!committed && !has_signing_key) {
        committed = git_commit_create(&new_commit_oid, ack_repo, "HEAD", author, committer,
                                      nullptr, formatted_msg.c_str(), tree, 1, parents) == 0;
      }
    }

    git_repository_state_cleanup(ack_repo);
    if (head_commit) git_commit_free(head_commit);
    if (tree) git_tree_free(tree);
    git_index_free(idx);
    git_commit_free(target_commit);

    if (!committed) {
      abort_and_clean_state(ack_repo);
      ++report.conflict_count;
      continue;
    }

    if (run_checkpatch && !verify::run_checkpatch_gki(ack_repo_path)) {
      reset_to_prev_head(ack_repo);
      report.lint_failed_cves.push_back(c.cve_id + " " + short_sha);
      continue;
    }

    ++report.applied_count;
    report.applied_shas.push_back(c.fixing_sha);
    report.applied_candidates.push_back(c);
    already_picked.insert(short_sha);
    message::success(("applied " + c.cve_id + " " + short_sha).c_str());
  }

  if (committer) git_signature_free(committer);
  if (mirror_repo) git_repository_free(mirror_repo);
  git_repository_free(ack_repo);
  git_libgit2_shutdown();
  return report;
}

bool push_branch(const std::string& ack_repo_path,
                 const std::string& remote_name,
                 const std::string& refspec,
                 const std::string& maintainer_email) {
  git_libgit2_init();
  git_repository* repo = nullptr;
  if (git_repository_open(&repo, ack_repo_path.c_str()) != 0) {
    git_libgit2_shutdown();
    return false;
  }

  git_remote* remote = nullptr;
  if (git_remote_lookup(&remote, repo, remote_name.c_str()) != 0) {
    message::error(("remote missing " + remote_name).c_str());
    git_repository_free(repo);
    git_libgit2_shutdown();
    return false;
  }

  std::string spec_copy = format_gerrit_refspec(refspec, maintainer_email);
  char* spec_ptr = spec_copy.data();
  git_strarray specs{.strings = &spec_ptr, .count = 1};

  git_push_options push_opts = GIT_PUSH_OPTIONS_INIT;
  push_opts.callbacks.credentials = cred_acquire_cb;

  message::info(("push " + remote_name + " " + spec_copy).c_str());
  int err = git_remote_push(remote, &specs, &push_opts);
  if (err != 0) {
    message::error("push failed");
  } else {
    message::success(("pushed " + remote_name).c_str());
  }

  git_remote_free(remote);
  git_repository_free(repo);
  git_libgit2_shutdown();
  return err == 0;
}

}
