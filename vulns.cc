#include "main.h"
#include <boost/json/src.hpp>

namespace json = boost::json;
namespace fs = std::filesystem;

namespace {

struct VulnProgressCtx {
   std::chrono::steady_clock::time_point last_print;
   bool started = false;
};

int vuln_progress_cb(const git_indexer_progress* stats, void* payload) {
   auto* ctx = static_cast<VulnProgressCtx*>(payload);
   if (!ctx || !stats || stats->total_objects == 0) {
      return 0;
   }

   auto now = std::chrono::steady_clock::now();
   auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - ctx->last_print).count();

   if (!ctx->started || elapsed_ms >= 2000) {
      ctx->started = true;
      ctx->last_print = now;
      unsigned int pct = static_cast<unsigned int>((100ULL * stats->received_objects) / stats->total_objects);
      char buf[192];
      std::snprintf(buf, sizeof(buf), "vulns %u/%u %u%%",
                    stats->received_objects, stats->total_objects, pct);
      message::info(buf);
   }
   return 0;
}

std::string get_string_or(const json::object& obj, std::string_view key, std::string_view fallback = "") {
   if (const json::value* val = obj.if_contains(key)) {
      if (val->is_string()) {
         return std::string(val->as_string());
      }
   }
   return std::string(fallback);
}

void extract_cvss(const json::object& cna, vuln::CveRecord& out) {
   const json::value* metrics_val = cna.if_contains("metrics");
   if (!metrics_val || !metrics_val->is_array()) {
      return;
   }

   for (const json::value& item : metrics_val->as_array()) {
      if (!item.is_object()) {
         continue;
      }
      const json::object& metric_obj = item.as_object();
      const json::value* cvss_val = metric_obj.if_contains("cvssV3_1");
      if (!cvss_val) {
         cvss_val = metric_obj.if_contains("cvssV3_0");
      }
      if (cvss_val && cvss_val->is_object()) {
         const json::object& cvss_obj = cvss_val->as_object();
         if (const json::value* score = cvss_obj.if_contains("baseScore")) {
            if (score->is_double()) {
               out.cvss_score = score->as_double();
            } else if (score->is_int64()) {
               out.cvss_score = static_cast<double>(score->as_int64());
            }
         }
         out.cvss_severity = get_string_or(cvss_obj, "baseSeverity");
         if (!out.cvss_severity.empty() || out.cvss_score > 0.0) {
            return;
         }
      }
   }
}

void extract_english_description(const json::object& cna, vuln::CveRecord& out) {
   const json::value* desc_val = cna.if_contains("descriptions");
   if (!desc_val || !desc_val->is_array()) {
      return;
   }

   for (const json::value& item : desc_val->as_array()) {
      if (!item.is_object()) {
         continue;
      }
      const json::object& desc_obj = item.as_object();
      if (get_string_or(desc_obj, "lang") == "en") {
         out.description = get_string_or(desc_obj, "value");
         return;
      }
   }
}

void extract_affected(const json::object& cna, vuln::CveRecord& out) {
   const json::value* affected_val = cna.if_contains("affected");
   if (!affected_val || !affected_val->is_array()) {
      return;
   }

   std::unordered_set<std::string> seen_files;
   std::unordered_set<std::string> seen_fix_shas;

   for (const json::value& aff_item : affected_val->as_array()) {
      if (!aff_item.is_object()) {
         continue;
      }
      const json::object& aff_obj = aff_item.as_object();

      if (const json::value* files_val = aff_obj.if_contains("programFiles")) {
         if (files_val->is_array()) {
            for (const json::value& f : files_val->as_array()) {
               if (f.is_string()) {
                  std::string path(f.as_string());
                  if (seen_files.insert(path).second) {
                     out.program_files.push_back(std::move(path));
                  }
               }
            }
         }
      }

      const json::value* versions_val = aff_obj.if_contains("versions");
      if (!versions_val || !versions_val->is_array()) {
         continue;
      }

      for (const json::value& ver_item : versions_val->as_array()) {
         if (!ver_item.is_object()) {
            continue;
         }
         const json::object& ver_obj = ver_item.as_object();

         if (get_string_or(ver_obj, "versionType") != "git") {
            continue;
         }
         if (get_string_or(ver_obj, "status") != "affected") {
            continue;
         }

         std::string intro = get_string_or(ver_obj, "version");
         std::string fix = get_string_or(ver_obj, "lessThan");
         if (fix.empty()) {
            fix = get_string_or(ver_obj, "lessThanOrEqual");
         }

         if (!intro.empty() && !fix.empty() && seen_fix_shas.insert(fix).second) {
            out.git_ranges.push_back(vuln::GitFixRange{
               .introducing_sha = std::move(intro),
               .fixing_sha = std::move(fix),
            });
         }
      }
   }
}

bool resolve_rev_to_commit_oid(git_repository* repo, const std::string& rev, git_oid* out_oid) {
   git_object* obj = nullptr;
   if (git_revparse_single(&obj, repo, rev.c_str()) != 0) {
      return false;
   }
   git_object* peeled = nullptr;
   int err = git_object_peel(&peeled, obj, GIT_OBJECT_COMMIT);
   git_object_free(obj);
   if (err != 0) {
      return false;
   }
   git_oid_cpy(out_oid, git_object_id(peeled));
   git_object_free(peeled);
   return true;
}

} // namespace

namespace vuln {

void sync_repo() {
   git_libgit2_init();
   git_repository* repo = nullptr;

   VulnProgressCtx progress_ctx{
      .last_print = std::chrono::steady_clock::now(),
      .started = false
   };

   if (git_repository_open(&repo, VULN_PATH) == 0) {
      message::info("Fetching latest updates for vulns.git...");
      git_remote* origin = nullptr;
      if (git_remote_lookup(&origin, repo, "origin") == 0) {
         git_fetch_options fetch_opts = GIT_FETCH_OPTIONS_INIT;
         fetch_opts.callbacks.transfer_progress = vuln_progress_cb;
         fetch_opts.callbacks.payload = &progress_ctx;

         if (git_remote_fetch(origin, nullptr, &fetch_opts, nullptr) == 0) {
            git_oid fetch_head_oid;
            if (git_reference_name_to_id(&fetch_head_oid, repo, "FETCH_HEAD") == 0) {
               git_annotated_commit* head = nullptr;
               if (git_annotated_commit_lookup(&head, repo, &fetch_head_oid) == 0) {
                  git_checkout_options checkout_opts = GIT_CHECKOUT_OPTIONS_INIT;
                  checkout_opts.checkout_strategy = GIT_CHECKOUT_FORCE;
                  git_reset_from_annotated(repo, head, GIT_RESET_HARD, &checkout_opts);
                  git_annotated_commit_free(head);
               }
            }
            message::success("Updated existing vulns.git repository");
         } else {
            message::error("Failed to fetch updates for vulns.git");
         }
         git_remote_free(origin);
      }
      git_repository_free(repo);
   } else {
      message::info("Cloning vulns.git repository into ./vuln ...");
      git_clone_options clone_opts = GIT_CLONE_OPTIONS_INIT;
      clone_opts.fetch_opts.callbacks.transfer_progress = vuln_progress_cb;
      clone_opts.fetch_opts.callbacks.payload = &progress_ctx;

      if (git_clone(&repo, VULN_REPO, VULN_PATH, &clone_opts) != 0) {
         const git_error* e = git_error_last();
         message::error(("Vuln repo cloning failed: " + std::string(e ? e->message : "unknown")).c_str());
         git_libgit2_shutdown();
         std::exit(1);
      }
      message::success("Cloned vulns.git repository");
      git_repository_free(repo);
   }

   git_libgit2_shutdown();
}

std::optional<CveRecord> parse_cve_file(const fs::path& json_path) {
   std::ifstream file(json_path, std::ios::in | std::ios::binary);
   if (!file.is_open()) {
      return std::nullopt;
   }

   std::ostringstream buffer;
   buffer << file.rdbuf();
   std::string raw_json = buffer.str();

   boost::system::error_code ec;
   json::value root_val = json::parse(raw_json, ec);
   if (ec || !root_val.is_object()) {
      return std::nullopt;
   }

   const json::object& root = root_val.as_object();
   const json::value* meta_val = root.if_contains("cveMetadata");
   if (!meta_val || !meta_val->is_object()) {
      return std::nullopt;
   }

   const json::object& meta = meta_val->as_object();
   CveRecord record;
   record.cve_id = get_string_or(meta, "cveId");
   record.state = get_string_or(meta, "state");

   if (record.cve_id.empty() || record.state != "PUBLISHED") {
      return std::nullopt;
   }

   const json::value* containers_val = root.if_contains("containers");
   if (!containers_val || !containers_val->is_object()) {
      return std::nullopt;
   }

   const json::value* cna_val = containers_val->as_object().if_contains("cna");
   if (!cna_val || !cna_val->is_object()) {
      return std::nullopt;
   }

   const json::object& cna = cna_val->as_object();
   record.title = get_string_or(cna, "title");

   extract_english_description(cna, record);
   extract_cvss(cna, record);
   extract_affected(cna, record);

   if (record.git_ranges.empty()) {
      return std::nullopt;
   }

   return record;
}

std::vector<CveRecord> load_published_cves(const fs::path& published_dir, int min_year) {
   std::vector<CveRecord> results;
   if (!fs::exists(published_dir) || !fs::is_directory(published_dir)) {
      message::error(("Published CVE directory not found: " + published_dir.string()).c_str());
      return results;
   }

   for (const fs::directory_entry& year_entry : fs::directory_iterator(published_dir)) {
      if (!year_entry.is_directory()) {
         continue;
      }
      int year = 0;
      try {
         year = std::stoi(year_entry.path().filename().string());
      } catch (...) {
         continue;
      }
      if (year < min_year) {
         continue;
      }

      message::info(("Parsing CVEs from year " + std::to_string(year) + "...").c_str());
      size_t before = results.size();

      for (const fs::directory_entry& entry : fs::directory_iterator(year_entry.path())) {
         if (!entry.is_regular_file() || entry.path().extension() != ".json") {
            continue;
         }
         if (auto parsed = parse_cve_file(entry.path())) {
            results.push_back(std::move(*parsed));
         }
      }

      message::info(("Parsed " + std::to_string(results.size() - before) + " valid CVEs for " + std::to_string(year)).c_str());
   }

   return results;
}

bool is_commit_reachable(git_repository* repo, const git_oid& tip_oid, const git_oid& target_oid) {
   return git_oid_equal(&tip_oid, &target_oid) ||
          git_graph_descendant_of(repo, &tip_oid, &target_oid) == 1;
}

bool is_in_linux_stable(git_repository* repo, const git_oid& fix_oid) {
   static const char* const kStableRefs[] = {
      "refs/remotes/stable/linux-6.6.y",
      "refs/remotes/stable/linux-6.12.y"
   };
   for (const char* ref : kStableRefs) {
      git_oid stable_oid;
      if (resolve_rev_to_commit_oid(repo, ref, &stable_oid) &&
          is_commit_reachable(repo, stable_oid, fix_oid)) {
         return true;
      }
   }
   return false;
}

CveResolution resolve_cve_for_base(git_repository* repo,
                                   const CveRecord& cve,
                                   const std::string& ack_base_rev,
                                   const std::string& preferred_branch_ref,
                                   git_repository* ack_repo,
                                   const std::unordered_set<std::string>* ack_picked_shas) {
   git_oid base_oid;
   if (!resolve_rev_to_commit_oid(repo, ack_base_rev, &base_oid)) {
      return {CveStatus::UNAFFECTED, ""};
   }

   git_oid branch_tip_oid;
   bool has_branch_tip = !preferred_branch_ref.empty() &&
                         resolve_rev_to_commit_oid(repo, preferred_branch_ref, &branch_tip_oid);

   bool any_intro_applies = false;
   std::string fallback_fix;
   std::string branch_matched_fix;

   for (const auto& range : cve.git_ranges) {
      if (range.introducing_sha == "0") {
         any_intro_applies = true;
      } else {
         git_oid intro_oid;
         if (git_oid_fromstrp(&intro_oid, range.introducing_sha.c_str()) == 0) {
            if (is_commit_reachable(repo, base_oid, intro_oid)) {
               any_intro_applies = true;
            }
         }
      }

      git_oid fix_oid;
      if (git_oid_fromstrp(&fix_oid, range.fixing_sha.c_str()) != 0) {
         continue;
      }
      if (is_commit_reachable(repo, base_oid, fix_oid)) {
         return {CveStatus::ALREADY_MERGED_ACK, range.fixing_sha};
      }

      if (has_branch_tip && git_graph_descendant_of(repo, &branch_tip_oid, &fix_oid) == 1) {
         branch_matched_fix = range.fixing_sha;
      }
      fallback_fix = range.fixing_sha;
   }

   if (!any_intro_applies) {
      return {CveStatus::UNAFFECTED, ""};
   }

   std::string chosen_fix = !branch_matched_fix.empty() ? branch_matched_fix : fallback_fix;
   if (chosen_fix.empty()) {
      return {CveStatus::UNAFFECTED, ""};
   }

   if (ack_picked_shas && chosen_fix.size() >= 12 &&
       ack_picked_shas->count(chosen_fix.substr(0, 12)) > 0) {
      return {CveStatus::ALREADY_MERGED_ACK, chosen_fix};
   }

   git_oid fix_oid;
   if (git_oid_fromstrp(&fix_oid, chosen_fix.c_str()) == 0) {
      if (ack_repo != nullptr) {
         git_oid ack_head_oid;
         if (resolve_rev_to_commit_oid(ack_repo, "HEAD", &ack_head_oid) &&
             is_commit_reachable(ack_repo, ack_head_oid, fix_oid)) {
            return {CveStatus::ALREADY_MERGED_ACK, chosen_fix};
         }
      }
      if (is_in_linux_stable(repo, fix_oid)) {
         return {CveStatus::IN_LINUX_STABLE, chosen_fix};
      }
   }

   return {CveStatus::ACTIONABLE, chosen_fix};
}

bool contains_ci(const std::string& hay, const std::string& needle) {
   std::string hl = hay;
   std::string nl = needle;
   std::transform(hl.begin(), hl.end(), hl.begin(),
                  [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
   std::transform(nl.begin(), nl.end(), nl.begin(),
                  [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
   return hl.find(nl) != std::string::npos;
}

bool touches_core_gki(const std::vector<std::string>& files) {
   static const char* const kCore[] = {
      "net/", "bpf/", "io_uring/", "mm/", "fs/", "drivers/android/"
   };
   for (const auto& f : files) {
      for (const char* p : kCore) {
         if (f.rfind(p, 0) == 0) {
            return true;
         }
      }
   }
   return false;
}

const char* severity_name(SeverityTier tier) {
   switch (tier) {
      case SeverityTier::CRITICAL: return "CRITICAL";
      case SeverityTier::HIGH: return "HIGH";
      case SeverityTier::MEDIUM: return "MEDIUM";
      case SeverityTier::LOW: return "LOW";
   }
   return "LOW";
}

SeverityTier classify_cve_importance(const CveRecord& cve) {
   std::string sev = cve.cvss_severity;
   std::transform(sev.begin(), sev.end(), sev.begin(),
                  [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
   if (cve.cvss_score >= 9.0 || sev == "CRITICAL") {
      return SeverityTier::CRITICAL;
   }
   std::string text = cve.title + " " + cve.description;
   bool core = touches_core_gki(cve.program_files);
   if (cve.cvss_score == 0.0 && core) {
      static const char* const kCrit[] = {
         "use-after-free", "slab-out-of-bounds", "out-of-bounds write",
         "heap-buffer-overflow", "type confusion", "privilege escalation",
         "double free"
      };
      for (const char* k : kCrit) {
         if (contains_ci(text, k)) {
            return SeverityTier::CRITICAL;
         }
      }
   }
   if (cve.cvss_score >= 7.0 || sev == "HIGH") {
      return SeverityTier::HIGH;
   }
   if (core) {
      static const char* const kHigh[] = {
         "race condition", "data-race", "null pointer dereference",
         "null-ptr-deref", "info-leak", "information leak"
      };
      for (const char* k : kHigh) {
         if (contains_ci(text, k)) {
            return SeverityTier::HIGH;
         }
      }
   }
   if (cve.cvss_score >= 4.0) {
      return SeverityTier::MEDIUM;
   }
   return SeverityTier::LOW;
}

} // namespace vuln
