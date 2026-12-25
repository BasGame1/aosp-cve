#include "main.h"

struct ParsedRepo {
   int line = 0;
   std::string status;
   std::string name;
   std::string repo;
   std::vector<std::string> branches;
};

struct FetchProgressCtx {
   std::string remote_name;
   std::chrono::steady_clock::time_point last_print;
   bool started_receiving = false;
   bool started_indexing = false;
};

namespace mirror {

int fetch_progress_cb(const git_indexer_progress* stats, void* payload) {
   auto* ctx = static_cast<FetchProgressCtx*>(payload);
   if (!ctx || !stats) {
      return 0;
   }

   auto now = std::chrono::steady_clock::now();
   auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - ctx->last_print).count();

   if (!ctx->started_receiving && stats->total_objects > 0) {
      ctx->started_receiving = true;
      ctx->last_print = now;
      message::info(("[" + ctx->remote_name + "] Receiving " + std::to_string(stats->total_objects) + " git objects...").c_str());
      return 0;
   }

   if (stats->received_objects < stats->total_objects && elapsed_ms >= 2500) {
      ctx->last_print = now;
      unsigned int pct = (stats->total_objects > 0)
                            ? static_cast<unsigned int>((100ULL * stats->received_objects) / stats->total_objects)
                            : 0;
      double mb = static_cast<double>(stats->received_bytes) / (1024.0 * 1024.0);
      char buf[256];
      std::snprintf(buf, sizeof(buf), "[%s] Downloading objects: %u/%u (%u%%, %.1f MiB)",
                    ctx->remote_name.c_str(), stats->received_objects, stats->total_objects, pct, mb);
      message::info(buf);
   } else if (stats->received_objects == stats->total_objects && stats->total_objects > 0) {
      if (!ctx->started_indexing) {
         ctx->started_indexing = true;
         ctx->last_print = now;
         message::info(("[" + ctx->remote_name + "] Download complete; indexing pack deltas...").c_str());
      } else if (stats->indexed_deltas < stats->total_deltas && elapsed_ms >= 2500) {
         ctx->last_print = now;
         unsigned int pct = (stats->total_deltas > 0)
                               ? static_cast<unsigned int>((100ULL * stats->indexed_deltas) / stats->total_deltas)
                               : 0;
         char buf[256];
         std::snprintf(buf, sizeof(buf), "[%s] Indexing deltas: %u/%u (%u%%)",
                       ctx->remote_name.c_str(), stats->indexed_deltas, stats->total_deltas, pct);
         message::info(buf);
      }
   }

   return 0;
}

bool remote_has_fetchspec(const git_remote* remote, const std::string& target_spec) {
   git_strarray specs = {nullptr, 0};
   if (git_remote_get_fetch_refspecs(&specs, remote) < 0) {
      return false;
   }
   bool found = false;
   for (size_t i = 0; i < specs.count; ++i) {
      if (target_spec == specs.strings[i]) {
         found = true;
         break;
      }
   }
   git_strarray_dispose(&specs);
   return found;
}

void configure_remote(git_repository* repo,
                      const std::string& name,
                      const std::string& url,
                      const std::string& refspec) {
   git_remote* remote = nullptr;
   int err = git_remote_lookup(&remote, repo, name.c_str());

   if (err == GIT_ENOTFOUND) {
      message::info(("Adding remote '" + name + "' -> " + url + " (" + refspec + ")").c_str());
      git_remote_create_with_fetchspec(&remote, repo, name.c_str(), url.c_str(), refspec.c_str());
   } else if (err == 0) {
      const char* existing_url = git_remote_url(remote);
      if (existing_url != nullptr && url != existing_url) {
         message::info(("Updating URL for remote '" + name + "' -> " + url).c_str());
         git_remote_set_url(repo, name.c_str(), url.c_str());
      }
      if (!remote_has_fetchspec(remote, refspec)) {
         message::info(("Adding fetchspec to '" + name + "' -> " + refspec).c_str());
         git_remote_add_fetch(repo, name.c_str(), refspec.c_str());
      } else {
         message::info(("Remote '" + name + "' already tracks " + refspec).c_str());
      }
   }

   if (remote != nullptr) {
      git_remote_free(remote);
   }
}

void fetch_remote_worker(std::string repo_path, std::string remote_name) {
   message::info(("[" + remote_name + "] Connecting to upstream server...").c_str());

   git_repository* thread_repo = nullptr;
   if (git_repository_open_bare(&thread_repo, repo_path.c_str()) != 0) {
      message::error(("[" + remote_name + "] Failed to open bare repo handle").c_str());
      return;
   }

   git_remote* remote = nullptr;
   if (git_remote_lookup(&remote, thread_repo, remote_name.c_str()) != 0) {
      message::error(("[" + remote_name + "] Remote not found in config").c_str());
      git_repository_free(thread_repo);
      return;
   }

   FetchProgressCtx progress_ctx{
      .remote_name = remote_name,
      .last_print = std::chrono::steady_clock::now(),
      .started_receiving = false,
      .started_indexing = false
   };

   git_fetch_options opts = GIT_FETCH_OPTIONS_INIT;
   opts.download_tags = GIT_REMOTE_DOWNLOAD_TAGS_ALL;
   opts.callbacks.transfer_progress = fetch_progress_cb;
   opts.callbacks.payload = &progress_ctx;

   if (git_remote_fetch(remote, nullptr, &opts, nullptr) != 0) {
      const git_error* e = git_error_last();
      message::error(("[" + remote_name + "] Fetch failed: " + (e ? e->message : "unknown")).c_str());
   } else {
      const git_indexer_progress* stats = git_remote_stats(remote);
      if (stats && stats->received_objects > 0) {
         message::success(("[" + remote_name + "] Synced (" + std::to_string(stats->received_objects) + " new objects)").c_str());
      } else {
         message::success(("[" + remote_name + "] Up to date (0 new objects)").c_str());
      }
   }

   git_remote_free(remote);
   git_repository_free(thread_repo);
}

std::string trim(const std::string& s) {
   size_t start = 0;
   while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
      ++start;
   }
   size_t end = s.size();
   while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
      --end;
   }
   return s.substr(start, end - start);
}

std::vector<std::string> split_whitespace(const std::string& s) {
   std::istringstream iss(s);
   std::vector<std::string> tokens;
   std::string tok;
   while (iss >> tok) {
      tokens.push_back(tok);
   }
   return tokens;
}

size_t find_next_key(const std::string& body, size_t pos) {
   static const char* keys[] = {"branches:", "branch:", "name:", "repo:"};
   size_t best = std::string::npos;
   for (const char* key : keys) {
      size_t idx = pos;
      while ((idx = body.find(key, idx)) != std::string::npos) {
         if (idx == 0 || std::isspace(static_cast<unsigned char>(body[idx - 1]))) {
            if (best == std::string::npos || idx < best) {
               best = idx;
            }
            break;
         }
         ++idx;
      }
   }
   return best;
}

std::string extract_key_value(const std::string& body, const std::string& key) {
   size_t pos = 0;
   while ((pos = body.find(key, pos)) != std::string::npos) {
      if (pos == 0 || std::isspace(static_cast<unsigned char>(body[pos - 1]))) {
         size_t val_start = pos + key.size();
         size_t next_key = find_next_key(body, val_start);
         size_t len = (next_key == std::string::npos) ? std::string::npos : (next_key - val_start);
         return trim(body.substr(val_start, len));
      }
      pos += key.size();
   }
   return "";
}

bool parse_line(const std::string& raw_line, ParsedRepo& out) {
   std::string line = trim(raw_line);
   if (line.empty()) {
      return false;
   }
   if (line.rfind("line ", 0) != 0) {
      return false;
   }

   size_t space_after_num = line.find(' ', 5);
   if (space_after_num == std::string::npos) {
      return false;
   }
   out.line = std::stoi(line.substr(5, space_after_num - 5));

   size_t status_open = line.find('[', space_after_num);
   size_t status_close = line.find(']', status_open);
   if (status_open == std::string::npos || status_close == std::string::npos) {
      return false;
   }
   out.status = line.substr(status_open + 1, status_close - status_open - 1);

   size_t map_open = line.find("map[", status_close);
   if (map_open == std::string::npos || line.back() != ']') {
      return false;
   }
   std::string body = line.substr(map_open + 4, line.size() - (map_open + 4) - 1);

   out.name = extract_key_value(body, "name:");
   out.repo = extract_key_value(body, "repo:");
   out.branches.clear();

   std::string branches_raw = extract_key_value(body, "branches:");
   if (!branches_raw.empty()) {
      if (branches_raw.front() == '[' && branches_raw.back() == ']') {
         branches_raw = branches_raw.substr(1, branches_raw.size() - 2);
      }
      out.branches = split_whitespace(branches_raw);
      return true;
   }

   std::string branch_raw = extract_key_value(body, "branch:");
   if (!branch_raw.empty()) {
      out.branches.push_back(branch_raw);
   }
   return true;
}

int sync(std::string file) {
   message::info("Preparing bare kernel mirror at repo/kernel.git...");
   utils::mkdir("repo");
   git_libgit2_init();

   git_repository* repo = nullptr;
   std::string repo_path = "repo/kernel.git";
   if (git_repository_open_bare(&repo, repo_path.c_str()) == GIT_ENOTFOUND) {
      message::info("Initializing new bare Git repository at repo/kernel.git...");
      if (git_repository_init(&repo, repo_path.c_str(), 1) != 0) {
         message::fatal("Failed to initialize bare repository at repo/kernel.git");
      }
   } else {
      message::info("Opened existing bare repository at repo/kernel.git");
   }

   message::info(("Parsing JSONL remotes file: " + file).c_str());
   char* raw_output = parser(file.data());
   if (raw_output == nullptr) {
      message::fatal("parser returned null (check if remotes file exists)");
      return 1;
   }
   std::string output(raw_output);
   free_c_string(raw_output);

   std::istringstream stream(output);
   std::string line;
   std::vector<ParsedRepo> repos;
   while (std::getline(stream, line)) {
      ParsedRepo entry;
      if (parse_line(line, entry)) {
         repos.push_back(entry);
      }
   }
   message::info(("Parsed " + std::to_string(repos.size()) + " remote entries from JSONL").c_str());

   std::unordered_set<std::string> unique_remotes;
   for (const auto& r : repos) {
      if (r.name.empty() || r.repo.empty()) {
         continue;
      }
      unique_remotes.insert(r.name);
      if (r.branches.empty()) {
         std::string refspec = "+refs/heads/*:refs/remotes/" + r.name + "/*";
         configure_remote(repo, r.name, r.repo, refspec);
         continue;
      }
      for (const auto& branch : r.branches) {
         std::string refspec = "+refs/heads/" + branch + ":refs/remotes/" + r.name + "/" + branch;
         configure_remote(repo, r.name, r.repo, refspec);
      }
   }

   git_repository_free(repo);
   repo = nullptr;

   message::info(("Starting parallel fetch across " + std::to_string(unique_remotes.size()) + " remotes (first clone of Linux takes several minutes)...").c_str());
   std::vector<std::thread> workers;
   for (const auto& remote_name : unique_remotes) {
      workers.emplace_back(fetch_remote_worker, repo_path, remote_name);
   }
   for (auto& t : workers) {
      if (t.joinable()) {
         t.join();
      }
   }

   git_libgit2_shutdown();
   return 0;
}

} // namespace mirror
