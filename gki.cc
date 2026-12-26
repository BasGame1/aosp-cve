#include "gki.hh"
#include <cstdlib>

namespace {

bool repo_tool() {
   if (std::system("command -v repo >/dev/null 2>&1") == 0) {
      return true;
   }

   std::filesystem::path bin_dir = std::filesystem::current_path() / ".bin";
   std::filesystem::path repo_bin = bin_dir / "repo";
   utils::mkdir(bin_dir.string());

   if (!std::filesystem::exists(repo_bin)) {
      message::info("downloading repo tool");
      std::string cmd = "curl -fsSL https://storage.googleapis.com/git-repo-downloads/repo -o \"" +
                        repo_bin.string() + "\" && chmod 0755 \"" + repo_bin.string() + "\"";
      if (std::system(cmd.c_str()) != 0) {
         message::error("repo download failed");
         return false;
      }
   }

   const char* cur_path = std::getenv("PATH");
   std::string new_path = bin_dir.string() + (cur_path ? (":" + std::string(cur_path)) : "");
   setenv("PATH", new_path.c_str(), 1);
   return std::system("command -v repo >/dev/null 2>&1") == 0;
}

void alternates(const std::filesystem::path& common_dir, const std::string& mirror_repo) {
   std::filesystem::path mirror_objects = std::filesystem::weakly_canonical(
      std::filesystem::path(mirror_repo) / "objects");
   if (!std::filesystem::exists(mirror_objects)) {
      return;
   }

   std::filesystem::path git_dir = common_dir / ".git";
   if (!std::filesystem::exists(git_dir)) {
      return;
   }
   // Follow gitdir pointer file if repo uses .repo/projects/common.git
   if (std::filesystem::is_regular_file(git_dir)) {
      std::ifstream gf(git_dir);
      std::string line;
      if (std::getline(gf, line) && line.rfind("gitdir:", 0) == 0) {
         std::string target = line.substr(7);
         auto first = target.find_first_not_of(" \t\r\n");
         if (first != std::string::npos) {
            target = target.substr(first);
         }
         git_dir = std::filesystem::weakly_canonical(common_dir / target);
      }
   }

   std::filesystem::path info_dir = git_dir / "objects" / "info";
   utils::mkdir(info_dir.string());
   std::filesystem::path file = info_dir / "alternates";
   std::string entry = mirror_objects.string();

   {
      std::ifstream in(file);
      std::string line;
      while (std::getline(in, line)) {
         if (line == entry) {
            return;
         }
      }
   }

   std::ofstream out(file, std::ios::app);
   if (out) {
      out << entry << "\n";
      message::info("alternates set");
   }
}

std::string trim(const std::string& s) {
   auto start = s.find_first_not_of(" \t\r\n");
   if (start == std::string::npos) {
      return "";
   }
   auto end = s.find_last_not_of(" \t\r\n");
   return s.substr(start, end - start + 1);
}

} // namespace

namespace gki {

bool workspace(const std::string& root_dir,
               const std::string& manifest_url,
               const std::string& manifest_branch,
               const std::string& mirror_repo,
               unsigned int jobs) {
   std::filesystem::path root(root_dir);
   std::filesystem::path common_dir = root / "common";
   std::filesystem::path bazel_bin = root / "tools" / "bazel";

   if (std::filesystem::exists(common_dir / ".git") && std::filesystem::exists(bazel_bin)) {
      message::info(("workspace exists " + root_dir).c_str());
      return true;
   }

   if (!repo_tool()) {
      return false;
   }

   utils::mkdir(root_dir);

   if (!std::filesystem::exists(root / ".repo")) {
      std::string init_cmd = "cd \"" + root_dir + "\" && repo init -u \"" +
                             manifest_url + "\" -b \"" + manifest_branch + "\"";
      message::info("repo init");
      if (std::system(init_cmd.c_str()) != 0) {
         message::error("repo init failed");
         return false;
      }
   }

   // shortcut: alternates written post-sync unless common/.git already exists, because pre-creating an empty common/.git breaks `repo sync`.
   alternates(common_dir, mirror_repo);

   unsigned int sync_jobs = jobs > 0 ? jobs : 1u;
   std::string sync_cmd = "cd \"" + root_dir + "\" && repo sync -c -j" +
                          std::to_string(sync_jobs) + " --no-tags --no-clone-bundle";
   message::info("repo sync");
   if (std::system(sync_cmd.c_str()) != 0) {
      message::error("repo sync failed");
      return false;
   }

   alternates(common_dir, mirror_repo);

   if (!std::filesystem::exists(common_dir / "Makefile") || !std::filesystem::exists(bazel_bin)) {
      message::error("missing common/Makefile or tools/bazel");
      return false;
   }

   message::success(("workspace ready " + root_dir).c_str());
   return true;
}

std::string detect_version(const std::string& common_dir) {
   std::filesystem::path makefile = std::filesystem::path(common_dir) / "Makefile";
   std::ifstream in(makefile);
   if (!in) {
      message::error(("cannot open " + makefile.string()).c_str());
      return "";
   }

   std::string version, patchlevel, sublevel;
   std::string line;
   while (std::getline(in, line)) {
      if (line.rfind("VERSION =", 0) == 0 || line.rfind("VERSION=", 0) == 0) {
         version = trim(line.substr(line.find('=') + 1));
      } else if (line.rfind("PATCHLEVEL =", 0) == 0 || line.rfind("PATCHLEVEL=", 0) == 0) {
         patchlevel = trim(line.substr(line.find('=') + 1));
      } else if (line.rfind("SUBLEVEL =", 0) == 0 || line.rfind("SUBLEVEL=", 0) == 0) {
         sublevel = trim(line.substr(line.find('=') + 1));
      }
      if (!version.empty() && !patchlevel.empty() && !sublevel.empty()) {
         break;
      }
   }

   if (version.empty() || patchlevel.empty() || sublevel.empty()) {
      message::error("version parse failed");
      return "";
   }

   std::string tag = "v" + version + "." + patchlevel + "." + sublevel;
   message::info(("version " + tag).c_str());
   return tag;
}

} // namespace gki
