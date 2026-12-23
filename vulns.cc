#include "main.h"

namespace vulns {

void clone_repo() {
   void **pointer;
   git_libgit2_init();
   if (git_clone(**pointer, VULN_REPO, VULN_PATH) != 0) {
      message::error("Vuln repo cloning went wrong");
      exit 1;
   }
} // clone_repo

void list_files(string path) {
   for (auto& dirEntry: std::filesystem::recursive_directory_iterator(path)) {
      if (!dirEntry.is_regular_file()) {
         continue;
      }
      std::filesystem::path file = dirEntry.path();
      //TODO file.filename() file.extension();
   }
} // list_files

} // namespace
