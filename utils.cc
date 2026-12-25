#include "main.h"

namespace utils {

void mkdir(const std::string& path) {
#ifdef WINDOWS
   if (CreateDirectoryA(path.c_str(), nullptr) == 0 && GetLastError() != ERROR_ALREADY_EXISTS) {
      message::error(("Could not create directory: " + path).c_str());
   }
#else
   std::error_code ec;
   if (!std::filesystem::exists(path)) {
      if (!std::filesystem::create_directories(path, ec)) {
         message::error(("Could not create directory: " + path + " (" + ec.message() + ")").c_str());
      }
   }
#endif
}

void help() {
   std::cout << "--- GKI Upstream Patch & CVE Tracker ---\n";
   std::cout << "Options:\n";
   std::cout << "  -f, --file <path>   Path to remotes JSONL file (default: remotes.jsonl)\n";
   std::cout << "  -b, --base <rev>    Target ACK base tag/commit to check CVEs against (e.g., v6.6.65)\n";
   std::cout << "  -h, --help          Show this help message\n";
}

} // namespace utils
