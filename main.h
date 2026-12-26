#ifndef __MAIN_H
#define __MAIN_H

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <git2.h>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <boost/json.hpp>

#if defined(_WIN32)
   #define WINDOWS
   #include <windows.h>
#elif defined(__linux__)
   #define LINUX
   #include <sys/stat.h>
   #include <sys/types.h>
#else
   #error "OS not supported, only Linux and Windows"
#endif

namespace message {
   void error(const char* message);
   void success(const char* message);
   void info(const char* message);
   void fatal(const char* message);
} // namespace message

namespace utils {
   void mkdir(const std::string& path);
   void help();
} // namespace utils

namespace mirror {
   int sync(std::string file);

   #ifdef __cplusplus
   extern "C" {
   #endif

   char* parser(char* text);
   void free_c_string(char* s);

   #ifdef __cplusplus
   }
   #endif
} // namespace mirror

namespace vuln {
   constexpr const char* VULN_REPO = "https://git.kernel.org/pub/scm/linux/security/vulns.git";
   constexpr const char* VULN_PATH = "vuln";

   struct GitFixRange {
      std::string introducing_sha; // "0" if unknown / pre-git
      std::string fixing_sha;      // Commit SHA that resolves the vulnerability
   };

   struct CveRecord {
      std::string cve_id;
      std::string state;
      std::string title;
      std::string description;
      double cvss_score = 0.0;
      std::string cvss_severity;
      std::vector<std::string> program_files;
      std::vector<GitFixRange> git_ranges;
   };

   enum class CveStatus {
      UNAFFECTED,
      ALREADY_MERGED_ACK,
      IN_LINUX_STABLE,
      PENDING_ON_GERRIT,
      ACTIONABLE
   };

   enum class SeverityTier {
      CRITICAL,
      HIGH,
      MEDIUM,
      LOW
   };

   struct CveResolution {
      CveStatus status = CveStatus::UNAFFECTED;
      std::string fixing_sha;
   };

   SeverityTier classify_cve_importance(const CveRecord& cve);
   const char* severity_name(SeverityTier tier);

   void sync_repo();
   std::optional<CveRecord> parse_cve_file(const std::filesystem::path& json_path);
   std::vector<CveRecord> load_published_cves(const std::filesystem::path& published_dir, int min_year = 2024);

   CveResolution resolve_cve_for_base(git_repository* repo,
                                      const CveRecord& cve,
                                      const std::string& ack_base_rev,
                                      const std::string& preferred_branch_ref = "",
                                      git_repository* ack_repo = nullptr,
                                      const std::unordered_set<std::string>* ack_picked_shas = nullptr);
} // namespace vuln

#endif // __MAIN_H
