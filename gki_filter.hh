#ifndef __GKI_FILTER_H
#define __GKI_FILTER_H

#include "main.h"

namespace gkifilter {

class GkiSurfaceFilter {
public:
   explicit GkiSurfaceFilter(const std::string& gki_root_dir);

   // True if at least one path in `cve.program_files` is compiled in GKI
   // or is a header in a reachable subsystem.
   bool is_cve_reachable(const vuln::CveRecord& cve) const;

   bool using_compile_commands() const { return has_compile_commands_; }

private:
   bool load_compile_commands(const std::filesystem::path& path);
   bool load_defconfig(const std::filesystem::path& path);
   bool is_path_reachable(const std::string& rel_path) const;
   bool is_compiled_by_makefile(const std::string& norm_path) const;

   std::filesystem::path gki_root_;
   std::filesystem::path common_dir_;
   bool has_compile_commands_ = false;
   bool has_defconfig_ = false;
   std::unordered_set<std::string> compiled_c_files_;
   std::unordered_set<std::string> compiled_dirs_;
   std::unordered_set<std::string> enabled_configs_;
};

} // namespace gkifilter

#endif // __GKI_FILTER_H
