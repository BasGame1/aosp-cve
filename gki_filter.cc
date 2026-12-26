#include "gki_filter.hh"
#include <regex>

namespace json = boost::json;
namespace fs = std::filesystem;

namespace {

bool starts_with(const std::string& s, const std::string& prefix) {
   return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

std::string normalize_rel_path(const std::string& raw,
                               const fs::path& gki_root,
                               const fs::path& common_dir) {
   if (raw.empty()) {
      return "";
   }
   fs::path p = fs::path(raw).lexically_normal();
   std::string s = p.generic_string();

   if (starts_with(s, "./")) {
      s.erase(0, 2);
   }

   if (p.is_absolute()) {
      std::string common_prefix = common_dir.lexically_normal().generic_string();
      if (!common_prefix.empty() && common_prefix.back() != '/') {
         common_prefix += '/';
      }
      std::string root_prefix = gki_root.lexically_normal().generic_string();
      if (!root_prefix.empty() && root_prefix.back() != '/') {
         root_prefix += '/';
      }
      if (!common_prefix.empty() && starts_with(s, common_prefix)) {
         s.erase(0, common_prefix.size());
      } else if (!root_prefix.empty() && starts_with(s, root_prefix)) {
         s.erase(0, root_prefix.size());
      } else if (auto pos = s.find("/common/"); pos != std::string::npos) {
         s.erase(0, pos + 8);
      }
   }

   if (starts_with(s, "common/")) {
      s.erase(0, 7);
   }
   return s;
}

bool is_core_subsystem(const std::string& path) {
   static const char* const kCorePrefixes[] = {
      "kernel/", "mm/", "fs/", "net/core/", "net/ipv4/", "net/ipv6/", "security/"
   };
   for (const char* prefix : kCorePrefixes) {
      if (starts_with(path, prefix)) {
         return true;
      }
   }
   return false;
}

bool is_non_arm64_arch(const std::string& path) {
   return starts_with(path, "arch/") && !starts_with(path, "arch/arm64/");
}

bool line_contains_object_token(const std::string& rhs, const std::string& obj_name) {
   std::istringstream iss(rhs);
   std::string tok;
   while (iss >> tok) {
      if (tok == obj_name) {
         return true;
      }
   }
   return false;
}

} // namespace

namespace gkifilter {

GkiSurfaceFilter::GkiSurfaceFilter(const std::string& gki_root_dir)
   : gki_root_(fs::weakly_canonical(gki_root_dir)),
     common_dir_(gki_root_ / "common") {
   if (gki_root_dir.empty()) {
      return;
   }
   fs::path cc_root = gki_root_ / "compile_commands.json";
   fs::path cc_common = common_dir_ / "compile_commands.json";

   if (fs::is_regular_file(cc_root) && load_compile_commands(cc_root)) {
      has_compile_commands_ = true;
      message::info(("gki surface compile_commands " + std::to_string(compiled_c_files_.size())).c_str());
      return;
   }
   if (fs::is_regular_file(cc_common) && load_compile_commands(cc_common)) {
      has_compile_commands_ = true;
      message::info(("gki surface compile_commands " + std::to_string(compiled_c_files_.size())).c_str());
      return;
   }

   fs::path defconfig = common_dir_ / "arch" / "arm64" / "configs" / "gki_defconfig";
   if (fs::is_regular_file(defconfig) && load_defconfig(defconfig)) {
      has_defconfig_ = true;
      message::info(("gki surface defconfig " + std::to_string(enabled_configs_.size())).c_str());
   }
}

bool GkiSurfaceFilter::load_compile_commands(const fs::path& path) {
   std::ifstream file(path, std::ios::in | std::ios::binary);
   if (!file.is_open()) {
      return false;
   }
   std::ostringstream buf;
   buf << file.rdbuf();

   boost::system::error_code ec;
   json::value root = json::parse(buf.str(), ec);
   if (ec || !root.is_array()) {
      return false;
   }

   for (const json::value& item : root.as_array()) {
      if (!item.is_object()) {
         continue;
      }
      const json::object& obj = item.as_object();
      const json::value* file_val = obj.if_contains("file");
      if (!file_val || !file_val->is_string()) {
         continue;
      }
      fs::path raw_file(std::string(file_val->as_string()));
      if (!raw_file.is_absolute()) {
         if (const json::value* dir_val = obj.if_contains("directory"); dir_val && dir_val->is_string()) {
            raw_file = fs::path(std::string(dir_val->as_string())) / raw_file;
         }
      }
      std::string norm = normalize_rel_path(raw_file.string(), gki_root_, common_dir_);
      if (norm.size() > 2 && norm.compare(norm.size() - 2, 2, ".c") == 0) {
         compiled_c_files_.insert(norm);
         compiled_dirs_.insert(fs::path(norm).parent_path().generic_string());
      }
   }
   return !compiled_c_files_.empty();
}

bool GkiSurfaceFilter::load_defconfig(const fs::path& path) {
   std::ifstream file(path);
   if (!file.is_open()) {
      return false;
   }
   std::string line;
   while (std::getline(file, line)) {
      if (line.empty() || line[0] == '#') {
         continue;
      }
      if (!starts_with(line, "CONFIG_")) {
         continue;
      }
      size_t eq = line.find('=');
      if (eq == std::string::npos) {
         continue;
      }
      std::string val = line.substr(eq + 1);
      while (!val.empty() && (val.back() == '\r' || val.back() == ' ' || val.back() == '\t')) {
         val.pop_back();
      }
      if (val == "y" || val == "m") {
         enabled_configs_.insert(line.substr(0, eq));
      }
   }
   return !enabled_configs_.empty();
}

bool GkiSurfaceFilter::is_compiled_by_makefile(const std::string& norm_path) const {
   fs::path rel(norm_path);
   std::string obj_name = rel.stem().string() + ".o";
   fs::path makefile = common_dir_ / rel.parent_path() / "Makefile";

   if (!fs::is_regular_file(makefile)) {
      return is_core_subsystem(norm_path);
   }

   std::ifstream file(makefile);
   if (!file.is_open()) {
      return is_core_subsystem(norm_path);
   }

   static const std::regex kObjRuleRe(R"(^\s*obj-([ym]|\$\((CONFIG_[A-Z0-9_]+)\))\s*[:+]?=\s*(.+)$)");
   bool matched_any_rule = false;
   std::string line;
   std::string logical;

   while (std::getline(file, line)) {
      if (!line.empty() && line.back() == '\r') {
         line.pop_back();
      }
      bool cont = false;
      if (!line.empty() && line.back() == '\\') {
         line.pop_back();
         cont = true;
      }
      logical += line;
      if (cont) {
         logical += ' ';
         continue;
      }

      std::smatch m;
      if (std::regex_match(logical, m, kObjRuleRe)) {
         std::string rhs = m[3].str();
         if (line_contains_object_token(rhs, obj_name)) {
            matched_any_rule = true;
            if (m[1].str() == "y") {
               return true;
            }
            std::string cfg = m[2].str();
            if (!cfg.empty() && enabled_configs_.count(cfg) > 0) {
               return true;
            }
         }
      }
      logical.clear();
   }

   if (matched_any_rule) {
      return false;
   }
   return is_core_subsystem(norm_path);
}

bool GkiSurfaceFilter::is_path_reachable(const std::string& rel_path) const {
   std::string norm = normalize_rel_path(rel_path, gki_root_, common_dir_);
   if (norm.empty() || is_non_arm64_arch(norm)) {
      return false;
   }

   bool is_header = (norm.size() > 2 && norm.compare(norm.size() - 2, 2, ".h") == 0);
   bool is_source = (norm.size() > 2 && norm.compare(norm.size() - 2, 2, ".c") == 0);

   if (has_compile_commands_) {
      if (is_source) {
         return compiled_c_files_.count(norm) > 0;
      }
      if (is_header) {
         if (is_core_subsystem(norm) || starts_with(norm, "include/")) {
            return true;
         }
         return compiled_dirs_.count(fs::path(norm).parent_path().generic_string()) > 0;
      }
      return is_core_subsystem(norm);
   }

   if (has_defconfig_) {
      if (is_source) {
         return is_compiled_by_makefile(norm);
      }
      if (is_header) {
         return is_core_subsystem(norm) || starts_with(norm, "include/") || starts_with(norm, "arch/arm64/");
      }
      return is_core_subsystem(norm);
   }

   return true;
}

bool GkiSurfaceFilter::is_cve_reachable(const vuln::CveRecord& cve) const {
   if (cve.program_files.empty()) {
      return true;
   }
   for (const auto& f : cve.program_files) {
      if (is_path_reachable(f)) {
         return true;
      }
   }
   return false;
}

} // namespace gkifilter
