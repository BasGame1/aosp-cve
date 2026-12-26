#include "verify.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

namespace fs = std::filesystem;

std::string run_capture(const std::string& cmd, int* exit_code) {
  std::string out;
  FILE* pipe = popen(cmd.c_str(), "r");
  if (pipe == nullptr) {
    if (exit_code != nullptr) {
      *exit_code = -1;
    }
    return out;
  }
  char buf[512];
  while (fgets(buf, sizeof(buf), pipe) != nullptr) {
    out += buf;
  }
  int status = pclose(pipe);
  if (exit_code != nullptr) {
    *exit_code = status;
  }
  return out;
}

bool abi_line_matches(const std::string& line) {
  return line.find("type 'struct ") != std::string::npos ||
         line.find("member ") != std::string::npos ||
         line.find("symbol ") != std::string::npos ||
         line.find("removed") != std::string::npos ||
         line.find("changed") != std::string::npos ||
         line.find("CRC") != std::string::npos;
}

void report_abi_file(const fs::path& report_path) {
  std::ifstream in(report_path);
  if (!in) {
    return;
  }
  std::string line;
  size_t printed = 0;
  while (std::getline(in, line) && printed < 20) {
    if (abi_line_matches(line)) {
      message::error(line.c_str());
      ++printed;
    }
  }
}

void scan_abi_reports(const std::string& gki_root_dir) {
  fs::path short_report = fs::path(gki_root_dir) / "out" / "kernel_aarch64" / "dist" /
                          "abi.report.short";
  if (fs::exists(short_report)) {
    report_abi_file(short_report);
  }
  fs::path out_dir = fs::path(gki_root_dir) / "out";
  std::error_code ec;
  if (!fs::exists(out_dir, ec) || !fs::is_directory(out_dir, ec)) {
    return;
  }
  for (const fs::directory_entry& entry : fs::recursive_directory_iterator(out_dir, ec)) {
    if (ec || !entry.is_regular_file()) {
      continue;
    }
    std::string name = entry.path().filename().string();
    if (name.find("abi_stgdiff") != std::string::npos && entry.path() != short_report) {
      report_abi_file(entry.path());
    }
  }
}

}  // namespace

namespace verify {

bool run_checkpatch_gki(const std::string& ack_common_path, std::string* output) {
  fs::path script = fs::path(ack_common_path) / "scripts" / "checkpatch.pl";
  if (!fs::exists(script)) {
    message::error("checkpatch missing");
    return false;
  }
  std::string cmd = "cd \"" + ack_common_path +
                    "\" && ./scripts/checkpatch.pl --strict --gki --git HEAD~1..HEAD 2>&1";
  int rc = 0;
  std::string out = run_capture(cmd, &rc);
  if (output != nullptr) {
    *output = out;
  }
  if (rc != 0) {
    message::error(out.empty() ? "checkpatch failed" : out.c_str());
    return false;
  }
  return true;
}

bool run_kleaf_abi_and_build(const std::string& gki_root_dir, const std::string& bazel_target) {
  fs::path bazel_bin = fs::path(gki_root_dir) / "tools" / "bazel";
  if (!fs::exists(bazel_bin)) {
    message::error("bazel missing");
    return false;
  }

  std::string cmd = "cd \"" + gki_root_dir + "\" && ./tools/bazel run " + bazel_target;
  message::info(("kleaf " + bazel_target).c_str());

  int ret = std::system(cmd.c_str());
  if (ret != 0) {
    message::error("kleaf failed");
    scan_abi_reports(gki_root_dir);
    return false;
  }

  message::success("kleaf ok");
  return true;
}

}  // namespace verify
