#include "verify.h"

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

namespace fs = std::filesystem;

std::string run_capture(const std::vector<const char*>& args,
                        const std::string& chdir_path,
                        int* exit_code) {
  std::string out;
  if (args.empty()) {
    if (exit_code != nullptr) {
      *exit_code = -1;
    }
    return out;
  }
  int fds[2];
  if (pipe(fds) != 0) {
    if (exit_code != nullptr) {
      *exit_code = -1;
    }
    return out;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(fds[0]);
    close(fds[1]);
    if (exit_code != nullptr) {
      *exit_code = -1;
    }
    return out;
  }
  if (pid == 0) {
    close(fds[0]);
    dup2(fds[1], STDOUT_FILENO);
    dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    if (!chdir_path.empty() && chdir(chdir_path.c_str()) != 0) {
      _exit(127);
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const char* a : args) {
      argv.push_back(const_cast<char*>(a));
    }
    argv.push_back(nullptr);
    execvp(argv[0], argv.data());
    _exit(127);
  }
  close(fds[1]);
  char buf[512];
  ssize_t n = 0;
  while ((n = read(fds[0], buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR)) {
    if (n > 0) {
      out.append(buf, static_cast<size_t>(n));
    }
  }
  close(fds[0]);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      if (exit_code != nullptr) {
        *exit_code = -1;
      }
      return out;
    }
  }
  if (exit_code != nullptr) {
    *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  }
  return out;
}

bool run_exec(const std::vector<const char*>& args, const std::string& chdir_path) {
  if (args.empty()) {
    return false;
  }
  pid_t pid = fork();
  if (pid < 0) {
    return false;
  }
  if (pid == 0) {
    if (!chdir_path.empty() && chdir(chdir_path.c_str()) != 0) {
      _exit(127);
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const char* a : args) {
      argv.push_back(const_cast<char*>(a));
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

}

namespace verify {

bool run_checkpatch_gki(const std::string& ack_common_path, std::string* output) {
  fs::path script = fs::path(ack_common_path) / "scripts" / "checkpatch.pl";
  if (!fs::exists(script)) {
    message::error("checkpatch missing");
    return false;
  }
  int rc = 0;
  std::string out = run_capture(
      {"./scripts/checkpatch.pl", "--strict", "--gki", "--git", "HEAD~1..HEAD"},
      ack_common_path, &rc);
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

  message::info(("kleaf " + bazel_target).c_str());

  if (!run_exec({"./tools/bazel", "run", bazel_target.c_str()}, gki_root_dir)) {
    message::error("kleaf failed");
    scan_abi_reports(gki_root_dir);
    return false;
  }

  message::success("kleaf ok");
  return true;
}

}
