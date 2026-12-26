#include "main.h"

#include <filesystem>
#include <iostream>
#include <string>

namespace utils {

void mkdir(const std::string& path) {
#ifdef WINDOWS
  if (CreateDirectoryA(path.c_str(), nullptr) == 0 && GetLastError() != ERROR_ALREADY_EXISTS) {
    message::error(("mkdir failed " + path).c_str());
  }
#else
  std::error_code ec;
  if (!std::filesystem::exists(path)) {
    if (!std::filesystem::create_directories(path, ec)) {
      message::error(("mkdir failed " + path).c_str());
    }
  }
#endif
}

void help() {
  std::cout << "Options:\n";
  std::cout << "  -f, --file <path>            Remotes JSONL file (default: remotes.jsonl)\n";
  std::cout << "  -b, --base <rev>             Target base tag or commit\n";
  std::cout << "  -k, --kernel-root <dir>      GKI workspace root\n";
  std::cout << "      --init-gki <branch>      GKI manifest branch\n";
  std::cout << "      --manifest-url <url>     GKI manifest URL\n";
  std::cout << "      --jobs <N>               Sync job count\n";
  std::cout << "      --branch <name>          Local branch in common/\n";
  std::cout << "      --target <bazel_target>  Kleaf target\n";
  std::cout << "      --bot-config <path>      Bot credentials JSON (default: ./bot.json)\n";
  std::cout << "      --maintainer-config <p>  Maintainer JSON (default: ./maintainer.json)\n";
  std::cout << "      --max-push <N>           Max auto-pushed commits (default: 5)\n";
  std::cout << "      --no-auto-push           Keep commits local unless accepted\n";
  std::cout << "      --auto-push-critical     Auto-push CRITICAL verified commits\n";
  std::cout << "      --auto-push-all          Auto-push all verified commits\n";
  std::cout << "      --non-interactive        Skip prompts\n";
  std::cout << "      --skip-verify            Skip Kleaf verification\n";
  std::cout << "      --include-stable         Include linux-stable fixes\n";
  std::cout << "      --push-remote <remote>   Push remote name\n";
  std::cout << "      --push-refspec <spec>    Push refspec\n";
  std::cout << "  -h, --help                   Help\n";
}

}  // namespace utils
