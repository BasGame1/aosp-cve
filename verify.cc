#include "verify.h"
#include <cstdlib>

namespace verify {

bool run_kleaf_abi_and_build(const std::string& gki_root_dir, const std::string& bazel_target) {
   std::filesystem::path bazel_bin = std::filesystem::path(gki_root_dir) / "tools" / "bazel";
   if (!std::filesystem::exists(bazel_bin)) {
      message::error(("Kleaf bazel wrapper not found at: " + bazel_bin.string()).c_str());
      return false;
   }

   std::string cmd = "cd \"" + gki_root_dir + "\" && ./tools/bazel run " + bazel_target;
   message::info(("Running Kleaf build & KMI ABI verification: " + cmd).c_str());

   int ret = std::system(cmd.c_str());
   if (ret != 0) {
      message::error("Kleaf build or KMI ABI verification FAILED! Aborting push.");
      return false;
   }

   message::success("Kleaf build and KMI ABI verification passed!");
   return true;
}

} // namespace verify
