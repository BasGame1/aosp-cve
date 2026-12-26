#ifndef VERIFY_H_
#define VERIFY_H_

#include <string>

#include "main.h"

namespace verify {

bool run_checkpatch_gki(const std::string& ack_common_path, std::string* output = nullptr);

bool run_kleaf_abi_and_build(const std::string& gki_root_dir,
                             const std::string& bazel_target = "//common:kernel_aarch64_abi_dist");

}  // namespace verify

#endif  // VERIFY_H_
