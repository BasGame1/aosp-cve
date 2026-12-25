#ifndef __VERIFY_H
#define __VERIFY_H

#include "main.h"

namespace verify {

bool run_kleaf_abi_and_build(const std::string& gki_root_dir,
                             const std::string& bazel_target = "//common:kernel_aarch64_abi_dist");

} // namespace verify

#endif // __VERIFY_H
