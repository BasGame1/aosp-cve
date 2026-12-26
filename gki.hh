#ifndef __GKI_H
#define __GKI_H

#include "main.h"

namespace gki {

// Ensures a GKI repo workspace exists at `root_dir` with `common/` and `tools/bazel`.
bool workspace(const std::string& root_dir,
               const std::string& manifest_url,
               const std::string& manifest_branch,
               const std::string& mirror_repo,
               unsigned int jobs);

// Parses VERSION, PATCHLEVEL, and SUBLEVEL from `<common_dir>/Makefile` -> "vX.Y.Z".
std::string detect_version(const std::string& common_dir);

} // namespace gki

#endif // __GKI_H
