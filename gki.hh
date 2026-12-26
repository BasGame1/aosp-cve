#ifndef __GKI_H
#define __GKI_H

#include "main.h"

namespace gki {

bool workspace(const std::string& root_dir,
               const std::string& manifest_url,
               const std::string& manifest_branch,
               const std::string& mirror_repo,
               unsigned int jobs);

std::string detect_version(const std::string& common_dir);

}

#endif
