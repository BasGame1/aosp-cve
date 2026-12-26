#ifndef __GERRIT_H
#define __GERRIT_H

#include "main.h"
#include <unordered_map>

namespace gerrit {

std::string strip_xssi_prefix(const std::string& body);

class Client {
public:
   explicit Client(bool enabled = true);

   bool has_open_cl(const std::string& cve_id,
                    const std::string& fixing_sha,
                    const std::string& title);

private:
   bool query_gerrit(const std::string& query,
                     const std::string& cve_id,
                     const std::string& short_sha,
                     const std::string& title);

   bool enabled_ = true;
   std::unordered_map<std::string, bool> cache_;
};

}

#endif
