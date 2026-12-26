#ifndef __GERRIT_H
#define __GERRIT_H

#include "main.h"
#include <unordered_map>

namespace gerrit {

// Strips Gerrit's XSSI prefix ")]}'\n" (or ")]}'\r\n") if present.
std::string strip_xssi_prefix(const std::string& body);

class Client {
public:
   explicit Client(bool enabled = true);

   // Checks open CLs on project:kernel/common matching cve_id, 12-char fixing_sha, or title.
   // Fail-open (returns false with short warning) on network errors.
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

} // namespace gerrit

#endif // __GERRIT_H
