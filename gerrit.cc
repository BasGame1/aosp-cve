#include "gerrit.hh"
#include <algorithm>
#include <curl/curl.h>

namespace json = boost::json;

namespace {

size_t curl_write_cb(void* contents, size_t size, size_t nmemb, void* userp) {
   size_t total = size * nmemb;
   static_cast<std::string*>(userp)->append(static_cast<const char*>(contents), total);
   return total;
}

std::string to_lower(std::string s) {
   std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
      return static_cast<char>(std::tolower(c));
   });
   return s;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
   if (needle.empty()) {
      return false;
   }
   return to_lower(haystack).find(to_lower(needle)) != std::string::npos;
}

} // namespace

namespace gerrit {

std::string strip_xssi_prefix(const std::string& body) {
   if (body.rfind(")]}'\r\n", 0) == 0) {
      return body.substr(6);
   }
   if (body.rfind(")]}'\n", 0) == 0) {
      return body.substr(5);
   }
   return body;
}

Client::Client(bool enabled) : enabled_(enabled) {}

bool Client::query_gerrit(const std::string& query,
                          const std::string& cve_id,
                          const std::string& short_sha,
                          const std::string& title) {
   CURL* curl = curl_easy_init();
   if (!curl) {
      return false;
   }

   char* escaped = curl_easy_escape(curl, query.c_str(), static_cast<int>(query.size()));
   if (!escaped) {
      curl_easy_cleanup(curl);
      return false;
   }

   std::string url = "https://android-review.googlesource.com/changes/?q=project:kernel/common+status:open+" +
                     std::string(escaped) + "&n=25";
   curl_free(escaped);

   std::string body;
   curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
   curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
   curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
   curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
   curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
   curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
   curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);

   CURLcode res = curl_easy_perform(curl);
   curl_easy_cleanup(curl);

   if (res != CURLE_OK) {
      message::info(("gerrit query skipped " + std::string(curl_easy_strerror(res))).c_str());
      return false;
   }

   std::string stripped = strip_xssi_prefix(body);
   boost::system::error_code ec;
   json::value root = json::parse(stripped, ec);
   if (ec || !root.is_array()) {
      return false;
   }

   for (const json::value& item : root.as_array()) {
      if (!item.is_object()) {
         continue;
      }
      const json::object& obj = item.as_object();
      std::string subject;
      std::string rev;
      if (const json::value* s = obj.if_contains("subject"); s && s->is_string()) {
         subject = std::string(s->as_string());
      }
      if (const json::value* r = obj.if_contains("current_revision"); r && r->is_string()) {
         rev = std::string(r->as_string());
      }

      if (contains_ci(subject, cve_id) ||
          contains_ci(subject, short_sha) ||
          (!title.empty() && contains_ci(subject, title)) ||
          contains_ci(rev, short_sha)) {
         return true;
      }
   }
   return false;
}

bool Client::has_open_cl(const std::string& cve_id,
                         const std::string& fixing_sha,
                         const std::string& title) {
   if (!enabled_) {
      return false;
   }
   std::string short_sha = fixing_sha.substr(0, 12);
   std::string cache_key = cve_id + "|" + short_sha;
   if (auto it = cache_.find(cache_key); it != cache_.end()) {
      return it->second;
   }

   std::string query = !cve_id.empty() ? cve_id : short_sha;
   bool found = query_gerrit(query, cve_id, short_sha, title);
   cache_[cache_key] = found;
   return found;
}

} // namespace gerrit
