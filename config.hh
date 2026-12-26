#ifndef CONFIG_HH_
#define CONFIG_HH_

#include <string>

namespace config {

struct BotConfig {
  std::string name;
  std::string email;
  std::string signing_key_path;
  std::string signing_format = "ssh";
  std::string repo_url;
  std::string gerrit_http_cookie_file;
};

struct MaintainerConfig {
  std::string name;
  std::string email;
};

struct AppConfig {
  BotConfig bot;
  MaintainerConfig maintainer;
};

AppConfig load(const std::string& bot_path, const std::string& maintainer_path);
bool validate_key(const std::string& key_path);

}  // namespace config

#endif  // CONFIG_HH_
