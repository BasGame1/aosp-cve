#include "config.hh"

#include <sys/stat.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include "main.h"

namespace {

namespace fs = std::filesystem;
namespace json = boost::json;

std::string json_str(const json::object& obj, const char* key, const std::string& fallback = "") {
  const json::value* val = obj.if_contains(key);
  if (val != nullptr && val->is_string()) {
    return std::string(val->as_string().c_str());
  }
  return fallback;
}

std::string git_cfg_str(git_config* cfg, const char* key) {
  if (cfg == nullptr) {
    return "";
  }
  git_buf buf = GIT_BUF_INIT;
  std::string out;
  if (git_config_get_string_buf(&buf, cfg, key) == 0 && buf.ptr != nullptr) {
    out.assign(buf.ptr, buf.size);
  }
  git_buf_dispose(&buf);
  return out;
}

bool read_json_object(const std::string& path, json::object* out) {
  std::ifstream in(path);
  if (!in) {
    return false;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  boost::system::error_code ec;
  json::value val = json::parse(ss.str(), ec);
  if (ec || !val.is_object()) {
    message::error(("config parse failed " + path).c_str());
    return false;
  }
  *out = val.as_object();
  return true;
}

}  // namespace

namespace config {

bool validate_key(const std::string& key_path) {
  if (key_path.empty()) {
    message::error("signing key empty");
    return false;
  }
  std::error_code ec;
  if (!fs::exists(key_path, ec) || !fs::is_regular_file(key_path, ec)) {
    message::error(("signing key missing " + key_path).c_str());
    return false;
  }
#ifdef LINUX
  struct stat st;
  if (stat(key_path.c_str(), &st) != 0) {
    message::error(("signing key stat failed " + key_path).c_str());
    return false;
  }
  if ((st.st_mode & 077) != 0) {
    message::error(("signing key insecure mode " + key_path).c_str());
    return false;
  }
#endif
  return true;
}

AppConfig load(const std::string& bot_path, const std::string& maintainer_path) {
  AppConfig cfg;
  git_libgit2_init();
  git_config* gcfg = nullptr;
  if (git_config_open_default(&gcfg) != 0) {
    gcfg = nullptr;
  }

  json::object bot_obj;
  if (read_json_object(bot_path, &bot_obj)) {
    cfg.bot.name = json_str(bot_obj, "name");
    cfg.bot.email = json_str(bot_obj, "email");
    cfg.bot.signing_key_path = json_str(bot_obj, "signing_key_path");
    cfg.bot.signing_format = json_str(bot_obj, "signing_format", "ssh");
    cfg.bot.repo_url = json_str(bot_obj, "repo_url");
    cfg.bot.gerrit_http_cookie_file = json_str(bot_obj, "gerrit_http_cookie_file");
  }

  if (cfg.bot.signing_key_path.empty()) {
    cfg.bot.signing_key_path = git_cfg_str(gcfg, "user.signingkey");
    std::string fmt = git_cfg_str(gcfg, "gpg.format");
    if (!fmt.empty()) {
      cfg.bot.signing_format = fmt;
    }
  }
  if (cfg.bot.name.empty()) {
    cfg.bot.name = git_cfg_str(gcfg, "user.name");
  }
  if (cfg.bot.email.empty()) {
    cfg.bot.email = git_cfg_str(gcfg, "user.email");
  }

  json::object maint_obj;
  if (read_json_object(maintainer_path, &maint_obj)) {
    cfg.maintainer.name = json_str(maint_obj, "name");
    cfg.maintainer.email = json_str(maint_obj, "email");
  }
  if (cfg.maintainer.name.empty()) {
    cfg.maintainer.name = git_cfg_str(gcfg, "user.name");
  }
  if (cfg.maintainer.email.empty()) {
    cfg.maintainer.email = git_cfg_str(gcfg, "user.email");
  }

  if (gcfg != nullptr) {
    git_config_free(gcfg);
  }
  git_libgit2_shutdown();

  if (!cfg.bot.signing_key_path.empty()) {
    validate_key(cfg.bot.signing_key_path);
  }
  return cfg;
}

}  // namespace config
