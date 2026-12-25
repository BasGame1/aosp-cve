#include "main.h"

namespace {
   std::mutex g_log_mutex;
}

namespace message {

void success(const char* message) {
   std::lock_guard<std::mutex> lock(g_log_mutex);
   std::cout << "\033[0;32m[SUCCESS]\033[0;0m " << message << std::endl;
}

void fatal(const char* message) {
   std::lock_guard<std::mutex> lock(g_log_mutex);
   std::cerr << "\033[0;31m[FATAL]\033[0;0m " << message << std::endl;
   throw std::runtime_error(message);
}

void info(const char* message) {
   std::lock_guard<std::mutex> lock(g_log_mutex);
   std::cout << "\033[0;33m[INFO]\033[0;0m " << message << std::endl;
}

void error(const char* message) {
   std::lock_guard<std::mutex> lock(g_log_mutex);
   std::cerr << "\033[0;31m[ERROR]\033[0;0m " << message << std::endl;
}

} // namespace message
