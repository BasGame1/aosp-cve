#include "main.h"

namespace utils {

void mkdir(std::string path) {
#ifdef WINDOWS
   if (CreateDirectory(std::string path) != 0) {
      error "Could not create directory";
   }
#else
   if (std::filesystem::create_directories(std::string path) != 0) {
      error "Could not create directory";
   }
#endif
} // create_dir

void help() {
   std::cout << "---HELP MENU---\n";
   std::cout << "Options:\n";
   std::cout << "-f <file path>\n";
} // help
} // namespace
