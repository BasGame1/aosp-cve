#ifndef __MAIN_H
#define __MAIN_H

#include <stdlib.h>
#include <iostream>
#include <fstream>
#include <cctype>
#include <sstream>
#include <string>
#include <vector>
#include <git2.h>
#include <thread>
#include <cstring>
#include <unordered_set>

#if _WIN32
   #define WINDOWS
   #include <windows.h>  
#elif __linux__
   #define LINUX
   #include <bits/stdc++.h>
   #include <sys/stat.h>
   #include <sys/types.h>
#else
   #error "OS not supported, only Linux and windows"
#endif

namespace message {
   void error (const char *message);
   void success (const char *message);
   void info (const char *message);
   void fatal (const char *message);
} // message
namespace utils {
   void mkdir (std::string path);
   void help();
} // utils
namespace clone {
   void clone (std::string file);
   #ifdef __cplusplus
   extern "C" {
   #endif

   char* parser(char* text);
   void free_c_string(char* s);

   #ifdef __cplusplus
   }
   #endif
} // clone
#endif
