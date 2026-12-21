#include <iostream>
#include <exception>

using namespace std;

namespace message { 
   void success (const char *message) {
      cout << "\033[0;32m";
      cout << "[SUCCESS] ";
      cout << "\033[0;0m";
      cout << message;
      cout << "\n";
   } // success
   void fatal (const char *message) {
      cout << "\033[0;31m";
      cout << "[FATAL] ";
      cout << "\033[0;0m";
      cout << message;
      cout << "\n";
      throw exception();
   } // fatal
   void info (const char *message) {
      cout << "\033[0;33m";
      cout << "[INFO] ";
      cout << "\033[0;0m";
      cout << message;
      cout << "\n";
   } // info
   void error (const char *message) {
      cout << "\033[0;31m";
      cout << "[ERROR] ";
      cout << "\033[0;0m";
      cout << message;
      cout << "\n";
   } // error
} // message
