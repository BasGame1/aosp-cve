#ifndef __MAIN_H
#define __MAIN_H

#include <stdlib.h>
#include <iostream>
#include <fstream>

#ifdef __cplusplus
extern "C" {
#endif

char* parser(char* text);
void free_c_string(char* s);

#ifdef __cplusplus
}
#endif
namespace message {
  void error (const char *message);
  void success (const char *message);
  void info (const char *message);
  void fatal (const char *message);
}
#endif
