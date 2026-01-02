#include "JWT.h"
#include <string>
#include <cassert>

#if __cplusplus >= 202302L
  #include <print>
#else
  #include <iostream>
#endif

using namespace voex;

int main()
{
  JWT::set_secret("a-string-secret-at-least-256-bits-long");
  {
    JWT jwt;
    jwt.set_session_id("session-123");

    std::string token {jwt.generate()};

    assert(!token.empty());

    size_t first_dot  = token.find('.');
    size_t second_dot = token.find('.', first_dot + 1);

    assert(first_dot  != std::string::npos);
    assert(second_dot != std::string::npos);

#if __cplusplus >= 202302L
    std::println("{}", token);
#else
    std::cout << token << std::endl;
#endif

  }
  return 0;
}
