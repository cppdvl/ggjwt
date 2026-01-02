#ifndef __JWT_H__
#define __JWT_H__
#include <print>

#include <string>
#include <vector>
#include <optional>
#include <string_view>
namespace voex{
class JWT {
public:  
  /**
   * @brief Set the secret for the JWT
   * @param secret The secret to set
   */
  static void set_secret( std::string_view secret){
    secret_ = secret;
  }
  /**
   * @brief Set the session ID for the JWT
   * @param session_id The session ID to set
   */
  void set_session_id(std::string_view session_id){
    session_id_ = session_id; 
  }

  std::string generate();
private:
  std::string build_header();
  std::string build_payload();
  std::string sign(std::string_view signing_input);
  std::optional<std::string> compute_hmac_sha256(std::string_view msg);
  
  std::string base64url_encode(std::string_view data);
  inline static std::string secret_{};
  std::string session_id_{};
};



}

#endif
