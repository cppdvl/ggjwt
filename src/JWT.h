#ifndef __JWT_H__
#define __JWT_H__

#include <string>
#include <vector>
#include <optional>
#include <string_view>

#ifdef GGJWT_DEBUG
namespace voex::JWTDebug {
  struct EncodeOp;
}
#endif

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

  /**
   * @brief Generate a JWT token
   * @return The JWT token
   */
  std::string generate();

private:
  std::optional<std::string> compute_hmac_sha256(std::string_view msg);
  std::string base64url_encode(std::string_view data);
  std::string build_payload();
#ifdef GGJWT_DEBUG
  JWTDebug::EncodeOp base64url_encode_debug(std::string_view data);
#endif
  inline static std::string secret_{};
  std::string session_id_{};
};



}

#endif
