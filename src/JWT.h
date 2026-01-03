#ifndef __JWT_H__
#define __JWT_H__

#include <string>
#include <vector>
#include <optional>
#include <string_view>

#ifdef GGJWT_DEBUG
namespace gg::JWTDebug {
  struct EncodeOp;
}
#endif

namespace gg{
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
   * @brief Set the execution ID for the JWT
   * @param execution_id The execution ID to set
   */
  void set_execution_id(std::string_view execution_id){
    execution_id_ = execution_id; 
  }
  /**
   * @brief Set the user ID for the JWT
   * @param user_id The user ID to set
   */
  void set_user_id(std::string_view user_id){
    user_id_ = user_id;
  }
  /**
   * @brief Set the application ID for the JWT
   * @param application_id The application ID to set
   */
  void set_application_id(std::string_view application_id){
    application_id_ = application_id;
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
  std::string execution_id_{};
  std::string user_id_{};
  std::string application_id_{};
};



}

#endif
