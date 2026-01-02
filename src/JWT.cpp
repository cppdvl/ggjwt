#include "JWT.h"
#include <array>
#include <regex>
#include <chrono>
#include <memory>
#include <numeric>
#include <sstream>
#include <algorithm>
#include <openssl/evp.h>
#include <openssl/params.h>

namespace voex::JWTMAC256{
  static EVP_MAC* mac = EVP_MAC_fetch(nullptr, "hmac", nullptr);
}


std::optional<std::string> voex::JWT::compute_hmac_sha256(std::string_view msg){
  
  // Provide error handling 
  if (secret_.empty() || msg.empty()) return std::nullopt;
  
  // Create MAC
  auto& mac = voex::JWTMAC256::mac;
  if (!mac) return std::nullopt;

  // Create CTX
  EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
  if (!ctx) {
    return std::nullopt;
  }

  // Digest for SHA256 (what's digest? no f clue)
  OSSL_PARAM params[2];
  char sha256[] = "SHA256";
  params[0] = OSSL_PARAM_construct_utf8_string("digest", sha256, 0);
  params[1] = OSSL_PARAM_construct_end();

  // Fill the answer
  std::array<std::uint8_t, 32> out{};
  size_t out_len = 0;

  // Initialize context and update it
  bool success =  (EVP_MAC_init(ctx, (const unsigned char*)secret_.data(), secret_.size(), params) == 1) &&
                  (EVP_MAC_update(ctx, (const unsigned char*)msg.data(), msg.size()) == 1) &&
                  (EVP_MAC_final(ctx, out.data(), &out_len, out.size()) == 1);

  if (!success) return std::nullopt;


  // signature string
  std::string outacc{ reinterpret_cast<const char*>(out.data()), out.size() };
  return outacc;
}

std::string voex::JWT::base64url_encode(std::string_view data)
{
  auto optr = reinterpret_cast<const unsigned char*>(data.data());
  auto data_copy = std::string{" "} + std::string{data};
  auto cptr = reinterpret_cast<const unsigned char*>(data_copy.data());
  std::string charset {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"};

  std::string acc;
  auto index = 0;
  do
  {
    index %= 4;
    auto rshift = 2 * index + 2;
    auto lshift = 6 - 2 * index;
    uint8_t index_to_push = 0x3f & ((*optr >> rshift)|(*cptr << lshift));
    acc += charset[index_to_push];
    auto pivot = (index % 4) == 3 && *optr;
    optr += pivot ? 0 : 1;
    cptr += pivot ? 0 : 1;
    ++index;
  } while(*cptr);
  return acc;
}

std::string voex::JWT::build_header(){
  return R"({"alg":"HS256","typ":"JWT"})";
}

std::string voex::JWT::build_payload(){
  std::chrono::system_clock::time_point now = std::chrono::system_clock::now();
  std::int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
  std::string payload = R"({"iat":epoch, "sid":"session_id"})";
  //payload = R"({"sub":"1234567890","name":"John Doe","admin":true,"iat":1516239022})";
  std::stringstream ssepoch;ssepoch << now_sec;
  payload = std::regex_replace(payload, std::regex("epoch"), ssepoch.str());
  payload = std::regex_replace(payload, std::regex("session_id"), session_id_);
  return payload;
}

std::string voex::JWT::generate()
{
  auto enc_header         = base64url_encode(build_header());
  auto enc_payload        = base64url_encode(build_payload());
  auto enc_header_payload = enc_header + "." + enc_payload;

  std::string mac_sha256{};
  auto mac_sha256_opt     = compute_hmac_sha256(enc_header_payload);
  
  if (mac_sha256_opt.has_value()) mac_sha256 = mac_sha256_opt.value();
  else return std::string{};
  
  auto enc_signature      = base64url_encode(mac_sha256);
  return enc_header_payload + "." + enc_signature;
}

