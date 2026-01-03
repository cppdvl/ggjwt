#include "JWT.h"
#include <array>
#include <regex>
#include <chrono>
#include <memory>
#include <numeric>
#include <sstream>
#include <algorithm>

#include <openssl/evp.h>
#ifdef USE_OPENSSL_1
#include <openssl/hmac.h>
#else
#include <openssl/params.h>
#endif

#ifdef GGJWT_DEBUG
#include <fstream>
#include <iomanip>
#include <vector>

namespace gg::JWTDebug {
  struct EncodeStep {
    int index;
    uintptr_t addr_optr;
    uintptr_t addr_cptr;
    uintptr_t addr_end;
    unsigned char deref_optr;
    unsigned char deref_cptr;
    unsigned char deref_optr_rshift;
    unsigned char deref_cptr_lshift;
    unsigned char charset_index;
    char selected_char;
  };

  struct EncodeOp {
    std::string input;
    std::vector<EncodeStep> steps;
    std::string output;
  };

  struct HmacOp {
    std::string input;
    std::string output_hex;
  };

  struct DebugLog {
    EncodeOp encode_header;
    EncodeOp encode_payload;
    HmacOp hmac_signature;
    EncodeOp encode_hmac;
  };

  inline std::string to_hex(unsigned char val) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(val);
    return oss.str();
  }

  inline std::string ptr_to_hex(uintptr_t addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << addr;
    return oss.str();
  }

  inline std::string bytes_to_hex(const std::string& data) {
    std::ostringstream oss;
    for (size_t i = 0; i < data.size(); ++i) {
      if (i > 0) oss << " ";
      oss << std::hex << std::setfill('0') << std::setw(2) << (static_cast<int>(static_cast<unsigned char>(data[i])));
    }
    return oss.str();
  }

  inline std::string escape_json(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
      switch (c) {
        case '"': oss << "\\\""; break;
        case '\\': oss << "\\\\"; break;
        case '\n': oss << "\\n"; break;
        case '\r': oss << "\\r"; break;
        case '\t': oss << "\\t"; break;
        default:
          if (static_cast<unsigned char>(c) < 0x20) {
            oss << "\\u" << std::hex << std::setfill('0') << std::setw(4) << static_cast<int>(c);
          } else {
            oss << c;
          }
      }
    }
    return oss.str();
  }

  inline void write_log(const std::string& token, const DebugLog& log) {
    std::ofstream file(token + ".json");
    file << "[\n";

    auto write_encode_op = [&](const EncodeOp& op, bool last) {
      file << "  {\n";
      file << "    \"input\": \"" << escape_json(op.input) << "\",\n";
      file << "    \"steps\": [\n";
      for (size_t i = 0; i < op.steps.size(); ++i) {
        const auto& s = op.steps[i];
        file << "      {\n";
        file << "        \"index\": " << s.index << ",\n";
        file << "        \"addr_optr\": \"" << ptr_to_hex(s.addr_optr) << "\",\n";
        file << "        \"addr_cptr\": \"" << ptr_to_hex(s.addr_cptr) << "\",\n";
        file << "        \"addr_end\": \"" << ptr_to_hex(s.addr_end) << "\",\n";
        file << "        \"deref_optr\": \"" << to_hex(s.deref_optr) << "\",\n";
        file << "        \"deref_cptr\": \"" << to_hex(s.deref_cptr) << "\",\n";
        file << "        \"deref_optr_rshift\": \"" << to_hex(s.deref_optr_rshift) << "\",\n";
        file << "        \"deref_cptr_lshift\": \"" << to_hex(s.deref_cptr_lshift) << "\",\n";
        file << "        \"charset_index\": \"" << to_hex(s.charset_index) << "\",\n";
        file << "        \"selected_charset_value\": \"" << s.selected_char << "\"\n";
        file << "      }" << (i + 1 < op.steps.size() ? "," : "") << "\n";
      }
      file << "    ],\n";
      file << "    \"output\": \"" << escape_json(op.output) << "\"\n";
      file << "  }" << (last ? "" : ",") << "\n";
    };

    write_encode_op(log.encode_header, false);
    write_encode_op(log.encode_payload, false);

    file << "  {\n";
    file << "    \"input\": \"" << escape_json(log.hmac_signature.input) << "\",\n";
    file << "    \"output\": \"" << log.hmac_signature.output_hex << "\"\n";
    file << "  },\n";

    write_encode_op(log.encode_hmac, true);

    file << "]\n";
  }

  static thread_local DebugLog current_log;
  static thread_local bool logging_enabled = false;
}
#endif

namespace gg::JWTMAC256{
#ifndef USE_OPENSSL_1
  static EVP_MAC* mac = EVP_MAC_fetch(nullptr, "hmac", nullptr);
#endif
  static std::string header = R"({"alg":"HS256","typ":"JWT"})";
}


std::optional<std::string> gg::JWT::compute_hmac_sha256(std::string_view msg){

  // Provide error handling
  if (secret_.empty() || msg.empty()) return std::nullopt;

#ifdef USE_OPENSSL_1
  // OpenSSL 1.x implementation
  std::array<unsigned char, EVP_MAX_MD_SIZE> out{};
  unsigned int out_len = 0;

  HMAC_CTX* ctx = HMAC_CTX_new();
  if (!ctx) return std::nullopt;

  bool success = (HMAC_Init_ex(ctx, secret_.data(), static_cast<int>(secret_.size()), EVP_sha256(), nullptr) == 1) &&
                 (HMAC_Update(ctx, reinterpret_cast<const unsigned char*>(msg.data()), msg.size()) == 1) &&
                 (HMAC_Final(ctx, out.data(), &out_len) == 1);

  HMAC_CTX_free(ctx);

  if (!success) return std::nullopt;

  std::string outacc{ reinterpret_cast<const char*>(out.data()), 32 };
#else
  // OpenSSL 3.x implementation
  auto mac = EVP_MAC_fetch(nullptr, "hmac", nullptr);
  if (!mac) return std::nullopt;

  EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
  if (!ctx) {
    return std::nullopt;
  }

  OSSL_PARAM params[2];
  char sha256[] = "SHA256";
  params[0] = OSSL_PARAM_construct_utf8_string("digest", sha256, 0);
  params[1] = OSSL_PARAM_construct_end();

  std::array<std::uint8_t, 32> out{};
  size_t out_len = 0;

  bool success = (EVP_MAC_init(ctx, (const unsigned char*)secret_.data(), secret_.size(), params) == 1) &&
                 (EVP_MAC_update(ctx, (const unsigned char*)msg.data(), msg.size()) == 1) &&
                 (EVP_MAC_final(ctx, out.data(), &out_len, out.size()) == 1);

  if (!success) return std::nullopt;

  std::string outacc{ reinterpret_cast<const char*>(out.data()), out.size() };
#endif

#ifdef GGJWT_DEBUG
  if (JWTDebug::logging_enabled) {
    JWTDebug::current_log.hmac_signature.input = std::string(msg);
    JWTDebug::current_log.hmac_signature.output_hex = JWTDebug::bytes_to_hex(outacc);
  }
#endif

  return outacc;
}

#ifdef GGJWT_DEBUG
gg::JWTDebug::EncodeOp gg::JWT::base64url_encode_debug(std::string_view data)
{
  gg::JWTDebug::EncodeOp op;
  op.input = std::string(data);

  std::string charset {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"};
  std::string acc;
  auto shiftindex = 0;
  for(int index = 0; index <= static_cast<int>(data.size()); ++shiftindex)
  {
    shiftindex %= 4;
    auto val0 = static_cast<unsigned char>(data[index]); val0 >>= 2 * shiftindex + 2;
    auto val1 = index ? static_cast<unsigned char>(data[index-1]) : 0; val1 <<= 6 - 2 * shiftindex;
    auto charset_idx = static_cast<unsigned char>(0x3f & (val0 | val1));
    acc += charset[charset_idx];

    JWTDebug::EncodeStep step;
    step.index = index;
    step.addr_optr = index;
    step.addr_cptr = index > 0 ? index - 1 : 0;
    step.addr_end = data.size();
    step.deref_optr = static_cast<unsigned char>(data[index]);
    step.deref_cptr = index > 0 ? static_cast<unsigned char>(data[index-1]) : 0;
    step.deref_optr_rshift = val0;
    step.deref_cptr_lshift = val1;
    step.charset_index = charset_idx;
    step.selected_char = charset[charset_idx];
    op.steps.push_back(step);

    index += shiftindex != 3 || index == static_cast<int>(data.size()) ? 1 : 0;
  }

  op.output = acc;
  return op;
}
#endif

std::string gg::JWT::base64url_encode(std::string_view data){

  auto pdata = reinterpret_cast<const unsigned char*>(data.data());

  std::string acc; auto shiftindex = 0; const auto end = data.size();
  for(auto index = 0; index <= end; ++shiftindex){

    shiftindex %= 4;
    auto val0 = pdata[index] >> (2 * shiftindex + 2);
    auto val1 = index ? pdata[index-1] << (6 - 2 * shiftindex) : 0;

    acc += std::string{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"}[0x3f & (val0 | val1)];

    index += shiftindex != 3 || index == end ? 1 : 0;
  }
  return acc;
}

std::string gg::JWT::build_payload(){
  std::chrono::system_clock::time_point now = std::chrono::system_clock::now();
  std::int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
  std::string payload = R"({"iat":epoch,"eid":"execution_id","uid":"user_id","aid":"application_id"})";
  std::stringstream ssepoch;ssepoch << now_sec;
  payload = std::regex_replace(payload, std::regex("epoch"), ssepoch.str());
  payload = std::regex_replace(payload, std::regex("execution_id"), execution_id_);
  payload = std::regex_replace(payload, std::regex("user_id"), user_id_);
  payload = std::regex_replace(payload, std::regex("application_id"), application_id_);
  return payload;
}

std::string gg::JWT::generate()
{
#ifdef GGJWT_DEBUG
  JWTDebug::DebugLog log;

  auto header_op = base64url_encode_debug(gg::JWTMAC256::header);
  auto encoded_header = header_op.output;
  log.encode_header = std::move(header_op);

  auto payload_str = build_payload();
  auto payload_op = base64url_encode_debug(payload_str);
  auto enc_payload = payload_op.output;
  log.encode_payload = std::move(payload_op);

  auto enc_header_payload = encoded_header + "." + enc_payload;

  JWTDebug::logging_enabled = true;
  auto mac_sha256_opt = compute_hmac_sha256(enc_header_payload);
  JWTDebug::logging_enabled = false;

  if (!mac_sha256_opt.has_value()) return std::string{};
  auto mac_sha256 = mac_sha256_opt.value();

  log.hmac_signature = JWTDebug::current_log.hmac_signature;

  auto sig_op = base64url_encode_debug(mac_sha256);
  auto enc_signature = sig_op.output;
  log.encode_hmac = std::move(sig_op);

  auto token = enc_header_payload + "." + enc_signature;
  JWTDebug::write_log(token, log);

  return token;
#else
  auto encoded_header     = base64url_encode(gg::JWTMAC256::header);
  auto enc_payload        = base64url_encode(build_payload());
  auto enc_header_payload = encoded_header + "." + enc_payload;

  std::string mac_sha256{};
  auto mac_sha256_opt     = compute_hmac_sha256(enc_header_payload);

  if (mac_sha256_opt.has_value()) mac_sha256 = mac_sha256_opt.value();
  else return std::string{};

  auto enc_signature      = base64url_encode(mac_sha256);
  return enc_header_payload + "." + enc_signature;
#endif
}

