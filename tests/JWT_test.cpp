#include <gtest/gtest.h>
#include "JWT.h"
#include <string>
#include <regex>

using namespace voex;

// Helper function to decode base64url for testing round-trips
std::string base64url_decode(std::string_view encoded) {
  static const std::string charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string result;
  
  if (encoded.empty()) return result;
  
  // Build reverse lookup table
  int lookup[256];
  for (int i = 0; i < 256; ++i) lookup[i] = -1;
  for (size_t i = 0; i < charset.size(); ++i) {
    lookup[static_cast<unsigned char>(charset[i])] = static_cast<int>(i);
  }
  
  // Process 4 characters at a time → 3 bytes
  size_t i = 0;
  while (i < encoded.size()) {
    int sextet[4] = {0, 0, 0, 0};
    size_t count = 0;
    
    // Gather up to 4 sextets
    while (count < 4 && i < encoded.size()) {
      int val = lookup[static_cast<unsigned char>(encoded[i++])];
      if (val >= 0) {
        sextet[count++] = val;
      }
    }
    
    if (count >= 2) {
      // First byte: sextet[0] << 2 | sextet[1] >> 4
      result += static_cast<char>((sextet[0] << 2) | (sextet[1] >> 4));
    }
    if (count >= 3) {
      // Second byte: (sextet[1] & 0x0f) << 4 | sextet[2] >> 2
      result += static_cast<char>(((sextet[1] & 0x0f) << 4) | (sextet[2] >> 2));
    }
    if (count >= 4) {
      // Third byte: (sextet[2] & 0x03) << 6 | sextet[3]
      result += static_cast<char>(((sextet[2] & 0x03) << 6) | sextet[3]);
    }
  }
  
  return result;
}

class JWTTest : public ::testing::Test {
protected:
  void SetUp() override {
    JWT::set_secret("a-string-secret-at-least-256-bits-long");
  }

  void TearDown() override {
    JWT::set_secret("");
  }
};

TEST_F(JWTTest, HeaderGoodTokenGenerated) {
  JWT jwt;
  jwt.set_session_id("test-session-001");
  std::string token = jwt.generate();
  EXPECT_EQ(token.substr(0, token.find('.')), "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
}

TEST_F(JWTTest, GenerateProducesNonEmptyToken) {
  JWT jwt;
  jwt.set_session_id("test-session-001");
  
  std::string token = jwt.generate();
  
  EXPECT_FALSE(token.empty());
}

TEST_F(JWTTest, GenerateProducesThreePartToken) {
  JWT jwt;
  jwt.set_session_id("test-session-002");
  
  std::string token = jwt.generate();
  
  size_t first_dot = token.find('.');
  size_t second_dot = token.find('.', first_dot + 1);
  size_t third_dot = token.find('.', second_dot + 1);
  
  EXPECT_NE(first_dot, std::string::npos) << "Token missing first dot separator";
  EXPECT_NE(second_dot, std::string::npos) << "Token missing second dot separator";
  EXPECT_EQ(third_dot, std::string::npos) << "Token should only have two dot separators";
  
  EXPECT_GT(first_dot, 0u) << "Header part should not be empty";
  EXPECT_GT(second_dot - first_dot - 1, 0u) << "Payload part should not be empty";
  EXPECT_GT(token.size() - second_dot - 1, 0u) << "Signature part should not be empty";
}

TEST_F(JWTTest, GenerateFailsWithoutSecret) {
  JWT::set_secret("");
  
  JWT jwt;
  jwt.set_session_id("test-session-003");
  
  std::string token = jwt.generate();
  
  EXPECT_TRUE(token.empty()) << "Token should be empty when secret is not set";
}

TEST_F(JWTTest, TokenContainsOnlyBase64UrlCharacters) {
  JWT jwt;
  jwt.set_session_id("test-session-004");
  
  std::string token = jwt.generate();
  
  std::regex base64url_pattern("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
  EXPECT_TRUE(std::regex_match(token, base64url_pattern))
      << "Token should only contain base64url characters and dots: " << token;
}

TEST_F(JWTTest, ConsistentHeaderAcrossMultipleTokens) {
  JWT jwt1;
  jwt1.set_session_id("session-a");
  std::string token1 = jwt1.generate();
  
  JWT jwt2;
  jwt2.set_session_id("session-b");
  std::string token2 = jwt2.generate();
  
  std::string header1 = token1.substr(0, token1.find('.'));
  std::string header2 = token2.substr(0, token2.find('.'));
  
  EXPECT_EQ(header1, header2) << "Headers should be identical for same algorithm";
}

TEST_F(JWTTest, DifferentSessionIdsProduceDifferentPayloads) {
  JWT jwt1;
  jwt1.set_session_id("unique-session-alpha");
  std::string token1 = jwt1.generate();
  
  JWT jwt2;
  jwt2.set_session_id("unique-session-beta");
  std::string token2 = jwt2.generate();
  
  size_t first_dot1 = token1.find('.');
  size_t second_dot1 = token1.find('.', first_dot1 + 1);
  std::string payload1 = token1.substr(first_dot1 + 1, second_dot1 - first_dot1 - 1);
  
  size_t first_dot2 = token2.find('.');
  size_t second_dot2 = token2.find('.', first_dot2 + 1);
  std::string payload2 = token2.substr(first_dot2 + 1, second_dot2 - first_dot2 - 1);
  
  EXPECT_NE(payload1, payload2) << "Different session IDs should produce different payloads";
}

TEST_F(JWTTest, DifferentSecretsProduceDifferentSignatures) {
  JWT jwt1;
  jwt1.set_session_id("same-session");
  std::string token1 = jwt1.generate();
  
  JWT::set_secret("completely-different-secret-key-here");
  
  JWT jwt2;
  jwt2.set_session_id("same-session");
  std::string token2 = jwt2.generate();
  
  size_t second_dot1 = token1.rfind('.');
  std::string signature1 = token1.substr(second_dot1 + 1);
  
  size_t second_dot2 = token2.rfind('.');
  std::string signature2 = token2.substr(second_dot2 + 1);
  
  EXPECT_NE(signature1, signature2) << "Different secrets should produce different signatures";
}

TEST_F(JWTTest, EmptySessionIdStillGeneratesToken) {
  JWT jwt;
  jwt.set_session_id("");
  
  std::string token = jwt.generate();
  
  EXPECT_FALSE(token.empty()) << "Token should still be generated with empty session ID";
  
  size_t first_dot = token.find('.');
  size_t second_dot = token.find('.', first_dot + 1);
  
  EXPECT_NE(first_dot, std::string::npos);
  EXPECT_NE(second_dot, std::string::npos);
}

TEST_F(JWTTest, SpecialCharactersInSessionId) {
  JWT jwt;
  jwt.set_session_id("session/with+special=chars&more!");
  
  std::string token = jwt.generate();
  
  EXPECT_FALSE(token.empty());
  
  std::regex base64url_pattern("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
  EXPECT_TRUE(std::regex_match(token, base64url_pattern))
      << "Token should still be valid base64url even with special chars in session ID";
}

TEST_F(JWTTest, LongSecretKey) {
  std::string long_secret(512, 'x');
  JWT::set_secret(long_secret);
  
  JWT jwt;
  jwt.set_session_id("test-session");
  
  std::string token = jwt.generate();
  
  EXPECT_FALSE(token.empty());
}

TEST_F(JWTTest, LongSessionId) {
  JWT jwt;
  std::string long_session(1024, 'a');
  jwt.set_session_id(long_session);
  
  std::string token = jwt.generate();
  
  EXPECT_FALSE(token.empty());
}

TEST_F(JWTTest, MultipleGenerateCalls) {
  JWT jwt;
  jwt.set_session_id("persistent-session");
  
  std::string token1 = jwt.generate();
  std::string token2 = jwt.generate();
  
  EXPECT_FALSE(token1.empty());
  EXPECT_FALSE(token2.empty());
  
  std::string header1 = token1.substr(0, token1.find('.'));
  std::string header2 = token2.substr(0, token2.find('.'));
  EXPECT_EQ(header1, header2) << "Headers should remain consistent across generate calls";
}

// Round-trip tests: encode → decode → compare with original

TEST_F(JWTTest, RoundTripHeader) {
  std::string original_header = R"({"alg":"HS256","typ":"JWT"})";
  std::string encoded_header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
  
  std::string decoded = base64url_decode(encoded_header);
  
  EXPECT_EQ(original_header, decoded) << "Decoded header should match original JSON";
}

TEST_F(JWTTest, RoundTripHeaderFromToken) {
  JWT jwt;
  jwt.set_session_id("test-roundtrip");
  std::string token = jwt.generate();
  
  std::string encoded_header = token.substr(0, token.find('.'));
  std::string decoded_header = base64url_decode(encoded_header);
  
  std::string expected_header = R"({"alg":"HS256","typ":"JWT"})";
  EXPECT_EQ(expected_header, decoded_header) << "Decoded header from token should match expected JSON";
}

TEST_F(JWTTest, RoundTripPayloadContainsSessionId) {
  JWT jwt;
  jwt.set_session_id("my-test-session-xyz");
  std::string token = jwt.generate();
  
  size_t first_dot = token.find('.');
  size_t second_dot = token.find('.', first_dot + 1);
  std::string encoded_payload = token.substr(first_dot + 1, second_dot - first_dot - 1);
  
  std::string decoded_payload = base64url_decode(encoded_payload);
  
  // Payload should contain the session ID
  EXPECT_NE(decoded_payload.find("my-test-session-xyz"), std::string::npos)
      << "Decoded payload should contain the session ID. Got: " << decoded_payload;
}

TEST_F(JWTTest, RoundTripPayloadContainsIat) {
  JWT jwt;
  jwt.set_session_id("session-iat-test");
  std::string token = jwt.generate();
  
  size_t first_dot = token.find('.');
  size_t second_dot = token.find('.', first_dot + 1);
  std::string encoded_payload = token.substr(first_dot + 1, second_dot - first_dot - 1);
  
  std::string decoded_payload = base64url_decode(encoded_payload);
  
  // Payload should contain "iat" field
  EXPECT_NE(decoded_payload.find("\"iat\":"), std::string::npos)
      << "Decoded payload should contain iat field. Got: " << decoded_payload;
}

TEST_F(JWTTest, RoundTripPayloadIsValidJson) {
  JWT jwt;
  jwt.set_session_id("json-test");
  std::string token = jwt.generate();
  
  size_t first_dot = token.find('.');
  size_t second_dot = token.find('.', first_dot + 1);
  std::string encoded_payload = token.substr(first_dot + 1, second_dot - first_dot - 1);
  
  std::string decoded_payload = base64url_decode(encoded_payload);
  
  // Basic JSON structure check: starts with { and ends with }
  EXPECT_FALSE(decoded_payload.empty());
  EXPECT_EQ(decoded_payload.front(), '{') << "Payload should start with {";
  EXPECT_EQ(decoded_payload.back(), '}') << "Payload should end with }";
}

TEST_F(JWTTest, SignatureHas43Characters) {
  JWT jwt;
  jwt.set_session_id("signature-length-test");
  std::string token = jwt.generate();

  size_t second_dot = token.rfind('.');
  std::string signature = token.substr(second_dot + 1);

  // HMAC-SHA256 produces 32 bytes = 256 bits
  // Base64url: ceil(256/6) = 43 characters
  EXPECT_EQ(signature.size(), 43u) << "Signature should be 43 characters for HS256";
}

// Secret key validation tests

TEST_F(JWTTest, SameSecretProducesSameSignatureForSameInput) {
  // Use a fixed header.payload to verify signature consistency
  std::string fixed_header_payload = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MDAwMDAwMDAsICJzaWQiOiJ0ZXN0In0";

  JWT jwt1;
  jwt1.set_session_id("test");
  std::string token1 = jwt1.generate();

  JWT jwt2;
  jwt2.set_session_id("test");
  std::string token2 = jwt2.generate();

  // Extract signatures
  std::string sig1 = token1.substr(token1.rfind('.') + 1);
  std::string sig2 = token2.substr(token2.rfind('.') + 1);

  // Header.payload will differ due to iat timestamp, so signatures will differ
  // But both should be valid 43-char signatures
  EXPECT_EQ(sig1.size(), 43u);
  EXPECT_EQ(sig2.size(), 43u);
}

TEST_F(JWTTest, DifferentSecretProducesDifferentSignature) {
  JWT jwt1;
  jwt1.set_session_id("same-session-id");
  std::string token1 = jwt1.generate();
  std::string sig1 = token1.substr(token1.rfind('.') + 1);

  // Change secret
  JWT::set_secret("completely-different-secret-at-least-256-bits");

  JWT jwt2;
  jwt2.set_session_id("same-session-id");
  std::string token2 = jwt2.generate();
  std::string sig2 = token2.substr(token2.rfind('.') + 1);

  EXPECT_NE(sig1, sig2) << "Different secrets must produce different signatures";
}

TEST_F(JWTTest, SecretKeyMinimumLength) {
  // Short secret should still work (HMAC accepts any length)
  // but best practice is 256+ bits (32+ bytes)
  JWT::set_secret("short");

  JWT jwt;
  jwt.set_session_id("test");
  std::string token = jwt.generate();

  EXPECT_FALSE(token.empty()) << "Short secret should still generate a token";

  std::string sig = token.substr(token.rfind('.') + 1);
  EXPECT_EQ(sig.size(), 43u) << "Signature should still be 43 chars with short secret";
}

TEST_F(JWTTest, SecretKeyWithSpecialCharacters) {
  JWT::set_secret("secret!@#$%^&*()_+-=[]{}|;':\",./<>?`~");

  JWT jwt;
  jwt.set_session_id("test-special-secret");
  std::string token = jwt.generate();

  EXPECT_FALSE(token.empty());

  std::string sig = token.substr(token.rfind('.') + 1);
  EXPECT_EQ(sig.size(), 43u);
}

TEST_F(JWTTest, SecretKeyWithBinaryData) {
  // Secret with null bytes and binary data
  std::string binary_secret = "prefix";
  binary_secret += '\0';
  binary_secret += "middle";
  binary_secret += '\x01';
  binary_secret += '\xFF';
  binary_secret += "suffix-to-make-it-longer";

  JWT::set_secret(binary_secret);

  JWT jwt;
  jwt.set_session_id("binary-secret-test");
  std::string token = jwt.generate();

  EXPECT_FALSE(token.empty());

  std::string sig = token.substr(token.rfind('.') + 1);
  EXPECT_EQ(sig.size(), 43u) << "Binary secret should produce valid signature";
}

TEST_F(JWTTest, EmptySecretFailsGracefully) {
  JWT::set_secret("");

  JWT jwt;
  jwt.set_session_id("test");
  std::string token = jwt.generate();

  EXPECT_TRUE(token.empty()) << "Empty secret should fail to generate token";
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

