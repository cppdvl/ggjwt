#include <gtest/gtest.h>
#include "JWT.h"
#include <string>
#include <regex>

using namespace voex;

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

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

