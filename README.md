# ggjwt

A minimal C++20 JWT library using HMAC-SHA256 (HS256) for token signing.

## Features

- HS256 (HMAC-SHA256) algorithm
- Base64url encoding (no padding)
- Supports OpenSSL 1.x and 3.x
- Thread-safe secret storage
- Zero external dependencies beyond OpenSSL

## Requirements

- C++20 compiler
- CMake 3.25+
- OpenSSL (1.x or 3.x)

## Building

```bash
mkdir build && cd build
cmake ..
make
```

### CMake Options

| Option | Default | Description |
|--------|---------|-------------|
| `USE_OPENSSL_1` | OFF | Use OpenSSL 1.x instead of 3.x |
| `GGJWT_DEBUG` | OFF | Enable debug output (writes JSON trace files) |

Example with OpenSSL 1.x:

```bash
cmake -DUSE_OPENSSL_1=ON ..
```

## Usage

```cpp
#include "JWT.h"

int main() {
  // Set the signing secret (should be at least 256 bits for security)
  gg::JWT::set_secret("your-secret-key-at-least-32-bytes-long");

  // Create a JWT instance and set the IDs
  gg::JWT jwt;
  jwt.set_execution_id("exec-12345");
  jwt.set_user_id("user-67890");
  jwt.set_application_id("app-abc");

  // Generate the token
  std::string token = jwt.generate();
  // Returns: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE2...
}
```

## API Reference

### `gg::JWT`

#### Static Methods

| Method | Description |
|--------|-------------|
| `set_secret(std::string_view secret)` | Sets the HMAC signing secret. Must be called before generating tokens. |

#### Instance Methods

| Method | Description |
|--------|-------------|
| `set_execution_id(std::string_view execution_id)` | Sets the execution ID included in the payload. |
| `set_user_id(std::string_view user_id)` | Sets the user ID included in the payload. |
| `set_application_id(std::string_view application_id)` | Sets the application ID included in the payload. |
| `generate()` | Returns the JWT token string. Returns empty string if secret is not set. |

## Token Structure

Generated tokens follow the standard JWT format: `header.payload.signature`

**Header:**
```json
{"alg":"HS256","typ":"JWT"}
```

**Payload:**
```json
{"iat":1234567890,"eid":"exec-12345","uid":"user-67890","aid":"app-abc"}
```

- `iat` — Issued at (Unix timestamp in seconds)
- `eid` — Execution ID
- `uid` — User ID
- `aid` — Application ID

## Linking

Link against `libggjwt.a` and ensure OpenSSL libraries are available:

```cmake
target_link_libraries(your_target PRIVATE ggjwt)
```

## Running Tests

```bash
cd build
ctest --output-on-failure
```

Or run directly:

```bash
./jwt_gtest
```

## License

See [LICENSE](LICENSE) file.

