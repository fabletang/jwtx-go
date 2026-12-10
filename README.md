<p align="center">
  <h1 align="center">jwtx-go</h1>
  <p align="center">A lightweight, secure JWT library for Go — EdDSA, ES256 & SM2.</p>
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/fabletang/jwtx-go/v2"><img src="https://img.shields.io/badge/go.dev-reference-007d9c?logo=go&logoColor=white" alt="Go Reference"></a>
  <a href="https://github.com/fabletang/jwtx-go/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/go%20version-1.26%2B-lightblue" alt="Go Version">
  <img src="https://img.shields.io/badge/coverage-98.4%25-brightgreen" alt="Coverage">
  <img src="https://img.shields.io/badge/deps-gmsm%20for%20SM2-lightgrey" alt="SM2 via gmsm">
</p>

---

[English](#english) · [中文](#中文)

---

<a name="english"></a>

# jwtx-go

**jwtx-go** is a lightweight JWT library for Go that prioritizes security and simplicity, with a minimal runtime dependency surface.

## Why jwtx-go?

Most JWT libraries support a dozen algorithms — many of which introduce unnecessary attack surface. **jwtx-go takes a different philosophy:**

### Three Asymmetric Algorithms

| Algorithm | Curve   | Go Standard Library     | Security Rationale |
|-----------|---------|------------------------|---------------------|
| **EdDSA** | Ed25519 | `crypto/ed25519`       | Modern, constant-time, fast, side-channel resistant |
| **ES256** | P-256   | `crypto/ecdsa`         | Widely standardized, FIPS-compliant curve |
| **SM2**   | SM2     | `gmsm/sm2`             | Chinese national standard (GB/T 32918), required for Chinese compliance |

- **No symmetric (HS*) algorithms** — eliminates algorithm confusion attacks (CVE-2015-9235, CVE-2016-5431)
- **No RSA** — avoids large key sizes, slow signing, and padding oracle risks
- **No exotic curves** — EdDSA/ES256 use the Go standard library; SM2 uses the widely adopted [gmsm](https://github.com/emmansun/gmsm) implementation
- **SM2 is the only external dependency** — EdDSA and ES256 are implemented entirely with the Go standard library

SM2 signatures follow GB/T 32918.2-2016: SM3 over `ZA || message`, with the
standard user ID `1234567812345678`, ASN.1 DER encoded.

### Key ID (Kid) — Built-in Algorithm Routing

jwtx-go uses a numeric Kid in the range **1100–3999** to encode both algorithm selection and capabilities:

```
Kid Range    Algorithm
1100–1999 →  EdDSA (Ed25519)
2100–2999 →  ES256 (ECDSA P-256)
3100–3999 →  SM2
```

- The **last digit** is authoritative for refresh / new-token issuance:
  - `Kid % 10 == 1` — allows `CanRefresh` in `SubConfig` and enables `ChangeIssuer()`
  - `Kid % 10 == 0` — a valid token, but it **cannot be used to obtain a new JWT**: `CanRefresh` is forced false and `ChangeIssuer()` is denied
  - other digits — currently treated as non-refreshable (`CanRefresh` is forced false)
- This built-in routing prevents algorithm mix-ups and key confusion at the application level

**Custom validation** — You can implement your own Kid validation by replacing the `Kid` field before calling `GenJwt()` or `ParseJwt()`, or by extending the library to add your own range checks and business logic on top of the built-in enforcement. On parse, the header `kid` must match the configured `JwtX.Kid`, and its algorithm must match the `alg` header.

### Token Validation

`ParseJwt()` enforces:

- header `kid` range, parity (`Kid % 10 == 0` is rejected), `kid == JwtX.Kid`, and `kid` / `alg` consistency;
- `typ` is `JWT`, and any `crit` list is empty (unsupported critical headers are rejected);
- the signature;
- `exp` is present and still in the future, and `nbf` (when present) is in the past;
- `iat` is present for the high-level `ParseJwt()` format;
- when `JwtX.Audience` is set, the token `aud` contains an expected value.

`ParseWithClaims()` is the lower-level API: it caps the token at 1000
characters, rejects a non-JWT `typ` when present and any non-empty `crit`,
verifies the signature and validates `exp` / `nbf` when those claims are
present. It does not bind the header `kid` or validate the audience.

Size limits are applied before decoding, to keep malformed input from
allocating or consuming CPU:

- `ParseJwt` / `CheckJwtStr`: total token **100–1000** characters;
- `ParseWithClaims`: total token **≤ 1000** characters;
- encoded header **≤ 256** characters and encoded signature **≤ 160**
  characters;
- the header is Base64/JSON decoded and `alg` / `kid` / `typ` / `crit` are
  validated **before** the claims segment is decoded.

The limits are compile-time constants in `jwtx.go`: `minJWTLength`,
`maxJWTLength`, `maxHeaderLength`, `maxSignatureLength`.

The `JwtX` returned by `ParseJwt()` does not carry the verifier's private key;
set `PriKey` explicitly when the result must be re-signed. The `aud` claim
accepts both the single-string and array forms (RFC 7519).

ES256 only accepts P-256 keys. Key material (`EcdsaKey`, `Ed25519Key`,
`SM2Key`) is excluded from JSON serialization; serialize keys explicitly with
PEM when persistence is required.

### Minimal External Dependencies

```
go.mod:
  require github.com/emmansun/gmsm v0.45.5      // SM2 only
  require github.com/stretchr/testify v1.11.1   // test only
```

gmsm is the only third-party runtime dependency and is used only by the SM2
code path (`golang.org/x/crypto` comes in transitively).

## Features

- ✅ JWT generation and parsing with EdDSA (Ed25519), ES256 (ECDSA P-256) and SM2
- ✅ Strict validation: required `exp` / `iat`, enforced `exp` / `nbf`, Kid/alg binding, JWT `typ`, no unsupported `crit`, audience check, P-256 for ES256
- ✅ Bounded parsing: total token ≤ 1000, header ≤ 256, signature ≤ 160; header/alg/kid validated before claims
- ✅ Kid last digit controls refresh: only `Kid % 10 == 1` may obtain a new JWT
- ✅ SM2 key pair generation, plus PEM (PKCS#8/PKIX) encoding and parsing
- ✅ PEM key parsing for Ed25519, ECDSA and SM2 keys
- ✅ Built-in Key ID (Kid) routing and validation
- ✅ `ChangeIssuer()` with safe copy semantics
- ✅ Fast path JWT string pre-check (`CheckJwtStr`)
- ✅ Auto-expiry with TTL support
- ✅ Configurable `SubConfig` payload (AttendeeId, CanRefresh, OpenId)
- ✅ SM2 via gmsm; EdDSA/ES256 code paths remain standard-library only
- ✅ High test coverage (98.4%)

## Installation

```bash
go get github.com/fabletang/jwtx-go/v2
```

Requires Go 1.26 or later.

This is the v2 major version; the import path is `github.com/fabletang/jwtx-go/v2`.

## Quick Start

```go
package main

import (
    "crypto/ed25519"
    "time"
    "github.com/fabletang/jwtx-go/v2"
)

func main() {
    // Generate Ed25519 key
    pub, pri, _ := ed25519.GenerateKey(nil)

    // Create a token
    m := &jwtx.JwtX{
        Kid:    1101,         // EdDSA
        Id:     12345,
        PriKey: pri,
        PubKey: pub,
        Exp:    time.Now().Add(5 * time.Minute),
        Sub:    jwtx.SubConfig{OpenId: "user_abc", CanRefresh: true},
        Issuer: 1,
    }

    token, err := m.GenJwt()
    if err != nil { panic(err) }

    // Parse & verify
    result, err := m.ParseJwt(token)
    if err != nil { panic(err) }
    println(result.Sub.OpenId) // "user_abc"
}
```

### SM2

```go
// Generate an SM2 key pair (or load one with jwtx.GetSM2Key)
key, _ := jwtx.GenSM2Key()

m := &jwtx.JwtX{
    Kid:    3101,         // SM2
    Id:     12345,
    PriKey: key.PriKey,
    PubKey: key.PubKey,
    Exp:    time.Now().Add(5 * time.Minute),
    Issuer: 1,
}

token, _ := m.GenJwt()
result, _ := m.ParseJwt(token)
println(result.Sub.OpenId)
```

## API Overview

### Core Types

| Type         | Description                          |
|--------------|--------------------------------------|
| `JwtX`       | Main JWT struct with all parameters  |
| `SubConfig`  | Custom payload (AttendeeId, OpenId, CanRefresh) |
| `JwtHeader`  | JWT header (Alg, Kid, Typ)           |
| `EcdsaKey`   | Parsed ECDSA key pair                |
| `Ed25519Key` | Parsed Ed25519 key pair              |
| `SM2Key`     | Parsed or generated SM2 key pair     |

### Key Functions

| Function            | Description                                   |
|---------------------|-----------------------------------------------|
| `GenJwt()`          | Generate a signed JWT string                  |
| `ParseJwt()`        | Parse and verify a JWT string                 |
| `ChangeIssuer()`    | Create a new token with a different issuer    |
| `CheckJwtStr()`     | Fast header/Kid/alg/typ/crit pre-check (no crypto) |
| `GetEd25519Key()`   | Parse Ed25519 PEM keys                        |
| `GetEcdsaKey()`     | Parse ECDSA PEM keys (PKCS1 or PKCS8)         |
| `GenSM2Key()`       | Generate an SM2 key pair                      |
| `GenSM2KeyPEM()`    | Generate an SM2 key pair as PEM strings       |
| `GetSM2Key()`       | Parse SM2 PEM keys (SEC1 or PKCS8 / PKIX)     |
| `MarshalPEM()`      | Encode an `SM2Key` as PEM strings             |

## Benchmark Results

```
goos: darwin
goarch: arm64
cpu: Apple M1 Pro
BenchmarkGenJwt_Ed25519-10                 23.6 µs/op    2739 B/op    37 allocs/op
BenchmarkGenJwt_ECDSA-10                   26.9 µs/op    8961 B/op    98 allocs/op
BenchmarkGenJwt_SM2-10                     26.9 µs/op    7255 B/op    97 allocs/op
BenchmarkParseJwt_Ed25519-10               48.8 µs/op    3264 B/op    61 allocs/op
BenchmarkParseJwt_ECDSA-10                 63.0 µs/op    4656 B/op    84 allocs/op
BenchmarkParseJwt_SM2-10                   66.9 µs/op    3936 B/op    71 allocs/op
BenchmarkCheckJwtStr-10                     0.66 µs/op    384 B/op     9 allocs/op
BenchmarkParseWithClaims_Ed25519-10        47.1 µs/op    2248 B/op    41 allocs/op
BenchmarkSigningMethodEd25519_Sign-10      19.8 µs/op     168 B/op     5 allocs/op
BenchmarkSigningMethodEd25519_Verify-10    43.6 µs/op       0 B/op     0 allocs/op
```

Run benchmarks on your own hardware:

```bash
go test -bench=. -benchmem -count=5 ./...
```

## License

Apache 2.0. See [LICENSE](LICENSE).

---

<a name="中文"></a>

# jwtx-go

**jwtx-go** 是一个轻量级 Go JWT 库，专注于安全性、简洁性；除 SM2 外，生产环境无第三方依赖。

## 为什么选择 jwtx-go？

大多数 JWT 库支持十几种算法，其中许多引入了不必要的攻击面。**jwtx-go 采用不同的理念：**

### 仅三种非对称算法

| 算法     | 曲线     | Go 标准库               | 安全理由 |
|----------|----------|--------------------------|----------|
| **EdDSA** | Ed25519 | `crypto/ed25519`        | 现代、常量时间、快速、抗侧信道攻击 |
| **ES256** | P-256   | `crypto/ecdsa`          | 广泛标准化、FIPS 兼容曲线 |
| **SM2**   | SM2     | `gmsm/sm2`              | 中国国家标准（GB/T 32918），满足国内合规要求 |

- **不实现对称 (HS\*) 算法** — 彻底消除算法混淆攻击（CVE-2015-9235、CVE-2016-5431）
- **不实现 RSA** — 避免大密钥、慢签名和填充预言攻击风险
- **不实现另类曲线** — EdDSA/ES256 使用 Go 标准库；SM2 使用广泛采用的 [gmsm](https://github.com/emmansun/gmsm)
- **SM2 是唯一的外部依赖** — EdDSA 与 ES256 完全由 Go 标准库实现

SM2 签名遵循 GB/T 32918.2-2016：对 `ZA || message` 做 SM3 杂凑，使用标准用户 ID
`1234567812345678`，签名采用 ASN.1 DER 编码。

### Key ID (Kid) — 内置算法路由

jwtx-go 使用 **1100–3999** 范围的数值型 Kid，同时编码算法选择和功能特性：

```
Kid 范围      算法
1100–1999 →  EdDSA (Ed25519)
2100–2999 →  ES256 (ECDSA P-256)
3100–3999 →  SM2
```

- **个位数**决定是否允许换新 JWT：
  - `Kid % 10 == 1` — 允许 `SubConfig` 中的 `CanRefresh`，启用 `ChangeIssuer()`
  - `Kid % 10 == 0` — token 本身有效，但**不能用现有 JWT 获取新的 JWT**：`CanRefresh` 强制为 false，`ChangeIssuer()` 拒绝
  - 其他个位数 — 当前按不可刷新处理（`CanRefresh` 强制为 false）
- 内置路由避免了应用层的算法误配和密钥混淆

**自定义验证** — 您可以通过在调用 `GenJwt()` 或 `ParseJwt()` 之前自行设置 `Kid` 字段来实现自定义校验逻辑，或在内置规则之上添加自己的范围检查与业务逻辑。解析时，token 头部的 `kid` 必须与配置的 `JwtX.Kid` 一致，且算法必须与 `alg` 头匹配。

### 令牌校验

`ParseJwt()` 校验：

- 头部 `kid` 范围、个位数（`Kid % 10 == 0` 拒绝）、`kid == JwtX.Kid`，以及 `kid` 与 `alg` 的一致性；
- `typ` 必须为 `JWT`；`crit` 必须为空（不支持的关键扩展会被拒绝）；
- 签名；
- `exp` 必须存在且晚于当前时间；`nbf` 存在时必须早于当前时间；
- 高层 `ParseJwt()` 格式要求 `iat` 必须存在；
- `JwtX.Audience` 非空时，token 的 `aud` 必须包含期望值。

`ParseWithClaims()` 是低层 API：限制 token 最长 1000 字符，拒绝非 `JWT` 的 `typ`
和非空 `crit`；校验签名，并在 `exp` / `nbf` 存在时校验它们。它不会绑定头部
`kid`，也不校验 audience。

为减少攻击面和资源消耗，解码前先做长度限制：

- `ParseJwt` / `CheckJwtStr`：token 总长 **100–1000** 字符；
- `ParseWithClaims`：token 总长 **≤ 1000** 字符；
- 编码后的 header **≤ 256** 字符，编码后的签名 **≤ 160** 字符；
- header 先做 Base64/JSON 解码并校验 `alg` / `kid` / `typ` / `crit`，
  **然后**才解码 claims 段。

这些限制是 `jwtx.go` 中的编译期常量：`minJWTLength`、`maxJWTLength`、
`maxHeaderLength`、`maxSignatureLength`。

`ParseJwt()` 返回的 `JwtX` 不包含验证方的私钥；如需重新签发，请显式设置
`PriKey`。`aud` 同时支持 RFC 7519 的单字符串和数组形式。

ES256 仅接受 P-256 密钥。密钥对象（`EcdsaKey`、`Ed25519Key`、`SM2Key`）不会被
JSON 序列化；需要持久化时请显式使用 PEM。

### 最少外部依赖

```
go.mod:
  require github.com/emmansun/gmsm v0.45.5      // 仅 SM2 使用
  require github.com/stretchr/testify v1.11.1   // 仅测试使用
```

gmsm 是唯一的第三方运行时依赖，仅 SM2 代码路径使用（并会传递引入
`golang.org/x/crypto`）。

## 功能特性

- ✅ JWT 签发与解析，支持 EdDSA (Ed25519)、ES256 (ECDSA P-256) 和 SM2
- ✅ 严格校验：要求 `exp` / `iat`，强制 `exp` / `nbf`，绑定 Kid/alg，校验 JWT `typ`、拒绝未知 `crit`、校验 audience，ES256 强制 P-256
- ✅ 有界解析：token 总长 ≤ 1000，header ≤ 256，签名 ≤ 160；header/alg/kid 先于 claims 校验
- ✅ Kid 个位数控制刷新：仅 `Kid % 10 == 1` 允许获取新的 JWT
- ✅ SM2 密钥对生成，以及 PEM（PKCS#8/PKIX）编解码
- ✅ PEM 密钥解析，支持 Ed25519、ECDSA 和 SM2
- ✅ 内置 Key ID (Kid) 路由与校验
- ✅ `ChangeIssuer()` 安全复制语义
- ✅ JWT 字符串快速预检（`CheckJwtStr`，不涉及密码运算）
- ✅ 自动过期与 TTL 支持
- ✅ 可配置 `SubConfig` 载荷（AttendeeId、CanRefresh、OpenId）
- ✅ SM2 由 gmsm 提供；EdDSA/ES256 代码路径仍只依赖标准库
- ✅ 高测试覆盖率（98.4%）

## 安装

```bash
go get github.com/fabletang/jwtx-go/v2
```

需要 Go 1.26 或更高版本。

当前为 v2 大版本，导入路径为 `github.com/fabletang/jwtx-go/v2`。

## 快速开始

```go
package main

import (
    "crypto/ed25519"
    "time"
    "github.com/fabletang/jwtx-go/v2"
)

func main() {
    // 生成 Ed25519 密钥
    pub, pri, _ := ed25519.GenerateKey(nil)

    // 创建令牌
    m := &jwtx.JwtX{
        Kid:    1101,         // EdDSA
        Id:     12345,
        PriKey: pri,
        PubKey: pub,
        Exp:    time.Now().Add(5 * time.Minute),
        Sub:    jwtx.SubConfig{OpenId: "user_abc", CanRefresh: true},
        Issuer: 1,
    }

    token, err := m.GenJwt()
    if err != nil { panic(err) }

    // 解析与验证
    result, err := m.ParseJwt(token)
    if err != nil { panic(err) }
    println(result.Sub.OpenId) // "user_abc"
}
```

### SM2

```go
// 生成 SM2 密钥对（也可用 jwtx.GetSM2Key 从 PEM 加载）
key, _ := jwtx.GenSM2Key()

m := &jwtx.JwtX{
    Kid:    3101,         // SM2
    Id:     12345,
    PriKey: key.PriKey,
    PubKey: key.PubKey,
    Exp:    time.Now().Add(5 * time.Minute),
    Issuer: 1,
}

token, _ := m.GenJwt()
result, _ := m.ParseJwt(token)
println(result.Sub.OpenId)
```

## API 概览

### 核心类型

| 类型          | 说明                             |
|---------------|----------------------------------|
| `JwtX`        | 主 JWT 结构体，包含所有参数      |
| `SubConfig`   | 自定义载荷（AttendeeId, OpenId, CanRefresh） |
| `JwtHeader`   | JWT 头部（Alg, Kid, Typ）        |
| `EcdsaKey`    | 已解析的 ECDSA 密钥对            |
| `Ed25519Key`  | 已解析的 Ed25519 密钥对          |
| `SM2Key`      | 已生成或已解析的 SM2 密钥对      |

### 关键函数

| 函数                | 说明                                   |
|---------------------|----------------------------------------|
| `GenJwt()`          | 生成签名后的 JWT 字符串                |
| `ParseJwt()`        | 解析并验证 JWT 字符串                  |
| `ChangeIssuer()`    | 创建具有不同签发者的新令牌             |
| `CheckJwtStr()`     | JWT 头部/Kid/alg/typ/crit 快速预检（不涉及密码运算） |
| `GetEd25519Key()`   | 解析 Ed25519 PEM 密钥                  |
| `GetEcdsaKey()`     | 解析 ECDSA PEM 密钥（支持 PKCS1 或 PKCS8） |
| `GenSM2Key()`       | 生成 SM2 密钥对                        |
| `GenSM2KeyPEM()`    | 生成 SM2 密钥对并返回 PEM 字符串       |
| `GetSM2Key()`       | 解析 SM2 PEM 密钥（SEC1 或 PKCS8 / PKIX） |
| `MarshalPEM()`      | 将 `SM2Key` 编码为 PEM 字符串          |

## 性能测试结果

```
goos: darwin
goarch: arm64
cpu: Apple M1 Pro
BenchmarkGenJwt_Ed25519-10                 23.6 µs/op    2739 B/op    37 allocs/op
BenchmarkGenJwt_ECDSA-10                   26.9 µs/op    8961 B/op    98 allocs/op
BenchmarkGenJwt_SM2-10                     26.9 µs/op    7255 B/op    97 allocs/op
BenchmarkParseJwt_Ed25519-10               48.8 µs/op    3264 B/op    61 allocs/op
BenchmarkParseJwt_ECDSA-10                 63.0 µs/op    4656 B/op    84 allocs/op
BenchmarkParseJwt_SM2-10                   66.9 µs/op    3936 B/op    71 allocs/op
BenchmarkCheckJwtStr-10                     0.66 µs/op    384 B/op     9 allocs/op
BenchmarkParseWithClaims_Ed25519-10        47.1 µs/op    2248 B/op    41 allocs/op
BenchmarkSigningMethodEd25519_Sign-10      19.8 µs/op     168 B/op     5 allocs/op
BenchmarkSigningMethodEd25519_Verify-10    43.6 µs/op       0 B/op     0 allocs/op
```

在自己的机器上运行性能测试：

```bash
go test -bench=. -benchmem -count=5 ./...
```

## 开源协议

Apache 2.0。详见 [LICENSE](LICENSE)。
