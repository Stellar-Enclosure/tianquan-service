# Stellar Enclosure — Tianquan Unified IAM Service

Unified Identity & RBAC3 Authorization platform (`top.egon:stellar-enclosure-tianquan:0.0.1`), replacing the previously split `shoubing` (IdP) and `jianshen` (RBAC3) naming with a single cohesive `tianquan` platform.

## Modules

| Module | Coordinates | Purpose |
| --- | --- | --- |
| `stellar-enclosure-tianquan-contract` | `top.egon:stellar-enclosure-tianquan-contract:0.0.1` | Unified IAM API contracts (`TianquanMePermissionsResponse`, `TianquanMenuItem`) and transitive re-export of identity & RBAC3 contracts. |
| `stellar-enclosure-tianquan-core` | `top.egon:stellar-enclosure-tianquan-core:0.0.1` | Unified core helpers (`TianquanScopeCompiler`, `TianquanPrincipalContext`) bridging identity and RBAC3 domain models. |
| `stellar-enclosure-tianquan-starter` | `top.egon:stellar-enclosure-tianquan-starter:0.0.1` | Single Spring Boot starter for downstream services (`tianshu`, `yuheng`, `yaoguang`, `tianji`) with `egon.tianquan.*` configuration and pragmatic balanced defaults. |
| `stellar-enclosure-tianquan-server` | `top.egon:stellar-enclosure-tianquan-server:0.0.1` | Single unified IAM Spring Boot application with dual-schema Flyway (`idp` + `rbac3`), in-process `LocalIdentityAuthorityAdapter`, ordered security filter chains, and `GET /api/v1/tianquan/me/permissions`. |

## Quick Start for Downstream Services

Declare a single starter dependency:

```xml
<dependency>
    <groupId>top.egon</groupId>
    <artifactId>stellar-enclosure-tianquan-starter</artifactId>
    <version>0.0.1</version>
</dependency>
```

Configure only `egon.tianquan.*`:

```yaml
egon:
  tianquan:
    enabled: true
    server-url: http://tianquan-server:18120
    app-code: my-service
```

Pragmatic balanced defaults applied automatically:
- JWKS cache TTL: `300s`
- Revocation cache: `15s` / `10000` entries
- Authorization snapshot cache: `20s` / `5000` entries
- Audit delivery: `ASYNC` with queue capacity `4096`
- Field enforcement: `SENSITIVE_ONLY`
- Deployment digest binding: `verify-deployment-binding: false`
- Startup catalog sync: `on-startup: true`

## Build & Verify

```bash
./mvnw clean install
```
