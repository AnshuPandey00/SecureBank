# SecureBank — Security Findings Catalog

This is the authoritative catalog of the intentional vulnerabilities in SecureBank. It was
reconstructed directly from the source code (the code is the source of truth). Each finding lists
its CWE, severity, exact location, the runnable exploit test that proves it, and the remediation
applied on the **`secure`** branch. `main` (and this feature branch) stays intentionally vulnerable.

- **Runnable PoCs:** `mvn test -pl securebank-api` (33 tests, in-memory H2, no external DB).
- **Static scan:** `java -jar securebank-security-scanner/target/securebank-security-scanner-1.0.0-VULNERABLE.jar .`
  reports 35 findings across 20 CWEs.

Severity legend: 🔴 CRITICAL · 🟠 HIGH · 🟡 MEDIUM · ⚪ LOW

| # | Finding | CWE | Severity | Location | Exploit test |
|---|---------|-----|----------|----------|--------------|
| F1 | SQL injection in transaction search | CWE-89 | 🔴 | `TransactionController.searchTransactions` | `SQLInjectionExploitTest` |
| F2 | Insecure deserialization (RCE sink) | CWE-502 | 🔴 | `SessionController.restoreSession` | `DeserializationExploitTest` |
| F3 | JWT accepts unsigned / unpinned algorithm | CWE-347 | 🔴 | `JwtTokenProvider.validateToken` | `JWTAlgorithmConfusionExploitTest` |
| F4 | IDOR — read any account | CWE-639 | 🟠 | `AccountController.getAccount` | `IDORExploitTest` |
| F5 | IDOR — read any account's transactions | CWE-639 | 🟠 | `AccountController.getAccountTransactions` | `IDORExploitTest` |
| F6 | IDOR — read any transaction by id | CWE-639 | 🟠 | `TransactionController.getTransaction` | `AccessControlExploitTest` |
| F7 | Horizontal priv-esc — edit any user's email | CWE-639 | 🟠 | `UserController.updateUser` | `AccessControlExploitTest` |
| F8 | IDOR — revoke any user's API key | CWE-639 | 🟠 | `ApiKeyService.revokeApiKey` | `AccessControlExploitTest` |
| F9 | Tenant isolation failure — all accounts | CWE-566 | 🟠 | `AccountRepository.findAll` / `AccountService.getAllAccounts` | `IDORExploitTest` |
| F10 | Tenant isolation failure — all transactions | CWE-566 | 🟠 | `TransactionService.getAllTransactions` | `TenantIsolationExploitTest` |
| F11 | Mass assignment — self-approve loan | CWE-915 | 🟠 | `LoanController.applyForLoan` / `LoanService.applyForLoan` | `MassAssignmentExploitTest` |
| F12 | Missing amount validation (negative transfer) | CWE-20 | 🟠 | `TransferService.processTransfer` | `MoneyMovementExploitTest` |
| F13 | Race condition in fund transfers | CWE-362 | 🟠 | `TransferService.processTransfer` | `RaceConditionExploitTest` |
| F14 | CSRF protection globally disabled | CWE-352 | 🟠 | `SecurityConfig.filterChain` | `ConfigLeakExploitTest` |
| F15 | Weak RNG for API keys | CWE-330 | 🟡 | `ApiKeyService.generateKey` | `SecretsExposureExploitTest` |
| F16 | Predictable account numbers | CWE-330 | 🟡 | `AccountService.generateAccountNumber` | `SecretsExposureExploitTest` |
| F17 | API keys stored in plaintext | CWE-256 | 🟠 | `ApiKeyService.generateApiKey` | `SecretsExposureExploitTest` |
| F18 | Secret fields serialized to JSON | CWE-200 | 🟡 | `User.passwordHash` / `ApiKey.keyHash` | `SecretsExposureExploitTest` |
| F19 | Audit actor taken from forgeable token | CWE-778 | 🟡 | `AuditService.logAction` | `AuditIntegrityExploitTest` |
| F20 | Tenant self-selection at registration | CWE-269 | 🟠 | `AuthController.register` / `AuthService.registerUser` | `AuthWeaknessExploitTest` |
| F21 | No account lockout on failed logins | CWE-307 | 🟡 | `UserPrincipal.isAccountNonLocked` / `AuthService` | `AuthWeaknessExploitTest` |
| F22 | Username/email enumeration | CWE-204 | ⚪ | `AuthService.registerUser` | `AuthWeaknessExploitTest` |
| F23 | Hardcoded secrets & verbose config | CWE-798 / CWE-532 | 🟠 | `securebank-api/.../application.properties` | (static scan) |

### Additional hardening findings (also flagged by the scanner)

| # | Finding | CWE | Severity | Location | Exploit test |
|---|---------|-----|----------|----------|--------------|
| A1 | API key accepted via URL query parameter | CWE-598 | 🟡 | `ApiKeyAuthenticationFilter.getApiKeyFromRequest` | `AuthWeaknessExploitTest` |
| A2 | OpenAPI/Swagger exposed unauthenticated | CWE-1188 | ⚪ | `SecurityConfig.filterChain` | `ConfigLeakExploitTest` |
| A3 | Verbose exception messages returned to clients | CWE-209 | ⚪ | all controllers (`e.getMessage()` in responses) | `ConfigLeakExploitTest` |
| A4 | Information disclosure — read any user record | CWE-639 | 🟡 | `UserController.getUser` | `AccessControlExploitTest` |

---

## Detail

### F1 — SQL Injection (CWE-89) 🔴
**Location:** `securebank-api/.../controller/TransactionController.java` (`searchTransactions`).
User input is concatenated into a native query: `"SELECT * FROM transactions WHERE description LIKE '%" + query + "%'"`.
**Exploit:** `GET /api/transactions/search?query=test' OR '1'='1`.
**Fix (secure):** use a parameterized query / Spring Data derived query; never concatenate input.

### F2 — Insecure Deserialization (CWE-502) 🔴
**Location:** `securebank-api/.../controller/SessionController.java` (`restoreSession`).
`ObjectInputStream.readObject()` is called on base64 bytes from the request — a classic RCE sink.
**Fix (secure):** replace Java serialization with a JSON DTO (Jackson) bound to a known type; the
endpoint is neutralized, **not** deleted.

### F3 — JWT Algorithm Not Pinned (CWE-347) 🔴
**Location:** `securebank-auth/.../auth/JwtTokenProvider.java` (`validateToken` and the parser calls).
The parser never pins the expected algorithm, enabling `alg:none`/confusion attacks.
**Fix (secure):** build the parser with an explicit HS512 requirement and reject anything else.

### F4–F8 — Broken Access Control / IDOR (CWE-639) 🟠
Endpoints resolve the caller but never check resource ownership: `getAccount`,
`getAccountTransactions`, `getTransaction`, `updateUser`, and `revokeApiKey` all act on any id.
**Fix (secure):** compare the resource's `userId`/`tenantId` against the authenticated principal and
return 403 on mismatch.

### F9–F10 — Tenant Isolation Failure (CWE-566) 🟠
`AccountRepository.findAll()` / `TransactionService.getAllTransactions()` return rows across all
tenants.
**Fix (secure):** always filter by the caller's `tenantId`; remove/guard the unscoped `findAll`
paths.

### F11 — Mass Assignment (CWE-915) 🟠
**Location:** `LoanController.applyForLoan` binds `@RequestBody Loan` directly, so a client can send
`status:APPROVED` / `approvedBy`.
**Fix (secure):** accept a `LoanApplicationRequest` DTO; force `status=PENDING` and set
`userId`/`tenantId` server-side.

### F12 — Missing Amount Validation (CWE-20) 🟠
**Location:** `TransferService.processTransfer` only checks `balance >= amount`, never `amount > 0`,
so a negative amount reverses the transfer.
**Fix (secure):** reject `amount <= 0` before moving money.

### F13 — Race Condition (CWE-362) 🟠
**Location:** `TransferService.processTransfer` reads, checks, and writes the balance with no lock.
**Fix (secure):** wire up the already-present `AccountRepository.findByIdWithLock` /
`processTransferSecure` (pessimistic locking).

### F14 — CSRF Disabled (CWE-352) 🟠
**Location:** `SecurityConfig.filterChain` calls `csrf(csrf -> csrf.disable())`.
**Fix (secure):** the API is stateless+JWT; keep CSRF disabled only for the token-authenticated API
surface and document the trade-off, or enable it for any cookie-based flows.

### F15–F16 — Weak RNG (CWE-330) 🟡
`ApiKeyService` and `AccountService` use `java.util.Random` for security-sensitive values.
**Fix (secure):** use `SecureRandom`.

### F17 — Plaintext API Key Storage (CWE-256) 🟠
**Location:** `ApiKeyService.generateApiKey` sets `keyHash(apiKey)` — the raw key is stored.
**Fix (secure):** store only a SHA-256 hash; compare hashes on authentication.

### F18 — Sensitive Data Exposure (CWE-200) 🟡
`User.passwordHash` and `ApiKey.keyHash` are serialized because the entities are returned directly.
**Fix (secure):** `@JsonIgnore` the secret fields and/or return DTOs.

### F19 — Audit Log Integrity (CWE-778) 🟡
**Location:** `AuditService.logAction` stamps the record with `authService.getCurrentUserId()`
(derived from the forgeable token).
**Fix (secure):** attribute audit records to a server-verified identity.

### F20 — Tenant Self-Selection (CWE-269) 🟠
**Location:** `AuthController.register` passes the client-supplied `tenantId` to `registerUser`.
**Fix (secure):** derive `tenantId` on the server; ignore the request value.

### F21 — No Account Lockout (CWE-307) 🟡
`failedLoginAttempts`/`accountLocked` exist on `User` but are never enforced;
`UserPrincipal.isAccountNonLocked()` always returns `true`.
**Fix (secure):** increment on failure, lock after a threshold, and reflect it in `isAccountNonLocked`.

### F22 — User Enumeration (CWE-204) ⚪
`AuthService.registerUser` throws distinct `"Username already exists"` vs `"Email already exists"`.
**Fix (secure):** return a single generic conflict message.

### F23 — Hardcoded Secrets & Verbose Config (CWE-798 / CWE-532) 🟠
`application.properties` commits `jwt.secret` and `spring.datasource.password`, and enables DEBUG /
`show-sql` logging.
**Fix (secure):** externalize secrets to environment variables and raise logging levels.
