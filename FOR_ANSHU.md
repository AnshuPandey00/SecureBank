# For Anshu — a walkthrough of SecureBank

Hey Anshu 👋 — this is the human-friendly tour of the project: what it is, how it's put together,
why it's built the way it is, and the interesting traps I hit while getting it into shape. If you
only read one other file, read [SECURITY-FINDINGS.md](SECURITY-FINDINGS.md); this one is the story
around it.

## What this thing is

SecureBank is a deliberately vulnerable multi-tenant banking API. It's a teaching platform for
secure code review, pentesting, and trying out SAST tools against a codebase where you already know
the answers. The whole point is that `main` **stays broken on purpose** — the value is in the
vulnerabilities being real, reachable, and demonstrated by runnable exploits. The clean version
lives on the `secure` branch so you can diff "before/after" for each fix.

## How it's laid out

It's a 5-module Maven build, layered so dependencies only ever point "inward":

```
securebank-core     → JPA entities + Spring Data repositories (no business logic)
securebank-auth     → JWT, filters, UserPrincipal, SecurityConfig      (depends on core)
securebank-service  → business logic: transfers, loans, accounts, audit (depends on core + auth)
securebank-api      → REST controllers, the Spring Boot app             (depends on the above)
securebank-security-scanner → a standalone JavaParser-based SAST tool
```

The layering matters because it's where the build was actually broken (see below). Domain data
lives in Postgres in production (Liquibase migrations), but the tests run on in-memory H2 so you can
clone and `mvn test` with zero setup.

## The traps worth knowing about

These are the things that were genuinely fiddly — the lessons this codebase teaches by stubbing its
own toe on them:

1. **The module dependency trap (the build didn't compile).** `securebank-service` used
   `JwtTokenProvider` and `UserPrincipal` from `securebank-auth`, and `AuditService` used
   `jakarta.servlet.http.HttpServletRequest` — but the service module had **no dependency on auth**
   and no web/servlet on its classpath. Adding the one `securebank-auth` dependency fixed both,
   because auth pulls in `spring-boot-starter-web` transitively. Lesson: "it imports it" and "the
   build can see it" are different facts; the reactor only reorders modules it's *told* about.

2. **jjwt API vs. version.** The JWT code is written against the jjwt **0.11.x** API
   (`parserBuilder()`, `setSigningKey()`, `SignatureAlgorithm.HS512`) but the pom pinned **0.12.3**,
   where that API was reworked. Aligning the version to 0.11.5 made it compile. Lesson: pin the
   library version to the API the code is actually written against — or migrate the code, but pick
   one.

3. **`@SpringBootTest` needs a database *and* the right principal.** The exploit tests looked
   runnable but weren't: they assumed a live Postgres, and the controllers cast the security
   principal to `UserPrincipal` — which Spring's stock `@WithMockUser` does **not** provide, so
   every endpoint blew up with "No authenticated user found." The fix was a small reusable harness:
   an H2 profile + `data.sql` seed, and a custom `@WithMockUserPrincipal` annotation that injects a
   real `UserPrincipal`. Lesson: a green-looking test file is not a passing test; the fixture is
   half the work.

4. **Entity-as-DTO = mass assignment.** `LoanController.applyForLoan(@RequestBody Loan)` binds the
   whole entity, so a client can send `status:APPROVED` and skip the approval workflow. This is the
   canonical reason to keep request DTOs separate from persistence entities. The `secure` branch
   introduces a request DTO and forces `status=PENDING` server-side.

5. **`Random` is not `SecureRandom`.** API keys and account numbers came from `java.util.Random`,
   which is a predictable PRNG — fine for shuffling a deck, catastrophic for secrets. And the API
   key was stored *verbatim* in `keyHash` (no hashing). Two different CWEs (weak RNG + plaintext
   storage) hiding in ten lines of `ApiKeyService`.

6. **JWT algorithm pinning.** Not pinning the expected algorithm is what makes `alg:none` and
   HMAC/RSA confusion attacks possible. The secure fix is boring but essential: build the parser to
   require exactly the algorithm you sign with.

7. **TOCTOU / locking in money movement.** `processTransfer` reads the balance, checks it, sleeps,
   then writes — a textbook race that lets concurrent transfers overdraft an account. The neat part:
   a correct `processTransferSecure` using `findByIdWithLock` (pessimistic write lock) *already
   existed in the code, unwired*. The secure branch just uses it. And separately, it never checked
   `amount > 0`, so a negative transfer runs the whole thing backwards.

8. **Identity you can forge shouldn't sign your audit log.** `AuditService` attributes each record
   to the JWT-derived user id. Combine that with the unpinned-algorithm bug and an attacker writes
   your audit trail for you. Audit integrity has to rest on a server-verified identity.

## How to poke at it

```bash
mvn clean install                 # builds all 5 modules (green)
mvn test -pl securebank-api       # 33 exploit PoCs on in-memory H2, no DB needed
mvn -q package -pl securebank-security-scanner \
  && java -jar securebank-security-scanner/target/securebank-security-scanner-1.0.0-VULNERABLE.jar .
```

The scanner is a fun one to read — it's a small JavaParser walk that pattern-matches each
vulnerability class (string-concatenated SQL, `@RequestBody` entities, `findAll()` without a tenant
filter, `Random` in a security context, hardcoded secrets in `.properties`, …). It's intentionally
simple so you can see exactly *why* each finding fires.

Have fun breaking it — then switch to `secure` and see it hold. 🔐
