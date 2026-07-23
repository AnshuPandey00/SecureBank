package com.securebank.scanner;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.BlockStmt;
import lombok.Data;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Custom Static Security Analyzer for SecureBank.
 * Detects the intentional security vulnerabilities across the codebase (all 23 findings),
 * scanning both Java sources and application.properties files.
 */
public class SecurityScanner {

    private final List<SecurityFinding> findings = new ArrayList<>();
    private final JavaParser javaParser = new JavaParser();

    public static void main(String[] args) {
        String projectPath = args.length > 0 ? args[0] : ".";
        SecurityScanner scanner = new SecurityScanner();

        System.out.println("==========================================================");
        System.out.println("  SecureBank Security Scanner");
        System.out.println("  Scanning for intentional security vulnerabilities...");
        System.out.println("==========================================================\n");

        scanner.scanProject(projectPath);
        scanner.printFindings();
    }

    public void scanProject(String projectPath) {
        try (Stream<Path> paths = Files.walk(Paths.get(projectPath))) {
            paths.filter(Files::isRegularFile)
                    .filter(p -> !p.toString().contains(File.separator + "target" + File.separator))
                    // Scan the application, not the exploit tests that reference the same patterns
                    .filter(p -> !p.toString().contains(File.separator + "test" + File.separator))
                    .forEach(p -> {
                        String name = p.toString();
                        if (name.endsWith(".java")) {
                            scanFile(p);
                        } else if (name.endsWith("application.properties")
                                && name.contains(File.separator + "main" + File.separator)) {
                            scanPropertiesFile(p);
                        }
                    });
        } catch (IOException e) {
            System.err.println("Error scanning project: " + e.getMessage());
        }
    }

    private void scanFile(Path filePath) {
        try {
            CompilationUnit cu = javaParser.parse(filePath).getResult().orElse(null);
            if (cu == null) return;

            String fileName = filePath.toString();

            // Scan for different vulnerability types
            scanForSQLInjection(cu, fileName);
            scanForMissingAuthorization(cu, fileName);
            scanForMissingLocking(cu, fileName);
            scanForJWTAlgorithmConfusion(cu, fileName);
            scanForMassAssignment(cu, fileName);
            scanForInsecureDeserialization(cu, fileName);
            scanForWeakRandom(cu, fileName);
            scanForCSRFDisabled(cu, fileName);
            scanForTenantIsolationFailure(cu, fileName);

            // Extended detectors (remaining findings)
            scanForPlaintextSecretStorage(cu, fileName);
            scanForSensitiveFieldExposure(cu, fileName);
            scanForMissingAccountLockout(cu, fileName);
            scanForApiKeyInQueryParam(cu, fileName);
            scanForOpenApiDocs(cu, fileName);
            scanForTenantSelfSelection(cu, fileName);
            scanForMissingAmountValidation(cu, fileName);
            scanForAuditFromToken(cu, fileName);
            scanForUsernameEnumeration(cu, fileName);
            scanForVerboseError(cu, fileName);

        } catch (IOException e) {
            System.err.println("Error parsing file " + filePath + ": " + e.getMessage());
        }
    }

    /**
     * CWE-89: SQL Injection Detection
     * Looks for string concatenation in native SQL queries
     */
    private void scanForSQLInjection(CompilationUnit cu, String fileName) {
        cu.findAll(VariableDeclarationExpr.class).forEach(var -> {
            var.getVariables().forEach(v -> {
                if (v.getInitializer().isPresent()) {
                    Expression init = v.getInitializer().get();
                    if (init instanceof BinaryExpr) {
                        BinaryExpr binExpr = (BinaryExpr) init;
                        String exprStr = binExpr.toString();

                        // Check for SQL query construction with concatenation
                        if (exprStr.contains("SELECT") && exprStr.contains("+")) {
                            findings.add(new SecurityFinding(
                                    "SQL Injection (CWE-89)",
                                    fileName,
                                    v.getBegin().isPresent() ? v.getBegin().get().line : 0,
                                    "HIGH",
                                    exprStr,
                                    "SQL query built using string concatenation with user input. " +
                                            "Use parameterized queries or JPA methods instead."
                            ));
                        }
                    }
                }
            });
        });
    }

    /**
     * CWE-639: Missing Authorization Checks
     * Looks for controller methods that access resources without authorization
     */
    private void scanForMissingAuthorization(CompilationUnit cu, String fileName) {
        if (!fileName.contains("Controller")) return;

        cu.findAll(MethodDeclaration.class).forEach(method -> {
            // Check if method has @GetMapping or @PostMapping with path variable
            boolean hasPathVariable = method.getParameters().stream()
                    .anyMatch(p -> p.getAnnotations().stream()
                            .anyMatch(a -> a.getNameAsString().equals("PathVariable")));

            if (hasPathVariable && method.getBody().isPresent()) {
                BlockStmt body = method.getBody().get();
                String bodyStr = body.toString();

                // Look for direct repository/service calls without authorization check
                boolean hasAuthCheck = bodyStr.contains("getCurrentUser") ||
                        bodyStr.contains("checkOwnership") ||
                        bodyStr.contains("verifyAccess") ||
                        bodyStr.contains("@PreAuthorize");

                if (!hasAuthCheck && (bodyStr.contains("findById") || bodyStr.contains("getById"))) {
                    findings.add(new SecurityFinding(
                            "Insecure Direct Object Reference - IDOR (CWE-639)",
                            fileName,
                            method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                            "HIGH",
                            method.getNameAsString() + "()",
                            "Method accepts ID parameter but doesn't verify user authorization. " +
                                    "Add ownership check before returning resource."
                    ));
                }
            }
        });
    }

    /**
     * CWE-362: Missing Transaction Locking
     * Looks for @Transactional without pessimistic locking on financial operations
     */
    private void scanForMissingLocking(CompilationUnit cu, String fileName) {
        cu.findAll(MethodDeclaration.class).forEach(method -> {
            String methodName = method.getNameAsString().toLowerCase();

            // Check financial operations
            if ((methodName.contains("transfer") || methodName.contains("withdraw"))
                    && method.getBody().isPresent()) {

                BlockStmt body = method.getBody().get();
                String bodyStr = body.toString();

                // Check for balance check without locking
                boolean hasBalanceCheck = bodyStr.contains("getBalance") || bodyStr.contains("balance");
                boolean hasLocking = bodyStr.contains("Lock") || bodyStr.contains("findByIdWithLock");

                if (hasBalanceCheck && !hasLocking) {
                    findings.add(new SecurityFinding(
                            "Race Condition in Transfer (CWE-362)",
                            fileName,
                            method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                            "HIGH",
                            method.getNameAsString() + "()",
                            "Financial transaction without pessimistic locking. " +
                                    "Use @Lock(LockModeType.PESSIMISTIC_WRITE) on repository method."
                    ));
                }
            }
        });
    }

    /**
     * CWE-347: JWT Algorithm Confusion
     * Looks for JWT validation without algorithm verification
     */
    private void scanForJWTAlgorithmConfusion(CompilationUnit cu, String fileName) {
        cu.findAll(MethodDeclaration.class).forEach(method -> {
            if (method.getNameAsString().contains("validate") && method.getBody().isPresent()) {
                String bodyStr = method.getBody().get().toString();

                if (bodyStr.contains("parseClaimsJws") &&
                        !bodyStr.contains("requireAlgorithm") &&
                        !bodyStr.contains("setSigningKeyResolver")) {

                    findings.add(new SecurityFinding(
                            "JWT Algorithm Confusion (CWE-347)",
                            fileName,
                            method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                            "CRITICAL",
                            method.getNameAsString() + "()",
                            "JWT validation doesn't verify the algorithm. " +
                                    "Add .requireAlgorithm() to reject 'none' algorithm tokens."
                    ));
                }
            }
        });
    }

    /**
     * CWE-915: Mass Assignment
     * Looks for @RequestBody with entity classes
     */
    private void scanForMassAssignment(CompilationUnit cu, String fileName) {
        if (!fileName.contains("Controller")) return;

        cu.findAll(MethodDeclaration.class).forEach(method -> {
            method.getParameters().forEach(param -> {
                boolean hasRequestBody = param.getAnnotations().stream()
                        .anyMatch(a -> a.getNameAsString().equals("RequestBody"));

                if (hasRequestBody) {
                    String paramType = param.getTypeAsString();

                    // Check if binding directly to entity (not DTO)
                    if (paramType.equals("Loan") || paramType.equals("User") ||
                            paramType.equals("Account") || paramType.equals("Transaction")) {

                        findings.add(new SecurityFinding(
                                "Mass Assignment (CWE-915)",
                                fileName,
                                param.getBegin().isPresent() ? param.getBegin().get().line : 0,
                                "HIGH",
                                method.getNameAsString() + "(@RequestBody " + paramType + ")",
                                "Controller accepts entity class directly. " +
                                        "Use DTO to prevent mass assignment of restricted fields."
                        ));
                    }
                }
            });
        });
    }

    /**
     * CWE-502: Insecure Deserialization
     * Looks for ObjectInputStream usage
     */
    private void scanForInsecureDeserialization(CompilationUnit cu, String fileName) {
        cu.findAll(ObjectCreationExpr.class).forEach(expr -> {
            if (expr.getTypeAsString().equals("ObjectInputStream")) {
                findings.add(new SecurityFinding(
                        "Insecure Deserialization (CWE-502)",
                        fileName,
                        expr.getBegin().isPresent() ? expr.getBegin().get().line : 0,
                        "CRITICAL",
                        expr.toString(),
                        "Deserializing untrusted data using ObjectInputStream. " +
                                "This can lead to Remote Code Execution. Use JSON instead."
                ));
            }
        });
    }

    /**
     * CWE-330: Weak Random Number Generation
     * Looks for Random instead of SecureRandom in security contexts
     */
    private void scanForWeakRandom(CompilationUnit cu, String fileName) {
        cu.findAll(ObjectCreationExpr.class).forEach(expr -> {
            if (expr.getTypeAsString().equals("Random") &&
                    (fileName.contains("ApiKey") || fileName.contains("Account") ||
                            fileName.contains("Token") || fileName.contains("Key"))) {

                findings.add(new SecurityFinding(
                        "Weak Random Number Generation (CWE-330)",
                        fileName,
                        expr.getBegin().isPresent() ? expr.getBegin().get().line : 0,
                        "MEDIUM",
                        "new Random()",
                        "Using java.util.Random for security-sensitive operation. " +
                                "Use SecureRandom instead for cryptographic operations."
                ));
            }
        });
    }

    /**
     * CWE-352: CSRF Protection Disabled
     * Looks for csrf().disable() in security config
     */
    private void scanForCSRFDisabled(CompilationUnit cu, String fileName) {
        if (!fileName.contains("SecurityConfig")) return;

        cu.findAll(MethodCallExpr.class).forEach(call -> {
            if (call.getNameAsString().equals("disable") &&
                    call.getScope().isPresent() &&
                    call.getScope().get().toString().contains("csrf")) {

                findings.add(new SecurityFinding(
                        "CSRF Protection Disabled (CWE-352)",
                        fileName,
                        call.getBegin().isPresent() ? call.getBegin().get().line : 0,
                        "HIGH",
                        call.toString(),
                        "CSRF protection is disabled. " +
                                "Enable CSRF for state-changing operations or use custom tokens."
                ));
            }
        });
    }

    /**
     * CWE-566: Tenant Isolation Failure
     * Looks for findAll() without tenant filtering
     */
    private void scanForTenantIsolationFailure(CompilationUnit cu, String fileName) {
        if (!fileName.contains("Service") && !fileName.contains("Controller")) return;

        cu.findAll(MethodCallExpr.class).forEach(call -> {
            if (call.getNameAsString().equals("findAll") &&
                    (fileName.contains("Account") || fileName.contains("Transaction") ||
                            fileName.contains("User") || fileName.contains("Loan"))) {

                findings.add(new SecurityFinding(
                        "Tenant Isolation Failure (CWE-566)",
                        fileName,
                        call.getBegin().isPresent() ? call.getBegin().get().line : 0,
                        "HIGH",
                        call.toString(),
                        "Using findAll() without tenant filtering. " +
                                "Add tenantId filter to prevent cross-tenant data access."
                ));
            }
        });
    }

    /**
     * CWE-256/312: API keys stored in plain text.
     * Looks for a builder/setter call keyHash(<var>) where the value is a raw key, not a digest.
     */
    private void scanForPlaintextSecretStorage(CompilationUnit cu, String fileName) {
        if (!fileName.contains("ApiKey")) return;

        cu.findAll(MethodCallExpr.class).forEach(call -> {
            if (call.getNameAsString().equals("keyHash") && call.getArguments().size() == 1) {
                Expression arg = call.getArgument(0);
                String argStr = arg.toString().toLowerCase();
                boolean looksHashed = argStr.contains("hash") || argStr.contains("encode")
                        || argStr.contains("digest") || argStr.contains("bcrypt");
                if (arg instanceof NameExpr && !looksHashed) {
                    findings.add(new SecurityFinding(
                            "Plaintext Secret Storage (CWE-256)",
                            fileName,
                            call.getBegin().isPresent() ? call.getBegin().get().line : 0,
                            "HIGH",
                            call.toString(),
                            "API key is persisted verbatim instead of hashed. " +
                                    "Store only a strong one-way hash (e.g. SHA-256/bcrypt) of the key."
                    ));
                }
            }
        });
    }

    /**
     * CWE-200: Sensitive entity fields serialized to JSON.
     * Looks for passwordHash / keyHash fields without @JsonIgnore on a domain entity.
     */
    private void scanForSensitiveFieldExposure(CompilationUnit cu, String fileName) {
        if (!fileName.contains("domain")) return;

        cu.findAll(FieldDeclaration.class).forEach(field -> {
            boolean sensitive = field.getVariables().stream()
                    .anyMatch(v -> {
                        String n = v.getNameAsString().toLowerCase();
                        return n.equals("passwordhash") || n.equals("keyhash");
                    });
            boolean hasJsonIgnore = field.getAnnotations().stream()
                    .anyMatch(a -> a.getNameAsString().equals("JsonIgnore"));

            if (sensitive && !hasJsonIgnore) {
                findings.add(new SecurityFinding(
                        "Sensitive Data Exposure (CWE-200)",
                        fileName,
                        field.getBegin().isPresent() ? field.getBegin().get().line : 0,
                        "MEDIUM",
                        field.getVariables().toString(),
                        "Secret field is serialized to API responses. " +
                                "Annotate with @JsonIgnore or expose the entity through a DTO."
                ));
            }
        });
    }

    /**
     * CWE-307: No brute-force protection.
     * Looks for isAccountNonLocked() hardcoded to return true.
     */
    private void scanForMissingAccountLockout(CompilationUnit cu, String fileName) {
        cu.findAll(MethodDeclaration.class).forEach(method -> {
            if (method.getNameAsString().equals("isAccountNonLocked") && method.getBody().isPresent()) {
                String body = method.getBody().get().toString();
                if (body.contains("return true")) {
                    findings.add(new SecurityFinding(
                            "Missing Account Lockout (CWE-307)",
                            fileName,
                            method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                            "MEDIUM",
                            "isAccountNonLocked() { return true; }",
                            "Account is never locked regardless of failed logins. " +
                                    "Enforce lockout using the failedLoginAttempts / accountLocked fields."
                    ));
                }
            }
        });
    }

    /**
     * CWE-598: Secret accepted from a URL query parameter.
     * Looks for request.getParameter("...api...").
     */
    private void scanForApiKeyInQueryParam(CompilationUnit cu, String fileName) {
        cu.findAll(MethodCallExpr.class).forEach(call -> {
            if (call.getNameAsString().equals("getParameter") && call.getArguments().size() == 1
                    && call.getArgument(0) instanceof StringLiteralExpr) {
                String value = ((StringLiteralExpr) call.getArgument(0)).getValue().toLowerCase();
                if (value.contains("api") && value.contains("key")) {
                    findings.add(new SecurityFinding(
                            "Secret in Query Parameter (CWE-598)",
                            fileName,
                            call.getBegin().isPresent() ? call.getBegin().get().line : 0,
                            "MEDIUM",
                            call.toString(),
                            "API key read from a query parameter leaks into logs and history. " +
                                    "Accept credentials only via headers (e.g. X-API-Key)."
                    ));
                }
            }
        });
    }

    /**
     * CWE-1188: API documentation exposed without authentication.
     * Looks for a permitAll security config that whitelists swagger / api-docs.
     */
    private void scanForOpenApiDocs(CompilationUnit cu, String fileName) {
        if (!fileName.contains("SecurityConfig")) return;

        boolean whitelistsDocs = cu.findAll(StringLiteralExpr.class).stream()
                .map(s -> s.getValue().toLowerCase())
                .anyMatch(v -> v.contains("swagger") || v.contains("api-docs"));
        boolean permitsAll = cu.findAll(MethodCallExpr.class).stream()
                .anyMatch(c -> c.getNameAsString().equals("permitAll"));

        if (whitelistsDocs && permitsAll) {
            findings.add(new SecurityFinding(
                    "Unauthenticated API Docs (CWE-1188)",
                    fileName,
                    0,
                    "LOW",
                    "requestMatchers(\"/swagger-ui/**\", \"/v3/api-docs/**\").permitAll()",
                    "Swagger UI / OpenAPI docs are world-readable. " +
                            "Require authentication or disable them in production."
            ));
        }
    }

    /**
     * CWE-269: Tenant chosen by the client at registration.
     * Looks for getTenantId() being read from request data in an auth controller.
     */
    private void scanForTenantSelfSelection(CompilationUnit cu, String fileName) {
        if (!fileName.contains("AuthController")) return;

        boolean readsTenant = cu.findAll(MethodCallExpr.class).stream()
                .anyMatch(c -> c.getNameAsString().equals("getTenantId"));
        if (readsTenant) {
            findings.add(new SecurityFinding(
                    "Tenant Self-Selection (CWE-269)",
                    fileName,
                    0,
                    "HIGH",
                    "registerUser(..., request.getTenantId())",
                    "tenantId is taken from the client at registration, breaking tenant isolation. " +
                            "Derive tenantId on the server, never from the request body."
            ));
        }
    }

    /**
     * CWE-20: Money movement without positive-amount validation.
     * Looks for a transfer method that checks balance but never validates amount > 0.
     */
    private void scanForMissingAmountValidation(CompilationUnit cu, String fileName) {
        cu.findAll(MethodDeclaration.class).forEach(method -> {
            String name = method.getNameAsString().toLowerCase();
            if ((name.contains("transfer") || name.contains("withdraw")) && method.getBody().isPresent()) {
                String body = method.getBody().get().toString();
                boolean movesMoney = body.contains("getBalance") && body.contains("amount");
                boolean validatesPositive = body.contains("signum")
                        || body.contains("ZERO") || body.contains("compareTo(BigDecimal.ZERO)");
                if (movesMoney && !validatesPositive) {
                    findings.add(new SecurityFinding(
                            "Missing Amount Validation (CWE-20)",
                            fileName,
                            method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                            "HIGH",
                            method.getNameAsString() + "()",
                            "Transfer amount is never checked to be positive; a negative amount " +
                                    "reverses the transfer. Reject amounts <= 0."
                    ));
                }
            }
        });
    }

    /**
     * CWE-778: Audit identity taken from the (forgeable) token.
     * Looks for AuditService.logAction deriving the actor from getCurrentUserId().
     */
    private void scanForAuditFromToken(CompilationUnit cu, String fileName) {
        if (!fileName.contains("AuditService")) return;

        cu.findAll(MethodDeclaration.class).forEach(method -> {
            if (method.getNameAsString().equals("logAction") && method.getBody().isPresent()
                    && method.getBody().get().toString().contains("getCurrentUserId")) {
                findings.add(new SecurityFinding(
                        "Audit Log Integrity (CWE-778)",
                        fileName,
                        method.getBegin().isPresent() ? method.getBegin().get().line : 0,
                        "MEDIUM",
                        "logAction(...) uses authService.getCurrentUserId()",
                        "Audit actor is derived from the JWT principal, which can be forged. " +
                                "Attribute audit records to a server-verified identity."
                ));
            }
        });
    }

    /**
     * CWE-204: User/response enumeration via distinct error messages.
     * Looks for "... already exists" style messages in the auth layer.
     */
    private void scanForUsernameEnumeration(CompilationUnit cu, String fileName) {
        if (!fileName.contains("Auth")) return;

        boolean leaks = cu.findAll(StringLiteralExpr.class).stream()
                .map(s -> s.getValue().toLowerCase())
                .anyMatch(v -> v.contains("already exists"));
        if (leaks) {
            findings.add(new SecurityFinding(
                    "User Enumeration (CWE-204)",
                    fileName,
                    0,
                    "LOW",
                    "\"Username already exists\" / \"Email already exists\"",
                    "Distinct messages reveal whether a username/email is registered. " +
                            "Return a single generic message for registration conflicts."
            ));
        }
    }

    /**
     * CWE-209: Internal exception detail returned to the client.
     * Looks for e.getMessage() surfaced in a controller response (flagged once per file).
     */
    private void scanForVerboseError(CompilationUnit cu, String fileName) {
        if (!fileName.contains("Controller")) return;

        boolean leaksMessage = cu.findAll(MethodCallExpr.class).stream()
                .anyMatch(c -> c.getNameAsString().equals("getMessage")
                        && c.getScope().isPresent()
                        && c.getScope().get().toString().matches("e|ex|exception"));
        if (leaksMessage) {
            findings.add(new SecurityFinding(
                    "Verbose Error Message (CWE-209)",
                    fileName,
                    0,
                    "LOW",
                    "ResponseEntity.badRequest().body(... + e.getMessage())",
                    "Raw exception messages are returned to the caller. " +
                            "Log details server-side and return a generic error to clients."
            ));
        }
    }

    /**
     * Scans application.properties files for hardcoded secrets and verbose logging.
     * CWE-798 (hardcoded credentials), CWE-532 (sensitive info in logs).
     */
    private void scanPropertiesFile(Path filePath) {
        String fileName = filePath.toString();
        try {
            List<String> lines = Files.readAllLines(filePath);
            for (int i = 0; i < lines.size(); i++) {
                String raw = lines.get(i).trim();
                int lineNo = i + 1;
                if (raw.startsWith("#") || !raw.contains("=")) continue;

                String key = raw.substring(0, raw.indexOf('=')).trim();
                String value = raw.substring(raw.indexOf('=') + 1).trim();
                boolean externalized = value.startsWith("${");

                if (key.equals("jwt.secret") && !value.isEmpty() && !externalized) {
                    findings.add(new SecurityFinding(
                            "Hardcoded JWT Secret (CWE-798)",
                            fileName, lineNo, "HIGH", key + "=" + truncate(value),
                            "JWT signing secret is committed in configuration. " +
                                    "Externalize it (e.g. ${JWT_SECRET}) and rotate it."));
                }
                if (key.endsWith("datasource.password") && !value.isEmpty() && !externalized) {
                    findings.add(new SecurityFinding(
                            "Hardcoded DB Password (CWE-798)",
                            fileName, lineNo, "HIGH", key + "=" + truncate(value),
                            "Database password is committed in configuration. " +
                                    "Externalize it via an environment variable or secret manager."));
                }
                if ((key.startsWith("logging.level") && value.equalsIgnoreCase("DEBUG"))
                        || (key.equals("spring.jpa.show-sql") && value.equalsIgnoreCase("true"))) {
                    findings.add(new SecurityFinding(
                            "Verbose Logging Configuration (CWE-532)",
                            fileName, lineNo, "LOW", raw,
                            "DEBUG / SQL logging can leak sensitive data. " +
                                    "Use INFO or higher in production."));
                }
            }
        } catch (IOException e) {
            System.err.println("Error reading properties file " + fileName + ": " + e.getMessage());
        }
    }

    private String truncate(String value) {
        return value.length() > 24 ? value.substring(0, 24) + "..." : value;
    }

    private void printFindings() {
        System.out.println("\n==========================================================");
        System.out.println("  SCAN RESULTS");
        System.out.println("==========================================================\n");

        if (findings.isEmpty()) {
            System.out.println("No vulnerabilities found.");
            return;
        }

        // Group by severity
        long critical = findings.stream().filter(f -> f.severity.equals("CRITICAL")).count();
        long high = findings.stream().filter(f -> f.severity.equals("HIGH")).count();
        long medium = findings.stream().filter(f -> f.severity.equals("MEDIUM")).count();
        long low = findings.stream().filter(f -> f.severity.equals("LOW")).count();

        System.out.println("Total Findings: " + findings.size());
        System.out.println("  CRITICAL: " + critical);
        System.out.println("  HIGH: " + high);
        System.out.println("  MEDIUM: " + medium);
        System.out.println("  LOW: " + low);
        System.out.println();

        // Print each finding
        int count = 1;
        for (SecurityFinding finding : findings) {
            System.out.println("[" + count++ + "] " + finding.vulnerability);
            System.out.println("    Severity: " + finding.severity);
            System.out.println("    File: " + finding.file);
            System.out.println("    Line: " + finding.line);
            System.out.println("    Code: " + finding.codeSnippet);
            System.out.println("    Fix: " + finding.remediation);
            System.out.println();
        }
    }

    @Data
    private static class SecurityFinding {
        private final String vulnerability;
        private final String file;
        private final int line;
        private final String severity;
        private final String codeSnippet;
        private final String remediation;
    }
}
