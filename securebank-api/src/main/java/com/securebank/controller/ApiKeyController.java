package com.securebank.controller;

import com.securebank.domain.ApiKey;
import com.securebank.service.ApiKeyService;
import com.securebank.service.AuthService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/api-keys")
public class ApiKeyController {

    @Autowired
    private ApiKeyService apiKeyService;

    @Autowired
    private AuthService authService;

    /**
     * VULNERABILITY: Weak cryptographic key generation (CWE-327)
     * The service uses Random instead of SecureRandom
     */
    @PostMapping("/generate")
    public ResponseEntity<?> generateApiKey(@RequestBody GenerateKeyRequest request) {
        try {
            Long userId = authService.getCurrentUserId();
            ApiKeyService.GeneratedApiKey generated =
                    apiKeyService.generateApiKey(userId, request.getPermissions());
            // SECURE: return the plaintext key exactly once; only its hash is persisted.
            Map<String, Object> response = new HashMap<>();
            response.put("id", generated.getApiKey().getId());
            response.put("apiKey", generated.getPlaintextKey());
            response.put("permissions", generated.getApiKey().getPermissionsJson());
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Failed to generate API key");
        }
    }

    @GetMapping("/my-keys")
    public ResponseEntity<?> getMyApiKeys() {
        List<ApiKey> apiKeys = apiKeyService.getCurrentUserApiKeys();
        return ResponseEntity.ok(apiKeys);
    }

    @DeleteMapping("/{keyId}")
    public ResponseEntity<?> revokeApiKey(@PathVariable Long keyId) {
        try {
            apiKeyService.revokeApiKey(keyId);
            return ResponseEntity.ok("API key revoked successfully");
        } catch (AccessDeniedException e) {
            // SECURE: ownership enforced.
            return ResponseEntity.status(403).body("Forbidden");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Failed to revoke API key");
        }
    }

    // DTO
    public static class GenerateKeyRequest {
        private String permissions;

        public String getPermissions() { return permissions; }
        public void setPermissions(String permissions) { this.permissions = permissions; }
    }
}
