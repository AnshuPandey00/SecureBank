package com.securebank.service;

import com.securebank.domain.ApiKey;
import com.securebank.repository.ApiKeyRepository;
import com.securebank.util.ApiKeyHasher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;

/**
 * SECURE: API keys are generated with SecureRandom, shown to the caller exactly once, and stored
 * only as a SHA-256 hash. Ownership is enforced on revoke.
 */
@Service
public class ApiKeyService {

    @Autowired
    private ApiKeyRepository apiKeyRepository;

    @Autowired
    private AuthService authService;

    // SECURE: cryptographically strong RNG for key material.
    private final SecureRandom secureRandom = new SecureRandom();

    /** Result of key generation: the persisted record plus the one-time plaintext key. */
    public static class GeneratedApiKey {
        private final ApiKey apiKey;
        private final String plaintextKey;

        public GeneratedApiKey(ApiKey apiKey, String plaintextKey) {
            this.apiKey = apiKey;
            this.plaintextKey = plaintextKey;
        }

        public ApiKey getApiKey() { return apiKey; }
        public String getPlaintextKey() { return plaintextKey; }
    }

    @Transactional
    public GeneratedApiKey generateApiKey(Long userId, String permissions) {
        String plaintextKey = generateKey();

        ApiKey key = ApiKey.builder()
                .userId(userId)
                // SECURE: store only the hash of the key, never the key itself.
                .keyHash(ApiKeyHasher.sha256Hex(plaintextKey))
                .permissionsJson(permissions)
                .isActive(true)
                .tenantId(authService.getCurrentTenantId())
                .build();

        ApiKey saved = apiKeyRepository.save(key);
        return new GeneratedApiKey(saved, plaintextKey);
    }

    private String generateKey() {
        byte[] bytes = new byte[24];
        secureRandom.nextBytes(bytes);
        return "sk_" + HexFormat.of().formatHex(bytes);
    }

    public List<ApiKey> getUserApiKeys(Long userId) {
        return apiKeyRepository.findByUserId(userId);
    }

    public List<ApiKey> getCurrentUserApiKeys() {
        Long userId = authService.getCurrentUserId();
        Long tenantId = authService.getCurrentTenantId();
        return apiKeyRepository.findByUserIdAndTenantId(userId, tenantId);
    }

    @Transactional
    public void revokeApiKey(Long keyId) {
        ApiKey key = apiKeyRepository.findById(keyId)
                .orElseThrow(() -> new RuntimeException("API key not found"));
        // SECURE: a user may only revoke their own keys.
        if (!key.getUserId().equals(authService.getCurrentUserId())) {
            throw new AccessDeniedException("Not authorized to revoke this key");
        }
        key.setIsActive(false);
        apiKeyRepository.save(key);
    }
}
