package com.securebank.auth;

import com.securebank.domain.ApiKey;
import com.securebank.repository.ApiKeyRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Optional;

@Component
public class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private ApiKeyRepository apiKeyRepository;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            String apiKey = getApiKeyFromRequest(request);

            if (StringUtils.hasText(apiKey)) {
                // SECURE: compare the SHA-256 hash of the presented key against the stored hash.
                Optional<ApiKey> apiKeyEntity = apiKeyRepository.findByKeyHashAndIsActiveTrue(
                        com.securebank.util.ApiKeyHasher.sha256Hex(apiKey));

                if (apiKeyEntity.isPresent()) {
                    ApiKey key = apiKeyEntity.get();

                    // Update last used timestamp
                    key.setLastUsedAt(LocalDateTime.now());
                    apiKeyRepository.save(key);

                    // Create authentication
                    UserPrincipal principal = new UserPrincipal(
                            key.getUserId(),
                            "api-key-user",
                            null,
                            null,
                            "API_USER",
                            key.getTenantId(),
                            Collections.singleton(new SimpleGrantedAuthority("ROLE_API_USER"))
                    );

                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());

                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            }
        } catch (Exception ex) {
            logger.error("Could not set API key authentication in security context", ex);
        }

        filterChain.doFilter(request, response);
    }

    private String getApiKeyFromRequest(HttpServletRequest request) {
        // SECURE: accept the API key only from the header, never from a query parameter
        // (query strings leak into logs, proxies, and browser history).
        return request.getHeader("X-API-Key");
    }
}
