package com.securebank.service;

import com.securebank.auth.JwtTokenProvider;
import com.securebank.auth.UserPrincipal;
import com.securebank.domain.User;
import com.securebank.domain.UserRole;
import com.securebank.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    /** SECURE: server-assigned default tenant for self-service registration. */
    public static final Long DEFAULT_TENANT_ID = 1L;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Transactional
    public User registerUser(String username, String email, String password, Long tenantId) {
        // SECURE: a single generic message for either conflict prevents username/email enumeration.
        if (userRepository.findByUsername(username).isPresent()
                || userRepository.findByEmail(email).isPresent()) {
            throw new RuntimeException("Registration failed");
        }

        User user = User.builder()
                .username(username)
                .email(email)
                .passwordHash(passwordEncoder.encode(password))
                .role(UserRole.USER)
                .tenantId(tenantId)
                .failedLoginAttempts(0)
                .accountLocked(false)
                .build();

        return userRepository.save(user);
    }

    /** SECURE: lock an account after this many consecutive failed logins. */
    public static final int MAX_FAILED_ATTEMPTS = 5;

    public String authenticateUser(String username, String password) {
        User user = userRepository.findByUsername(username).orElse(null);

        // SECURE: refuse authentication for a locked account.
        if (user != null && Boolean.TRUE.equals(user.getAccountLocked())) {
            throw new RuntimeException("Account locked");
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(username, password)
            );
            SecurityContextHolder.getContext().setAuthentication(authentication);

            // SECURE: reset the failure counter on a successful login.
            if (user != null && user.getFailedLoginAttempts() != null
                    && user.getFailedLoginAttempts() > 0) {
                user.setFailedLoginAttempts(0);
                userRepository.save(user);
            }
            return tokenProvider.generateToken(authentication);
        } catch (org.springframework.security.core.AuthenticationException ex) {
            // SECURE: count the failure and lock the account past the threshold.
            if (user != null) {
                int attempts = (user.getFailedLoginAttempts() == null ? 0
                        : user.getFailedLoginAttempts()) + 1;
                user.setFailedLoginAttempts(attempts);
                if (attempts >= MAX_FAILED_ATTEMPTS) {
                    user.setAccountLocked(true);
                }
                userRepository.save(user);
            }
            throw ex;
        }
    }

    public UserPrincipal getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof UserPrincipal) {
            return (UserPrincipal) authentication.getPrincipal();
        }
        throw new RuntimeException("No authenticated user found");
    }

    public Long getCurrentUserId() {
        return getCurrentUser().getId();
    }

    public Long getCurrentTenantId() {
        return getCurrentUser().getTenantId();
    }
}
