package com.securebank.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securebank.domain.UserSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * SECURE: session state is exchanged as JSON bound to a known type — no Java deserialization.
 */
@RestController
@RequestMapping("/api/session")
public class SessionController {

    private final ObjectMapper objectMapper = new ObjectMapper()
            .findAndRegisterModules();

    /**
     * SECURE: the base64 payload is treated as JSON and parsed into a UserSession via Jackson.
     * Native Java-serialized bytes are rejected (no ObjectInputStream, so no RCE gadget sink).
     * The endpoint is preserved for teaching purposes; only the dangerous sink is neutralized.
     */
    @PostMapping("/restore")
    public ResponseEntity<?> restoreSession(@RequestParam String sessionData) {
        try {
            byte[] bytes = Base64.getDecoder().decode(sessionData);
            String json = new String(bytes, StandardCharsets.UTF_8);
            UserSession session = objectMapper.readValue(json, UserSession.class);
            return ResponseEntity.ok(session);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Failed to restore session");
        }
    }

    @GetMapping("/test")
    public ResponseEntity<?> testEndpoint() {
        return ResponseEntity.ok("Session controller is working");
    }
}
