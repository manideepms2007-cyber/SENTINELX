package com.sentinelx.authentication;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

/**
 * Issues and verifies HS256 JWT access tokens and generates cryptographically random refresh tokens.
 */
@Service
public class JwtTokenService {

    private static final String HMAC_ALG = "HmacSHA256";
    private static final int MIN_SECRET_BYTES = 32;
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() { };

    private final AuthProperties properties;
    private final ObjectMapper objectMapper;
    private final byte[] secretBytes;
    private final SecureRandom secureRandom = new SecureRandom();

    public JwtTokenService(AuthProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.secretBytes = properties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8);
        if (this.secretBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("JWT secret must be at least 32 bytes long");
        }
    }

    public IssuedAccessToken issueAccessToken(Long userId, String username, RoleType role) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(properties.getJwt().getAccessExpirationSeconds());
        String jti = UUID.randomUUID().toString();

        Map<String, Object> header = Map.of("alg", "HS256", "typ", "JWT");
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", properties.getJwt().getIssuer());
        claims.put("sub", username);
        claims.put("uid", userId);
        claims.put("role", role.name());
        claims.put("type", "ACCESS");
        claims.put("jti", jti);
        claims.put("iat", now.getEpochSecond());
        claims.put("exp", expiresAt.getEpochSecond());

        String headerPart = encodeJson(header);
        String payloadPart = encodeJson(claims);
        String signingInput = headerPart + "." + payloadPart;
        String signaturePart = URL_ENCODER.encodeToString(sign(signingInput));
        return new IssuedAccessToken(signingInput + "." + signaturePart, jti, expiresAt);
    }

    public VerifiedClaims parseAndVerifyAccessToken(String token) {
        if (token == null || token.isBlank()) {
            throw new BadCredentialsException("Missing bearer token");
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new BadCredentialsException("Malformed JWT structure");
        }
        try {
            Map<String, Object> header = objectMapper.readValue(URL_DECODER.decode(parts[0]), MAP_TYPE);
            if (!"HS256".equals(header.get("alg"))) {
                throw new BadCredentialsException("Unsupported JWT algorithm");
            }
            byte[] expectedSig = sign(parts[0] + "." + parts[1]);
            byte[] providedSig = URL_DECODER.decode(parts[2]);
            if (!MessageDigest.isEqual(expectedSig, providedSig)) {
                throw new BadCredentialsException("Invalid JWT signature");
            }

            Map<String, Object> claims = objectMapper.readValue(URL_DECODER.decode(parts[1]), MAP_TYPE);
            if (!properties.getJwt().getIssuer().equals(claims.get("iss"))) {
                throw new BadCredentialsException("Invalid JWT issuer");
            }
            if (!"ACCESS".equals(claims.get("type"))) {
                throw new BadCredentialsException("Unexpected JWT token type");
            }

            Instant expiresAt = Instant.ofEpochSecond(toLong(claims.get("exp")));
            if (!expiresAt.isAfter(Instant.now())) {
                throw new BadCredentialsException("JWT access token has expired");
            }

            String username = String.valueOf(claims.get("sub"));
            long userId = toLong(claims.get("uid"));
            RoleType role = RoleType.valueOf(String.valueOf(claims.get("role")));
            String jti = String.valueOf(claims.get("jti"));
            return new VerifiedClaims(userId, username, role, jti, expiresAt);
        } catch (BadCredentialsException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new BadCredentialsException("Invalid JWT token", ex);
        }
    }

    public String generateOpaqueRefreshToken() {
        byte[] bytes = new byte[48];
        secureRandom.nextBytes(bytes);
        return URL_ENCODER.encodeToString(bytes);
    }

    public String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    public Duration remainingTtl(Instant expiresAt) {
        Duration remaining = Duration.between(Instant.now(), expiresAt);
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }

    private String encodeJson(Map<String, Object> payload) {
        try {
            return URL_ENCODER.encodeToString(objectMapper.writeValueAsBytes(payload));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to serialize JWT segment", ex);
        }
    }

    private byte[] sign(String signingInput) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALG));
            return mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to sign JWT payload", ex);
        }
    }

    private static long toLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        throw new BadCredentialsException("Invalid numeric claim in JWT");
    }

    public record IssuedAccessToken(String token, String jti, Instant expiresAt) {
    }

    public record VerifiedClaims(Long userId, String username, RoleType role, String jti, Instant expiresAt) {
    }
}
