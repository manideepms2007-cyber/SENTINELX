package com.sentinelx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelx.authentication.AuthProperties;
import com.sentinelx.authentication.JwtTokenService;
import com.sentinelx.authentication.RoleType;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;

class JwtTokenServiceTest {

    @Test
    void issuesAndVerifiesHs256AccessToken() {
        JwtTokenService service = new JwtTokenService(defaultProperties(), new ObjectMapper());
        JwtTokenService.IssuedAccessToken issued = service.issueAccessToken(42L, "secadmin", RoleType.ADMINISTRATOR);

        JwtTokenService.VerifiedClaims claims = service.parseAndVerifyAccessToken(issued.token());
        assertEquals(42L, claims.userId());
        assertEquals("secadmin", claims.username());
        assertEquals(RoleType.ADMINISTRATOR, claims.role());
    }

    @Test
    void rejectsTamperedSignatureAndAlgNoneTokens() {
        JwtTokenService service = new JwtTokenService(defaultProperties(), new ObjectMapper());
        JwtTokenService.IssuedAccessToken issued = service.issueAccessToken(7L, "analyst", RoleType.SECURITY_ANALYST);

        String[] parts = issued.token().split("\\.");
        String tamperedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(parts[1].replace("SECURITY_ANALYST", "ADMINISTRATOR").getBytes(StandardCharsets.UTF_8));
        assertNotEquals(parts[1], tamperedPayload);
        String forged = parts[0] + "." + tamperedPayload + "." + parts[2];
        assertThrows(BadCredentialsException.class, () -> service.parseAndVerifyAccessToken(forged));

        String algNoneHeader = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String algNoneToken = algNoneHeader + "." + parts[1] + ".";
        assertThrows(BadCredentialsException.class, () -> service.parseAndVerifyAccessToken(algNoneToken));
    }

    @Test
    void rejectsShortJwtSigningSecrets() {
        AuthProperties props = new AuthProperties();
        props.getJwt().setSecret("too-short");
        assertThrows(IllegalStateException.class, () -> new JwtTokenService(props, new ObjectMapper()));
    }

    private static AuthProperties defaultProperties() {
        AuthProperties props = new AuthProperties();
        props.getJwt().setIssuer("sentinelx-control-plane");
        props.getJwt().setSecret("sentinelx-unit-test-jwt-secret-key-at-least-32-bytes");
        props.getJwt().setAccessExpirationSeconds(900);
        return props;
    }
}
