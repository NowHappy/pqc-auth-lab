package dev.pqclab.consumer;

import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/** Fixed local lab profile. Uses stock Nimbus RSA verification and explicit JCA ML-DSA opt-in. */
final class LabJwtDecoder implements JwtDecoder {
    private final FixtureBundle fixtures;
    private final boolean pqc;
    private final NimbusJwtDecoder rsa;

    LabJwtDecoder(FixtureBundle fixtures, boolean pqc) {
        this.fixtures = fixtures;
        this.pqc = pqc;
        this.rsa = NimbusJwtDecoder.withPublicKey((RSAPublicKey) fixtures.keys().get("RS256")).build();
        // The same strict claims policy below is applied after either cryptographic verifier.
        this.rsa.setJwtValidator(jwt -> OAuth2TokenValidatorResult.success());
    }

    @Override
    public Jwt decode(String compact) throws JwtException {
        try {
            if (compact.length() > 16_384) throw rejected("format");
            String[] parts = compact.split("\\.", -1);
            if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty()) throw rejected("format");
            Map<String, Object> header = parse(parts[0]);
            Object algorithm = header.get("alg");
            if (!"RS256".equals(algorithm) && !(pqc && "ML-DSA-65".equals(algorithm))) {
                throw rejected("unsupported_algorithm");
            }
            if (!"JWT".equals(header.get("typ")) || header.containsKey("crit") || header.containsKey("b64")) {
                throw rejected("header_policy");
            }
            if (!fixtures.kids().get(algorithm).equals(header.get("kid"))) throw rejected("unknown_key_id");
            if (parts[2].isEmpty()) throw rejected("signature");
            if (!parts[2].matches("[A-Za-z0-9_-]+")) throw rejected("format");
            Map<String, Object> claims;
            Jwt verified;
            if ("RS256".equals(algorithm)) {
                try {
                    verified = rsa.decode(compact);
                } catch (BadJwtException error) {
                    throw rejected("signature_or_format");
                }
                // Parse independently with duplicate-member rejection; signature covers these exact bytes.
                claims = parse(parts[1]);
            } else {
                PublicKey publicKey = fixtures.keys().get("ML-DSA-65");
                Signature verifier = Signature.getInstance("ML-DSA-65");
                verifier.initVerify(publicKey);
                verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
                if (!verifier.verify(Base64.getUrlDecoder().decode(parts[2]))) throw rejected("signature");
                claims = parse(parts[1]);
                verified = null;
            }
            validateClaims(claims, fixtures.issuer(), fixtures.audience(), Instant.now().getEpochSecond());
            if (verified != null) return verified;
            Map<String, Object> converted = new LinkedHashMap<>(claims);
            for (String field : List.of("iat", "exp", "nbf")) {
                if (claims.containsKey(field)) converted.put(field, Instant.ofEpochSecond(seconds(claims, field)));
            }
            // Match Spring's normal Jwt audience shape without changing the signature input.
            if (claims.get("aud") instanceof String audience) converted.put("aud", List.of(audience));
            return new Jwt(compact, (Instant) converted.get("iat"), (Instant) converted.get("exp"), header, converted);
        } catch (LabRejection error) {
            throw error;
        } catch (java.security.SignatureException error) {
            throw rejected("signature");
        } catch (java.security.GeneralSecurityException error) {
            // Provider/configuration faults must surface as an unexpected HTTP 500, never a successful rejection.
            throw new IllegalStateException("Cryptographic provider unavailable", error);
        } catch (IllegalArgumentException | java.io.IOException error) {
            throw rejected("format");
        }
    }

    private static Map<String, Object> parse(String segment) throws java.io.IOException {
        if (!segment.matches("[A-Za-z0-9_-]+")) throw rejected("format");
        String decoded = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(Base64.getUrlDecoder().decode(segment))).toString();
        Map<String, Object> value = Json.object(decoded);
        if (value == null) throw rejected("format");
        return value;
    }

    static void validateClaims(Map<String, Object> claims, String issuer, String audience, long now) {
        if (!issuer.equals(claims.get("iss"))) throw rejected("issuer");
        Object aud = claims.get("aud");
        if (!(audience.equals(aud) || (aud instanceof List<?> values && values.contains(audience)
                && values.stream().allMatch(String.class::isInstance)))) throw rejected("audience");
        if (seconds(claims, "exp") <= now) throw rejected("expired");
        if (seconds(claims, "iat") > now) throw rejected("future_issued_at");
        if (claims.containsKey("nbf") && seconds(claims, "nbf") > now) throw rejected("not_yet_valid");
        if (!(claims.get("sub") instanceof String subject) || subject.isBlank()) throw rejected("subject");
    }

    private static long seconds(Map<String, Object> claims, String name) {
        Object value = claims.get(name);
        if (!(value instanceof Long || value instanceof Integer)) throw rejected("invalid_" + name);
        return ((Number) value).longValue();
    }

    private static LabRejection rejected(String reason) { return new LabRejection(reason); }

    static final class LabRejection extends BadJwtException {
        private final String reason;
        LabRejection(String reason) { super("Lab token rejected: " + reason); this.reason = reason; }
        String reason() { return reason; }
    }
}
