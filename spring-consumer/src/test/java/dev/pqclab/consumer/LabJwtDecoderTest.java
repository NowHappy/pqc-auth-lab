package dev.pqclab.consumer;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class LabJwtDecoderTest {
    private static KeyPair rsa;
    private static KeyPair mlDsa;
    private static FixtureBundle fixtures;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048);
        rsa = rsaGenerator.generateKeyPair();
        mlDsa = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        fixtures = new FixtureBundle("https://issuer.pqc-lab.invalid", "pqc-lab-demo",
                Map.of("RS256", rsa.getPublic(), "ML-DSA-65", mlDsa.getPublic()),
                Map.of("RS256", "ephemeral-RS256", "ML-DSA-65", "ephemeral-ML-DSA-65"), List.of());
    }

    @Test
    void realSignaturesWorkOnlyInTheirExplicitlyAllowedProfiles() throws Exception {
        LabJwtDecoder legacy = new LabJwtDecoder(fixtures, false);
        LabJwtDecoder upgraded = new LabJwtDecoder(fixtures, true);
        assertEquals("fictional-demo-user", legacy.decode(signed("RS256", claims(), header("RS256"))).getSubject());
        assertEquals("fictional-demo-user", upgraded.decode(signed("RS256", claims(), header("RS256"))).getSubject());
        String pqcToken = signed("ML-DSA-65", claims(), header("ML-DSA-65"));
        assertEquals("unsupported_algorithm", assertThrows(LabJwtDecoder.LabRejection.class,
                () -> legacy.decode(pqcToken)).reason());
        assertEquals("fictional-demo-user", upgraded.decode(pqcToken).getSubject());
    }

    @Test
    void tamperingAndARealSignatureFromAnotherKeyAreRejected() throws Exception {
        LabJwtDecoder upgraded = new LabJwtDecoder(fixtures, true);
        for (String algorithm : List.of("RS256", "ML-DSA-65")) {
            String compact = signed(algorithm, claims(), header(algorithm));
            String[] parts = compact.split("\\.");
            byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
            signature[signature.length - 1] ^= 1;
            String altered = parts[0] + "." + parts[1] + "." + encoded(signature);
            assertThrows(LabJwtDecoder.LabRejection.class, () -> upgraded.decode(altered));
            Map<String, Object> differentClaims = claims();
            differentClaims.put("sub", "another-user");
            String changedPayload = parts[0] + "." + encoded(Json.MAPPER.writeValueAsBytes(differentClaims)) + "." + parts[2];
            assertThrows(LabJwtDecoder.LabRejection.class, () -> upgraded.decode(changedPayload));
        }
        KeyPair another = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        String fromWrongKey = signedWithKey("ML-DSA-65", claims(), header("ML-DSA-65"), another);
        assertEquals("signature", assertThrows(LabJwtDecoder.LabRejection.class,
                () -> upgraded.decode(fromWrongKey)).reason());
    }

    @Test
    void correctlySignedBadClaimsAreRejectedAfterCryptographicVerification() throws Exception {
        LabJwtDecoder upgraded = new LabJwtDecoder(fixtures, true);
        long now = Instant.now().getEpochSecond();
        for (String algorithm : List.of("RS256", "ML-DSA-65")) {
            for (Map.Entry<String, Object> mutation : Map.<String, Object>of(
                    "iss", "https://other.invalid", "aud", "another-client", "exp", now - 100,
                    "iat", now + 3600, "nbf", now + 3600, "sub", "").entrySet()) {
                Map<String, Object> claims = claims();
                claims.put(mutation.getKey(), mutation.getValue());
                if (mutation.getKey().equals("exp")) claims.put("iat", now - 7200);
                if (List.of("iat", "nbf").contains(mutation.getKey())) claims.put("exp", now + 7200);
                String compact = signed(algorithm, claims, header(algorithm));
                String expectedReason = switch (mutation.getKey()) {
                    case "iss" -> "issuer";
                    case "aud" -> "audience";
                    case "exp" -> "expired";
                    case "iat" -> "future_issued_at";
                    case "nbf" -> "not_yet_valid";
                    default -> "subject";
                };
                assertEquals(expectedReason, assertThrows(LabJwtDecoder.LabRejection.class,
                        () -> upgraded.decode(compact)).reason());
            }
            Map<String, Object> missingExpiry = claims();
            missingExpiry.remove("exp");
            String compact = signed(algorithm, missingExpiry, header(algorithm));
            assertEquals("invalid_exp", assertThrows(LabJwtDecoder.LabRejection.class,
                    () -> upgraded.decode(compact)).reason());
        }
    }

    @Test
    void headersCannotChangeKeyOrVerificationPolicy() throws Exception {
        LabJwtDecoder upgraded = new LabJwtDecoder(fixtures, true);
        for (String algorithm : List.of("RS256", "ML-DSA-65")) {
            for (Map.Entry<String, Object> mutation : Map.<String, Object>of(
                    "alg", "none", "kid", "another-key", "crit", List.of("custom"), "b64", false).entrySet()) {
                Map<String, Object> header = header(algorithm);
                header.put(mutation.getKey(), mutation.getValue());
                String compact = signed(algorithm, claims(), header);
                assertThrows(LabJwtDecoder.LabRejection.class, () -> upgraded.decode(compact));
            }
        }
        String duplicateAlgorithm = encoded("{\"alg\":\"none\",\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8));
        assertEquals("format", assertThrows(LabJwtDecoder.LabRejection.class,
                () -> upgraded.decode(duplicateAlgorithm + ".e30.AA")).reason());
        assertEquals("format", assertThrows(LabJwtDecoder.LabRejection.class,
                () -> upgraded.decode("bnVsbA.e30.AA")).reason());
        String validHeader = Json.MAPPER.writeValueAsString(header("ML-DSA-65"));
        String validClaims = Json.MAPPER.writeValueAsString(claims());
        for (boolean trailingHeader : List.of(true, false)) {
            String input = encoded((validHeader + (trailingHeader ? " {}" : "")).getBytes(StandardCharsets.UTF_8))
                    + "." + encoded((validClaims + (trailingHeader ? "" : " {}")).getBytes(StandardCharsets.UTF_8));
            Signature signer = Signature.getInstance("ML-DSA-65");
            signer.initSign(mlDsa.getPrivate());
            signer.update(input.getBytes(StandardCharsets.US_ASCII));
            String signedMalformedJson = input + "." + encoded(signer.sign());
            assertEquals("format", assertThrows(LabJwtDecoder.LabRejection.class,
                    () -> upgraded.decode(signedMalformedJson)).reason());
        }
    }

    private static Map<String, Object> header(String algorithm) {
        return new HashMap<>(Map.of("alg", algorithm, "typ", "JWT", "kid", "ephemeral-" + algorithm));
    }

    private static Map<String, Object> claims() {
        long now = Instant.now().getEpochSecond();
        return new HashMap<>(Map.of("iss", fixtures.issuer(), "aud", fixtures.audience(),
                "sub", "fictional-demo-user", "iat", now, "exp", now + 300));
    }

    private static String signed(String algorithm, Map<String, Object> claims, Map<String, Object> header) throws Exception {
        return signedWithKey(algorithm, claims, header, algorithm.equals("RS256") ? rsa : mlDsa);
    }

    private static String signedWithKey(String algorithm, Map<String, Object> claims, Map<String, Object> header, KeyPair key) throws Exception {
        String input = encoded(Json.MAPPER.writeValueAsBytes(header)) + "." + encoded(Json.MAPPER.writeValueAsBytes(claims));
        Signature signer = Signature.getInstance(algorithm.equals("RS256") ? "SHA256withRSA" : "ML-DSA-65");
        signer.initSign(key.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encoded(signer.sign());
    }

    private static String encoded(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
}
