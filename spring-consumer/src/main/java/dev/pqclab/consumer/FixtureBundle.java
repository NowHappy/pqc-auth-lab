package dev.pqclab.consumer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

record FixtureBundle(String issuer, String audience, Map<String, PublicKey> keys,
                     Map<String, String> kids, List<Case> cases) {
    record Case(String id, String algorithm, String scenario, String token,
                int expectedLegacy, int expectedPqc) {}

    static FixtureBundle read(Path path) throws Exception {
        if (Files.size(path) > 2_000_000) throw new IOException("Fixture file exceeds lab limit");
        Map<String, Object> input = Json.object(Files.readString(path));
        if (!(input.get("schema_version") instanceof Number version) || version.intValue() != 1) {
            throw new IOException("Unsupported fixture schema");
        }
        String issuer = string(input, "issuer");
        String audience = string(input, "audience");
        if (!issuer.equals("https://issuer.pqc-lab.invalid") || !audience.equals("pqc-lab-demo")) {
            throw new IOException("Only the fixed fictional lab issuer and audience are supported");
        }
        Map<String, PublicKey> keys = new HashMap<>();
        Map<String, String> kids = new HashMap<>();
        for (Object item : list(input, "keys")) {
            Map<String, Object> entry = object(item);
            String algorithm = string(entry, "algorithm");
            if (!List.of("RS256", "ML-DSA-65").contains(algorithm)) {
                throw new IOException("Unsupported fixture key algorithm");
            }
            byte[] der = Base64.getDecoder().decode(string(entry, "public_key_der_base64"));
            PublicKey key = KeyFactory.getInstance(algorithm.equals("RS256") ? "RSA" : "ML-DSA")
                    .generatePublic(new X509EncodedKeySpec(der));
            if (key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
                throw new IOException("RSA key must be at least 2048 bits");
            }
            if (keys.put(algorithm, key) != null) throw new IOException("Duplicate fixture algorithm");
            kids.put(algorithm, string(entry, "kid"));
        }
        if (!keys.keySet().equals(java.util.Set.of("RS256", "ML-DSA-65"))) {
            throw new IOException("Both comparison keys are required");
        }
        List<Case> cases = list(input, "cases").stream().map(item -> {
            Map<String, Object> entry = object(item);
            return new Case(string(entry, "id"), string(entry, "algorithm"), string(entry, "scenario"),
                    string(entry, "token"), status(entry, "expected_legacy"), status(entry, "expected_pqc"));
        }).toList();
        if (cases.isEmpty() || cases.size() > 128) throw new IOException("Invalid fixture case count");
        return new FixtureBundle(issuer, audience, Map.copyOf(keys), Map.copyOf(kids), cases);
    }

    private static int status(Map<String, Object> entry, String field) {
        if (!(entry.get(field) instanceof Number value) || (value.intValue() != 200 && value.intValue() != 401)) {
            throw new IllegalArgumentException("Expected status must be 200 or 401");
        }
        return value.intValue();
    }

    private static String string(Map<String, Object> entry, String field) {
        if (!(entry.get(field) instanceof String value)) throw new IllegalArgumentException("Invalid " + field);
        return value;
    }

    private static List<?> list(Map<String, Object> entry, String field) {
        if (!(entry.get(field) instanceof List<?> value)) throw new IllegalArgumentException("Invalid " + field);
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object input) {
        if (!(input instanceof Map<?, ?>)) throw new IllegalArgumentException("Fixture item must be an object");
        return (Map<String, Object>) input;
    }
}
