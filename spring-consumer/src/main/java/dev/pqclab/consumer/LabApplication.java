package dev.pqclab.consumer;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootVersion;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.core.SpringSecurityCoreVersion;

@SpringBootApplication
public class LabApplication {
    public static void main(String[] args) throws Exception {
        // This executable accepts only two trusted local paths, not server configuration or remote URLs.
        Map<String, String> paths = new LinkedHashMap<>();
        for (String argument : args) {
            if (!(argument.startsWith("--lab.fixtures=") || argument.startsWith("--lab.report="))) {
                throw new IllegalArgumentException("Expected --lab.fixtures=FILE --lab.report=FILE");
            }
            int equals = argument.indexOf('=');
            if (paths.put(argument.substring(2, equals), argument.substring(equals + 1)) != null) {
                throw new IllegalArgumentException("Duplicate local path argument");
            }
        }
        if (paths.size() != 2) throw new IllegalArgumentException("Both fixture and report paths are required");
        SpringApplication application = new SpringApplication(LabApplication.class);
        application.setDefaultProperties(Map.of(
                "server.address", "127.0.0.1", "server.port", "0",
                "server.max-http-request-header-size", "32KB", "spring.main.banner-mode", "off",
                "logging.level.root", "ERROR", "spring.jmx.enabled", "false"));
        // Command-line properties take precedence over ambient Spring environment settings.
        String[] fixedArguments = {
                "--lab.fixtures=" + Path.of(paths.get("lab.fixtures")).toAbsolutePath(),
                "--server.address=127.0.0.1", "--server.port=0", "--server.max-http-request-header-size=32KB",
                "--spring.main.banner-mode=off", "--logging.level.root=ERROR", "--spring.jmx.enabled=false"
        };
        Map<String, Object> report;
        try (ConfigurableApplicationContext context = application.run(fixedArguments)) {
            int port = context.getEnvironment().getRequiredProperty("local.server.port", Integer.class);
            report = exercise(context.getBean(FixtureBundle.class), port);
        }
        Path output = Path.of(paths.get("lab.report"));
        Files.writeString(output, Json.MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(report));
        Map<?, ?> summary = (Map<?, ?>) report.get("summary");
        System.out.println("Spring interoperability: " + summary.get("passed") + "/" + summary.get("total"));
        if (!summary.get("passed").equals(summary.get("total"))) System.exit(1);
    }

    private static Map<String, Object> exercise(FixtureBundle fixtures, int port) throws Exception {
        List<Map<String, Object>> results = new ArrayList<>();
        try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build()) {
            for (FixtureBundle.Case item : fixtures.cases()) {
                for (String profile : List.of("legacy", "pqc")) {
                    // URI is constructed solely from the actual bound local port and a fixed endpoint.
                    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/" + profile))
                            .timeout(Duration.ofSeconds(5)).GET();
                    if (!item.token().isEmpty()) request.header("Authorization", "Bearer " + item.token());
                    HttpResponse<String> response = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
                    int expected = profile.equals("legacy") ? item.expectedLegacy() : item.expectedPqc();
                    String expectedReason = expectedReason(item, profile);
                    Map<String, Object> body;
                    try { body = Json.object(response.body()); }
                    catch (Exception error) { body = Map.of(); }
                    boolean authenticated = response.statusCode() == 200 && Boolean.TRUE.equals(body.get("authenticated"))
                            && "fictional-demo-user".equals(body.get("subject"));
                    boolean rejected = response.statusCode() == 401
                            && response.headers().firstValue("WWW-Authenticate").orElse("").startsWith("Bearer")
                            && body.get("reason") instanceof String;
                    Object actualReason = authenticated ? "authenticated" : body.getOrDefault("reason", "unexpected_http_response");
                    Map<String, Object> result = new LinkedHashMap<>();
                    result.put("id", item.id());
                    result.put("algorithm", item.algorithm());
                    result.put("scenario", item.scenario());
                    result.put("profile", profile);
                    result.put("status", response.statusCode());
                    result.put("expected_status", expected);
                    result.put("passed", response.statusCode() == expected && (expected == 200 ? authenticated : rejected)
                            && expectedReason.equals(actualReason));
                    result.put("reason", actualReason);
                    result.put("expected_reason", expectedReason);
                    if (authenticated) result.put("subject", body.get("subject"));
                    results.add(result);
                }
            }
        }
        long passed = results.stream().filter(result -> Boolean.TRUE.equals(result.get("passed"))).count();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("available", true);
        result.put("timestamp_unix", Instant.now().getEpochSecond());
        result.put("versions", Map.of("spring_boot", SpringBootVersion.getVersion(),
                "spring_security", SpringSecurityCoreVersion.getVersion(), "nimbus", nimbusVersion(),
                "java", System.getProperty("java.version"), "pqc_provider", java.security.Signature.getInstance("ML-DSA-65").getProvider().getName()));
        result.put("profiles", List.of(
                Map.of("id", "legacy", "label", "Nimbus RS256 + strict lab validation", "algorithms", List.of("RS256")),
                Map.of("id", "pqc", "label", "Explicit lab opt-in: Nimbus RS256 + JCA ML-DSA-65", "algorithms", List.of("RS256", "ML-DSA-65"))));
        result.put("transport", "Actual HTTP requests to a real Spring Security filter chain on 127.0.0.1; ephemeral port");
        result.put("results", results);
        result.put("summary", Map.of("passed", passed, "total", (long) results.size()));
        result.put("limitations", List.of(
                "The opt-in decoder is custom lab integration, not built-in Spring/Nimbus ML-DSA support.",
                "Both profiles add fixed lab header and claims policies with no clock skew; the RSA signature verifier is stock NimbusJwtDecoder.",
                "Keys are pinned from local public SPKI fixtures, not fetched from a token, network, discovery document or JWKS endpoint.",
                "This is real bearer-token API authentication, not an OIDC login flow or a generic verifier/security audit.",
                "HTTP loopback transport here is separate from the Rust TLS experiment; no end-to-end PQC claim is made."));
        return result;
    }

    private static String expectedReason(FixtureBundle.Case item, String profile) {
        if (item.scenario().equals("missing_token")) return "missing_or_invalid_bearer";
        if (profile.equals("legacy") && item.algorithm().equals("ML-DSA-65")) return "unsupported_algorithm";
        return switch (item.scenario()) {
            case "valid" -> "authenticated";
            case "signature_tamper", "payload_tamper", "wrong_key" ->
                    item.algorithm().equals("RS256") ? "signature_or_format" : "signature";
            case "expired" -> "expired";
            case "wrong_issuer" -> "issuer";
            case "wrong_audience" -> "audience";
            case "future_issued_at" -> "future_issued_at";
            case "future_not_before" -> "not_yet_valid";
            case "none_algorithm" -> "unsupported_algorithm";
            case "wrong_kid" -> "unknown_key_id";
            case "unknown_critical_header" -> "header_policy";
            case "missing_expiry" -> "invalid_exp";
            default -> throw new IllegalArgumentException("Unknown fixture scenario");
        };
    }

    private static String nimbusVersion() throws Exception {
        try (InputStream input = com.nimbusds.jwt.SignedJWT.class.getResourceAsStream("/META-INF/maven/com.nimbusds/nimbus-jose-jwt/pom.properties")) {
            if (input == null) return "unknown";
            Properties properties = new Properties();
            properties.load(input);
            return properties.getProperty("version", "unknown");
        }
    }
}
