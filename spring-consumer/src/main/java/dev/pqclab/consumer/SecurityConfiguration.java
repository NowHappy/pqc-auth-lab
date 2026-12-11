package dev.pqclab.consumer;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    @Bean
    FixtureBundle fixtures(Environment environment) throws Exception {
        return FixtureBundle.read(Path.of(environment.getRequiredProperty("lab.fixtures")));
    }

    @Bean
    @Order(1)
    SecurityFilterChain legacy(HttpSecurity http, FixtureBundle fixtures) throws Exception {
        return resourceServer(http, "/legacy", new LabJwtDecoder(fixtures, false));
    }

    @Bean
    @Order(2)
    SecurityFilterChain pqc(HttpSecurity http, FixtureBundle fixtures) throws Exception {
        return resourceServer(http, "/pqc", new LabJwtDecoder(fixtures, true));
    }

    @Bean
    @Order(3)
    SecurityFilterChain denyOtherRequests(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(requests -> requests.anyRequest().denyAll())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .build();
    }

    private SecurityFilterChain resourceServer(HttpSecurity http, String endpoint, LabJwtDecoder decoder) throws Exception {
        return http.securityMatcher(endpoint)
                .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(cache -> cache.disable())
                .oauth2ResourceServer(resource -> resource
                        .jwt(jwt -> jwt.decoder(decoder))
                        .authenticationEntryPoint((request, response, failure) -> reject(response, failure)))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint((request, response, failure) -> reject(response, failure)))
                .build();
    }

    private static void reject(HttpServletResponse response, AuthenticationException failure) throws IOException {
        String reason = "missing_or_invalid_bearer";
        for (Throwable error = failure; error != null; error = error.getCause()) {
            if (error instanceof LabJwtDecoder.LabRejection rejection) { reason = rejection.reason(); break; }
        }
        response.setStatus(401);
        response.setHeader("WWW-Authenticate", "Bearer realm=\"pqc-local-lab\"");
        response.setContentType("application/json");
        response.getWriter().write(Json.MAPPER.writeValueAsString(Map.of("reason", reason)));
    }

    @RestController
    static class ProtectedEndpoints {
        @GetMapping({"/legacy", "/pqc"})
        Map<String, Object> protectedResource(JwtAuthenticationToken authentication) {
            return Map.of("authenticated", true, "subject", authentication.getToken().getSubject());
        }
    }
}
