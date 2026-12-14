package com.nexusgate.management;

import com.nexusgate.management.dto.AddUserRequest;
import com.nexusgate.management.dto.OrganizationRegistrationResponse;
import com.nexusgate.management.model.Organization;
import com.nexusgate.management.model.User;
import com.nexusgate.management.model.UserRole;
import com.nexusgate.management.model.ServiceAuthMode;
import com.nexusgate.management.model.RegisteredService;
import com.nexusgate.management.repository.OrganizationRepository;
import com.nexusgate.management.repository.RegisteredServiceRepository;
import com.nexusgate.management.repository.UserRepository;
import com.nexusgate.management.service.OrganizationRegistrationService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "management.jwt.secret=0123456789abcdef0123456789abcdef",
        "management.registration.otp.hmac-secret=0123456789abcdef0123456789abcdef"
})
@AutoConfigureMockMvc
@Testcontainers
class ServiceRegistrationIntegrationTest {

    private static final String TEST_SECRET = "0123456789abcdef0123456789abcdef";
    private static final String TEST_PASSWORD = "A-strong-password-123";
    private static final String ISSUER = "http://localhost:8090";
    private static final String AUDIENCE = "nexushub";

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:17");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private RegisteredServiceRepository registeredServiceRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private OrganizationRegistrationService organizationRegistrationService;

    @BeforeEach
    void cleanDatabase() {
        registeredServiceRepository.deleteAll();
        userRepository.deleteAll();
        organizationRepository.deleteAll();
    }

    @Test
    void adminRegistersServiceInPersistedOrganizationAndGetsSafeResponse() throws Exception {
        OrganizationRegistrationResponse owner = register("service-owner", "owner@example.com");
        String body = """
                {
                  "name": " Orders ",
                  "targetUrl": "https://orders.example.test/v1",
                  "basePath": "/orders",
                  "targetPath": "/v1",
                  "authMode": "JWT",
                  "organizationId": "%s"
                }
                """.formatted(UUID.randomUUID());

        String response = mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(owner.admin().id(), owner.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.organizationId").value(owner.id().toString()))
                .andExpect(jsonPath("$.name").value("Orders"))
                .andExpect(jsonPath("$.targetUrl").value("https://orders.example.test/v1"))
                .andExpect(jsonPath("$.basePath").value("/orders"))
                .andExpect(jsonPath("$.targetPath").value("/v1"))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.authMode").value("JWT"))
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.createdAt").exists())
                .andExpect(jsonPath("$.updatedAt").exists())
                .andExpect(jsonPath("$.keyHash").doesNotExist())
                .andReturn().getResponse().getContentAsString();

        assertEquals(1, registeredServiceRepository.count());
        RegisteredService persisted = registeredServiceRepository.findAll().getFirst();
        assertEquals(owner.id(), persisted.getOrganization().getId());
        assertTrue(response.contains(persisted.getId().toString()));
        assertTrue(persisted.isActive());
    }

    @Test
    void sameNameConflictsOnlyWithinTheCallerOrganization() throws Exception {
        OrganizationRegistrationResponse first = register("first-service-org", "first@example.com");
        OrganizationRegistrationResponse second = register("second-service-org", "second@example.com");
        String payload = serviceJson("Catalog", "https://catalog.example.test", "/catalog", null, "PUBLIC");

        mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(first.admin().id(), first.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(first.admin().id(), first.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isConflict());
        mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(second.admin().id(), second.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated());

        assertEquals(2, registeredServiceRepository.count());
    }

    @Test
    void rejectsInvalidFieldsAndUnsafeUrlSyntaxWithoutPersisting() throws Exception {
        OrganizationRegistrationResponse owner = register("validation-service-org", "validation@example.com");
        String accessToken = jwt(owner.admin().id(), owner.id());
        String[] invalidPayloads = {
                serviceJson("", "https://valid.example.test", "/valid", null, "PUBLIC"),
                serviceJson("Bad URL", "ftp://bad.example.test", "/bad-url", null, "PUBLIC"),
                serviceJson("Credentials", "https://user:pass@example.test", "/credentials", null, "PUBLIC"),
                serviceJson("Fragment", "https://example.test/path#fragment", "/fragment", null, "PUBLIC"),
                serviceJson("Query", "https://example.test/path?tenant=other", "/query", null, "PUBLIC"),
                serviceJson("Path", "https://example.test", "relative", null, "PUBLIC"),
                serviceJson("Target Path", "https://example.test", "/target-path", "//other/path", "PUBLIC"),
                serviceJson("Bad Mode", "https://example.test", "/bad-mode", null, "BASIC")
        };

        for (String payload : invalidPayloads) {
            mockMvc.perform(post("/api/v1/services")
                            .header("Authorization", "Bearer " + accessToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isBadRequest());
        }
        assertEquals(0, registeredServiceRepository.count());
    }

    @Test
    void rejectsReservedNexusHubBasePathOnCreationButAllowsNeighboringPrefix() throws Exception {
        OrganizationRegistrationResponse owner = register("reserved-path-org", "reserved-path@example.com");
        String accessToken = jwt(owner.admin().id(), owner.id());

        for (String basePath : new String[]{"/nexushub", "/nexushub/", "/NexusHub/api"}) {
            mockMvc.perform(post("/api/v1/services")
                            .header("Authorization", "Bearer " + accessToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(serviceJson("Reserved", "https://example.test", basePath, null, "PUBLIC")))
                    .andExpect(status().isBadRequest());
        }

        mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson(
                                "Neighboring",
                                "https://example.test",
                                "/nexushub-orders",
                                null,
                                "PUBLIC")))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.basePath").value("/nexushub-orders"));

        assertEquals(1, registeredServiceRepository.count());
    }

    @Test
    void requiresAdminAuthenticationAndRejectsMissingIdentity() throws Exception {
        OrganizationRegistrationResponse owner = register("secured-service-org", "secured@example.com");
        var member = organizationRegistrationService.addUserForAdmin(
                owner.admin().id(),
                new AddUserRequest("Member", "member@example.com", TEST_PASSWORD));
        String payload = serviceJson("Protected", "https://protected.example.test", "/protected", null, "PUBLIC");

        mockMvc.perform(post("/api/v1/services")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(member.id(), owner.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isForbidden());
        assertEquals(0, registeredServiceRepository.count());
    }

    @Test
    void adminsAndMembersCanListAndGetOnlyTheirOrganizationsServices() throws Exception {
        OrganizationRegistrationResponse owner = register("read-owner-org", "read-owner@example.com");
        OrganizationRegistrationResponse other = register("read-other-org", "read-other@example.com");
        var member = organizationRegistrationService.addUserForAdmin(
                owner.admin().id(),
                new AddUserRequest("Reader", "reader@example.com", TEST_PASSWORD));
        RegisteredService ownedService = registerService(owner, "Owned Service");
        RegisteredService otherService = registerService(other, "Other Service");

        for (UUID readerId : new UUID[]{owner.admin().id(), member.id()}) {
            String accessToken = jwt(readerId, owner.id());
            mockMvc.perform(get("/api/v1/services")
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].id").value(ownedService.getId().toString()))
                    .andExpect(jsonPath("$[0].organizationId").value(owner.id().toString()));
            mockMvc.perform(get("/api/v1/services/" + ownedService.getId())
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(ownedService.getId().toString()))
                    .andExpect(jsonPath("$.name").value("Owned Service"));
            mockMvc.perform(get("/api/v1/services/" + otherService.getId())
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isNotFound());
        }
    }

    @Test
    void returnsEmptyListForOrganizationWithoutServices() throws Exception {
        OrganizationRegistrationResponse emptyOrganization = register(
                "empty-service-org", "empty-service@example.com");

        mockMvc.perform(get("/api/v1/services")
                        .header("Authorization", "Bearer " + jwt(
                                emptyOrganization.admin().id(), emptyOrganization.id())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void adminUpdatesServiceConfigurationAndRejectsDuplicateName() throws Exception {
        OrganizationRegistrationResponse owner = register("update-service-org", "update-service@example.com");
        RegisteredService service = registerService(owner, "Original");
        RegisteredService duplicate = registerService(owner, "Taken");
        Instant initialUpdatedAt = service.getUpdatedAt();

        Thread.sleep(10);
        mockMvc.perform(put("/api/v1/services/" + service.getId())
                        .header("Authorization", "Bearer " + jwt(owner.admin().id(), owner.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson(
                                "Updated",
                                "https://updated.example.test/v2",
                                "/updated",
                                "/v2",
                                "API_KEY")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.organizationId").value(owner.id().toString()))
                .andExpect(jsonPath("$.name").value("Updated"))
                .andExpect(jsonPath("$.targetUrl").value("https://updated.example.test/v2"))
                .andExpect(jsonPath("$.basePath").value("/updated"))
                .andExpect(jsonPath("$.targetPath").value("/v2"))
                .andExpect(jsonPath("$.authMode").value("API_KEY"));

        RegisteredService updated = registeredServiceRepository.findById(service.getId()).orElseThrow();
        assertTrue(updated.getUpdatedAt().isAfter(initialUpdatedAt));
        assertEquals(ServiceAuthMode.API_KEY, updated.getAuthMode());

        mockMvc.perform(put("/api/v1/services/" + duplicate.getId())
                        .header("Authorization", "Bearer " + jwt(owner.admin().id(), owner.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson(
                                "Updated",
                                "https://taken.example.test",
                                "/taken",
                                null,
                                "PUBLIC")))
                .andExpect(status().isConflict());
        assertEquals("Taken", registeredServiceRepository.findById(duplicate.getId()).orElseThrow().getName());
    }

    @Test
    void updateRejectsInvalidFieldsAndUrlSyntax() throws Exception {
        OrganizationRegistrationResponse owner = register("invalid-update-org", "invalid-update@example.com");
        RegisteredService service = registerService(owner, "Valid");
        String accessToken = jwt(owner.admin().id(), owner.id());
        String[] invalidPayloads = {
                serviceJson("", "https://valid.example.test", "/valid", null, "PUBLIC"),
                serviceJson("Bad URL", "ftp://bad.example.test", "/bad-url", null, "PUBLIC"),
                serviceJson("Credentials", "https://user:pass@example.test", "/credentials", null, "PUBLIC"),
                serviceJson("Fragment", "https://example.test/path#fragment", "/fragment", null, "PUBLIC"),
                serviceJson("Query", "https://example.test/path?tenant=other", "/query", null, "PUBLIC"),
                serviceJson("Path", "https://example.test", "relative", null, "PUBLIC"),
                serviceJson("Target Path", "https://example.test", "/target", "//other/path", "PUBLIC"),
                serviceJson("Bad Mode", "https://example.test", "/bad-mode", null, "BASIC"),
                serviceJson("Reserved Exact", "https://example.test", "/nexushub", null, "PUBLIC"),
                serviceJson("Reserved Descendant", "https://example.test", "/NexusHub/api", null, "PUBLIC")
        };

        for (String payload : invalidPayloads) {
            mockMvc.perform(put("/api/v1/services/" + service.getId())
                            .header("Authorization", "Bearer " + accessToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isBadRequest());
        }
        assertEquals("Valid", registeredServiceRepository.findById(service.getId()).orElseThrow().getName());
    }

    @Test
    void serviceUpdateAndStatusRequireAdminAuthenticationAndOrganizationOwnership() throws Exception {
        OrganizationRegistrationResponse owner = register("protected-update-org", "protected-update@example.com");
        OrganizationRegistrationResponse other = register("foreign-update-org", "foreign-update@example.com");
        var member = organizationRegistrationService.addUserForAdmin(
                owner.admin().id(),
                new AddUserRequest("Member", "update-member@example.com", TEST_PASSWORD));
        RegisteredService ownedService = registerService(owner, "Owned");
        RegisteredService foreignService = registerService(other, "Foreign");
        UUID missingServiceId = UUID.randomUUID();

        mockMvc.perform(put("/api/v1/services/" + ownedService.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson("No Auth", "https://example.test", "/no-auth", null, "PUBLIC")))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(patch("/api/v1/services/" + ownedService.getId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isUnauthorized());

        String memberToken = jwt(member.id(), owner.id());
        mockMvc.perform(put("/api/v1/services/" + ownedService.getId())
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson("No Permission", "https://example.test", "/no-permission", null, "PUBLIC")))
                .andExpect(status().isForbidden());
        mockMvc.perform(patch("/api/v1/services/" + ownedService.getId() + "/status")
                        .header("Authorization", "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isForbidden());

        String adminToken = jwt(owner.admin().id(), owner.id());
        mockMvc.perform(put("/api/v1/services/" + foreignService.getId())
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson("Foreign Update", "https://example.test", "/foreign-update", null, "PUBLIC")))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/v1/services/" + foreignService.getId() + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isNotFound());
        mockMvc.perform(put("/api/v1/services/" + missingServiceId)
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson("Missing", "https://example.test", "/missing", null, "PUBLIC")))
                .andExpect(status().isNotFound());
        mockMvc.perform(patch("/api/v1/services/" + missingServiceId + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void adminCanDeactivateAndReactivateServiceAndStatusRequestMustBeExplicit() throws Exception {
        OrganizationRegistrationResponse owner = register("service-status-org", "service-status@example.com");
        RegisteredService service = registerService(owner, "Status Service");
        Instant createdUpdatedAt = registeredServiceRepository.findById(service.getId())
                .orElseThrow().getUpdatedAt();
        String url = "/api/v1/services/" + service.getId() + "/status";
        String accessToken = jwt(owner.admin().id(), owner.id());

        mockMvc.perform(patch(url)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(patch(url)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":null}"))
                .andExpect(status().isBadRequest());

        Thread.sleep(10);
        mockMvc.perform(patch(url)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));
        RegisteredService deactivated = registeredServiceRepository.findById(service.getId()).orElseThrow();
        Instant deactivatedAt = deactivated.getUpdatedAt();
        assertTrue(deactivatedAt.isAfter(createdUpdatedAt));

        Thread.sleep(10);
        mockMvc.perform(patch(url)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true));
        RegisteredService reactivated = registeredServiceRepository.findById(service.getId()).orElseThrow();
        assertTrue(reactivated.getUpdatedAt().isAfter(deactivatedAt));
        assertEquals(1, registeredServiceRepository.count());
    }

    private OrganizationRegistrationResponse register(String slug, String email) {
        Organization organization = organizationRepository.saveAndFlush(new Organization(
                "Service Test Organization",
                slug.toLowerCase(java.util.Locale.ROOT)));
        User admin = userRepository.saveAndFlush(new User(
                organization,
                "Organization Admin",
                email.toLowerCase(java.util.Locale.ROOT),
                passwordEncoder.encode(TEST_PASSWORD),
                UserRole.ADMIN));
        return new OrganizationRegistrationResponse(
                organization.getId(),
                organization.getName(),
                organization.getSlug(),
                organization.getStatus(),
                organization.getCreatedAt(),
                new OrganizationRegistrationResponse.AdminResponse(
                        admin.getId(),
                        admin.getName(),
                        admin.getEmail(),
                        admin.getRole(),
                        admin.getStatus(),
                        admin.getCreatedAt()));
    }

    private RegisteredService registerService(OrganizationRegistrationResponse owner, String name) {
        var organization = organizationRepository.findById(owner.id()).orElseThrow();
        return registeredServiceRepository.saveAndFlush(new RegisteredService(
                organization,
                name,
                "https://service.example.test",
                "/" + name.toLowerCase().replace(' ', '-'),
                null,
                ServiceAuthMode.PUBLIC));
    }

    private static String serviceJson(
            String name,
            String targetUrl,
            String basePath,
            String targetPath,
            String authMode
    ) {
        String targetPathJson = targetPath == null ? "null" : "\"" + targetPath + "\"";
        return """
                {
                  "name": "%s",
                  "targetUrl": "%s",
                  "basePath": "%s",
                  "targetPath": %s,
                  "authMode": "%s"
                }
                """.formatted(name, targetUrl, basePath, targetPathJson, authMode);
    }

    private static String jwt(UUID userId, UUID organizationId) {
        Instant issuedAt = Instant.now().minusSeconds(1);
        return Jwts.builder()
                .issuer(ISSUER)
                .audience().add(AUDIENCE).and()
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .claim("userid", userId.toString())
                .claim("organizationid", organizationId.toString())
                .claim("role", "ADMIN")
                .signWith(Keys.hmacShaKeyFor(TEST_SECRET.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();
    }
}
