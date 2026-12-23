package com.mileworks.security;

import com.mileworks.security.audit.AuditService;
import com.mileworks.security.common.Errors;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.service.ClientKekService;
import com.mileworks.security.service.FileService;
import com.mileworks.security.service.SessionService;
import com.mileworks.security.web.SecurityHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.server.RouterFunctions;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ClientFileAccessTest {
    @Mock SessionService sessions;
    @Mock FileService files;
    @Mock ClientKekService keys;
    @Mock AuditService audit;
    @InjectMocks SecurityHandler handler;
    private WebTestClient client;

    @BeforeEach
    void setup() {
        when(sessions.require("test")).thenReturn(new SessionService.Session("test", "s", "tenant", "user", "device"));
        client = WebTestClient.bindToRouterFunction(RouterFunctions.route()
                        .GET("/files", handler::listFiles)
                        .GET("/files/{id}/wrapped-dek", handler::wrappedDek)
                        .build())
                .configureClient().defaultHeader("Authorization", "Bearer test").build();
    }

    private SecFile file(int version) {
        SecFile f = new SecFile();
        f.setFileId("drawing");
        f.setKeyMode("CLIENT_MANAGED");
        f.setClientKekId("client-key");
        f.setClientKekVersion(version);
        f.setWrappedDek("wrapped-test-value");
        f.setCreateTime(LocalDateTime.now());
        return f;
    }

    @Test
    void listChecksKeyVersionOncePerPageWithoutExposingKeys() {
        when(files.listForMember("tenant", "user", 1, 20, null)).thenReturn(Map.of("total", 2, "records", List.of(file(1), file(2))));
        when(keys.deviceKeys("tenant", "device")).thenReturn(Set.of(new ClientKekService.KeyRef("client-key", 2)));
        client.get().uri("/files").exchange().expectStatus().isOk().expectBody()
                .jsonPath("$.data.records[0].localKeyOwner").isEqualTo(false)
                .jsonPath("$.data.records[1].localKeyOwner").isEqualTo(true)
                .jsonPath("$.data.records[1].wrappedDek").doesNotExist();
        verify(keys).deviceKeys("tenant", "device");
    }

    @Test
    void revokedUserCannotObtainWrappedDekEvenOnOriginalDevice() {
        when(files.requireClientRead("tenant", "drawing", "user", true))
                .thenThrow(Errors.biz(Errors.AUTHZ_REVOKED, "已撤销"));
        client.get().uri("/files/drawing/wrapped-dek").exchange().expectStatus().isForbidden()
                .expectBody().jsonPath("$.code").isEqualTo(Errors.AUTHZ_REVOKED);
        verifyNoInteractions(keys);
    }

    @Test
    void differentDeviceCannotFetchOriginalDeviceKeyMaterial() {
        when(files.requireClientRead("tenant", "drawing", "user", true)).thenReturn(file(1));
        when(keys.deviceOf("tenant", "client-key", 1)).thenReturn("other-device");
        client.get().uri("/files/drawing/wrapped-dek").exchange().expectStatus().isForbidden()
                .expectBody().jsonPath("$.code").isEqualTo(Errors.DEVICE_MISMATCH);
    }

    @Test
    void authorizedOriginalDeviceCanFetchWrappedDek() {
        when(files.requireClientRead("tenant", "drawing", "user", true)).thenReturn(file(1));
        when(keys.deviceOf("tenant", "client-key", 1)).thenReturn("device");
        client.get().uri("/files/drawing/wrapped-dek").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.data.wrappedDek").isEqualTo("wrapped-test-value");
        verify(files).requireClientRead("tenant", "drawing", "user", true);
    }
}
