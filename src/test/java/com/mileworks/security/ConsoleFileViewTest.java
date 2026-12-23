package com.mileworks.security;

import com.mileworks.security.console.ConsoleService;
import com.mileworks.security.entity.SecFile;
import com.mileworks.security.mapper.SecFileMapper;
import com.mileworks.security.mapper.SecTenantMapper;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ConsoleFileViewTest {
    @Mock SecFileMapper files;
    @Mock SecTenantMapper tenants;
    @InjectMocks ConsoleService console;

    @Test
    void showsActualKeyOwnerAndVersionWithoutReturningWrappedKeysInList() {
        SecFile local = new SecFile();
        local.setTenantId("t1");
        local.setKeyMode("CLIENT_MANAGED");
        local.setClientKekId("local-key");
        local.setClientKekVersion(3);
        local.setWrappedDek("client-wrapped");
        SecFile hosted = new SecFile();
        hosted.setTenantId("t1");
        hosted.setKeyMode("SERVER_MANAGED");
        hosted.setKeyName("platform-key");
        hosted.setKeyVersion(5);
        hosted.setWrappedDek("vault:v5:example");
        when(files.selectList(any())).thenReturn(List.of(local, hosted));
        var page = console.platformFiles(null, null, null, null, null, 1, 20);
        List<?> records = (List<?>) page.get("records");
        assertEquals(2, records.size());
        Map<?, ?> first = (Map<?, ?>) records.get(0);
        Map<?, ?> second = (Map<?, ?>) records.get(1);
        assertEquals("CLIENT_MANAGED", first.get("keyMode"));
        assertEquals("local-key", first.get("keyName"));
        assertEquals(3, first.get("keyVersion"));
        assertEquals(true, first.get("encrypted"));
        assertFalse(first.containsKey("wrappedDek"));
        assertEquals("SERVER_MANAGED", second.get("keyMode"));
        assertEquals("platform-key", second.get("keyName"));
        assertEquals(5, second.get("keyVersion"));
        assertEquals(true, second.get("encrypted"));
    }
}
