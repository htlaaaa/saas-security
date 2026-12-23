package com.mileworks.security;

import com.mileworks.security.auth.MemberPassword;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MemberPasswordTest {
    @Test
    void verifiesOnlyTheCorrectPasswordAndUsesIndependentSalts() {
        String password = "test-password-001";
        String encoded = MemberPassword.encode(password);
        assertNotEquals(encoded, MemberPassword.encode(password));
        assertTrue(MemberPassword.matches(password, encoded));
        assertFalse(MemberPassword.matches("wrong-password", encoded));
        assertFalse(MemberPassword.matches(password, null));
        assertFalse(MemberPassword.matches(password, "invalid"));
    }

    @Test
    void rejectsBlankAndOutOfRangePasswords() {
        for (String password : new String[]{"short", " ".repeat(12), "a".repeat(129)}) {
            assertThrows(RuntimeException.class, () -> MemberPassword.encode(password));
        }
    }
}
