package com.otp;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class TOTPGeneratorTest {

    // RFC 6238 test vector: secret = "12345678901234567890" (ASCII), time = 59s → step 1
    private static final byte[] RFC_SECRET = "12345678901234567890".getBytes();

    @Test
    void rfcTestVectors() {
        TOTPGenerator totp = new TOTPGenerator(RFC_SECRET);
        // Step 1 (T=59s): expected 287082
        assertEquals("287082", totp.generateCode(59));
        // Step 2 (T=1111111109s): expected 081804
        assertEquals("081804", totp.generateCode(1_111_111_109L));
        // Step 3 (T=1111111111s): expected 050471
        assertEquals("050471", totp.generateCode(1_111_111_111L));
    }

    @Test
    void sixDigitsAlwaysProduced() {
        TOTPGenerator totp = new TOTPGenerator(RFC_SECRET);
        for (long t = 0; t < 300; t += 30) {
            String code = totp.generateCode(t);
            assertEquals(6, code.length(), "Code must be 6 digits at t=" + t);
            assertTrue(code.matches("\\d{6}"), "Code must be numeric at t=" + t);
        }
    }

    @Test
    void verifyCurrentCode() {
        TOTPGenerator totp = new TOTPGenerator(RFC_SECRET);
        String code = totp.generateCode(1_000_000_000L);
        assertTrue(totp.verify(code, 1_000_000_000L));
    }

    @Test
    void verifyWithClockDrift() {
        TOTPGenerator totp = new TOTPGenerator(RFC_SECRET);
        long t = 1_000_000_000L;
        String prevCode = totp.generateCode(t - 30);   // previous window
        String nextCode = totp.generateCode(t + 30);   // next window
        // Both adjacent windows should be accepted
        assertTrue(totp.verify(prevCode, t));
        assertTrue(totp.verify(nextCode, t));
    }

    @Test
    void wrongCodeRejected() {
        TOTPGenerator totp = new TOTPGenerator(RFC_SECRET);
        assertFalse(totp.verify("000000", 1_000_000_000L));
    }

    @Test
    void base32RoundTrip() {
        byte[] original = "Hello, TOTP!".getBytes();
        String encoded = TOTPGenerator.base32Encode(original);
        assertArrayEquals(original, TOTPGenerator.base32Decode(encoded));
    }

    @Test
    void generateBase32SecretHasExpectedFormat() {
        String secret = TOTPGenerator.generateBase32Secret();
        assertNotNull(secret);
        assertTrue(secret.matches("[A-Z2-7=]+"), "Secret should be valid Base32");
        assertTrue(secret.length() >= 32, "20-byte key encodes to ≥32 Base32 chars");
    }

    @Test
    void shortSecretThrows() {
        assertThrows(IllegalArgumentException.class, () -> new TOTPGenerator(new byte[8]));
    }

    @Test
    void otpauthUriFormat() {
        String secret = "JBSWY3DPEHPK3PXP";
        String uri = TOTPGenerator.buildOtpauthUri("MyApp", "user@example.com", secret);
        assertTrue(uri.startsWith("otpauth://totp/"));
        assertTrue(uri.contains("secret=" + secret));
        assertTrue(uri.contains("issuer="));
        assertTrue(uri.contains("digits=6"));
        assertTrue(uri.contains("period=30"));
    }
}
