package com.otp;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;

/**
 * TOTP (Time-Based One-Time Password) generator per RFC 6238.
 * Compatible with Google Authenticator, Authy, and other TOTP apps.
 */
public class TOTPGenerator {

    private static final String HMAC_ALGO = "HmacSHA1";
    private static final int DIGITS = 6;
    private static final int STEP_SECONDS = 30;
    private static final int[] POWERS = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

    private final byte[] secret;

    public TOTPGenerator(byte[] secret) {
        if (secret == null || secret.length < 16) {
            throw new IllegalArgumentException("Secret must be at least 16 bytes");
        }
        this.secret = secret.clone();
    }

    /**
     * Generate a TOTP code for the current time window.
     */
    public String generateCode() {
        return generateCode(Instant.now().getEpochSecond());
    }

    /**
     * Generate a TOTP code for a specific Unix timestamp.
     */
    public String generateCode(long epochSeconds) {
        long timeStep = epochSeconds / STEP_SECONDS;
        return hotp(timeStep);
    }

    /**
     * Verify a user-provided code against current and adjacent time windows (±1 window for clock drift).
     */
    public boolean verify(String code) {
        return verify(code, Instant.now().getEpochSecond());
    }

    public boolean verify(String code, long epochSeconds) {
        if (code == null || code.length() != DIGITS) return false;
        long timeStep = epochSeconds / STEP_SECONDS;
        for (int delta = -1; delta <= 1; delta++) {
            if (hotp(timeStep + delta).equals(code)) return true;
        }
        return false;
    }

    /**
     * Returns seconds remaining in the current 30-second window.
     */
    public int secondsRemaining() {
        return STEP_SECONDS - (int) (Instant.now().getEpochSecond() % STEP_SECONDS);
    }

    // HOTP per RFC 4226
    private String hotp(long counter) {
        byte[] msg = ByteBuffer.allocate(8).putLong(counter).array();
        byte[] hash = hmacSha1(secret, msg);

        int offset = hash[hash.length - 1] & 0x0F;
        int code = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);

        return String.format("%0" + DIGITS + "d", code % POWERS[DIGITS]);
    }

    private byte[] hmacSha1(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(key, HMAC_ALGO));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException("HMAC-SHA1 not available", e);
        }
    }

    // ── Secret key utilities ──────────────────────────────────────────────────

    /**
     * Generate a cryptographically random 20-byte secret key (Base32-encoded for QR codes).
     */
    public static String generateBase32Secret() {
        byte[] key = new byte[20];
        new SecureRandom().nextBytes(key);
        return base32Encode(key);
    }

    /**
     * Create a TOTPGenerator from a Base32-encoded secret (standard authenticator app format).
     */
    public static TOTPGenerator fromBase32Secret(String base32Secret) {
        return new TOTPGenerator(base32Decode(base32Secret));
    }

    /**
     * Build an otpauth:// URI for QR code generation (Google Authenticator format).
     * @param issuer   e.g. "MyApp"
     * @param account  e.g. "user@example.com"
     * @param secret   Base32-encoded secret
     */
    public static String buildOtpauthUri(String issuer, String account, String secret) {
        String label = urlEncode(issuer) + ":" + urlEncode(account);
        return "otpauth://totp/" + label
                + "?secret=" + secret
                + "&issuer=" + urlEncode(issuer)
                + "&algorithm=SHA1"
                + "&digits=" + DIGITS
                + "&period=" + STEP_SECONDS;
    }

    // ── Base32 (RFC 4648) — no external dependency ────────────────────────────

    private static final String BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static String base32Encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                sb.append(BASE32_CHARS.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }
        if (bitsLeft > 0) {
            sb.append(BASE32_CHARS.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        while (sb.length() % 8 != 0) sb.append('=');
        return sb.toString();
    }

    public static byte[] base32Decode(String encoded) {
        String clean = encoded.toUpperCase().replaceAll("[=\\s]", "");
        ByteBuffer buf = ByteBuffer.allocate(clean.length() * 5 / 8 + 1);
        int buffer = 0, bitsLeft = 0;
        for (char c : clean.toCharArray()) {
            int idx = BASE32_CHARS.indexOf(c);
            if (idx < 0) throw new IllegalArgumentException("Invalid Base32 character: " + c);
            buffer = (buffer << 5) | idx;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                buf.put((byte) (buffer >> bitsLeft));
            }
        }
        byte[] result = new byte[buf.position()];
        buf.rewind();
        buf.get(result);
        return result;
    }

    private static String urlEncode(String s) {
        return Base64.getUrlEncoder().encodeToString(s.getBytes()).replace("=", "%3D").replace("+", "%2B");
    }
}
