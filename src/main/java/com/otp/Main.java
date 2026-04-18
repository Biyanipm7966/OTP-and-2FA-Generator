package com.otp;

import java.util.Scanner;

public class Main {

    public static void main(String[] args) {
        System.out.println("╔══════════════════════════════════╗");
        System.out.println("║   OTP / 2FA Generator (TOTP)     ║");
        System.out.println("╚══════════════════════════════════╝");
        System.out.println();

        Scanner scanner = new Scanner(System.in);

        while (true) {
            System.out.println("1. Generate new secret key");
            System.out.println("2. Generate TOTP code from secret");
            System.out.println("3. Verify a TOTP code");
            System.out.println("4. Show otpauth:// URI (for QR codes)");
            System.out.println("5. Exit");
            System.out.print("\nChoice: ");

            String choice = scanner.nextLine().trim();
            System.out.println();

            switch (choice) {
                case "1" -> {
                    String secret = TOTPGenerator.generateBase32Secret();
                    System.out.println("New secret (Base32): " + secret);
                    System.out.println("Save this in your authenticator app or use option 4 for a QR URI.\n");
                }
                case "2" -> {
                    System.out.print("Enter Base32 secret: ");
                    String secret = scanner.nextLine().trim();
                    try {
                        TOTPGenerator totp = TOTPGenerator.fromBase32Secret(secret);
                        System.out.println("Current TOTP code : " + totp.generateCode());
                        System.out.println("Valid for          : " + totp.secondsRemaining() + "s\n");
                    } catch (Exception e) {
                        System.out.println("Error: " + e.getMessage() + "\n");
                    }
                }
                case "3" -> {
                    System.out.print("Enter Base32 secret: ");
                    String secret = scanner.nextLine().trim();
                    System.out.print("Enter 6-digit code : ");
                    String code = scanner.nextLine().trim();
                    try {
                        TOTPGenerator totp = TOTPGenerator.fromBase32Secret(secret);
                        boolean valid = totp.verify(code);
                        System.out.println("Result: " + (valid ? "VALID ✓" : "INVALID ✗") + "\n");
                    } catch (Exception e) {
                        System.out.println("Error: " + e.getMessage() + "\n");
                    }
                }
                case "4" -> {
                    System.out.print("Enter Base32 secret : ");
                    String secret = scanner.nextLine().trim();
                    System.out.print("Issuer (e.g. MyApp) : ");
                    String issuer = scanner.nextLine().trim();
                    System.out.print("Account (e.g. email): ");
                    String account = scanner.nextLine().trim();
                    String uri = TOTPGenerator.buildOtpauthUri(issuer, account, secret);
                    System.out.println("\notpauth URI:\n" + uri + "\n");
                    System.out.println("Paste this URI into a QR generator and scan with Google Authenticator.\n");
                }
                case "5" -> {
                    System.out.println("Bye!");
                    return;
                }
                default -> System.out.println("Invalid choice.\n");
            }
        }
    }
}
