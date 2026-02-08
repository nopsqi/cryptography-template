package dev.nopsqi.cryptography_template.bootstrap;

import dev.nopsqi.cryptography_template.model.EncryptResult;
import dev.nopsqi.cryptography_template.model.HashResult;
import dev.nopsqi.cryptography_template.service.CryptoService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.security.KeyPair;

/**
 * Runs a quick demonstration of each cryptographic operation on startup.
 * Comment out @Component to disable auto-execution.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DemoRunner implements CommandLineRunner {

    private final CryptoService cryptoService;

    @Override
    public void run(String... args) throws Exception {
        System.out.println("\n=== Cryptography Demo ===\n");

        // 1. SHA-256 hashing with salt
        System.out.println("1. SHA-256 hashing with salt:");
        String password = "mySecret123";
        HashResult hashResult = cryptoService.hash(password);
        System.out.println("   Input:    " + password);
        System.out.println("   Salt:     " + hashResult.getSaltHex());
        System.out.println("   Hash:     " + hashResult.getHashHex());
        boolean valid = cryptoService.verifyHash(password, hashResult.getSaltHex(), hashResult.getHashHex());
        System.out.println("   Verified: " + valid);
        System.out.println();

        // 2. AES-256/CBC symmetric encryption
        // The same secret key is used for both encrypt and decrypt.
        System.out.println("2. AES-256/CBC symmetric encryption:");
        String plaintext = "Hello, Cryptography!";
        SecretKey aesKey = cryptoService.generateAesKey();
        EncryptResult encrypted = cryptoService.encryptAes(plaintext, aesKey);
        String decrypted = cryptoService.decryptAes(encrypted, aesKey);
        System.out.println("   Plaintext:  " + plaintext);
        System.out.println("   IV:         " + encrypted.getIvBase64());
        System.out.println("   Ciphertext: " + encrypted.getCiphertextBase64());
        System.out.println("   Decrypted:  " + decrypted);
        System.out.println();

        // 3. RSA-2048 asymmetric encryption
        // Encrypted with the public key, decrypted with the private key.
        System.out.println("3. RSA-2048 asymmetric encryption:");
        String secret = "TopSecret";
        KeyPair rsaKeyPair = cryptoService.generateRsaKeyPair();
        String rsaEncrypted = cryptoService.encryptRsa(secret, rsaKeyPair.getPublic());
        String rsaDecrypted = cryptoService.decryptRsa(rsaEncrypted, rsaKeyPair.getPrivate());
        System.out.println("   Plaintext:  " + secret);
        System.out.println("   Encrypted:  " + rsaEncrypted);
        System.out.println("   Decrypted:  " + rsaDecrypted);
        System.out.println();

        // 4. HMAC-SHA256
        // Provides integrity + authenticity because only someone with the key can produce a valid MAC.
        System.out.println("4. HMAC-SHA256 message authentication:");
        String message = "Authenticate me";
        SecretKey hmacKey = cryptoService.generateHmacKey();
        String hmac = cryptoService.computeHmac(message, hmacKey);
        System.out.println("   Message: " + message);
        System.out.println("   HMAC:    " + hmac);
        System.out.println();

        System.out.println("=== Demo Complete ===\n");
    }
}
