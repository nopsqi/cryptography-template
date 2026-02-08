package dev.nopsqi.cryptography_template.controller;

import dev.nopsqi.cryptography_template.model.EncryptResult;
import dev.nopsqi.cryptography_template.model.HashResult;
import dev.nopsqi.cryptography_template.service.CryptoService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Exposes cryptographic operations as HTTP endpoints for demonstration.
 */
@RestController
@RequestMapping("/api/crypto")
@RequiredArgsConstructor
public class CryptoController {

    private final CryptoService cryptoService;

    /**
     * POST /api/crypto/hash?data=...
     * Hashes a string with SHA-256 + random salt.
     */
    @PostMapping("/hash")
    public HashResult hash(@RequestParam String data) throws GeneralSecurityException {
        return cryptoService.hash(data);
    }

    /**
     * POST /api/crypto/hash/verify?data=...&salt=...&hash=...
     * Verifies a SHA-256 hash given the original data, the salt, and the expected hash.
     */
    @PostMapping("/hash/verify")
    public boolean verifyHash(@RequestParam String data,
                              @RequestParam String salt,
                              @RequestParam String hash) throws GeneralSecurityException {
        return cryptoService.verifyHash(data, salt, hash);
    }

    /**
     * POST /api/crypto/aes?plaintext=...
     * Demonstrates a full AES encrypt → decrypt round-trip.
     * In a real application you would persist the key and IV separately.
     */
    @PostMapping("/aes")
    public Map<String, Object> aesDemo(@RequestParam String plaintext) throws GeneralSecurityException {
        SecretKey key = cryptoService.generateAesKey();
        EncryptResult encrypted = cryptoService.encryptAes(plaintext, key);
        String decrypted = cryptoService.decryptAes(encrypted, key);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("original", plaintext);
        result.put("encrypted", encrypted);
        result.put("decrypted", decrypted);
        return result;
    }

    /**
     * POST /api/crypto/rsa?plaintext=...
     * Demonstrates a full RSA encrypt → decrypt round-trip.
     */
    @PostMapping("/rsa")
    public Map<String, Object> rsaDemo(@RequestParam String plaintext) throws GeneralSecurityException {
        KeyPair keyPair = cryptoService.generateRsaKeyPair();
        String encrypted = cryptoService.encryptRsa(plaintext, keyPair.getPublic());
        String decrypted = cryptoService.decryptRsa(encrypted, keyPair.getPrivate());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("original", plaintext);
        result.put("encryptedBase64", encrypted);
        result.put("decrypted", decrypted);
        return result;
    }

    /**
     * POST /api/crypto/hmac?data=...
     * Computes an HMAC-SHA256 for the given data using a freshly generated key.
     */
    @PostMapping("/hmac")
    public Map<String, String> hmacDemo(@RequestParam String data) throws GeneralSecurityException {
        SecretKey key = cryptoService.generateHmacKey();
        String hmac = cryptoService.computeHmac(data, key);

        Map<String, String> result = new LinkedHashMap<>();
        result.put("data", data);
        result.put("hmac", hmac);
        return result;
    }
}
