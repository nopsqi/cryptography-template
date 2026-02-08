package dev.nopsqi.cryptography_template.service;

import dev.nopsqi.cryptography_template.model.EncryptResult;
import dev.nopsqi.cryptography_template.model.HashResult;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Demonstrates common cryptographic operations using Java's built-in javax.crypto
 * and java.security APIs. No third-party libraries are required.
 */
@Slf4j
@Service
public class CryptoService {

    // AES/CBC/PKCS5Padding is the standard AES mode for block encryption.
    // CBC = Cipher Block Chaining, which XORs each block with the previous ciphertext block.
    // PKCS5Padding pads the last block to the required 16-byte block size.
    private static final String AES_ALGORITHM = "AES/CBC/PKCS5Padding";

    private static final String RSA_ALGORITHM = "RSA";
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String SHA256_ALGORITHM = "SHA-256";
    private static final int AES_KEY_SIZE = 256;  // bits; requires Java 8u161+ or JCE unlimited policy
    private static final int RSA_KEY_SIZE = 2048; // bits; standard for RSA today
    private static final int IV_SIZE = 16;        // AES block size in bytes
    private static final int SALT_SIZE = 16;      // salt size in bytes

    // SecureRandom is cryptographically strong; never use java.util.Random for crypto.
    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * Hashes data with SHA-256 and a randomly generated salt.
     *
     * Why salt? Without a salt, attackers can precompute hash→input mappings
     * (rainbow tables) and quickly reverse common passwords. A unique random
     * salt per hash forces them to crack each hash individually.
     */
    public HashResult hash(String data) throws NoSuchAlgorithmException {
        byte[] salt = new byte[SALT_SIZE];
        secureRandom.nextBytes(salt); // generate a random 16-byte salt

        MessageDigest digest = MessageDigest.getInstance(SHA256_ALGORITHM);
        digest.update(salt);          // feed the salt in first
        byte[] hashBytes = digest.digest(data.getBytes());

        return new HashResult(SHA256_ALGORITHM, toHex(salt), toHex(hashBytes));
    }

    /**
     * Verifies a SHA-256 hash by re-hashing the data with the same salt.
     *
     * We store the salt alongside the hash so we can reproduce the exact same
     * computation and compare outputs.
     */
    public boolean verifyHash(String data, String saltHex, String expectedHashHex) throws NoSuchAlgorithmException {
        byte[] salt = fromHex(saltHex);

        MessageDigest digest = MessageDigest.getInstance(SHA256_ALGORITHM);
        digest.update(salt);
        byte[] hashBytes = digest.digest(data.getBytes());

        return toHex(hashBytes).equals(expectedHashHex);
    }

    /**
     * Generates a new AES-256 secret key.
     *
     * AES is a symmetric cipher: the same key encrypts and decrypts.
     * Keep this key secret—whoever has it can read your data.
     */
    public SecretKey generateAesKey() throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(AES_KEY_SIZE, secureRandom);
        return keyGenerator.generateKey();
    }

    /**
     * Encrypts plaintext using AES-256/CBC.
     *
     * Why an IV (Initialization Vector)? In CBC mode, the IV randomizes the first
     * block so that encrypting the same plaintext twice produces different ciphertexts.
     * The IV is not secret—it is sent alongside the ciphertext—but it must never be
     * reused with the same key.
     */
    public EncryptResult encryptAes(String plaintext, SecretKey key) throws GeneralSecurityException {
        byte[] iv = new byte[IV_SIZE];
        secureRandom.nextBytes(iv); // fresh random IV for every encryption

        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, ivSpec);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

        // Base64-encode binary data so it is safe to transmit as text
        return new EncryptResult(AES_ALGORITHM,
                Base64.getEncoder().encodeToString(iv),
                Base64.getEncoder().encodeToString(ciphertext));
    }

    /**
     * Decrypts AES/CBC ciphertext back to plaintext.
     *
     * We reconstruct the IvParameterSpec from the stored IV and use the same
     * key that was used during encryption.
     */
    public String decryptAes(EncryptResult encryptResult, SecretKey key) throws GeneralSecurityException {
        byte[] iv = Base64.getDecoder().decode(encryptResult.getIvBase64());
        byte[] ciphertext = Base64.getDecoder().decode(encryptResult.getCiphertextBase64());

        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);
        byte[] plaintext = cipher.doFinal(ciphertext);

        return new String(plaintext);
    }

    /**
     * Generates an RSA-2048 key pair (public key + private key).
     *
     * RSA is asymmetric: two mathematically related keys are generated together.
     * Anything encrypted with the public key can only be decrypted by the matching
     * private key, and vice versa.
     */
    public KeyPair generateRsaKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(RSA_ALGORITHM);
        keyPairGenerator.initialize(RSA_KEY_SIZE, secureRandom);
        return keyPairGenerator.generateKeyPair();
    }

    /**
     * Encrypts plaintext with an RSA public key.
     *
     * The public key can be shared with anyone. Only the holder of the corresponding
     * private key will be able to decrypt the result.
     */
    public String encryptRsa(String plaintext, PublicKey publicKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        return Base64.getEncoder().encodeToString(ciphertext);
    }

    /**
     * Decrypts RSA ciphertext with the private key.
     */
    public String decryptRsa(String ciphertextBase64, PrivateKey privateKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        byte[] plaintext = cipher.doFinal(Base64.getDecoder().decode(ciphertextBase64));
        return new String(plaintext);
    }

    /**
     * Generates a secret key suitable for HMAC-SHA256.
     */
    public SecretKey generateHmacKey() throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
        keyGenerator.init(secureRandom);
        return keyGenerator.generateKey();
    }

    /**
     * Computes an HMAC-SHA256 message authentication code.
     *
     * HMAC (Hash-based MAC) mixes a shared secret key into the hash so the
     * recipient can verify both integrity (data was not tampered with) and
     * authenticity (the sender knows the key). Unlike plain SHA-256, an attacker
     * cannot forge a valid HMAC without the key.
     */
    public String computeHmac(String data, SecretKey key) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_ALGORITHM);
        mac.init(key);
        byte[] hmacBytes = mac.doFinal(data.getBytes());
        return toHex(hmacBytes);
    }

    // Converts a byte array to its lowercase hex string representation.
    // We use hex (rather than Base64) for hashes and HMACs because it is
    // easier to read and compare by humans.
    private String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // Parses a hex string back into a byte array.
    private byte[] fromHex(String hex) {
        int len = hex.length();
        byte[] bytes = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            bytes[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return bytes;
    }
}
