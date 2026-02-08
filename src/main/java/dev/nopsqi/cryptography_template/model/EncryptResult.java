package dev.nopsqi.cryptography_template.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Holds the result of an encryption operation.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class EncryptResult {
    private String algorithm;
    private String ivBase64;
    private String ciphertextBase64;
}
