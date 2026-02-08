package dev.nopsqi.cryptography_template.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Holds the result of a hashing operation.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class HashResult {
    private String algorithm;
    private String saltHex;
    private String hashHex;
}
