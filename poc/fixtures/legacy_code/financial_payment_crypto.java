package com.qmigrate.synthetic.payment;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;

/**
 * Synthetic legacy Spring payment-signing component.
 *
 * This source is intentionally insecure and contains no production data.
 */
public final class FinancialPaymentCrypto {
    public byte[] wrapSettlementKey(byte[] dek, java.security.PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(dek);
    }

    public java.security.KeyPair createSigningKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair();
    }

    public byte[] signPayment(byte[] canonical, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(canonical);
        return signature.sign();
    }

    public String auditDigest(byte[] canonical) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return java.util.HexFormat.of().formatHex(digest.digest(canonical));
    }
}
