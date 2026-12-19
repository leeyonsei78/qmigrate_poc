package com.qmigrate.synthetic.reference;

import java.security.MessageDigest;
import javax.crypto.Cipher;

/** Approved primitives used as a no-finding control fixture. */
public final class SecureJvmDotnetReference {
    public byte[] encrypt(byte[] plaintext, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        return cipher.doFinal(plaintext);
    }

    public byte[] digest(byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(data);
    }
}
