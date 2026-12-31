// 합성 예제 코드(실제 운영 코드 아님) — Q-Migrate 현장 스캐너 데모용
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class LegacyPaymentCrypto {
    public byte[] encryptCard(byte[] cardNo, byte[] key) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c.doFinal(cardNo);
    }
    public KeyPairGenerator rsaKeyGen() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg;
    }
    public byte[] legacyDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }
}
