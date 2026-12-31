# Recall review sheet (validation2) — seed 20261231, pool 564 files, sample 100

## R001 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/DESKey.java | 163 lines | kw_lines=2 | findings=[]
```
     27| 
     28| import java.lang.ref.Reference;
>>   29| import java.security.MessageDigest;
     30| import java.security.KeyRep;
     31| import java.security.InvalidKeyException;
   ---
    129| 
    130|         byte[] thatKey = ((SecretKey)obj).getEncoded();
>>  131|         boolean ret = MessageDigest.isEqual(this.key, thatKey);
    132|         java.util.Arrays.fill(thatKey, (byte)0x00);
    133|         return ret;
   ---
```
## R002 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/DESedeKey.java | 163 lines | kw_lines=2 | findings=[]
```
     27| 
     28| import java.lang.ref.Reference;
>>   29| import java.security.MessageDigest;
     30| import java.security.KeyRep;
     31| import java.security.InvalidKeyException;
   ---
    129| 
    130|         byte[] thatKey = ((SecretKey)obj).getEncoded();
>>  131|         boolean ret = MessageDigest.isEqual(this.key, thatKey);
    132|         java.util.Arrays.fill(thatKey, (byte)0x00);
    133|         return ret;
   ---
```
## R003 | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/network/config/PrivateKeySource.java | 30 lines | kw_lines=1 | findings=[(27, 'QMIG-R09')]
```
     26|   enum Type {
     27|     SECP256K1,   <<QMIG-R09
>>   28|     ECDSA
     29|   }
     30| }
   ---
```
## R004 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateRequest.java | 969 lines | kw_lines=5 | findings=[(64, 'QMIG-R08'), (66, 'QMIG-R08'), (70, 'QMIG-R08'), (78, 'QMIG-R08'), (753, 'QMIG-R08'), (754, 'QMIG-R08')]
```
     62|     private enum ClientCertificateType {
     63|         // RFC 2246
>>   64|         RSA_SIGN            ((byte)0x01, "rsa_sign", List.of("RSA"), true),   <<QMIG-R08
     65|         DSS_SIGN            ((byte)0x02, "dss_sign", List.of("DSA"), true),
     66|         RSA_FIXED_DH        ((byte)0x03, "rsa_fixed_dh"),   <<QMIG-R08
   ---
     73| 
     74|         // RFC 4492 and 8442
>>   75|         ECDSA_SIGN          ((byte)0x40, "ecdsa_sign",
     76|                                             List.of("EC", "EdDSA"),
     77|                                             JsseJce.isEcAvailable()),
   ---
     78|         RSA_FIXED_ECDH      ((byte)0x41, "rsa_fixed_ecdh"),   <<QMIG-R08
>>   79|         ECDSA_FIXED_ECDH    ((byte)0x42, "ecdsa_fixed_ecdh");
     80| 
     81|         private static final byte[] CERT_TYPES =
   ---
    749|             List<String> crKeyTypes = new ArrayList<>(
    750|                     Arrays.asList(crm.getKeyTypes()));
>>  751|             // For TLS 1.2 only if RSA is a requested key type then we
    752|             // should also allow RSASSA-PSS.
    753|             if (crKeyTypes.contains("RSA")) {   <<QMIG-R08
   ---
    754|                 crKeyTypes.add("RSASSA-PSS");   <<QMIG-R08
    755|             }
   ---
```
## R005 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/CipherCore.java | 1078 lines | kw_lines=7 | findings=[(167, 'QMIG-R12')]
```
     37| /**
     38|  * This class represents the symmetric algorithms in its various modes
>>   39|  * (<code>ECB</code>, <code>CFB</code>, <code>OFB</code>, <code>CBC</code>,
     40|  * <code>PCBC</code>, <code>CTR</code>, and <code>CTS</code>) and
     41|  * padding schemes (<code>PKCS5Padding</code>, <code>NoPadding</code>,
   ---
    165| 
    166|         SymmetricCipher rawImpl = cipher.getEmbeddedCipher();
>>  167|         if (modeUpperCase.equals("CBC")) {   <<QMIG-R12
    168|             cipherMode = CBC_MODE;
    169|             cipher = new CipherBlockChaining(rawImpl);
   ---
    191|         }
    192|         else {
>>  193|             throw new NoSuchAlgorithmException("Cipher mode: " + mode
    194|                                                + " not found");
    195|         }
   ---
    430|             SecureRandom random)
    431|             throws InvalidKeyException, InvalidAlgorithmParameterException {
>>  432|         decrypting = (opmode == Cipher.DECRYPT_MODE)
    433|                   || (opmode == Cipher.UNWRAP_MODE);
    434| 
   ---
    435|         byte[] keyBytes = getKeyBytes(key);
   ---
   1043|      *
   1044|      * @param wrappedKeyType the type of the wrapped key.
>> 1045|      * This is one of <code>Cipher.SECRET_KEY</code>,
   1046|      * <code>Cipher.PRIVATE_KEY</code>, or <code>Cipher.PUBLIC_KEY</code>.
   1047|      *
   ---
   1048|      * @return the unwrapped key.
   ---
```
## R006 | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/options/NativeLibraryOptions.java | 142 lines | kw_lines=1 | findings=[(24, 'QMIG-R09')]
```
     61|       description =
     62|           "Per default a BoringSSL native library is used for p256verify. "
>>   63|               + "If the secp256r1 native signature algorithm implementation should be used instead, this option must be set to false",
     64|       arity = "1")
     65|   private final Boolean nativeP256Verify = Boolean.TRUE;
   ---
```
## R007 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SslMacCore.java | 264 lines | kw_lines=7 | findings=[(202, 'QMIG-R05')]
```
     36| 
     37| /**
>>   38|  * This file contains the code for the SslMacMD5 and SslMacSHA1 implementations.
     39|  * The SSL 3.0 MAC is a variation of the HMAC algorithm.
     40|  *
   ---
     46| final class SslMacCore {
     47| 
>>   48|     private final MessageDigest md;
     49|     private final byte[] pad1, pad2;
     50| 
   ---
     54|     /**
     55|      * Standard constructor, creates a new SslMacCore instance instantiating
>>   56|      * a MessageDigest of the specified name.
     57|      */
     58|     SslMacCore(String digestAlgorithm, byte[] pad1, byte[] pad2)
   ---
     59|             throws NoSuchAlgorithmException {
>>   60|         md = MessageDigest.getInstance(digestAlgorithm);
     61|         this.pad1 = pad1;
     62|         this.pad2 = pad2;
   ---
    200|         private final SslMacCore core;
    201|         public SslMacMD5() throws NoSuchAlgorithmException {
>>  202|             core = new SslMacCore("MD5", md5Pad1, md5Pad2);   <<QMIG-R05
    203|         }
    204|         protected int engineGetMacLength() {
   ---
    230| 
    231|     // nested static class for the SslMacMD5 implementation
>>  232|     public static final class SslMacSHA1 extends MacSpi {
    233|         private final SslMacCore core;
    234|         public SslMacSHA1() throws NoSuchAlgorithmException {
   ---
    235|             core = new SslMacCore("SHA", shaPad1, shaPad2);
    236|         }
   ---
```
## R008 | lschoe/mpyc :: demos/np_onewayhashchains.py | 171 lines | kw_lines=2 | findings=[]
```
      4| generating and reversing one-way hash chains in a multiparty setting.
      5| 
>>    6| Next to the Matyas-Meyer-Oseas one-way function based on AES, the SHAKE128
      7| one-way function from the SHA3 family is also provided as an option.
      8| 
   ---
     19| import numpy as np
     20| from mpyc.runtime import mpc
>>   21| import np_aes as aes  # vectorized AES demo operating on secure arrays over GF(256)
     22| import sha3  # vectorized SHA3/SHAKE demo operating on secure arrays over GF(2)
     23| 
   ---
```
## R009 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java | 1223 lines | kw_lines=11 | findings=[]
```
     28| import java.time.Duration;
     29| import java.util.Arrays;
>>   30| import javax.crypto.Cipher;
     31| import javax.crypto.Mac;
     32| import org.eclipse.milo.opcua.stack.core.NodeIds;
   ---
     55|  *
     56|  * <p>The helper produces the opaque {@link ByteString} stored in username and issued-token identity
>>   57|  * tokens when an enhanced ECC or RSA-DH user-token security policy protects the token secret. The
     58|  * flow spans two services: CreateSession uses {@link EnhancedUserTokenAdditionalHeader} to ask the
     59|  * receiver for a signed session ephemeral public key, then ActivateSession sends the encrypted
   ---
     61|  *
     62|  * <p>The structure name and field names come from OPC UA's ECC token-secret definition, but current
>>   63|  * RSA-DH profiles reuse the same wrapper. The selected policy profile decides whether the ephemeral
     64|  * public keys are EC points, X25519/X448 keys, or ffdhe3072 public values; the rest of the layout
     65|  * is the same. Decryption validates the receiver key, sender certificate or known sender
   ---
     90|   private static final int MAX_ENVELOPE_OVERHEAD_BYTES = 4096;
     91| 
>>   92|   /** Maximum supported signature size in bytes (4096-bit RSA). */
     93|   private static final int MAX_SIGNATURE_SIZE_BYTES = 512;
     94| 
   ---
    774|       throws UaException {
    775| 
>>  776|     Cipher cipher =
    777|         initAeadCipher(
    778|             profile,
   ---
    779|             providerProfile,
>>  780|             Cipher.ENCRYPT_MODE,
    781|             keyMaterial.encryptionKey(),
    782|             keyMaterial.initializationVector(),
   ---
    790|   }
    791| 
>>  792|   /** Decrypts the payload; AEAD tag verification is performed by {@link Cipher#doFinal(byte[])}. */
    793|   private static byte[] decryptPayload(
    794|       SecurityPolicyProfile profile,
   ---
    799|       throws UaException {
    800| 
>>  801|     Cipher cipher =
    802|         initAeadCipher(
    803|             profile,
   ---
    804|             providerProfile,
>>  805|             Cipher.DECRYPT_MODE,
    806|             keyMaterial.encryptionKey(),
    807|             keyMaterial.initializationVector(),
   ---
    822|    * Length value.
    823|    */
>>  824|   private static Cipher initAeadCipher(
    825|       SecurityPolicyProfile profile,
    826|       ProviderProfile providerProfile,
   ---
   1065|         }
   1066| 
>> 1067|         throw new UaException(StatusCodes.Bad_CertificateInvalid, "expected RSA public key");
   1068|       }
   1069|       default -> throw unsupported(profile, "signature size");
   ---
```
## R010 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/AeadCipherUtil.java | 115 lines | kw_lines=15 | findings=[]
```
     14| import java.security.GeneralSecurityException;
     15| import java.security.spec.AlgorithmParameterSpec;
>>   16| import javax.crypto.Cipher;
     17| import javax.crypto.spec.GCMParameterSpec;
     18| import javax.crypto.spec.IvParameterSpec;
   ---
     26|  *
     27|  * <p>The caller supplies the OPC UA key, per-chunk nonce, and associated-data bytes for exactly one
>>   28|  * chunk. The returned {@link Cipher} is already initialized; callers should use it once and then
     29|  * discard it because AEAD policies require a fresh nonce for every encrypted chunk.
     30|  */
   ---
     37| 
     38|   /**
>>   39|    * Initializes an AES-GCM cipher for one SecureChannel chunk.
     40|    *
     41|    * @param providerProfile the resolved provider profile for the selected security policy.
   ---
>>   42|    * @param mode the JCA cipher mode, such as {@link Cipher#ENCRYPT_MODE} or {@link
     43|    *     Cipher#DECRYPT_MODE}.
     44|    * @param key the directional symmetric encryption key for the current token.
   ---
     45|    * @param nonce the 12-byte nonce built from the token id and AEAD sequence state.
   ---
     48|    * @throws UaException when the provider cannot create or initialize the cipher.
     49|    */
>>   50|   public static Cipher initAesGcm(
     51|       ProviderProfile providerProfile, int mode, byte[] key, byte[] nonce, ByteBuffer aad)
     52|       throws UaException {
   ---
     54|     return init(
     55|         providerProfile,
>>   56|         "AES/GCM/NoPadding",
     57|         "AES",
     58|         mode,
   ---
     59|         key,
   ---
     66|    *
     67|    * @param providerProfile the resolved provider profile for the selected security policy.
>>   68|    * @param mode the JCA cipher mode, such as {@link Cipher#ENCRYPT_MODE} or {@link
     69|    *     Cipher#DECRYPT_MODE}.
     70|    * @param key the directional symmetric encryption key for the current token.
   ---
     71|    * @param nonce the 12-byte nonce built from the token id and AEAD sequence state.
   ---
     74|    * @throws UaException when the provider cannot create or initialize the cipher.
     75|    */
>>   76|   public static Cipher initChaCha20Poly1305(
     77|       ProviderProfile providerProfile, int mode, byte[] key, byte[] nonce, ByteBuffer aad)
     78|       throws UaException {
   ---
     88|   }
     89| 
>>   90|   private static Cipher init(
     91|       ProviderProfile providerProfile,
     92|       String transformation,
   ---
     99| 
    100|     try {
>>  101|       Cipher cipher =
    102|           SecurityProviderSupport.withProviderProfile(
    103|               providerProfile,
   ---
>>  104|               transformation + " Cipher",
    105|               p -> Cipher.getInstance(transformation, p));
    106| 
   ---
    107|       cipher.init(mode, new SecretKeySpec(key, keyAlgorithm), parameterSpec);
   ---
```
## R011 | Nour833/StegoForge :: core/binary/_slack.py | 144 lines | kw_lines=2 | findings=[]
```
     14| from __future__ import annotations
     15| 
>>   16| import hashlib
     17| import struct
     18| 
   ---
     70|         raise ValueError(f"Slack area too large for a keyed embed ({total:,} bytes); use no key")
     71|     arr = np.concatenate([np.arange(start, end, dtype=np.int64) for start, end in regions])
>>   72|     seed = int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")
     73|     np.random.default_rng(seed).shuffle(arr)
     74|     return arr[:need]
   ---
```
## R012 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/CipherBlockChaining.java | 222 lines | kw_lines=4 | findings=[(75, 'QMIG-R12')]
```
     35| 
     36| /**
>>   37|  * This class represents ciphers in cipher block chaining (CBC) mode.
     38|  *
     39|  * <p>This mode is implemented independently of a particular cipher.
   ---
     70|      * Gets the name of this feedback mode.
     71|      *
>>   72|      * @return the string <code>CBC</code>
     73|      */
     74|     String getFeedback() {
   ---
>>   75|         return "CBC";   <<QMIG-R12
     76|     }
     77| 
   ---
    100|     /**
    101|      * Resets the iv to its original value.
>>  102|      * This is used when doFinal is called in the Cipher class, so that the
    103|      * cipher can be reused (with its original iv).
    104|      */
   ---
```
## R013 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/KeyAgreement.java | 684 lines | kw_lines=40 | findings=[]
```
     41|  * <p>
     42|  * The keys involved in establishing a shared secret are created by one of the
>>   43|  * key generators ({@code KeyPairGenerator} or
     44|  * {@code KeyGenerator}), a {@code KeyFactory}, or as a result from
     45|  * an intermediate phase of the key agreement protocol.
   ---
     58|  *
     59|  * <p> Every implementation of the Java platform is required to support the
>>   60|  * following standard {@code KeyAgreement} algorithm:
     61|  * <ul>
     62|  * <li>{@code DiffieHellman}</li>
   ---
     64|  * This algorithm is described in the <a href=
     65|  * "{@docRoot}/../specs/security/standard-names.html#keyagreement-algorithms">
>>   66|  * KeyAgreement section</a> of the
     67|  * Java Security Standard Algorithm Names Specification.
     68|  * Consult the release documentation for your implementation to see if any
   ---
     76|  */
     77| 
>>   78| public class KeyAgreement {
     79| 
     80|     private static final Debug debug =
   ---
>>   81|                         Debug.getInstance("jca", "KeyAgreement");
     82| 
     83|     private static final Debug pdebug =
   ---
    106| 
    107|     /**
>>  108|      * Creates a {@code KeyAgreement} object.
    109|      *
    110|      * @param keyAgreeSpi the delegate
   ---
    112|      * @param algorithm the algorithm
    113|      */
>>  114|     protected KeyAgreement(KeyAgreementSpi keyAgreeSpi, Provider provider,
    115|                            String algorithm) {
    116|         this.spi = keyAgreeSpi;
   ---
    120|     }
    121| 
>>  122|     private KeyAgreement(Service s, Iterator<Service> t, String algorithm) {
    123|         firstService = s;
    124|         serviceIterator = t;
   ---
    128| 
    129|     /**
>>  130|      * Returns the algorithm name of this {@code KeyAgreement} object.
    131|      *
    132|      * <p>This is the same name that was specified in one of the
   ---
    133|      * {@code getInstance} calls that created this
>>  134|      * {@code KeyAgreement} object.
    135|      *
    136|      * @return the algorithm name of this {@code KeyAgreement} object.
   ---
    137|      */
    138|     public final String getAlgorithm() {
   ---
    141| 
    142|     /**
>>  143|      * Returns a {@code KeyAgreement} object that implements the
    144|      * specified key agreement algorithm.
    145|      *
   ---
    146|      * <p> This method traverses the list of registered security providers,
    147|      * starting with the most preferred provider.
>>  148|      * A new {@code KeyAgreement} object encapsulating the
    149|      * {@code KeyAgreementSpi} implementation from the first
    150|      * provider that supports the specified algorithm is returned.
   ---
    163|      * @param algorithm the standard name of the requested key agreement
    164|      * algorithm.
>>  165|      * See the KeyAgreement section in the <a href=
    166|      * "{@docRoot}/../specs/security/standard-names.html#keyagreement-algorithms">
    167|      * Java Security Standard Algorithm Names Specification</a>
   ---
    168|      * for information about standard algorithm names.
    169|      *
>>  170|      * @return the new {@code KeyAgreement} object
    171|      *
    172|      * @throws NoSuchAlgorithmException if no {@code Provider} supports a
   ---
    178|      * @see java.security.Provider
    179|      */
>>  180|     public static final KeyAgreement getInstance(String algorithm)
    181|             throws NoSuchAlgorithmException {
    182|         Objects.requireNonNull(algorithm, "null algorithm name");
   ---
    183|         List<Service> services =
>>  184|                 GetInstance.getServices("KeyAgreement", algorithm);
    185|         // make sure there is at least one service from a signed provider
    186|         Iterator<Service> t = services.iterator();
   ---
    190|                 continue;
    191|             }
>>  192|             return new KeyAgreement(s, t, algorithm);
    193|         }
    194|         throw new NoSuchAlgorithmException
   ---
    197| 
    198|     /**
>>  199|      * Returns a {@code KeyAgreement} object that implements the
    200|      * specified key agreement algorithm.
    201|      *
   ---
>>  202|      * <p> A new {@code KeyAgreement} object encapsulating the
    203|      * {@code KeyAgreementSpi} implementation from the specified provider
    204|      * is returned.  The specified provider must be registered
   ---
    210|      * @param algorithm the standard name of the requested key agreement
    211|      * algorithm.
>>  212|      * See the KeyAgreement section in the <a href=
    213|      * "{@docRoot}/../specs/security/standard-names.html#keyagreement-algorithms">
    214|      * Java Security Standard Algorithm Names Specification</a>
   ---
    217|      * @param provider the name of the provider.
    218|      *
>>  219|      * @return the new {@code KeyAgreement} object
    220|      *
    221|      * @throws IllegalArgumentException if the {@code provider}
   ---
    233|      * @see java.security.Provider
    234|      */
>>  235|     public static final KeyAgreement getInstance(String algorithm,
    236|             String provider) throws NoSuchAlgorithmException,
    237|             NoSuchProviderException {
   ---
    238|         Objects.requireNonNull(algorithm, "null algorithm name");
    239|         Instance instance = JceSecurity.getInstance
>>  240|                 ("KeyAgreement", KeyAgreementSpi.class, algorithm, provider);
    241|         return new KeyAgreement((KeyAgreementSpi)instance.impl,
    242|                 instance.provider, algorithm);
   ---
    243|     }
   ---
    244| 
    245|     /**
>>  246|      * Returns a {@code KeyAgreement} object that implements the
    247|      * specified key agreement algorithm.
    248|      *
   ---
>>  249|      * <p> A new {@code KeyAgreement} object encapsulating the
    250|      * {@code KeyAgreementSpi} implementation from the specified
    251|      * provider is returned.  Note that the specified provider
   ---
    254|      * @param algorithm the standard name of the requested key agreement
    255|      * algorithm.
>>  256|      * See the KeyAgreement section in the <a href=
    257|      * "{@docRoot}/../specs/security/standard-names.html#keyagreement-algorithms">
    258|      * Java Security Standard Algorithm Names Specification</a>
   ---
    261|      * @param provider the provider.
    262|      *
>>  263|      * @return the new {@code KeyAgreement} object
    264|      *
    265|      * @throws IllegalArgumentException if the {@code provider}
   ---
    274|      * @see java.security.Provider
    275|      */
>>  276|     public static final KeyAgreement getInstance(String algorithm,
    277|             Provider provider) throws NoSuchAlgorithmException {
    278|         Objects.requireNonNull(algorithm, "null algorithm name");
   ---
    279|         Instance instance = JceSecurity.getInstance
>>  280|                 ("KeyAgreement", KeyAgreementSpi.class, algorithm, provider);
    281|         return new KeyAgreement((KeyAgreementSpi)instance.impl,
    282|                 instance.provider, algorithm);
   ---
    283|     }
   ---
    302|                 int w = --warnCount;
    303|                 if (w >= 0) {
>>  304|                     debug.println("KeyAgreement.init() not first method "
    305|                         + "called, disabling delayed provider selection");
    306|                     if (w == 0) {
   ---
    419| 
    420|     /**
>>  421|      * Returns the provider of this {@code KeyAgreement} object.
    422|      *
    423|      * @return the provider of this {@code KeyAgreement} object
   ---
    424|      */
    425|     public final Provider getProvider() {
   ---
    487| 
    488|         if (!skipDebug && pdebug != null) {
>>  489|             pdebug.println("KeyAgreement." + algorithm + " algorithm from: " +
    490|                 getProviderName());
    491|         }
   ---
    553| 
    554|         if (!skipDebug && pdebug != null) {
>>  555|             pdebug.println("KeyAgreement." + algorithm + " algorithm from: " +
    556|                 getProviderName());
    557|         }
   ---
    587|      * Generates the shared secret and returns it in a new buffer.
    588|      *
>>  589|      * <p>This method resets this {@code KeyAgreement} object to the state that
    590|      * it was in after the most recent call to one of the {@code init} methods.
    591|      * After a call to {@code generateSecret}, the object can be reused for
   ---
    617|      * In this case, this call should be repeated with a larger output buffer.
    618|      *
>>  619|      * <p>This method resets this {@code KeyAgreement} object to the state that
    620|      * it was in after the most recent call to one of the {@code init} methods.
    621|      * After a call to {@code generateSecret}, the object can be reused for
   ---
    651|      * object of the specified algorithm.
    652|      *
>>  653|      * <p>This method resets this {@code KeyAgreement} object to the state that
    654|      * it was in after the most recent call to one of the {@code init} methods.
    655|      * After a call to {@code generateSecret}, the object can be reused for
   ---
```
## R014 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureUtil.java | 554 lines | kw_lines=16 | findings=[(117, 'QMIG-R08'), (149, 'QMIG-R08'), (247, 'QMIG-R08'), (314, 'QMIG-R08'), (431, 'QMIG-R08'), (432, 'QMIG-R08'), (433, 'QMIG-R08'), (466, 'QMIG-R08'), (488, 'QMIG-R08'), (493, 'QMIG-R08')]
```
     34| import java.util.Locale;
     35| 
>>   36| import sun.security.rsa.RSAUtil;
     37| import jdk.internal.access.SharedSecrets;
     38| import sun.security.x509.AlgorithmId;
   ---
    115|             }
    116| 
>>  117|             if (sigName.contains("RSA")) {   <<QMIG-R08
    118|                 paramSpec = RSAUtil.getParamSpec(params);
    119|             } else if (sigName.contains("ECDSA")) {
   ---
    120|                 try {
    121|                     paramSpec = params.getParameterSpec(ECParameterSpec.class);
   ---
    147|         if (paramBytes != null) {
    148|             sigName = checkName(sigName);
>>  149|             if (sigName.contains("RSA")) {   <<QMIG-R08
    150|                 AlgorithmParameters params =
    151|                     createAlgorithmParameters(sigName, paramBytes);
   ---
    152|                 paramSpec = RSAUtil.getParamSpec(params);
>>  153|             } else if (sigName.contains("ECDSA")) {
    154|                 // Some certificates have params in an ECDSA algorithmID.
    155|                 // According to RFC 3279 2.2.3 and RFC 5758 3.2,
   ---
    156|                 // they are useless and should be ignored.
   ---
    265|      * "DIGESTwithENCRYPTIONandWHATEVER" format.
    266|      *
>>  267|      * It's OK to return "SHA1" instead of "SHA-1".
    268|      */
    269|     public static String extractDigestAlgFromDwithE(String signatureAlgorithm) {
   ---
    297|                 keyAlgorithm = signatureAlgorithm.substring(with + 4);
    298|             }
>>  299|             if (keyAlgorithm.equalsIgnoreCase("ECDSA")) {
    300|                 keyAlgorithm = "EC";
    301|             }
   ---
    345|                    InvalidKeyException{
    346|         Signature sigEngine = (provider == null || provider.isEmpty())
>>  347|                 ? Signature.getInstance(sigAlg)
    348|                 : Signature.getInstance(sigAlg, provider);
    349|         return autoInitInternal(sigAlg, key, sigEngine);
   ---
    350|     }
   ---
    360|             throws NoSuchAlgorithmException, InvalidKeyException{
    361|         Signature sigEngine = (provider == null)
>>  362|                 ? Signature.getInstance(sigAlg)
    363|                 : Signature.getInstance(sigAlg, provider);
    364|         return autoInitInternal(sigAlg, key, sigEngine);
   ---
    365|     }
   ---
    431|             case "RSASSA-PSS" -> {   <<QMIG-R08
    432|                 if (!kAlg.equals("RSASSA-PSS")   <<QMIG-R08
>>  433|                         && !kAlg.equals("RSA")) {   <<QMIG-R08
    434|                     throw new IllegalArgumentException(
    435|                             "key algorithm not compatible with signature algorithm");
   ---
    464|             default -> {
    465|                 if (sAlg.contains("WITH")) {
>>  466|                     if ((sAlg.endsWith("WITHRSA") && !kAlg.equals("RSA")) ||   <<QMIG-R08
    467|                             (sAlg.endsWith("WITHECDSA") && !kAlg.equals("EC")) ||
    468|                             (sAlg.endsWith("WITHDSA") && !kAlg.equals("DSA"))) {
   ---
    486|         return switch (kAlg) {
    487|             case "DSA" -> "SHA256withDSA";
>>  488|             case "RSA" -> ifcFfcStrength(KeyUtil.getKeySize(k)) + "withRSA";   <<QMIG-R08
    489|             case "EC" -> ecStrength(KeyUtil.getKeySize(k)) + "withECDSA";
    490|             case "EDDSA" -> k instanceof EdECPrivateKey
   ---
    537|     /**
    538|      * Return the default message digest algorithm based on both the
>>  539|      * security strength of the specified IFC/FFC key size, i.e. RSA,
    540|      * RSASSA-PSS, and the recommendation from NIST CNSA, e.g. use SHA-384
    541|      * and min 3072-bit.
   ---
```
## R015 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/CurveDB.java | 716 lines | kw_lines=1 | findings=[(249, 'QMIG-R09'), (258, 'QMIG-R02'), (267, 'QMIG-R09'), (276, 'QMIG-R09')]
```
    256|             1);
    257| 
>>  258|         add(KnownOIDs.secp256r1, PD,   <<QMIG-R02
    259|             "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
    260|             "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
   ---
```
## R016 | mhostetter/galois :: scripts/create_conway_polys_database.py | 112 lines | kw_lines=2 | findings=[]
```
      5| from __future__ import annotations
      6| 
>>    7| import hashlib
      8| import os
      9| import sqlite3
   ---
     22| 
     23|     # Verify the document is the same as expected
>>   24|     sha256 = hashlib.sha256()
     25|     sha256.update(content)
     26|     assert sha256.hexdigest() == "012114e531cdde43b2b1f064c3f2f548ecc755e08b82971ce9ccbeeb652dc159"
   ---
```
## R017 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/Key.java | 158 lines | kw_lines=4 | findings=[]
```
     37|  * <P>This is the key algorithm for that key. The key algorithm is usually
     38|  * an encryption or asymmetric operation algorithm (such as DSA or
>>   39|  * RSA), which will work with those algorithms and with related
     40|  * algorithms (such as MD5 with RSA, SHA-1 with RSA, Raw DSA, etc.)
     41|  * The name of the algorithm of a key is obtained using the
   ---
     42|  * {@link #getAlgorithm() getAlgorithm} method.
   ---
     90|  * @see PrivateKey
     91|  * @see KeyPair
>>   92|  * @see KeyPairGenerator
     93|  * @see KeyFactory
     94|  * @see KeyRep
   ---
    120|      * example, "DSA" would indicate that this key is a DSA key.
    121|      * See the key related sections (KeyFactory, KeyGenerator,
>>  122|      * KeyPairGenerator, and SecretKeyFactory) in the <a href=
    123|      * "{@docRoot}/../specs/security/standard-names.html">
    124|      * Java Security Standard Algorithm Names Specification</a>
   ---
```
## R018 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/x509/KeyIdentifier.java | 154 lines | kw_lines=6 | findings=[(95, 'QMIG-R04')]
```
     28| import java.io.IOException;
     29| import java.security.PublicKey;
>>   30| import java.security.MessageDigest;
     31| import java.security.NoSuchAlgorithmException;
     32| 
   ---
     67|      * the public key are:
     68|      * <ol>
>>   69|      * <li>The keyIdentifier is composed of the 160-bit SHA-1 hash of the
     70|      * value of the BIT STRING subjectPublicKey (excluding the tag,
     71|      * length, and number of unused bits).
   ---
     73|      * <li>The keyIdentifier is composed of a four bit type field with
     74|      * the value 0100 followed by the least significant 60 bits of the
>>   75|      * SHA-1 hash of the value of the BIT STRING subjectPublicKey.
     76|      * </ol>
     77|      * <p>This method supports method 1.
   ---
     91|         byte[] key = algAndKey.data.getUnalignedBitString().toByteArray();
     92| 
>>   93|         MessageDigest md;
     94|         try {
     95|             md = MessageDigest.getInstance("SHA1");   <<QMIG-R04
   ---
     96|         } catch (NoSuchAlgorithmException e3) {
     97|             throw new IOException("SHA1 not supported");
   ---
     98|         }
     99|         md.update(key);
   ---
```
## R019 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/channel/SecurityKeyset.java | 83 lines | kw_lines=3 | findings=[]
```
     20|  * @param channelId the SecureChannelId (unsigned 32-bit, carried as long).
     21|  * @param tokenId the SecurityTokenId (unsigned 32-bit, carried as long).
>>   22|  * @param clientEncryptionKey the client-to-server AES encryption key.
     23|  * @param clientInitializationVector the client-to-server initialization vector.
     24|  * @param serverEncryptionKey the server-to-client AES encryption key.
   ---
     25|  * @param serverInitializationVector the server-to-client initialization vector.
     26|  * @param signatureSize the HMAC output length in bytes (20 for SHA-1, 32 for SHA-256).
   ---
     27|  */
     28| public record SecurityKeyset(
   ---
```
## R020 | qi4L/JYso :: src/main/java/com/qi4l/JYso/controllers/utils/JNDIUtils.java | 39 lines | kw_lines=5 | findings=[(11, 'QMIG-R12'), (26, 'QMIG-R12')]
```
      1| package com.qi4l.JYso.controllers.utils;
      2| 
>>    3| import javax.crypto.Cipher;
      4| import javax.crypto.spec.IvParameterSpec;
      5| import javax.crypto.spec.SecretKeySpec;
   ---
      8| 
      9| public class JNDIUtils {
>>   10|     private static final String ALGORITHM = "AES";
     11|     private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";   <<QMIG-R12
     12|     private static final int KEY_SIZE = 16;
   ---
     13| 
   ---
     24|         IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
     25| 
>>   26|         Cipher cipher = Cipher.getInstance(TRANSFORMATION);   <<QMIG-R12
     27|         cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivSpec);
     28| 
   ---
     29|         byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
   ---
```
## R021 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java | 652 lines | kw_lines=8 | findings=[]
```
     19| import static org.eclipse.milo.opcua.stack.core.security.SecurityPolicyProfile.AuthAxis.ED448;
     20| import static org.eclipse.milo.opcua.stack.core.security.SecurityPolicyProfile.AuthAxis.NONE;
>>   21| import static org.eclipse.milo.opcua.stack.core.security.SecurityPolicyProfile.AuthAxis.RSA_PKCS1_SHA1;
     22| import static org.eclipse.milo.opcua.stack.core.security.SecurityPolicyProfile.AuthAxis.RSA_PKCS1_SHA256;
     23| import static org.eclipse.milo.opcua.stack.core.security.SecurityPolicyProfile.AuthAxis.RSA_PSS_SHA256;
   ---
    115|         profile(
    116|             SecurityPolicy.Basic128Rsa15,
>>  117|             RSA_PKCS1_SHA1,
    118|             List.of(
    119|                 NodeIds.RsaSha256ApplicationCertificateType,
   ---
    141|         profile(
    142|             SecurityPolicy.Basic256,
>>  143|             RSA_PKCS1_SHA1,
    144|             List.of(
    145|                 NodeIds.RsaSha256ApplicationCertificateType,
   ---
    238|     // agreement, and AEAD chunk protection as explicit profile axes. This prevents similarly sized
    239|     // families from being interchanged. NIST and Brainpool use x||y ECDH encodings.
>>  240|     // Curve25519/Curve448 use EdDSA certificates but XDH nonce-field public keys. RSA-DH uses RSA
    241|     // certificates with ffdhe3072 nonce-field public values. The profile also selects the AEAD
    242|     // encryption-key size and HKDF hash.
   ---
    289|             true));
    290| 
>>  291|     // NIST P-384 policies are ECC B profiles. They use NIST P-384 ECDSA certificates and
    292|     // P-384 ECDH ephemeral public keys encoded as 96-byte x||y values. The profile tuple follows
    293|     // the NIST P-384 certificate identity even where published registry metadata is inconsistent,
   ---
    341|             true));
    342| 
>>  343|     // Brainpool P-256 policies are ECC A profiles. They require Brainpool P-256r1 ECDSA
    344|     // certificates and P-256r1 ECDH ephemeral public keys encoded as 64-byte x||y values.
    345|     register(
   ---
    490|             true));
    491| 
>>  492|     // Brainpool P-384 policies are ECC B profiles. They use Brainpool P-384r1 ECDSA certificates
    493|     // and P-384r1 ECDH ephemeral public keys encoded as 96-byte x||y values, HKDF-SHA-384, and
    494|     // 256-bit AEAD encryption keys.
   ---
    541|             true));
    542| 
>>  543|     // RSA-DH policies use RSA application certificates for OpenSecureChannel authentication but
    544|     // exchange RFC 7919 ffdhe3072 ephemeral public values in ClientNonce/ServerNonce. OPN chunks
    545|     // are signed only; ordinary service chunks use the same AEAD chunk-protection paths as the
   ---
```
## R022 | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/BesuCommand.java | 3499 lines | kw_lines=7 | findings=[]
```
    101| import org.hyperledger.besu.controller.BesuController;
    102| import org.hyperledger.besu.controller.BesuControllerBuilder;
>>  103| import org.hyperledger.besu.crypto.Blake2bfMessageDigest;
    104| import org.hyperledger.besu.crypto.KeyPair;
    105| import org.hyperledger.besu.crypto.KeyPairUtil;
   ---
>>  106| import org.hyperledger.besu.crypto.SECP256R1;
    107| import org.hyperledger.besu.crypto.SignatureAlgorithmFactory;
    108| import org.hyperledger.besu.cryptoservices.KeyPairSecurityModule;
   ---
   1622| 
   1623|     if (unstableNativeLibraryOptions.getNativeBlake2bf()
>> 1624|         && Blake2bfMessageDigest.Blake2bfDigest.isNative()) {
   1625|       logger.info("Using the native implementation of the blake2bf algorithm");
   1626|     } else {
   ---
>> 1627|       Blake2bfMessageDigest.Blake2bfDigest.disableNative();
   1628|       logger.info("Using the Java implementation of the blake2bf algorithm");
   1629|     }
   ---
   1634|     } else {
   1635|       P256VerifyPrecompiledContract.disableNativeBoringSSL();
>> 1636|       if (SECP256R1.isNativeAvailable()) {
   1637|         logger.info("Using the native secp256r1 signature algorithm implementation of p256verify");
   1638|       } else {
   ---
   1639|         logger.info("Using the Java secp256r1 implementation of p256verify");
   ---
   1640|       }
   1641|     }
   ---
```
## R023 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/tools/keytool/Resources_es.java | 484 lines | kw_lines=1 | findings=[]
```
    458|         {"unknown.size.1", "clave %s de tama\u00F1o desconocido"},
    459|         {".PATTERN.printX509Cert.with.weak",
>>  460|                 "Propietario: {0}\nEmisor: {1}\nN\u00FAmero de serie: {2}\nV\u00E1lido desde: {3} hasta: {4}\nHuellas digitales del certificado:\n\t SHA1: {5}\n\t SHA256: {6}\nNombre del algoritmo de 
    461|         {"PKCS.10.with.weak",
    462|                 "Solicitud de certificado PKCS #10 (Versi\u00F3n 1.0)\nAsunto: %1$s\nFormato: %2$s\nClave p\u00FAblica: %3$s\nAlgoritmo de firma: %4$s\n"},
   ---
```
## R024 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccKeyAgreementUtil.java | 520 lines | kw_lines=23 | findings=[(69, 'QMIG-R02'), (82, 'QMIG-R09'), (414, 'QMIG-R09')]
```
     16| import java.security.GeneralSecurityException;
     17| import java.security.KeyPair;
>>   18| import java.security.KeyPairGenerator;
     19| import java.security.PrivateKey;
     20| import java.security.Provider;
   ---
     21| import java.security.PublicKey;
>>   22| import java.security.spec.ECGenParameterSpec;
     23| import java.util.Arrays;
     24| import javax.crypto.KeyAgreement;
   ---
     25| import javax.crypto.Mac;
     26| import org.eclipse.milo.opcua.stack.core.StatusCodes;
   ---
     34|  * Key-agreement and AEAD derivation helpers for enhanced SecureChannel setup.
     35|  *
>>   36|  * <p>For ECC and RSA-DH policies, the OpenSecureChannel {@code ClientNonce} and {@code ServerNonce}
     37|  * fields carry ephemeral public keys instead of random nonce bytes. Callers generate an ephemeral
     38|  * key pair, encode the public key, decode the peer's public key, compute a shared secret, and then
   ---
     44|  * maps those protocol directions onto local encryption and decryption roles.
     45|  *
>>   46|  * <p>The profile selects both the key-agreement family and the HKDF hash. P-256 profile families,
     47|  * X25519, and ffdhe3072 derive key material with HKDF-SHA-256; P-384 profile families and X448
     48|  * derive the same directional fields with HKDF-SHA-384. Callers should pass the negotiated {@link
   ---
     58| 
     59|   /**
>>   60|    * Generate an ephemeral NIST P-256 ECDH key pair.
     61|    *
     62|    * @param providerProfile the provider profile to use.
   ---
>>   63|    * @return an ephemeral P-256 key pair.
     64|    * @throws UaException if the key generation fails.
     65|    */
   ---
     67|       throws UaException {
     68| 
>>   69|     return generateEcKeyPair(providerProfile, "secp256r1");   <<QMIG-R02
     70|   }
     71| 
   ---
    122| 
    123|     try {
>>  124|       KeyPairGenerator generator =
    125|           SecurityProviderSupport.withProviderProfile(
    126|               providerProfile,
   ---
>>  127|               "X25519 KeyPairGenerator",
    128|               p -> KeyPairGenerator.getInstance("X25519", p));
    129| 
   ---
    130|       return generator.generateKeyPair();
   ---
    145| 
    146|     try {
>>  147|       KeyPairGenerator generator =
    148|           SecurityProviderSupport.withProviderProfile(
    149|               providerProfile,
   ---
>>  150|               "X448 KeyPairGenerator",
    151|               p -> KeyPairGenerator.getInstance("X448", p));
    152| 
   ---
    153|       return generator.generateKeyPair();
   ---
    158| 
    159|   /**
>>  160|    * Compute a P-256 ECDH shared secret.
    161|    *
    162|    * @param providerProfile the provider profile to use.
   ---
    284|    *
    285|    * <p>This entry point is retained for callers that are already on the ECC helper path. New shared
>>  286|    * SecureChannel strategy code that also handles RSA-DH should call {@link #deriveAeadKeyMaterial}
    287|    * so the method name matches the wider set of supported key-agreement families.
    288|    */
   ---
    304|    * length, a direction label, and both ephemeral public keys in the order required for that
    305|    * direction. The same salt bytes are also used as HKDF {@code info}, matching the OPC UA
>>  306|    * SecureChannel derivation rules for ECC and RSA-DH AEAD profiles. Initial tokens use the fresh
    307|    * shared secret as the input key material. Renewed tokens use the Part 6 renewal material derived
    308|    * from the current token and the fresh shared secret.
   ---
    388| 
    389|     try {
>>  390|       KeyAgreement keyAgreement =
    391|           SecurityProviderSupport.withProviderProfile(
    392|               providerProfile,
   ---
>>  393|               transformation + " KeyAgreement",
    394|               p -> KeyAgreement.getInstance(transformation, p));
    395| 
   ---
    396|       keyAgreement.init(privateKey);
   ---
    410| 
    411|     try {
>>  412|       KeyPairGenerator generator =
    413|           SecurityProviderSupport.withProviderProfile(
    414|               providerProfile, "EC KeyPairGenerator", p -> KeyPairGenerator.getInstance("EC", p));   <<QMIG-R09
   ---
    415| 
    416|       generator.initialize(new ECGenParameterSpec(curveName));
   ---
    417| 
    418|       return generator.generateKeyPair();
   ---
```
## R025 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/PShaUtil.java | 86 lines | kw_lines=6 | findings=[(36, 'QMIG-R04')]
```
     20|  *
     21|  * <pre>
>>   22|  * <b>P_SHA-1(secret, seed)</b> =
     23|  * HMAC_SHA-1(secret, A(1) + seed) +
     24|  * HMAC_SHA-1(secret, A(2) + seed) +
   ---
     25|  * HMAC_SHA-1(secret, A(3) + seed) + ...
   ---
     26|  * <i>Where + indicates concatenation.</i>
   ---
     27|  * <br>
   ---
     28|  * A() is defined as:
     29|  * A(0) = seed
>>   30|  * A(i) = HMAC_SHA-1(secret, A(i-1))
     31|  * </pre>
     32|  */
   ---
     34| 
     35|   public static byte[] createPSha1Key(byte[] secret, byte[] seed, int offset, int length) {
>>   36|     return createKey("HmacSHA1", secret, seed, offset, length);   <<QMIG-R04
     37|   }
     38| 
   ---
```
## R026 | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/libp2p/LibP2PPrivateKeyLoader.java | 75 lines | kw_lines=1 | findings=[(55, 'QMIG-R09'), (65, 'QMIG-R09')]
```
     52|             value ->
     53|                 switch (value) {
>>   54|                   case ECDSA -> unmarshalEcdsaPrivateKey(privKeyBytes.toArrayUnsafe());
     55|                   case SECP256K1 -> unmarshalSecp256k1PrivateKey(privKeyBytes.toArrayUnsafe());   <<QMIG-R09
     56|                 })
   ---
```
## R027 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/DigestBase.java | 245 lines | kw_lines=4 | findings=[]
```
     26| package sun.security.provider;
     27| 
>>   28| import java.security.MessageDigestSpi;
     29| import java.security.DigestException;
     30| import java.security.ProviderException;
   ---
     51|  * @author  Andreas Sterbenz
     52|  */
>>   53| abstract class DigestBase extends MessageDigestSpi implements Cloneable {
     54| 
     55|     // one element byte array, temporary storage for update(byte)
   ---
     65|     // buffer to store partial blocks, blockSize bytes large
     66|     // Subclasses should not access this array directly except possibly in their
>>   67|     // implDigest() method. See MD5.java as an example.
     68|     byte[] buffer;
     69|     // offset into buffer
   ---
    233|     }
    234| 
>>  235|     // padding used for the MD5, and SHA-* message digests
    236|     static final byte[] padding;
    237| 
   ---
```
## R028 | lschoe/mpyc :: demos/.config/generate-certificates.py | 106 lines | kw_lines=2 | findings=[(19, 'QMIG-R08'), (89, 'QMIG-R01')]
```
     10| from datetime import datetime, timezone
     11| from cryptography.hazmat.primitives.hashes import SHA256
>>   12| from cryptography.hazmat.primitives.asymmetric import rsa
     13| from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
     14| from cryptography import x509
   ---
     17| def create_key(bits):
     18|     """Create a public/private key pair."""
>>   19|     key = rsa.generate_private_key(65537, bits)   <<QMIG-R08
     20|     return key
     21| 
   ---
```
## R029 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/common/security/SecretEquals.java | 45 lines | kw_lines=4 | findings=[]
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| 
      6| /**
   ---
     10|  * 特征被 timing 攻击利用推断前缀。</p>
     11|  *
>>   12|  * <p>实现层统一 UTF-8 编码到 {@code byte[]} 后调用 {@link MessageDigest#isEqual(byte[], byte[])}
     13|  * ——该方法在 JDK 6+ 即保证线性时间不短路（即使长度不等也是返回 false 而非抛异常）。
     14|  * null 被视为空数组，与非 null / 非空比较结果为 false。</p>
   ---
     34|         byte[] ba = (a == null) ? new byte[0] : a.getBytes(StandardCharsets.UTF_8);
     35|         byte[] bb = (b == null) ? new byte[0] : b.getBytes(StandardCharsets.UTF_8);
>>   36|         return MessageDigest.isEqual(ba, bb);
     37|     }
     38| 
   ---
     41|         if (a == null) a = new byte[0];
     42|         if (b == null) b = new byte[0];
>>   43|         return MessageDigest.isEqual(a, b);
     44|     }
     45| }
   ---
```
## R030 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/spec/OAEPParameterSpec.java | 183 lines | kw_lines=6 | findings=[(108, 'QMIG-R04')]
```
     37|  * <pre>
     38|  * RSAES-OAEP-params ::= SEQUENCE {
>>   39|  *   hashAlgorithm      [0] HashAlgorithm     DEFAULT sha1,
     40|  *   maskGenAlgorithm   [1] MaskGenAlgorithm  DEFAULT mgf1SHA1,
     41|  *   pSourceAlgorithm   [2] PSourceAlgorithm  DEFAULT pSpecifiedEmpty
   ---
     42|  * }
   ---
     53|  *
     54|  * OAEP-PSSDigestAlgorithms    ALGORITHM-IDENTIFIER ::= {
>>   55|  *   { OID id-sha1       PARAMETERS NULL }|
     56|  *   { OID id-sha224     PARAMETERS NULL }|
     57|  *   { OID id-sha256     PARAMETERS NULL }|
   ---
     88| 
     89|     /**
>>   90|      * The OAEP parameter set with all default values, i.e. "SHA-1" as message
     91|      * digest algorithm, "MGF1" as mask generation function (mgf) algorithm,
     92|      * {@code MGF1ParameterSpec.SHA1} as parameters for the mask generation
   ---
     93|      * function, and {@code PSource.PSpecified.DEFAULT} as the source of the
     94|      * encoding input.
   ---
    106|     @Deprecated(since="19")
    107|     public static final OAEPParameterSpec DEFAULT = new OAEPParameterSpec(
>>  108|             "SHA-1", "MGF1", MGF1ParameterSpec.SHA1,   <<QMIG-R04
    109|             PSource.PSpecified.DEFAULT);
    110| 
   ---
```
## R031 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/JceSecurityManager.java | 273 lines | kw_lines=1 | findings=[]
```
    225|     }
    226| 
>>  227|     // Only used by javax.crypto.Cipher constructor to disallow Cipher
    228|     // objects being constructed by untrusted code (See bug 4341369 &
    229|     // 4334690 for more info).
   ---
```
## R032 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/DigestInputStream.java | 196 lines | kw_lines=11 | findings=[]
```
     47|  *
     48|  * <p>Note that digest objects can compute only one digest (see
>>   49|  * {@link MessageDigest}),
     50|  * so that in order to compute intermediate digests, a caller should
     51|  * retain a handle onto the digest object, and clone it for each
   ---
     62|  *      {@code reset}, then the message digest is updated again.
     63|  *
>>   64|  * @see MessageDigest
     65|  *
     66|  * @see DigestOutputStream
   ---
     80|      * The message digest associated with this stream.
     81|      */
>>   82|     protected MessageDigest digest;
     83| 
     84|     /**
   ---
     90|      * @param digest the message digest to associate with this stream.
     91|      */
>>   92|     public DigestInputStream(InputStream stream, MessageDigest digest) {
     93|         super(stream);
     94|         setMessageDigest(digest);
   ---
     95|     }
     96| 
   ---
     99|      *
    100|      * @return the message digest associated with this stream.
>>  101|      * @see #setMessageDigest(java.security.MessageDigest)
    102|      */
    103|     public MessageDigest getMessageDigest() {
   ---
    104|         return digest;
    105|     }
   ---
    109|      *
    110|      * @param digest the message digest to be associated with this stream.
>>  111|      * @see #getMessageDigest()
    112|      */
    113|     public void setMessageDigest(MessageDigest digest) {
   ---
    114|         this.digest = digest;
    115|     }
   ---
    127|      * @throws    IOException if an I/O error occurs.
    128|      *
>>  129|      * @see MessageDigest#update(byte)
    130|      */
    131|     public int read() throws IOException {
   ---
    164|      * @throws    IOException if an I/O error occurs.
    165|      *
>>  166|      * @see MessageDigest#update(byte[], int, int)
    167|      */
    168|     public int read(byte[] b, int off, int len) throws IOException {
   ---
```
## R033 | Nour833/StegoForge :: core/document/linguistic.py | 232 lines | kw_lines=2 | findings=[]
```
      7| from __future__ import annotations
      8| 
>>    9| import hashlib
     10| import json
     11| import logging
   ---
    173|     def _position_tiebreak(key: str | None, index: int) -> int:
    174|         seed = (key or "stegoforge").encode("utf-8")
>>  175|         digest = hashlib.sha256(seed + b":" + str(index).encode("ascii")).digest()
    176|         return int.from_bytes(digest[:8], "big")
    177| 
   ---
```
## R034 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/OutputFeedback.java | 224 lines | kw_lines=1 | findings=[]
```
    106|     /**
    107|      * Resets the iv to its original value.
>>  108|      * This is used when doFinal is called in the Cipher class, so that the
    109|      * cipher can be reused (with its original iv).
    110|      */
   ---
```
## R035 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/x509/KeyUsageExtension.java | 299 lines | kw_lines=1 | findings=[]
```
     36|  * signature, certificate signing) of the key contained in the certificate.
     37|  * The usage restriction might be employed when a multipurpose key is to be
>>   38|  * restricted (e.g., when an RSA key should be used only for signing or only
     39|  * for key encipherment).
     40|  *
   ---
```
## R036 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/agent/graph/guard/ToolLoopGuard.java | 252 lines | kw_lines=2 | findings=[]
```
      7| 
      8| import java.nio.charset.StandardCharsets;
>>    9| import java.security.MessageDigest;
     10| import java.util.ArrayList;
     11| import java.util.HashMap;
   ---
    238|     private static String hash(String text) {
    239|         try {
>>  240|             MessageDigest digest = MessageDigest.getInstance("SHA-256");
    241|             byte[] bytes = digest.digest((text == null ? "" : text).getBytes(StandardCharsets.UTF_8));
    242|             StringBuilder sb = new StringBuilder(24);
   ---
```
## R037 | badkeys/badkeys :: badkeys/jwk.py | 69 lines | kw_lines=3 | findings=[(7, 'QMIG-R02'), (7, 'QMIG-R09'), (28, 'QMIG-R08'), (32, 'QMIG-R08')]
```
      5| 
      6| # See https://www.iana.org/assignments/jose/jose.xhtml
>>    7| VALIDCURVES = ["P-256", "P-384", "P-521", "Ed25519", "Ed448", "X25519", "X448", "secp256k1"]   <<QMIG-R02,QMIG-R09
      8| 
      9| 
   ---
     26|         return {"type": "unparseable", "results": {}}
     27|     try:
>>   28|         if key["kty"] == "RSA":   <<QMIG-R08
     29|             if "n" not in key or "e" not in key or key["n"] == "" or key["e"] == "" \
     30|                or not isinstance(key["n"], str) or not isinstance(key["e"], str):
   ---
     31|                 return {"type": "unparseable", "results": {}}
>>   32|             r["type"] = "rsa"   <<QMIG-R08
     33|             r["n"] = _ub64toint(key["n"])
     34|             r["e"] = _ub64toint(key["e"])
   ---
```
## R038 | wbond/asn1crypto :: asn1crypto/crl.py | 535 lines | kw_lines=8 | findings=[(523, 'QMIG-R04')]
```
     12| from __future__ import unicode_literals, division, absolute_import, print_function
     13| 
>>   14| import hashlib
     15| 
     16| from .algos import SignedDigestAlgorithm
   ---
    302|     _issuer_cert_urls = None
    303|     _delta_crl_distribution_points = None
>>  304|     _sha1 = None
    305|     _sha256 = None
    306| 
   ---
    514| 
    515|     @property
>>  516|     def sha1(self):
    517|         """
    518|         :return:
   ---
>>  519|             The SHA1 hash of the DER-encoded bytes of this certificate list
    520|         """
    521| 
   ---
>>  522|         if self._sha1 is None:
    523|             self._sha1 = hashlib.sha1(self.dump()).digest()   <<QMIG-R04
    524|         return self._sha1
   ---
    525| 
   ---
    526|     @property
   ---
    532| 
    533|         if self._sha256 is None:
>>  534|             self._sha256 = hashlib.sha256(self.dump()).digest()
    535|         return self._sha256
   ---
```
## R039 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/Mac.java | 691 lines | kw_lines=1 | findings=[]
```
     57|  * the following standard {@code Mac} algorithms:
     58|  * <ul>
>>   59|  * <li>{@code HmacSHA1}</li>
     60|  * <li>{@code HmacSHA256}</li>
     61|  * </ul>
   ---
```
## R040 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/FeedbackCipher.java | 205 lines | kw_lines=3 | findings=[]
```
    115|     /**
    116|      * Resets the iv to its original value.
>>  117|      * This is used when doFinal is called in the Cipher class, so that the
    118|      * cipher can be reused (with its original iv).
    119|      */
   ---
    128|      * <code>cipherOffset</code>.
    129|      *
>>  130|      * <p>The subclass that implements Cipher should ensure that
    131|      * <code>init</code> has been called before this method is called.
    132|      *
   ---
    169|      * <code>plainOffset</code>.
    170|      *
>>  171|      * <p>The subclass that implements Cipher should ensure that
    172|      * <code>init</code> has been called before this method is called.
    173|      *
   ---
```
## R041 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacMD5KeyGenerator.java | 119 lines | kw_lines=4 | findings=[(114, 'QMIG-R05')]
```
     36| 
     37| /**
>>   38|  * This class generates a secret key for use with the HMAC-MD5 algorithm.
     39|  *
     40|  * @author Jan Luehe
   ---
     77|     {
     78|         throw new InvalidAlgorithmParameterException
>>   79|             ("HMAC-MD5 key generation does not take any parameters");
     80|     }
     81| 
   ---
     99| 
    100|     /**
>>  101|      * Generates an HMAC-MD5 key.
    102|      *
    103|      * @return the new HMAC-MD5 key
   ---
    104|      */
    105|     protected SecretKey engineGenerateKey() {
   ---
```
## R042 | wbond/asn1crypto :: asn1crypto/algos.py | 1341 lines | kw_lines=95 | findings=[(110, 'QMIG-R04'), (134, 'QMIG-R05'), (135, 'QMIG-R04'), (199, 'QMIG-R04'), (209, 'QMIG-R04'), (234, 'QMIG-R08'), (235, 'QMIG-R04'), (235, 'QMIG-R08'), (238, 'QMIG-R08'), (239, 'QMIG-R04'), (239, 'QMIG-R08'), (240, 'QMIG-R08'), (241, 'QMIG-R08'), (242, 'QMIG-R08'), (243, 'QMIG-R08'), (244, 'QMIG-R08'), (245, 'QMIG-R04'), (246, 'QMIG-R04'), (247, 'QMIG-R04'), (253, 'QMIG-R04'), (272, 'QMIG-R08'), (279, 'QMIG-R04'), (294, 'QMIG-R08'), (295, 'QMIG-R08'), (296, 'QMIG-R08'), (297, 'QMIG-R04'), (298, 'QMIG-R04'), (299, 'QMIG-R04'), (299, 'QMIG-R08'), (302, 'QMIG-R08'), (305, 'QMIG-R08'), (308, 'QMIG-R08'), (311, 'QMIG-R08'), (327, 'QMIG-R04'), (347, 'QMIG-R08'), (352, 'QMIG-R05'), (352, 'QMIG-R08'), (353, 'QMIG-R04'), (353, 'QMIG-R08'), (354, 'QMIG-R08'), (355, 'QMIG-R08'), (356, 'QMIG-R08'), (357, 'QMIG-R08'), (358, 'QMIG-R04'), (363, 'QMIG-R04'), (364, 'QMIG-R04'), (402, 'QMIG-R08'), (403, 'QMIG-R08'), (404, 'QMIG-R04'), (404, 'QMIG-R08'), (405, 'QMIG-R08'), (406, 'QMIG-R08'), (407, 'QMIG-R08'), (408, 'QMIG-R08'), (409, 'QMIG-R08'), (410, 'QMIG-R08'), (411, 'QMIG-R08'), (412, 'QMIG-R08'), (413, 'QMIG-R08'), (414, 'QMIG-R08'), (415, 'QMIG-R04'), (425, 'QMIG-R04'), (434, 'QMIG-R04'), (470, 'QMIG-R08'), (505, 'QMIG-R08'), (535, 'QMIG-R04'), (662, 'QMIG-R04'), (672, 'QMIG-R04'), (759, 'QMIG-R12'), (767, 'QMIG-R12'), (775, 'QMIG-R12'), (788, 'QMIG-R04'), (789, 'QMIG-R04'), (791, 'QMIG-R04'), (792, 'QMIG-R04'), (793, 'QMIG-R04'), (794, 'QMIG-R04'), (795, 'QMIG-R04'), (796, 'QMIG-R04'), (798, 'QMIG-R08'), (799, 'QMIG-R08'), (815, 'QMIG-R12'), (816, 'QMIG-R12'), (817, 'QMIG-R12'), (830, 'QMIG-R04'), (831, 'QMIG-R04'), (833, 'QMIG-R04'), (834, 'QMIG-R04'), (835, 'QMIG-R04'), (836, 'QMIG-R04'), (837, 'QMIG-R04'), (838, 'QMIG-R04'), (840, 'QMIG-R08'), (1082, 'QMIG-R04'), (1083, 'QMIG-R04'), (1084, 'QMIG-R04'), (1085, 'QMIG-R04'), (1086, 'QMIG-R04'), (1087, 'QMIG-R04'), (1088, 'QMIG-R04'), (1089, 'QMIG-R04'), (1115, 'QMIG-R12'), (1118, 'QMIG-R12'), (1121, 'QMIG-R12'), (1165, 'QMIG-R04'), (1166, 'QMIG-R04'), (1167, 'QMIG-R04'), (1168, 'QMIG-R04'), (1169, 'QMIG-R04'), (1170, 'QMIG-R04'), (1171, 'QMIG-R04'), (1172, 'QMIG-R04'), (1216, 'QMIG-R04'), (1217, 'QMIG-R04'), (1218, 'QMIG-R04'), (1219, 'QMIG-R04'), (1220, 'QMIG-R04'), (1221, 'QMIG-R04'), (1222, 'QMIG-R04'), (1223, 'QMIG-R04'), (1253, 'QMIG-R12'), (1254, 'QMIG-R12'), (1255, 'QMIG-R12')]
```
     60|     # https://tools.ietf.org/html/rfc4055#section-2.1
     61|     _null_algos = set([
>>   62|         '1.2.840.113549.1.1.1',    # rsassa_pkcs1v15 / rsaes_pkcs1v15 / rsa
     63|         '1.2.840.113549.1.1.11',   # sha256_rsa
     64|         '1.2.840.113549.1.1.12',   # sha384_rsa
   ---
     65|         '1.2.840.113549.1.1.13',   # sha512_rsa
     66|         '1.2.840.113549.1.1.14',   # sha224_rsa
>>   67|         '1.3.14.3.2.26',           # sha1
     68|         '2.16.840.1.101.3.4.2.4',  # sha224
     69|         '2.16.840.1.101.3.4.2.1',  # sha256
   ---
    108|     _map = {
    109|         '1.3.14.3.2.10': 'des_mac',
>>  110|         '1.2.840.113549.2.7': 'sha1',   <<QMIG-R04
    111|         '1.2.840.113549.2.8': 'sha224',
    112|         '1.2.840.113549.2.9': 'sha256',
   ---
    132|     _map = {
    133|         '1.2.840.113549.2.2': 'md2',
>>  134|         '1.2.840.113549.2.5': 'md5',   <<QMIG-R05
    135|         '1.3.14.3.2.26': 'sha1',   <<QMIG-R04
    136|         '2.16.840.1.101.3.4.2.4': 'sha224',
   ---
    137|         '2.16.840.1.101.3.4.2.1': 'sha256',
   ---
    197|             {
    198|                 'explicit': 0,
>>  199|                 'default': {'algorithm': 'sha1'},   <<QMIG-R04
    200|             }
    201|         ),
   ---
    207|                 'default': {
    208|                     'algorithm': 'mgf1',
>>  209|                     'parameters': {'algorithm': 'sha1'},   <<QMIG-R04
    210|                 },
    211|             }
   ---
    251|         '2.16.840.1.101.3.4.3.3': 'sha384_dsa',
    252|         '2.16.840.1.101.3.4.3.4': 'sha512_dsa',
>>  253|         '1.2.840.10045.4.1': 'sha1_ecdsa',   <<QMIG-R04
    254|         '1.2.840.10045.4.3.1': 'sha224_ecdsa',
    255|         '1.2.840.10045.4.3.2': 'sha256_ecdsa',
   ---
    256|         '1.2.840.10045.4.3.3': 'sha384_ecdsa',
   ---
    257|         '1.2.840.10045.4.3.4': 'sha512_ecdsa',
   ---
    258|         # Source: NIST CSOR Algorithm Registrations
   ---
    259|         '2.16.840.1.101.3.4.3.5': 'sha3_224_dsa',
   ---
    261|         '2.16.840.1.101.3.4.3.7': 'sha3_384_dsa',
    262|         '2.16.840.1.101.3.4.3.8': 'sha3_512_dsa',
>>  263|         '2.16.840.1.101.3.4.3.9': 'sha3_224_ecdsa',
    264|         '2.16.840.1.101.3.4.3.10': 'sha3_256_ecdsa',
    265|         '2.16.840.1.101.3.4.3.11': 'sha3_384_ecdsa',
   ---
    266|         '2.16.840.1.101.3.4.3.12': 'sha3_512_ecdsa',
   ---
    267|         '2.16.840.1.101.3.4.3.13': 'sha3_224_rsa',
   ---
    268|         '2.16.840.1.101.3.4.3.14': 'sha3_256_rsa',
   ---
    272|         '1.2.840.113549.1.1.1': 'rsassa_pkcs1v15',   <<QMIG-R08
    273|         '1.2.840.10040.4.1': 'dsa',
>>  274|         '1.2.840.10045.4': 'ecdsa',
    275|         # RFC 8410 -- https://tools.ietf.org/html/rfc8410
    276|         '1.3.101.112': 'ed25519',
   ---
    277|         '1.3.101.113': 'ed448',
    278|         # Source: BSI TR-03111 V-2
>>  279|         '0.4.0.127.0.7.1.1.4.1.1': 'sha1_ecdsa_plain',   <<QMIG-R04
    280|         '0.4.0.127.0.7.1.1.4.1.2': 'sha224_ecdsa_plain',
    281|         '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',
   ---
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
   ---
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
   ---
    284|         '0.4.0.127.0.7.1.1.4.1.8': 'sha3_224_ecdsa_plain',
   ---
    285|         '0.4.0.127.0.7.1.1.4.1.9': 'sha3_256_ecdsa_plain',
   ---
    286|         '0.4.0.127.0.7.1.1.4.1.10': 'sha3_384_ecdsa_plain',
   ---
    287|         '0.4.0.127.0.7.1.1.4.1.11': 'sha3_512_ecdsa_plain',
   ---
    288|     }
   ---
    289| 
   ---
    290|     _reverse_map = {
    291|         'dsa': '1.2.840.10040.4.1',
>>  292|         'ecdsa': '1.2.840.10045.4',
    293|         'md2_rsa': '1.2.840.113549.1.1.2',
    294|         'md5_rsa': '1.2.840.113549.1.1.4',   <<QMIG-R08
   ---
    296|         'rsassa_pss': '1.2.840.113549.1.1.10',   <<QMIG-R08
    297|         'sha1_dsa': '1.2.840.10040.4.3',   <<QMIG-R04
>>  298|         'sha1_ecdsa': '1.2.840.10045.4.1',   <<QMIG-R04
    299|         'sha1_rsa': '1.2.840.113549.1.1.5',   <<QMIG-R04,QMIG-R08
    300|         'sha224_dsa': '2.16.840.1.101.3.4.3.1',
   ---
>>  301|         'sha224_ecdsa': '1.2.840.10045.4.3.1',
    302|         'sha224_rsa': '1.2.840.113549.1.1.14',   <<QMIG-R08
    303|         'sha256_dsa': '2.16.840.1.101.3.4.3.2',
   ---
>>  304|         'sha256_ecdsa': '1.2.840.10045.4.3.2',
    305|         'sha256_rsa': '1.2.840.113549.1.1.11',   <<QMIG-R08
    306|         'sha384_dsa': '2.16.840.1.101.3.4.3.3',
   ---
>>  307|         'sha384_ecdsa': '1.2.840.10045.4.3.3',
    308|         'sha384_rsa': '1.2.840.113549.1.1.12',   <<QMIG-R08
    309|         'sha512_dsa': '2.16.840.1.101.3.4.3.4',
   ---
>>  310|         'sha512_ecdsa': '1.2.840.10045.4.3.4',
    311|         'sha512_rsa': '1.2.840.113549.1.1.13',   <<QMIG-R08
    312|         # Source: NIST CSOR Algorithm Registrations
   ---
    315|         'sha3_384_dsa': '2.16.840.1.101.3.4.3.7',
    316|         'sha3_512_dsa': '2.16.840.1.101.3.4.3.8',
>>  317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
    318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
    319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
   ---
    320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
   ---
    321|         'sha3_224_rsa': '2.16.840.1.101.3.4.3.13',
   ---
    322|         'sha3_256_rsa': '2.16.840.1.101.3.4.3.14',
   ---
    325|         'ed25519': '1.3.101.112',
    326|         'ed448': '1.3.101.113',
>>  327|         'sha1_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.1',   <<QMIG-R04
    328|         'sha224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.2',
    329|         'sha256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.3',
   ---
    330|         'sha384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.4',
   ---
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
   ---
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
   ---
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
   ---
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
   ---
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
   ---
    336|     }
   ---
    337| 
   ---
    350|     _algo_map = {
    351|         'md2_rsa': 'md2',
>>  352|         'md5_rsa': 'md5',   <<QMIG-R05,QMIG-R08
    353|         'sha1_rsa': 'sha1',   <<QMIG-R04,QMIG-R08
    354|         'sha224_rsa': 'sha224',   <<QMIG-R08
   ---
    355|         'sha256_rsa': 'sha256',   <<QMIG-R08
   ---
    356|         'sha384_rsa': 'sha384',   <<QMIG-R08
    357|         'sha512_rsa': 'sha512',   <<QMIG-R08
>>  358|         'sha1_dsa': 'sha1',   <<QMIG-R04
    359|         'sha224_dsa': 'sha224',
    360|         'sha256_dsa': 'sha256',
   ---
    361|         'sha384_dsa': 'sha384',
    362|         'sha512_dsa': 'sha512',
>>  363|         'sha1_ecdsa': 'sha1',   <<QMIG-R04
    364|         'sha1_ecdsa_plain': 'sha1',   <<QMIG-R04
    365|         'sha224_ecdsa': 'sha224',
   ---
    366|         'sha256_ecdsa': 'sha256',
   ---
    367|         'sha384_ecdsa': 'sha384',
   ---
    368|         'sha512_ecdsa': 'sha512',
   ---
    369|         'sha224_ecdsa_plain': 'sha224',
   ---
    370|         'sha256_ecdsa_plain': 'sha256',
   ---
    371|         'sha384_ecdsa_plain': 'sha384',
   ---
    372|         'sha512_ecdsa_plain': 'sha512',
   ---
    373|         'sha3_224_dsa': 'sha3_224',
   ---
    374|         'sha3_256_dsa': 'sha3_256',
   ---
    375|         'sha3_384_dsa': 'sha3_384',
    376|         'sha3_512_dsa': 'sha3_512',
>>  377|         'sha3_224_ecdsa': 'sha3_224',
    378|         'sha3_256_ecdsa': 'sha3_256',
    379|         'sha3_384_ecdsa': 'sha3_384',
   ---
    380|         'sha3_512_ecdsa': 'sha3_512',
   ---
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
   ---
    382|         'sha3_256_ecdsa_plain': 'sha3_256',
   ---
    383|         'sha3_384_ecdsa_plain': 'sha3_384',
   ---
    384|         'sha3_512_ecdsa_plain': 'sha3_512',
   ---
    385|         'sha3_224_rsa': 'sha3_224',
   ---
    386|         'sha3_256_rsa': 'sha3_256',
   ---
    394|         :return:
    395|             A unicode string of "rsassa_pkcs1v15", "rsassa_pss", "dsa",
>>  396|             "ecdsa", "ed25519" or "ed448"
    397|         """
    398| 
   ---
    423|             'sha3_512_dsa': 'dsa',
    424|             'dsa': 'dsa',
>>  425|             'sha1_ecdsa': 'ecdsa',   <<QMIG-R04
    426|             'sha224_ecdsa': 'ecdsa',
    427|             'sha256_ecdsa': 'ecdsa',
   ---
    428|             'sha384_ecdsa': 'ecdsa',
   ---
    429|             'sha512_ecdsa': 'ecdsa',
   ---
    430|             'sha3_224_ecdsa': 'ecdsa',
   ---
    431|             'sha3_256_ecdsa': 'ecdsa',
   ---
    432|             'sha3_384_ecdsa': 'ecdsa',
   ---
    433|             'sha3_512_ecdsa': 'ecdsa',
   ---
    434|             'sha1_ecdsa_plain': 'ecdsa',   <<QMIG-R04
   ---
    435|             'sha224_ecdsa_plain': 'ecdsa',
   ---
    436|             'sha256_ecdsa_plain': 'ecdsa',
   ---
    437|             'sha384_ecdsa_plain': 'ecdsa',
   ---
    438|             'sha512_ecdsa_plain': 'ecdsa',
   ---
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
   ---
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
   ---
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
   ---
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
   ---
    443|             'ecdsa': 'ecdsa',
   ---
    444|             'ed25519': 'ed25519',
   ---
    445|             'ed448': 'ed448',
   ---
    459|         """
    460|         :return:
>>  461|             A unicode string of "md2", "md5", "sha1", "sha224", "sha256",
    462|             "sha384", "sha512", "sha512_224", "sha512_256", "sha3_224",
    463|             "sha3_256", "sha3_384", "sha3_512" or "shake256"
   ---
    493| 
    494|         :return:
>>  495|             A unicode string of "md2", "md5", "sha1", "sha224", "sha256",
    496|             "sha384", "sha512", "sha512_224", "sha512_256", "sha3_224",
    497|             "sha3_256", "sha3_384", "sha3_512" or "shake256"
   ---
    533|         ('iteration_count', Integer),
    534|         ('key_length', Integer, {'optional': True}),
>>  535|         ('prf', HmacAlgorithm, {'default': {'algorithm': 'sha1'}}),   <<QMIG-R04
    536|     ]
    537| 
   ---
    660|             {
    661|                 'explicit': 0,
>>  662|                 'default': {'algorithm': 'sha1'}   <<QMIG-R04
    663|             }
    664|         ),
   ---
    670|                 'default': {
    671|                     'algorithm': 'mgf1',
>>  672|                     'parameters': {'algorithm': 'sha1'}   <<QMIG-R04
    673|                 }
    674|             }
   ---
    755|         '1.2.840.113549.3.4': 'rc4',
    756|         '1.2.840.113549.3.9': 'rc5',
>>  757|         # From http://csrc.nist.gov/groups/ST/crypto_apps_infra/csor/algorithms.html#AES
    758|         '2.16.840.1.101.3.4.1.1': 'aes128_ecb',
    759|         '2.16.840.1.101.3.4.1.2': 'aes128_cbc',   <<QMIG-R12
   ---
    888| 
    889|         :return:
>>  890|             A unicode string of one of the following: "md2", "md5", "sha1",
    891|             "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256",
    892|             "sha3_384" or "sha3_512"
   ---
   1136|         Returns the name of the symmetric encryption cipher to use. The key
   1137|         length can be retrieved via the .key_length property to disabiguate
>> 1138|         between different variations of TripleDES, AES, and the RC* ciphers.
   1139| 
   1140|         :return:
   ---
   1247|             return self['parameters']['iv'].native
   1248| 
>> 1249|         # For DES/Triple DES and AES the IV is the entirety of the parameters
   1250|         octet_string_iv_oids = set([
   1251|             'des',
   ---
```
## R043 | badkeys/badkeys :: badkeys/rsakeys/rsapoly.py | 63 lines | kw_lines=1 | findings=[]
```
     45|     lowerpct = _bitpct(lowern)
     46|     if lowerpct >= 40:
>>   47|         # Probably vanity RSA key, not necessarily insecure,
     48|         # handled by rsabias check
     49|         return False
   ---
```
## R044 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java | 734 lines | kw_lines=79 | findings=[(149, 'QMIG-R04'), (150, 'QMIG-R04'), (160, 'QMIG-R08'), (208, 'QMIG-R12'), (209, 'QMIG-R12'), (230, 'QMIG-R12'), (231, 'QMIG-R12'), (252, 'QMIG-R12'), (253, 'QMIG-R12'), (289, 'QMIG-R12'), (312, 'QMIG-R05'), (315, 'QMIG-R05'), (317, 'QMIG-R04'), (318, 'QMIG-R04'), (320, 'QMIG-R04'), (321, 'QMIG-R04'), (323, 'QMIG-R04'), (324, 'QMIG-R04'), (326, 'QMIG-R04'), (327, 'QMIG-R04'), (330, 'QMIG-R04'), (331, 'QMIG-R04'), (335, 'QMIG-R04'), (336, 'QMIG-R04'), (350, 'QMIG-R04'), (351, 'QMIG-R04'), (385, 'QMIG-R05'), (388, 'QMIG-R04'), (389, 'QMIG-R04'), (455, 'QMIG-R05'), (459, 'QMIG-R05'), (462, 'QMIG-R04'), (466, 'QMIG-R04'), (470, 'QMIG-R04'), (474, 'QMIG-R04'), (478, 'QMIG-R04'), (486, 'QMIG-R04'), (487, 'QMIG-R04'), (501, 'QMIG-R04'), (502, 'QMIG-R04'), (550, 'QMIG-R05'), (560, 'QMIG-R05'), (563, 'QMIG-R04'), (564, 'QMIG-R04'), (567, 'QMIG-R04'), (568, 'QMIG-R04'), (571, 'QMIG-R04'), (572, 'QMIG-R04'), (575, 'QMIG-R04'), (576, 'QMIG-R04'), (579, 'QMIG-R04'), (580, 'QMIG-R04'), (583, 'QMIG-R04'), (584, 'QMIG-R04'), (598, 'QMIG-R04'), (599, 'QMIG-R04'), (614, 'QMIG-R04'), (615, 'QMIG-R04'), (631, 'QMIG-R05'), (632, 'QMIG-R04'), (655, 'QMIG-R04'), (656, 'QMIG-R04'), (679, 'QMIG-R04'), (680, 'QMIG-R04'), (691, 'QMIG-R04'), (692, 'QMIG-R04')]
```
     47|  * Supported algorithms and their names:
     48|  *
>>   49|  * - RSA encryption (PKCS#1 v1.5 and raw)
     50|  *
     51|  * - DES
   ---
     53|  * - DES-EDE
     54|  *
>>   55|  * - AES
     56|  *
     57|  * - Blowfish
   ---
     63|  * - ChaCha20 (Stream cipher only and in AEAD mode with Poly1305)
     64|  *
>>   65|  * - Cipher modes ECB, CBC, CFB, OFB, PCBC, CTR, and CTS for all block ciphers
     66|  *   and mode GCM for AES cipher
     67|  *
   ---
     68|  * - Cipher padding ISO10126Padding for non-PKCS#5 block ciphers and
   ---
     69|  *   NoPadding and PKCS5Padding for all block ciphers
     70|  *
   ---
     73|  * - Diffie-Hellman Key Agreement
     74|  *
>>   75|  * - HMAC-MD5, HMAC-SHA1, HMAC with SHA2 family and SHA3 family of digests
     76|  *
     77|  */
   ---
     83| 
     84|     private static final String info = "SunJCE Provider " +
>>   85|     "(implements RSA, DES, Triple DES, AES, Blowfish, ARCFOUR, RC2, PBE, "
     86|     + "Diffie-Hellman, HMAC, ChaCha20)";
     87| 
   ---
    158|                 "java.security.interfaces.RSAPublicKey" +
    159|                 "|java.security.interfaces.RSAPrivateKey");
>>  160|         ps("Cipher", "RSA",   <<QMIG-R08
    161|                 "com.sun.crypto.provider.RSACipher", null, attrs);
    162| 
   ---
    163|         // common block cipher modes, pads
>>  164|         final String BLOCK_MODES = "ECB|CBC|PCBC|CTR|CTS|CFB|OFB" +
    165|             "|CFB8|CFB16|CFB24|CFB32|CFB40|CFB48|CFB56|CFB64" +
    166|             "|OFB8|OFB16|OFB24|OFB32|OFB40|OFB48|OFB56|OFB64";
   ---
    174|         attrs.put("SupportedPaddings", BLOCK_PADS);
    175|         attrs.put("SupportedKeyFormats", "RAW");
>>  176|         ps("Cipher", "DES",
    177|                 "com.sun.crypto.provider.DESCipher", null, attrs);
    178|         psA("Cipher", "DESede", "com.sun.crypto.provider.DESedeCipher",
   ---
    179|                 attrs);
    180|         ps("Cipher", "Blowfish",
   ---
    181|                 "com.sun.crypto.provider.BlowfishCipher", null, attrs);
    182| 
   ---
>>  183|         ps("Cipher", "RC2",
    184|                 "com.sun.crypto.provider.RC2Cipher", null, attrs);
    185| 
   ---
    188|         attrs.put("SupportedPaddings", BLOCK_PADS);
    189|         attrs.put("SupportedKeyFormats", "RAW");
>>  190|         psA("Cipher", "AES",
    191|                 "com.sun.crypto.provider.AESCipher$General", attrs);
    192| 
   ---
    193|         attrs.clear();
    194|         attrs.put("SupportedKeyFormats", "RAW");
>>  195|         psA("Cipher", "AES/KW/NoPadding",
    196|                 "com.sun.crypto.provider.KeyWrapCipher$AES_KW_NoPadding",
    197|                 attrs);
   ---
>>  198|         ps("Cipher", "AES/KW/PKCS5Padding",
    199|                 "com.sun.crypto.provider.KeyWrapCipher$AES_KW_PKCS5Padding",
    200|                 null, attrs);
   ---
>>  201|         psA("Cipher", "AES/KWP/NoPadding",
    202|                 "com.sun.crypto.provider.KeyWrapCipher$AES_KWP_NoPadding",
    203|                 attrs);
   ---
    204| 
>>  205|         psA("Cipher", "AES_128/ECB/NoPadding",
    206|                 "com.sun.crypto.provider.AESCipher$AES128_ECB_NoPadding",
    207|                 attrs);
   ---
>>  208|         psA("Cipher", "AES_128/CBC/NoPadding",   <<QMIG-R12
    209|                 "com.sun.crypto.provider.AESCipher$AES128_CBC_NoPadding",   <<QMIG-R12
    210|                 attrs);
   ---
>>  211|         psA("Cipher", "AES_128/OFB/NoPadding",
    212|                 "com.sun.crypto.provider.AESCipher$AES128_OFB_NoPadding",
    213|                 attrs);
   ---
>>  214|         psA("Cipher", "AES_128/CFB/NoPadding",
    215|                 "com.sun.crypto.provider.AESCipher$AES128_CFB_NoPadding",
    216|                 attrs);
   ---
>>  217|         psA("Cipher", "AES_128/KW/NoPadding",
    218|                 "com.sun.crypto.provider.KeyWrapCipher$AES128_KW_NoPadding",
    219|                 attrs);
   ---
>>  220|         ps("Cipher", "AES_128/KW/PKCS5Padding",
    221|                 "com.sun.crypto.provider.KeyWrapCipher$AES128_KW_PKCS5Padding",
    222|                 null, attrs);
   ---
>>  223|         psA("Cipher", "AES_128/KWP/NoPadding",
    224|                 "com.sun.crypto.provider.KeyWrapCipher$AES128_KWP_NoPadding",
    225|                 attrs);
   ---
    226| 
>>  227|         psA("Cipher", "AES_192/ECB/NoPadding",
    228|                 "com.sun.crypto.provider.AESCipher$AES192_ECB_NoPadding",
    229|                 attrs);
   ---
>>  230|         psA("Cipher", "AES_192/CBC/NoPadding",   <<QMIG-R12
    231|                 "com.sun.crypto.provider.AESCipher$AES192_CBC_NoPadding",   <<QMIG-R12
    232|                 attrs);
   ---
>>  233|         psA("Cipher", "AES_192/OFB/NoPadding",
    234|                 "com.sun.crypto.provider.AESCipher$AES192_OFB_NoPadding",
    235|                 attrs);
   ---
>>  236|         psA("Cipher", "AES_192/CFB/NoPadding",
    237|                 "com.sun.crypto.provider.AESCipher$AES192_CFB_NoPadding",
    238|                 attrs);
   ---
>>  239|         psA("Cipher", "AES_192/KW/NoPadding",
    240|                 "com.sun.crypto.provider.KeyWrapCipher$AES192_KW_NoPadding",
    241|                 attrs);
   ---
>>  242|         ps("Cipher", "AES_192/KW/PKCS5Padding",
    243|                 "com.sun.crypto.provider.KeyWrapCipher$AES192_KW_PKCS5Padding",
    244|                 null, attrs);
   ---
>>  245|         psA("Cipher", "AES_192/KWP/NoPadding",
    246|                 "com.sun.crypto.provider.KeyWrapCipher$AES192_KWP_NoPadding",
    247|                 attrs);
   ---
    248| 
>>  249|         psA("Cipher", "AES_256/ECB/NoPadding",
    250|                 "com.sun.crypto.provider.AESCipher$AES256_ECB_NoPadding",
    251|                 attrs);
   ---
>>  252|         psA("Cipher", "AES_256/CBC/NoPadding",   <<QMIG-R12
    253|                 "com.sun.crypto.provider.AESCipher$AES256_CBC_NoPadding",   <<QMIG-R12
    254|                 attrs);
   ---
>>  255|         psA("Cipher", "AES_256/OFB/NoPadding",
    256|                 "com.sun.crypto.provider.AESCipher$AES256_OFB_NoPadding",
    257|                 attrs);
   ---
>>  258|         psA("Cipher", "AES_256/CFB/NoPadding",
    259|                 "com.sun.crypto.provider.AESCipher$AES256_CFB_NoPadding",
    260|                 attrs);
   ---
>>  261|         psA("Cipher", "AES_256/KW/NoPadding",
    262|                 "com.sun.crypto.provider.KeyWrapCipher$AES256_KW_NoPadding",
    263|                 attrs);
   ---
>>  264|         ps("Cipher", "AES_256/KW/PKCS5Padding",
    265|                 "com.sun.crypto.provider.KeyWrapCipher$AES256_KW_PKCS5Padding",
    266|                 null, attrs);
   ---
>>  267|         psA("Cipher", "AES_256/KWP/NoPadding",
    268|                 "com.sun.crypto.provider.KeyWrapCipher$AES256_KWP_NoPadding",
    269|                 attrs);
   ---
    273|         attrs.put("SupportedKeyFormats", "RAW");
    274| 
>>  275|         ps("Cipher", "AES/GCM/NoPadding",
    276|                 "com.sun.crypto.provider.GaloisCounterMode$AESGCM", null,
    277|                 attrs);
   ---
>>  278|         psA("Cipher", "AES_128/GCM/NoPadding",
    279|                 "com.sun.crypto.provider.GaloisCounterMode$AES128",
    280|                 attrs);
   ---
>>  281|         psA("Cipher", "AES_192/GCM/NoPadding",
    282|                 "com.sun.crypto.provider.GaloisCounterMode$AES192",
    283|                 attrs);
   ---
>>  284|         psA("Cipher", "AES_256/GCM/NoPadding",
    285|                 "com.sun.crypto.provider.GaloisCounterMode$AES256",
    286|                 attrs);
   ---
    287| 
    288|         attrs.clear();
>>  289|         attrs.put("SupportedModes", "CBC");   <<QMIG-R12
    290|         attrs.put("SupportedPaddings", "NOPADDING");
    291|         attrs.put("SupportedKeyFormats", "RAW");
   ---
>>  292|         ps("Cipher", "DESedeWrap",
    293|                 "com.sun.crypto.provider.DESedeWrapCipher", null, attrs);
    294| 
   ---
    297|         attrs.put("SupportedPaddings", "NOPADDING");
    298|         attrs.put("SupportedKeyFormats", "RAW");
>>  299|         psA("Cipher", "ARCFOUR",
    300|                 "com.sun.crypto.provider.ARCFOURCipher", attrs);
    301| 
   ---
    302|         attrs.clear();
    303|         attrs.put("SupportedKeyFormats", "RAW");
>>  304|         ps("Cipher",  "ChaCha20",
    305|                 "com.sun.crypto.provider.ChaCha20Cipher$ChaCha20Only",
    306|                 null, attrs);
   ---
>>  307|         psA("Cipher",  "ChaCha20-Poly1305",
    308|                 "com.sun.crypto.provider.ChaCha20Cipher$ChaCha20Poly1305",
    309|                 attrs);
   ---
    310| 
    311|         // PBES1
>>  312|         psA("Cipher", "PBEWithMD5AndDES",   <<QMIG-R05
    313|                 "com.sun.crypto.provider.PBEWithMD5AndDESCipher",
    314|                 null);
   ---
>>  315|         ps("Cipher", "PBEWithMD5AndTripleDES",   <<QMIG-R05
    316|                 "com.sun.crypto.provider.PBEWithMD5AndTripleDESCipher");
    317|         psA("Cipher", "PBEWithSHA1AndDESede",   <<QMIG-R04
   ---
    318|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndDESede",   <<QMIG-R04
    319|                 null);
   ---
>>  320|         psA("Cipher", "PBEWithSHA1AndRC2_40",   <<QMIG-R04
    321|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndRC2_40",   <<QMIG-R04
    322|                 null);
   ---
>>  323|         psA("Cipher", "PBEWithSHA1AndRC2_128",   <<QMIG-R04
    324|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndRC2_128",   <<QMIG-R04
    325|                 null);
   ---
>>  326|         psA("Cipher", "PBEWithSHA1AndRC4_40",   <<QMIG-R04
    327|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndRC4_40",   <<QMIG-R04
    328|                 null);
   ---
    329| 
>>  330|         psA("Cipher", "PBEWithSHA1AndRC4_128",   <<QMIG-R04
    331|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndRC4_128",   <<QMIG-R04
    332|                 null);
   ---
    333| 
    334|         // PBES2
>>  335|         ps("Cipher", "PBEWithHmacSHA1AndAES_128",   <<QMIG-R04
    336|                 "com.sun.crypto.provider.PBES2Core$HmacSHA1AndAES_128");   <<QMIG-R04
    337| 
   ---
>>  338|         ps("Cipher", "PBEWithHmacSHA224AndAES_128",
    339|                 "com.sun.crypto.provider.PBES2Core$HmacSHA224AndAES_128");
    340| 
   ---
>>  341|         ps("Cipher", "PBEWithHmacSHA256AndAES_128",
    342|                 "com.sun.crypto.provider.PBES2Core$HmacSHA256AndAES_128");
    343| 
   ---
>>  344|         ps("Cipher", "PBEWithHmacSHA384AndAES_128",
    345|                 "com.sun.crypto.provider.PBES2Core$HmacSHA384AndAES_128");
    346| 
   ---
>>  347|         ps("Cipher", "PBEWithHmacSHA512AndAES_128",
    348|                 "com.sun.crypto.provider.PBES2Core$HmacSHA512AndAES_128");
    349| 
   ---
>>  350|         ps("Cipher", "PBEWithHmacSHA1AndAES_256",   <<QMIG-R04
    351|                 "com.sun.crypto.provider.PBES2Core$HmacSHA1AndAES_256");   <<QMIG-R04
    352| 
   ---
>>  353|         ps("Cipher", "PBEWithHmacSHA224AndAES_256",
    354|                 "com.sun.crypto.provider.PBES2Core$HmacSHA224AndAES_256");
    355| 
   ---
>>  356|         ps("Cipher", "PBEWithHmacSHA256AndAES_256",
    357|                 "com.sun.crypto.provider.PBES2Core$HmacSHA256AndAES_256");
    358| 
   ---
>>  359|         ps("Cipher", "PBEWithHmacSHA384AndAES_256",
    360|                 "com.sun.crypto.provider.PBES2Core$HmacSHA384AndAES_256");
    361| 
   ---
>>  362|         ps("Cipher", "PBEWithHmacSHA512AndAES_256",
    363|                 "com.sun.crypto.provider.PBES2Core$HmacSHA512AndAES_256");
    364| 
   ---
    373|         ps("KeyGenerator", "Blowfish",
    374|                 "com.sun.crypto.provider.BlowfishKeyGenerator");
>>  375|         psA("KeyGenerator", "AES",
    376|                 "com.sun.crypto.provider.AESKeyGenerator",
    377|                 null);
   ---
    386|                 "com.sun.crypto.provider.HmacMD5KeyGenerator");
    387| 
>>  388|         psA("KeyGenerator", "HmacSHA1",   <<QMIG-R04
    389|                 "com.sun.crypto.provider.HmacSHA1KeyGenerator", null);   <<QMIG-R04
    390|         psA("KeyGenerator", "HmacSHA224",
   ---
    420|                 null);
    421| 
>>  422|         psA("KeyPairGenerator", "DiffieHellman",
    423|                 "com.sun.crypto.provider.DHKeyPairGenerator",
    424|                 null);
   ---
    425| 
   ---
    437|         attrs.put("SupportedKeyClasses", "javax.crypto.interfaces.DHPublicKey" +
    438|                         "|javax.crypto.interfaces.DHPrivateKey");
>>  439|         psA("KeyAgreement", "DiffieHellman",
    440|                 "com.sun.crypto.provider.DHKeyAgreement",
    441|                 attrs);
   ---
    517|                 "com.sun.crypto.provider.BlowfishParameters");
    518| 
>>  519|         psA("AlgorithmParameters", "AES",
    520|                 "com.sun.crypto.provider.AESParameters", null);
    521| 
   ---
    612| 
    613|         // PBKDF2
>>  614|         psA("SecretKeyFactory", "PBKDF2WithHmacSHA1",   <<QMIG-R04
    615|                 "com.sun.crypto.provider.PBKDF2Core$HmacSHA1",   <<QMIG-R04
    616|                 null);
   ---
    617|         ps("SecretKeyFactory", "PBKDF2WithHmacSHA224",
   ---
    630|         attrs.put("SupportedKeyFormats", "RAW");
    631|         ps("Mac", "HmacMD5", "com.sun.crypto.provider.HmacMD5", null, attrs);   <<QMIG-R05
>>  632|         psA("Mac", "HmacSHA1", "com.sun.crypto.provider.HmacSHA1",   <<QMIG-R04
    633|                 attrs);
    634|         psA("Mac", "HmacSHA224",
   ---
    653|                 "com.sun.crypto.provider.HmacCore$HmacSHA3_512", attrs);
    654| 
>>  655|         ps("Mac", "HmacPBESHA1",   <<QMIG-R04
    656|                 "com.sun.crypto.provider.HmacPKCS12PBECore$HmacPKCS12PBE_SHA1",   <<QMIG-R04
    657|                 null, attrs);
   ---
    658|         ps("Mac", "HmacPBESHA224",
   ---
    677| 
    678|         // PBMAC1
>>  679|         ps("Mac", "PBEWithHmacSHA1",   <<QMIG-R04
    680|                 "com.sun.crypto.provider.PBMAC1Core$HmacSHA1", null, attrs);   <<QMIG-R04
    681|         ps("Mac", "PBEWithHmacSHA224",
   ---
    682|                 "com.sun.crypto.provider.PBMAC1Core$HmacSHA224", null, attrs);
   ---
    689|         ps("Mac", "SslMacMD5",
    690|                 "com.sun.crypto.provider.SslMacCore$SslMacMD5", null, attrs);
>>  691|         ps("Mac", "SslMacSHA1",   <<QMIG-R04
    692|                 "com.sun.crypto.provider.SslMacCore$SslMacSHA1", null, attrs);   <<QMIG-R04
    693| 
   ---
    694|         /*
   ---
```
## R045 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/Record.java | 196 lines | kw_lines=1 | findings=[]
```
     49| 
     50|     /*
>>   51|      * System property to enable/disable CBC protection in SSL3/TLS1.
     52|      */
     53|     boolean enableCBCProtection =
   ---
```
## R046 | Nour833/StegoForge :: core/crypto/decoy.py | 122 lines | kw_lines=1 | findings=[]
```
      6|     blob(decoy) | blob(real)
      7| 
>>    8| Both blobs are header-less obfuscated AES-GCM blobs (see ``aes.py``) whose
      9| plaintexts were padded to the *same* length, so the two halves are exactly
     10| the same size. There is no magic, no length prefix and no separator: the
   ---
```
## R047 | besu-eth/besu :: util/src/main/java/org/hyperledger/besu/util/ssz/Merkleizer.java | 113 lines | kw_lines=2 | findings=[]
```
     16| 
     17| import java.nio.ByteOrder;
>>   18| import java.security.MessageDigest;
     19| import java.util.ArrayList;
     20| import java.util.List;
   ---
     27| /** Handles functions relevant to merkleization from the SSZ specification */
     28| public class Merkleizer {
>>   29|   private final MessageDigest hashFunction;
     30| 
     31|   /** Constructs a Merkleizer */
   ---
```
## R048 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/x509/X509CRLImpl.java | 1339 lines | kw_lines=5 | findings=[]
```
    487|         String sigName = sigAlgId.getName();
    488|         if (sigProvider.isEmpty()) {
>>  489|             sigVerf = Signature.getInstance(sigName);
    490|         } else {
    491|             sigVerf = Signature.getInstance(sigName, sigProvider);
   ---
    492|         }
    493| 
   ---
    537|         String sigName = sigAlgId.getName();
    538|         if (sigProvider == null) {
>>  539|             sigVerf = Signature.getInstance(sigName);
    540|         } else {
    541|             sigVerf = Signature.getInstance(sigName, sigProvider);
   ---
    542|         }
    543| 
   ---
    903|      * by ".", that means,<br>
    904|      * &lt;positive whole number&gt;.&lt;positive whole number&gt;.&lt;...&gt;
>>  905|      * For example, the string "1.2.840.10040.4.3" identifies the SHA-1
    906|      * with DSA signature algorithm defined in
    907|      * <a href="http://www.ietf.org/rfc/rfc3279.txt">RFC 3279: Algorithms and
   ---
```
## R049 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/skill/runtime/SkillPackageResolver.java | 1008 lines | kw_lines=2 | findings=[]
```
     22| import java.nio.file.Path;
     23| import java.nio.file.Paths;
>>   24| import java.security.MessageDigest;
     25| import java.time.LocalDateTime;
     26| import java.util.ArrayList;
   ---
    819|         if (input == null || input.isEmpty()) return "";
    820|         try {
>>  821|             MessageDigest md = MessageDigest.getInstance("SHA-256");
    822|             return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
    823|         } catch (Exception e) {
   ---
```
## R050 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/ECDHServerKeyExchange.java | 542 lines | kw_lines=5 | findings=[(444, 'QMIG-R08')]
```
    437|             switch (keyAlgorithm) {
    438|                 case "EC":
>>  439|                     signer = Signature.getInstance(JsseJce.SIGNATURE_ECDSA);
    440|                     break;
    441|                 case "EdDSA":
   ---
>>  442|                     signer = Signature.getInstance(JsseJce.SIGNATURE_EDDSA);
    443|                     break;
    444|                 case "RSA":   <<QMIG-R08
   ---
    445|                     signer = RSASignature.getInstance();
    446|                     break;
   ---
    447|                 default:
   ---
    448|                     throw new NoSuchAlgorithmException(
>>  449|                         "neither an RSA or a EC key : " + keyAlgorithm);
    450|             }
    451| 
   ---
```
## R051 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/tool/guard/service/ToolGuardRuleSeedService.java | 418 lines | kw_lines=1 | findings=[]
```
    332|                 null, gf("CRED_AWS_KEY"), 140));
    333| 
>>  334|         rules.add(rule("CRED_PRIVATE_KEY", gn("CRED_PRIVATE_KEY"), "-----BEGIN\\s+(RSA\\s+)?PRIVATE\\s+KEY-----",
    335|                 GuardSeverity.HIGH, GuardCategory.CREDENTIAL_EXPOSURE, "BLOCK",
    336|                 null, gf("CRED_PRIVATE_KEY"), 140));
   ---
```
## R052 | badkeys/badkeys :: badkeys/dkim.py | 76 lines | kw_lines=4 | findings=[(42, 'QMIG-R08'), (44, 'QMIG-R08')]
```
      4| import cryptography
      5| from cryptography.hazmat.primitives import serialization
>>    6| from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
      7| 
      8| 
   ---
     40|         return False
     41|     if "k" not in dkim:
>>   42|         dkim["k"] = "rsa"   <<QMIG-R08
     43| 
     44|     if dkim["k"] == "rsa":   <<QMIG-R08
   ---
     45|         try:
     46|             rawkey = base64.b64decode(dkim["p"].encode())
   ---
     63|         except cryptography.exceptions.UnsupportedAlgorithm:
     64|             return "unsupportednotrsa"
>>   65|         if not isinstance(pubkey, rsa.RSAPublicKey):
     66|             return "expectedrsa"
     67|         return pubkey
   ---
```
## R053 | Nour833/StegoForge :: scripts/build_deb.py | 223 lines | kw_lines=1 | findings=[]
```
     58| DESCRIPTION = """The most complete open-source steganography toolkit.
     59|  Hide, extract and detect data in images, audio, video, documents and
>>   60|  executables. Payloads are sealed with AES-256-GCM under an Argon2id key.
     61|  .
     62|  This is the native distribution: it uses the system Python libraries instead
   ---
```
## R054 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/skill/service/SkillEvolutionSuggestionService.java | 138 lines | kw_lines=2 | findings=[]
```
     20| import java.nio.file.*;
     21| import java.nio.charset.StandardCharsets;
>>   22| import java.security.MessageDigest;
     23| import java.time.LocalDateTime;
     24| import java.util.*;
   ---
     55|     }
     56|     public static String hash(String text) {
>>   57|         try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
     58|                 Objects.toString(text, "").getBytes(StandardCharsets.UTF_8))); }
     59|         catch (Exception e) { throw new IllegalStateException(e); }
   ---
```
## R055 | badkeys/badkeys :: badkeys/rsakeys/xzbackdoor.py | 18 lines | kw_lines=1 | findings=[]
```
      1| def xzbackdoor(n, e=0):  # noqa: ARG001
      2|     byte_len = (n.bit_length() + 7) // 8
>>    3|     # avoid error with malformed N=0 RSA key
      4|     if byte_len == 0:
      5|         return False
   ---
```
## R056 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/HashDrbg.java | 286 lines | kw_lines=7 | findings=[]
```
     28| import java.math.BigInteger;
     29| import java.security.DigestException;
>>   30| import java.security.MessageDigest;
     31| import java.security.NoSuchAlgorithmException;
     32| import java.security.NoSuchProviderException;
   ---
     42|     private static final byte[] ONE = new byte[]{1};
     43| 
>>   44|     private MessageDigest digest;
     45| 
     46|     private byte[] v;
   ---
     62|              * performance overhead.
     63|              */
>>   64|             digest = MessageDigest.getInstance(algorithm, "SUN");
     65|         } catch (NoSuchProviderException | NoSuchAlgorithmException e) {
     66|             // Fallback to any available.
   ---
     67|             try {
>>   68|                 digest = MessageDigest.getInstance(algorithm);
     69|             } catch (NoSuchAlgorithmException exc) {
     70|                 throw new InternalError(
   ---
     86|      * no need to worry about overflow.
     87|      *
>>   88|      * @param digest a {@code MessageDigest} object in reset state
     89|      * @param outLen {@link MessageDigest#getDigestLength} of {@code digest}
     90|      * @param requested requested output length, in bytes
   ---
     91|      * @param inputs input data
   ---
     92|      * @return the condensed/expanded output
     93|      */
>>   94|     public static byte[] hashDf(MessageDigest digest, int outLen,
     95|                                 int requested, List<byte[]> inputs) {
     96|         // 1. temp = the Null string.
   ---
```
## R057 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/interfaces/RSAKey.java | 68 lines | kw_lines=1 | findings=[]
```
     32|  * The interface to a public or private key in
     33|  * <a href="https://tools.ietf.org/rfc/rfc8017.txt">PKCS#1 v2.2</a> standard,
>>   34|  * such as those for RSA, or RSASSA-PSS algorithms.
     35|  *
     36|  * @author Jan Luehe
   ---
```
## R058 | scholay-xsime/xsime :: platforms/android/app/src/main/java/org/scholay/rimes/android/OpenAiSettings.java | 144 lines | kw_lines=5 | findings=[]
```
      9| import java.security.GeneralSecurityException;
     10| import java.security.KeyStore;
>>   11| import javax.crypto.Cipher;
     12| import javax.crypto.KeyGenerator;
     13| import javax.crypto.SecretKey;
   ---
    104|                 String value=replacementKey.trim();
    105|                 if(value.length()>4096 || !value.matches("[!-~]+")) throw failure("API Key 格式无效。");
>>  106|                 Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
    107|                 cipher.init(Cipher.ENCRYPT_MODE,key(true));
    108|                 ciphertext=Base64.encodeToString(cipher.doFinal(value.getBytes(StandardCharsets.UTF_8)),Base64.NO_WRAP);
   ---
    109|                 iv=Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP);
   ---
    125|         if(!snapshot.enabled || !snapshot.hasKey()) throw failure("请在 犀术IME 主应用的 AI 服务中配置密钥。");
    126|         try {
>>  127|             Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
    128|             cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.decode(snapshot.iv,Base64.NO_WRAP)));
    129|             return new String(cipher.doFinal(Base64.decode(snapshot.encryptedKey,Base64.NO_WRAP)),StandardCharsets.UTF_8);
   ---
    130|         } catch(Exception ignored) { throw failure("密钥无法读取，请在 AI 服务中重新填写。"); }
   ---
```
## R059 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/net/ssl/SSLServerSocketFactory.java | 216 lines | kw_lines=2 | findings=[]
```
     88|      * cipher suite names in the <a href=
     89|      * "{@docRoot}/../specs/security/standard-names.html#jsse-cipher-suite-names">
>>   90|      * JSSE Cipher Suite Names</a> section of the Java Security Standard
     91|      * Algorithm Names Specification, and may also include other cipher
     92|      * suites that the provider supports.
   ---
    109|      * cipher suite names in the <a href=
    110|      * "{@docRoot}/../specs/security/standard-names.html#jsse-cipher-suite-names">
>>  111|      * JSSE Cipher Suite Names</a> section of the Java Security Standard
    112|      * Algorithm Names Specification, and may also include other cipher
    113|      * suites that the provider supports.
   ---
```
## R060 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/MGF1.java | 94 lines | kw_lines=3 | findings=[]
```
     23|  * questions.
     24|  */
>>   25| package sun.security.rsa;
     26| 
     27| import java.security.*;
   ---
     39| public final class MGF1 {
     40| 
>>   41|     private final MessageDigest md;
     42| 
     43|     /**
   ---
     45|      */
     46|     MGF1(String mdAlgo) throws NoSuchAlgorithmException {
>>   47|         this.md = MessageDigest.getInstance(mdAlgo);
     48|     }
     49| 
   ---
```
## R061 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/ECRecoverBenchmark.java | 481 lines | kw_lines=1 | findings=[]
```
     29| import org.apache.tuweni.bytes.Bytes;
     30| 
>>   31| /** Benchmark ECRecover precompile (ECDSA key extraction + keccak hash) */
     32| public class ECRecoverBenchmark extends BenchmarkExecutor {
     33| 
   ---
```
## R062 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/tool/image/vision/ImageVisionService.java | 185 lines | kw_lines=2 | findings=[]
```
     12| import vip.mate.wiki.service.WikiImageCaptionCacheService;
     13| 
>>   14| import java.security.MessageDigest;
     15| import java.security.NoSuchAlgorithmException;
     16| import java.time.Duration;
   ---
    169|     static String sha256Hex(byte[] bytes) {
    170|         try {
>>  171|             byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
    172|             StringBuilder sb = new StringBuilder(64);
    173|             for (byte b : digest) {
   ---
```
## R063 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java | 1184 lines | kw_lines=11 | findings=[(201, 'QMIG-R08'), (202, 'QMIG-R08'), (454, 'QMIG-R08'), (455, 'QMIG-R08')]
```
    107|             //    select(SignatureAlgorithm) {
    108|             //        case anonymous: struct { };
>>  109|             //        case rsa:
    110|             //            opaque md5_hash[16];
    111|             //            opaque sha_hash[20];
   ---
    199|             Signature signer;
    200|             switch (algorithm) {
>>  201|                 case "RSA":   <<QMIG-R08
    202|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWRSA);   <<QMIG-R08
    203|                     break;
   ---
    204|                 case "DSA":
   ---
>>  205|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
    206|                     break;
    207|                 case "EC":
   ---
>>  208|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);
    209|                     break;
    210|                 default:
   ---
    361|             //    select(SignatureAlgorithm) {
    362|             //        case anonymous: struct { };
>>  363|             //        case rsa:
    364|             //            opaque md5_hash[16];
    365|             //            opaque sha_hash[20];
   ---
    452|             Signature signer;
    453|             switch (algorithm) {
>>  454|                 case "RSA":   <<QMIG-R08
    455|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWRSA);   <<QMIG-R08
    456|                     break;
   ---
    457|                 case "DSA":
   ---
>>  458|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
    459|                     break;
    460|                 case "EC":
   ---
>>  461|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);
    462|                     break;
    463|                 case "EdDSA":
   ---
>>  464|                     signer = Signature.getInstance(JsseJce.SIGNATURE_EDDSA);
    465|                     break;
    466|                 default:
   ---
```
## R064 | latchset/jwcrypto :: jwcrypto/jwe.py | 626 lines | kw_lines=2 | findings=[(45, 'QMIG-R08')]
```
     31|     'x5u': JWSEHeaderParameter('X.509 URL', False, False, None),
     32|     'x5c': JWSEHeaderParameter('X.509 Certificate Chain', False, False, None),
>>   33|     'x5t': JWSEHeaderParameter('X.509 Certificate SHA-1 Thumbprint', False,
     34|                                False, None),
     35|     'x5t#S256': JWSEHeaderParameter('X.509 Certificate SHA-256 Thumbprint',
   ---
     43| default_allowed_algs = [
     44|     # Key Management Algorithms
>>   45|     'RSA-OAEP', 'RSA-OAEP-256',   <<QMIG-R08
     46|     'A128KW', 'A192KW', 'A256KW',
     47|     'dir',
   ---
```
## R065 | wbond/asn1crypto :: dev/coverage.py | 685 lines | kw_lines=1 | findings=[(197, 'QMIG-R04')]
```
    195|             'tag': os.getenv('CIRCLE_TAG'),
    196|             'slug': os.getenv('CIRCLE_PROJECT_USERNAME') + "/" + os.getenv('CIRCLE_PROJECT_REPONAME'),
>>  197|             'commit': os.getenv('CIRCLE_SHA1'),   <<QMIG-R04
    198|             'build_url': os.getenv('CIRCLE_BUILD_URL'),
    199|         }
   ---
```
## R066 | hdwallet-io/python-hdwallet :: hdwallet/eccs/slip10/secp256k1/private_key.py | 210 lines | kw_lines=4 | findings=[(154, 'QMIG-R09')]
```
      6| 
      7| from typing import Any
>>    8| from ecdsa import SigningKey
      9| from ecdsa import (
     10|     curves, keys
   ---
     11| )
   ---
    203| if SLIP10_SECP256K1_CONST.USE == "coincurve":
    204|     SLIP10Secp256k1PrivateKey = SLIP10Secp256k1PrivateKeyCoincurve
>>  205| elif SLIP10_SECP256K1_CONST.USE == "ecdsa":
    206|     SLIP10Secp256k1PrivateKey = SLIP10Secp256k1PrivateKeyECDSA
    207| else:
   ---
    208|     raise Exception(
>>  209|         f"Invalid SLIP10-Secp256k1 use, (expected: 'coincurve' or 'ecdsa', got: '{SLIP10_SECP256K1_CONST.USE}')"
    210|     )
   ---
```
## R067 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/validator/EndEntityChecker.java | 383 lines | kw_lines=1 | findings=[(115, 'QMIG-R08'), (119, 'QMIG-R08')]
```
    117|     // TLS key exchange algorithms requiring keyEncipherment key usage
    118|     private static final Collection<String> KU_SERVER_ENCRYPTION =
>>  119|         List.of("RSA");   <<QMIG-R08
    120| 
    121|     // TLS key exchange algorithms requiring keyAgreement key usage
   ---
```
## R068 | besu-eth/besu :: testfuzz/src/main/java/org/hyperledger/besu/testfuzz/javafuzz/Corpus.java | 451 lines | kw_lines=3 | findings=[]
```
     15| package org.hyperledger.besu.testfuzz.javafuzz;
     16| 
>>   17| import org.hyperledger.besu.crypto.MessageDigestFactory;
     18| 
     19| import java.io.File;
   ---
     22| import java.math.BigInteger;
     23| import java.nio.file.Files;
>>   24| import java.security.MessageDigest;
     25| import java.security.NoSuchAlgorithmException;
     26| import java.util.ArrayList;
   ---
    159|   private void writeCorpusFile(final byte[] buf) throws NoSuchAlgorithmException {
    160|     if (this.corpusPath != null) {
>>  161|       MessageDigest md = MessageDigestFactory.create("SHA-256");
    162|       md.update(buf);
    163|       byte[] digest = md.digest();
   ---
```
## R069 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacSHA1.java | 47 lines | kw_lines=5 | findings=[(45, 'QMIG-R04')]
```
     34| 
     35| /**
>>   36|  * This is an implementation of the HMAC-SHA1 algorithm.
     37|  *
     38|  * @author Jan Luehe
   ---
     39|  */
>>   40| public final class HmacSHA1 extends HmacCore {
     41|     /**
     42|      * Standard constructor, creates a new HmacSHA1 instance.
   ---
     43|      */
     44|     public HmacSHA1() throws NoSuchAlgorithmException {
   ---
     45|         super("SHA1", 64);   <<QMIG-R04
     46|     }
   ---
     47| }
   ---
```
## R070 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/DHServerKeyExchange.java | 558 lines | kw_lines=4 | findings=[(427, 'QMIG-R08')]
```
    423|             switch (keyAlgorithm) {
    424|                 case "DSA":
>>  425|                     signer = Signature.getInstance(JsseJce.SIGNATURE_DSA);
    426|                     break;
    427|                 case "RSA":   <<QMIG-R08
   ---
    428|                     signer = RSASignature.getInstance();
    429|                     break;
   ---
    430|                 default:
   ---
    431|                     throw new NoSuchAlgorithmException(
>>  432|                         "neither an RSA or a DSA key : " + keyAlgorithm);
    433|             }
    434| 
   ---
```
## R071 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/FiniteFieldDhKeyAgreementUtil.java | 278 lines | kw_lines=17 | findings=[]
```
     17| import java.security.KeyFactory;
     18| import java.security.KeyPair;
>>   19| import java.security.KeyPairGenerator;
     20| import java.security.NoSuchAlgorithmException;
     21| import java.security.PrivateKey;
   ---
     24| import java.security.spec.InvalidKeySpecException;
     25| import java.util.Arrays;
>>   26| import javax.crypto.KeyAgreement;
     27| import javax.crypto.interfaces.DHPublicKey;
     28| import javax.crypto.spec.DHParameterSpec;
   ---
     37| 
     38| /**
>>   39|  * Finite-field Diffie-Hellman helpers for RSA-DH SecureChannel setup.
     40|  *
     41|  * <p>The current RSA-DH OPC UA profiles use RFC 7919 {@code ffdhe3072}. The OpenSecureChannel
   ---
     42|  * {@code ClientNonce} and {@code ServerNonce} fields carry the DH public value as a 384-byte
     43|  * zero-padded, unsigned, big-endian integer. Application certificates remain RSA signing
   ---
     44|  * certificates; this class only owns the ephemeral finite-field DH exchange.
     45|  *
   ---
     54|   public static final int FFDHE_3072_PUBLIC_KEY_LENGTH = 384;
     55| 
>>   56|   /** The ffdhe3072 private exponent length required by OPC UA RSA-DH profiles. */
     57|   public static final int FFDHE_3072_PRIVATE_KEY_LENGTH_BITS = 275;
     58| 
   ---
     77| 
     78|     try {
>>   79|       KeyPairGenerator generator =
     80|           SecurityProviderSupport.withProviderProfile(
     81|               providerProfile,
   ---
>>   82|               "DiffieHellman KeyPairGenerator",
     83|               FiniteFieldDhKeyAgreementUtil::dhKeyPairGenerator);
     84| 
   ---
     85|       generator.initialize(ffdhe3072ParameterSpec());
   ---
    176| 
    177|     try {
>>  178|       KeyAgreement keyAgreement =
    179|           SecurityProviderSupport.withProviderProfile(
    180|               providerProfile,
   ---
>>  181|               "DiffieHellman KeyAgreement",
    182|               FiniteFieldDhKeyAgreementUtil::dhKeyAgreement);
    183| 
   ---
    251|   }
    252| 
>>  253|   private static KeyPairGenerator dhKeyPairGenerator(Provider provider)
    254|       throws GeneralSecurityException {
    255| 
   ---
    256|     try {
>>  257|       return KeyPairGenerator.getInstance("DiffieHellman", provider);
    258|     } catch (NoSuchAlgorithmException e) {
    259|       return KeyPairGenerator.getInstance("DH", provider);
   ---
    260|     }
    261|   }
   ---
    269|   }
    270| 
>>  271|   private static KeyAgreement dhKeyAgreement(Provider provider) throws GeneralSecurityException {
    272|     try {
    273|       return KeyAgreement.getInstance("DiffieHellman", provider);
   ---
    274|     } catch (NoSuchAlgorithmException e) {
    275|       return KeyAgreement.getInstance("DH", provider);
   ---
    276|     }
    277|   }
   ---
```
## R072 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/UserTokenSecurityPolicyRules.java | 167 lines | kw_lines=8 | findings=[]
```
     27|  * <ul>
     28|  *   <li>{@link #requireSecuredChannelForEnhancedSecret} applies only to token types whose secret is
>>   29|  *       encrypted (such as username tokens): an ECC or RSA-DH secret cannot be protected on a
     30|  *       {@code None} SecureChannel, which cannot negotiate the ephemeral key material those
     31|  *       policies need. It must not be applied to signed certificate tokens, whose enhanced
   ---
     34|  *   <li>{@link #requireSamePublicKeyAlgorithmAsChannel} applies to username and issued-token
     35|  *       secrets: an explicitly specified SecurityPolicy must share the SecureChannel's public-key
>>   36|  *       algorithm family (RSA vs ECC). It does not apply to certificate tokens.
     37|  * </ul>
     38|  *
   ---
     45| 
     46|   /**
>>   47|    * Reject an enhanced (ECC or RSA-DH) user-token secret policy on a {@code None} SecureChannel.
     48|    *
     49|    * <p>Part 4 (7.41): when the SecurityMode is None, Clients shall not use UserTokenPolicies that
   ---
>>   50|    * require encryption with an ECC or RSA-DH SecurityPolicy, because a None channel cannot
     51|    * negotiate the ephemeral key material those policies need to protect the token secret. This is
     52|    * meaningful only for token types that encrypt a secret (such as username tokens); it must not be
   ---
     65| 
     66|   /**
>>   67|    * Reject an enhanced (ECC or RSA-DH) user-token secret policy on a {@code None} SecureChannel.
     68|    *
     69|    * @param channelSecurityMode the SecureChannel security mode.
   ---
     81|       throw new UaException(
     82|           StatusCodes.Bad_SecurityPolicyRejected,
>>   83|           "ECC and RSA-DH user-token security policies require encryption that a None SecureChannel"
     84|               + " cannot negotiate; refusing to use "
     85|               + userTokenSecurityPolicy.getUri()
   ---
     93|    *
     94|    * <p>Part 4 (7.41): if a UserTokenPolicy specifies a SecurityPolicy, it shall use the same
>>   95|    * PublicKey algorithm (RSA vs ECC) as the SecureChannel. Only an explicitly specified, encrypting
     96|    * (RSA or ECC) policy is constrained: an inherited policy already matches the channel, and an
     97|    * explicit {@code None} policy (the plaintext-secret case) carries no PublicKey algorithm. The
   ---
     98|    * rule applies to username and issued-token secrets. Certificate tokens are exempt.
   ---
```
## R073 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacSHA1KeyGenerator.java | 118 lines | kw_lines=5 | findings=[(113, 'QMIG-R04')]
```
     36| 
     37| /**
>>   38|  * This class generates a secret key for use with the HMAC-SHA1 algorithm.
     39|  *
     40|  * @author Jan Luehe
   ---
     77|     {
     78|         throw new InvalidAlgorithmParameterException
>>   79|             ("HMAC-SHA1 key generation does not take any parameters");
     80|     }
     81| 
   ---
     99| 
    100|     /**
>>  101|      * Generates an HMAC-SHA1 key.
    102|      *
    103|      * @return the new HMAC-SHA1 key
   ---
    104|      */
    105|     protected SecretKey engineGenerateKey() {
   ---
    111|         this.random.nextBytes(keyBytes);
    112|         try {
>>  113|             return new SecretKeySpec(keyBytes, "HmacSHA1");   <<QMIG-R04
    114|         } finally {
    115|             Arrays.fill(keyBytes, (byte)0);
   ---
```
## R074 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/pkcs12/PKCS12KeyStore.java | 2739 lines | kw_lines=16 | findings=[(110, 'QMIG-R04'), (112, 'QMIG-R04'), (113, 'QMIG-R04'), (814, 'QMIG-R05')]
```
     28| import java.io.*;
     29| import java.security.AccessController;
>>   30| import java.security.MessageDigest;
     31| import java.security.NoSuchAlgorithmException;
     32| import java.security.Key;
   ---
     61| import javax.crypto.SecretKeyFactory;
     62| import javax.crypto.SecretKey;
>>   63| import javax.crypto.Cipher;
     64| import javax.crypto.Mac;
     65| import javax.security.auth.DestroyFailedException;
   ---
    111|     private static final String LEGACY_KEY_PBE_ALGORITHM
    112|             = "PBEWithSHA1AndDESede";   <<QMIG-R04
>>  113|     private static final String LEGACY_MAC_ALGORITHM = "HmacPBESHA1";   <<QMIG-R04
    114|     private static final int LEGACY_PBE_ITERATION_COUNT = 50000;
    115|     private static final int LEGACY_MAC_ITERATION_COUNT = 100000;
   ---
    361|             key = RetryWithZero.run(pass -> {
    362|                 // Use JCE
>>  363|                 Cipher cipher = Cipher.getInstance(aid.getName());
    364|                 SecretKey skey = getPBEKey(pass);
    365|                 try {
   ---
>>  366|                     cipher.init(Cipher.DECRYPT_MODE, skey, algParams);
    367|                 } finally {
    368|                     destroyPBEKey(skey);
   ---
    407|                         if (keyAlgo.equals(KnownOIDs.OIW_DES_CBC.stdName())) {
    408|                             keyAlgo = "DES";
>>  409|                         } else if (keyAlgo.equals(KnownOIDs.RC2$CBC$PKCS5Padding.stdName())) {
    410|                             keyAlgo = "RC2";
    411|                         }
   ---
    904| 
    905|             // Use JCE
>>  906|             Cipher cipher = Cipher.getInstance(algorithm);
    907|             SecretKey skey = getPBEKey(passwordProtection.getPassword());
    908|             try {
   ---
>>  909|                 cipher.init(Cipher.ENCRYPT_MODE, skey, algParams);
    910|             } finally {
    911|                 destroyPBEKey(skey);
   ---
    915| 
    916|             if (debug != null) {
>>  917|                 debug.println("  (Cipher algorithm: " + cipher.getAlgorithm() +
    918|                     ")");
    919|             }
   ---
   1874| 
   1875|             // Use JCE
>> 1876|             Cipher cipher = Cipher.getInstance(certProtectionAlgorithm);
   1877|             SecretKey skey = getPBEKey(password);
   1878|             try {
   ---
>> 1879|                 cipher.init(Cipher.ENCRYPT_MODE, skey, algParams);
   1880|             } finally {
   1881|                 destroyPBEKey(skey);
   ---
   1891| 
   1892|             if (debug != null) {
>> 1893|                 debug.println("  (Cipher algorithm: " + cipher.getAlgorithm() +
   1894|                         ")");
   1895|             }
   ---
   2084|                     RetryWithZero.run(pass -> {
   2085|                         // Use JCE
>> 2086|                         Cipher cipher = Cipher.getInstance(certProtectionAlgorithm);
   2087|                         SecretKey skey = getPBEKey(pass);
   2088|                         try {
   ---
>> 2089|                             cipher.init(Cipher.DECRYPT_MODE, skey, algParams);
   2090|                         } finally {
   2091|                             destroyPBEKey(skey);
   ---
   2127|                             macData.getDigestAlgName().toUpperCase(Locale.ENGLISH);
   2128| 
>> 2129|                     // Change SHA-1 to SHA1
   2130|                     algName = algName.replace("-", "");
   2131| 
   ---
   2153|                         }
   2154| 
>> 2155|                         if (!MessageDigest.isEqual(macData.getDigest(), macResult)) {
   2156|                             throw new UnrecoverableKeyException("Failed PKCS12" +
   2157|                                     " integrity checking");
   ---
```
## R075 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/FileBasedCertificateQuarantine.java | 426 lines | kw_lines=4 | findings=[]
```
     11| package org.eclipse.milo.opcua.stack.core.security;
     12| 
>>   13| import static org.eclipse.milo.opcua.stack.core.util.DigestUtil.sha1;
     14| 
     15| import io.netty.buffer.ByteBufUtil;
   ---
     42| /**
     43|  * A {@link CertificateQuarantine} that stores rejected certificates as files in a directory, named
>>   44|  * by the lowercase hex SHA-1 thumbprint of each certificate's DER encoding ({@code
     45|  * <thumbprint>.der}).
     46|  *
   ---
    138|     ByteString thumbprint;
    139|     try {
>>  140|       thumbprint = ByteString.of(sha1(certificate.getEncoded()));
    141|     } catch (CertificateEncodingException e) {
    142|       throw new UncheckedIOException(new IOException("Failed to encode certificate", e));
   ---
    208|     try {
    209|       byte[] encoded = certificate.getEncoded();
>>  210|       String thumbprint = ByteBufUtil.hexDump(sha1(encoded));
    211|       String filename = String.format("%s.der", thumbprint);
    212|       Path file = dir.resolve(filename);
   ---
```
## R076 | besu-eth/besu :: evm/src/main/java/org/hyperledger/besu/evm/precompile/ECRECPrecompiledContract.java | 183 lines | kw_lines=1 | findings=[]
```
     60|    *
     61|    * @param gasCalculator the gas calculator
>>   62|    * @param signatureAlgorithm the algorithm (such as secp256k1 or secp256r1)
     63|    */
     64|   public ECRECPrecompiledContract(
   ---
```
## R077 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/KeyFactory.java | 493 lines | kw_lines=2 | findings=[]
```
     62|  * KeyFactory keyFactory = KeyFactory.getInstance("DSA");
     63|  * PublicKey bobPubKey = keyFactory.generatePublic(bobPubKeySpec);
>>   64|  * Signature sig = Signature.getInstance("DSA");
     65|  * sig.initVerify(bobPubKey);
     66|  * sig.update(data);
   ---
     73|  * <li>{@code DiffieHellman}</li>
     74|  * <li>{@code DSA}</li>
>>   75|  * <li>{@code RSA}</li>
     76|  * </ul>
     77|  * These algorithms are described in the <a href=
   ---
```
## R078 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/ChaCha20Cipher.java | 1443 lines | kw_lines=31 | findings=[]
```
    262|      *
    263|      * @param opmode the type of operation to do.  This value may not be
>>  264|      *      {@code Cipher.DECRYPT_MODE} or {@code Cipher.UNWRAP_MODE} mode
    265|      *      because it must generate random parameters like the nonce.
    266|      * @param key a 256-bit key suitable for ChaCha20
   ---
    271|      *
    272|      * @throws UnsupportedOperationException if the mode of operation
>>  273|      *      is {@code Cipher.WRAP_MODE} or {@code Cipher.UNWRAP_MODE}
    274|      *      (currently unsupported).
    275|      * @throws InvalidKeyException if the key is of the wrong type or is
   ---
    276|      *      not 256-bits in length.  This will also be thrown if the opmode
>>  277|      *      parameter is {@code Cipher.DECRYPT_MODE}.
    278|      *      {@code Cipher.UNWRAP_MODE} would normally be disallowed in this
    279|      *      context but it is preempted by the UOE case above.
   ---
    280|      */
   ---
    282|     protected void engineInit(int opmode, Key key, SecureRandom random)
    283|             throws InvalidKeyException {
>>  284|         if (opmode != Cipher.DECRYPT_MODE) {
    285|             byte[] newNonce = createRandomNonce(random);
    286|             counter = 1;
   ---
    296|      *
    297|      * @param opmode the type of operation to do.  This value must be either
>>  298|      *      {@code Cipher.ENCRYPT_MODE} or {@code Cipher.DECRYPT_MODE}
    299|      * @param key a 256-bit key suitable for ChaCha20
    300|      * @param params a {@code ChaCha20ParameterSpec} that will provide
   ---
    304|      *
    305|      * @throws UnsupportedOperationException if the mode of operation
>>  306|      *      is {@code Cipher.WRAP_MODE} or {@code Cipher.UNWRAP_MODE}
    307|      *      (currently unsupported).
    308|      * @throws InvalidKeyException if the key is of the wrong type or is
   ---
    309|      *      not 256-bits in length.  This will also be thrown if the opmode
>>  310|      *      parameter is not {@code Cipher.ENCRYPT_MODE} or
    311|      *      {@code Cipher.DECRYPT_MODE} (excepting the UOE case above).
    312|      * @throws InvalidAlgorithmParameterException if {@code params} is
   ---
    313|      *      not a {@code ChaCha20ParameterSpec}
   ---
    371|      *
    372|      * @param opmode the type of operation to do.  This value must be either
>>  373|      *      {@code Cipher.ENCRYPT_MODE} or {@code Cipher.DECRYPT_MODE}
    374|      * @param key a 256-bit key suitable for ChaCha20
    375|      * @param params a {@code null} value if the algorithm is ChaCha20, or
   ---
    379|      *
    380|      * @throws UnsupportedOperationException if the mode of operation
>>  381|      *      is {@code Cipher.WRAP_MODE} or {@code Cipher.UNWRAP_MODE}
    382|      *      (currently unsupported).
    383|      * @throws InvalidKeyException if the key is of the wrong type or is
   ---
    384|      *      not 256-bits in length.  This will also be thrown if the opmode
>>  385|      *      parameter is not {@code Cipher.ENCRYPT_MODE} or
    386|      *      {@code Cipher.DECRYPT_MODE} (excepting the UOE case above).
    387|      * @throws InvalidAlgorithmParameterException if {@code params} is
   ---
    388|      *      non-null and the algorithm is ChaCha20.  This exception will be
   ---
    452|             // is still null.
    453|             throw new IllegalStateException(
>>  454|                     "Attempted to update AAD on uninitialized Cipher");
    455|         } else if (aadDone) {
    456|             // No AAD updates allowed after the PT/CT update method is called
   ---
    457|             throw new IllegalStateException("Attempted to update AAD on " +
>>  458|                     "Cipher after plaintext/ciphertext update");
    459|         } else if (mode != MODE_AEAD) {
    460|             throw new IllegalStateException(
   ---
>>  461|                     "Cipher is running in non-AEAD mode");
    462|         } else {
    463|             try {
   ---
    487|             // is still null.
    488|             throw new IllegalStateException(
>>  489|                     "Attempted to update AAD on uninitialized Cipher");
    490|         } else if (aadDone) {
    491|             // No AAD updates allowed after the PT/CT update method  is called
   ---
    492|             throw new IllegalStateException("Attempted to update AAD on " +
>>  493|                     "Cipher after plaintext/ciphertext update");
    494|         } else if (mode != MODE_AEAD) {
    495|             throw new IllegalStateException(
   ---
>>  496|                     "Cipher is running in non-AEAD mode");
    497|         } else {
    498|             try {
   ---
    525|      *
    526|      * @param opmode the type of operation to do.  This value must be either
>>  527|      *      {@code Cipher.ENCRYPT_MODE} or {@code Cipher.DECRYPT_MODE}
    528|      * @param key a 256-bit key suitable for ChaCha20
    529|      * @param newNonce the new nonce value for this initialization.
   ---
    530|      *
    531|      * @throws UnsupportedOperationException if the {@code opmode} parameter
>>  532|      *      is {@code Cipher.WRAP_MODE} or {@code Cipher.UNWRAP_MODE}
    533|      *      (currently unsupported).
    534|      * @throws InvalidKeyException if the {@code opmode} parameter is not
   ---
>>  535|      *      {@code Cipher.ENCRYPT_MODE} or {@code Cipher.DECRYPT_MODE}, or
    536|      *      if the key format is not {@code RAW}.
    537|      */
   ---
    538|     private void init(int opmode, Key key, byte[] newNonce)
    539|             throws InvalidKeyException {
>>  540|         // Cipher.init() already checks opmode to be:
    541|         // ENCRYPT_MODE/DECRYPT_MODE/WRAP_MODE/UNWRAP_MODE
    542|         if ((opmode == Cipher.WRAP_MODE) || (opmode == Cipher.UNWRAP_MODE)) {
   ---
    543|             throw new UnsupportedOperationException(
    544|                     "WRAP_MODE and UNWRAP_MODE are not currently supported");
   ---
    561|             engine = new EngineStreamOnly();
    562|         } else if (mode == MODE_AEAD) {
>>  563|             if (opmode == Cipher.ENCRYPT_MODE) {
    564|                 engine = new EngineAEADEnc();
    565|             } else if (opmode == Cipher.DECRYPT_MODE) {
   ---
    566|                 engine = new EngineAEADDec();
    567|             } else {
   ---
    597|         // so the starting state for each block is not the same as the
    598|         // previous initialization.
>>  599|         if (MessageDigest.isEqual(newKeyBytes, keyBytes) &&
    600|                 MessageDigest.isEqual(newNonce, nonce)) {
    601|             throw new InvalidKeyException(
   ---
    602|                     "Matching key and nonce from previous initialization");
   ---
    607|      * Return the encoded key as a byte array
    608|      *
>>  609|      * @param key the {@code Key} object used for this {@code Cipher}
    610|      *
    611|      * @return the key bytes
   ---
    751| 
    752|     /**
>>  753|      * Wrap a {@code Key} using this Cipher's current encryption parameters.
    754|      *
    755|      * @param key the key to wrap.  The data that will be encrypted will
   ---
    769| 
    770|     /**
>>  771|      * Unwrap a {@code Key} using this Cipher's current encryption parameters.
    772|      *
    773|      * @param wrappedKey the key to unwrap.
   ---
```
## R079 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java | 433 lines | kw_lines=19 | findings=[(38, 'QMIG-R10'), (40, 'QMIG-R10')]
```
     27|  *
     28|  * <p>ECC policy signatures are appended to the unencrypted OpenSecureChannel chunk body in the same
>>   29|  * place RSA signatures are appended for legacy policies. ECDSA signatures use the fixed-width P1363
     30|  * {@code r || s} wire format instead of DER encoding, while Ed25519 and Ed448 signatures are
     31|  * already fixed width. Callers pass buffers positioned over the exact bytes that are covered by the
   ---
     36| 
     37|   public static final String ECDSA_SHA256_URI =
>>   38|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";   <<QMIG-R10
     39|   public static final String ECDSA_SHA384_URI =
     40|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";   <<QMIG-R10
   ---
     41|   public static final String ED25519_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
     42|   public static final String ED448_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
   ---
    136| 
    137|   /**
>>  138|    * Sign data with ECDSA P-256 SHA-256 and return a P1363 {@code r || s} signature.
    139|    *
    140|    * <p>The returned signature is always 64 bytes: 32 bytes of {@code r} followed by 32 bytes of
   ---
    142|    *
    143|    * @param providerProfile the provider profile to use.
>>  144|    * @param privateKey the P-256 private key.
    145|    * @param buffers the data buffers to sign from their current positions to limits.
    146|    * @return the 64-byte P1363 signature.
   ---
    152| 
    153|     byte[] signatureBytes =
>>  154|         sign(providerProfile, ecdsaTransformation(providerProfile, "SHA256"), privateKey, buffers);
    155| 
    156|     if (signatureBytes.length != ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH) {
   ---
    157|       throw new UaException(
    158|           StatusCodes.Bad_InternalError,
>>  159|           "ECDSA P-256 P1363 signature was " + signatureBytes.length + " bytes");
    160|     }
    161| 
   ---
    164| 
    165|   /**
>>  166|    * Verify an ECDSA P-256 SHA-256 P1363 signature.
    167|    *
    168|    * <p>Signatures with any length other than 64 bytes are rejected before provider verification.
   ---
    169|    *
    170|    * @param providerProfile the provider profile to use.
>>  171|    * @param publicKey the P-256 public key.
    172|    * @param signatureBytes the 64-byte P1363 signature.
    173|    * @param buffers the signed data buffers from their current positions to limits.
   ---
    183|     verify(
    184|         providerProfile,
>>  185|         ecdsaTransformation(providerProfile, "SHA256"),
    186|         publicKey,
    187|         signatureBytes,
   ---
    191| 
    192|   /**
>>  193|    * Sign data with ECDSA P-384 SHA-384 and return a P1363 {@code r || s} signature.
    194|    *
    195|    * <p>The returned signature is always 96 bytes: 48 bytes of {@code r} followed by 48 bytes of
   ---
    207| 
    208|     byte[] signatureBytes =
>>  209|         sign(providerProfile, ecdsaTransformation(providerProfile, "SHA384"), privateKey, buffers);
    210| 
    211|     if (signatureBytes.length != ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH) {
   ---
    212|       throw new UaException(
    213|           StatusCodes.Bad_InternalError,
>>  214|           "ECDSA P-384 P1363 signature was " + signatureBytes.length + " bytes");
    215|     }
    216| 
   ---
    219| 
    220|   /**
>>  221|    * Verify an ECDSA P-384 SHA-384 P1363 signature.
    222|    *
    223|    * <p>Signatures with any length other than 96 bytes are rejected before provider verification.
   ---
    238|     verify(
    239|         providerProfile,
>>  240|         ecdsaTransformation(providerProfile, "SHA384"),
    241|         publicKey,
    242|         signatureBytes,
   ---
    355|               providerProfile,
    356|               transformation,
>>  357|               provider -> Signature.getInstance(transformation, provider));
    358| 
    359|       signature.initSign(privateKey);
   ---
    391|               providerProfile,
    392|               transformation,
>>  393|               provider -> Signature.getInstance(transformation, provider));
    394| 
    395|       signature.initVerify(publicKey);
   ---
    405|   }
    406| 
>>  407|   private static String ecdsaTransformation(ProviderProfile providerProfile, String digestName) {
    408|     return switch (providerProfile) {
    409|       case BOUNCY_CASTLE -> digestName + "WITHPLAIN-ECDSA";
   ---
    410|       case JDK -> digestName + "withECDSAinP1363Format";
    411|     };
   ---
```
## R080 | apache/accumulo :: server/base/src/main/java/org/apache/accumulo/server/rpc/TServerUtils.java | 626 lines | kw_lines=1 | findings=[]
```
    474| 
    475|     if (params.getSecretManager() != null) {
>>  476|       log.info("Adding DIGEST-MD5 server definition for delegation tokens");
    477|       saslTransportFactory.addServerDefinition(ThriftUtil.DIGEST_MD5,
    478|           params.getKerberosServerPrimary(), hostname, params.getSaslProperties(),
   ---
```
## R081 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/AESCipher.java | 565 lines | kw_lines=11 | findings=[(96, 'QMIG-R12'), (101, 'QMIG-R12'), (106, 'QMIG-R12')]
```
     43| 
     44| /**
>>   45|  * This class implements the AES algorithm in its various modes
     46|  * (<code>ECB</code>, <code>CFB</code>, <code>OFB</code>, <code>CBC</code>,
     47|  * <code>PCBC</code>) and padding schemes (<code>PKCS5Padding</code>,
   ---
     48|  * <code>NoPadding</code>, <code>ISO10126Padding</code>).
   ---
     94|     public static final class AES128_CBC_NoPadding extends OidImpl {
     95|         public AES128_CBC_NoPadding() {
>>   96|             super(16, "CBC", "NOPADDING");   <<QMIG-R12
     97|         }
     98|     }
   ---
     99|     public static final class AES192_CBC_NoPadding extends OidImpl {
    100|         public AES192_CBC_NoPadding() {
>>  101|             super(24, "CBC", "NOPADDING");   <<QMIG-R12
    102|         }
    103|     }
   ---
    104|     public static final class AES256_CBC_NoPadding extends OidImpl {
    105|         public AES256_CBC_NoPadding() {
>>  106|             super(32, "CBC", "NOPADDING");   <<QMIG-R12
    107|         }
    108|     }
   ---
    164| 
    165|     /*
>>  166|      * needed to support AES oids which associates a fixed key size
    167|      * to the cipher object.
    168|      */
   ---
    171| 
    172|     /**
>>  173|      * Creates an instance of AES cipher with default ECB mode and
    174|      * PKCS5Padding.
    175|      */
   ---
    272|     @Override
    273|     protected AlgorithmParameters engineGetParameters() {
>>  274|         return core.getParameters("AES");
    275|     }
    276| 
   ---
    506|         Arrays.fill(encoded, (byte)0);
    507|         if (!AESCrypt.isKeySizeValid(encoded.length)) {
>>  508|             throw new InvalidKeyException("Invalid AES key length: " +
    509|                                           encoded.length + " bytes");
    510|         }
   ---
    542|      *
    543|      * @param wrappedKeyType the type of the wrapped key.
>>  544|      * This is one of <code>Cipher.SECRET_KEY</code>,
    545|      * <code>Cipher.PRIVATE_KEY</code>, or <code>Cipher.PUBLIC_KEY</code>.
    546|      *
   ---
    547|      * @return the unwrapped key.
   ---
```
## R082 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/CipherOutputStream.java | 257 lines | kw_lines=16 | findings=[]
```
     30| /**
     31|  * A {@code CipherOutputStream} is composed of an {@code OutputStream}
>>   32|  * and a {@code Cipher} object so that write() methods first process the data
     33|  * before writing them out to the underlying {@code OutputStream}.
     34|  * The {@code Cipher} object must be fully initialized before being used by a
   ---
     35|  * {@code CipherOutputStream}.
     36|  *
   ---
>>   37|  * <p> For example, if the {@code Cipher} object is initialized for encryption,
     38|  * the {@code CipherOutputStream} will attempt to encrypt data before
     39|  * writing out the encrypted data.
   ---
     52|  * for use with decryption in an authenticated mode of operation (e.g. GCM)
     53|  * if the application requires explicit notification when authentication
>>   54|  * fails. Such an application can use the {@code Cipher} API directly as
     55|  * an alternative to using this class.
     56|  *
   ---
     65|  * @see     java.io.OutputStream
     66|  * @see     java.io.FilterOutputStream
>>   67|  * @see     javax.crypto.Cipher
     68|  * @see     javax.crypto.CipherInputStream
     69|  *
   ---
     74| 
     75|     // the cipher engine to use to process stream data
>>   76|     private final Cipher cipher;
     77| 
     78|     // the underlying output stream
   ---
    104|      *
    105|      * Constructs a {@code CipherOutputStream} from an
>>  106|      * {@code OutputStream} and a {@code Cipher} object.
    107|      * <br>Note: if the specified output stream or cipher is
    108|      * {@code null}, {@code a NullPointerException} may be thrown later when
   ---
    110|      *
    111|      * @param os  the {@code OutputStream} object
>>  112|      * @param c   an initialized {@code Cipher} object
    113|      */
    114|     public CipherOutputStream(OutputStream os, Cipher c) {
   ---
    115|         super(os);
    116|         output = os;
   ---
    120|     /**
    121|      * Constructs a {@code CipherOutputStream} from an
>>  122|      * {@code OutputStream} without specifying a {@code Cipher} object.
    123|      * This has the effect of constructing a {@code CipherOutputStream}
    124|      * using a {@code NullCipher}.
   ---
    199|     /**
    200|      * Flushes this output stream by forcing any buffered output bytes
>>  201|      * that have already been processed by the encapsulated {@code Cipher}
    202|      * object to be written out.
    203|      *
   ---
>>  204|      * <p>Any bytes buffered by the encapsulated {@code Cipher} object
    205|      * and waiting to be processed by it will not be written out. For example,
    206|      * if the encapsulated {@code Cipher} object is a block cipher, and the
   ---
    207|      * total number of bytes written using one of the {@code write}
    208|      * methods is less than the cipher's block size, no bytes will be written
   ---
    223|      * <p>
    224|      * This method invokes the {@code doFinal} method of the encapsulated
>>  225|      * {@code Cipher} object, which causes any bytes buffered by the
    226|      * encapsulated {@code Cipher} object to be processed. The result is written
    227|      * out by calling the {@code flush} method of this output stream.
   ---
    228|      * <p>
   ---
>>  229|      * This method resets the encapsulated {@code Cipher} object to its
    230|      * initial state and calls the {@code close} method of the underlying
    231|      * output stream.
   ---
```
## R083 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/net/ssl/X509ExtendedTrustManager.java | 240 lines | kw_lines=8 | findings=[]
```
     67|      * The authentication type is determined by the actual certificate
     68|      * used. For instance, if RSAPublicKey is used, the authType
>>   69|      * should be "RSA". Checking is case-sensitive.
     70|      * <p>
     71|      * If the {@code socket} parameter is an instance of
   ---
    109|      * <p>
    110|      * The authentication type is the key exchange algorithm portion
>>  111|      * of the cipher suites represented as a String, such as "RSA",
    112|      * "DHE_DSS". Note: for some exportable cipher suites, the key
    113|      * exchange algorithm is determined at run time during the
   ---
    114|      * handshake. For instance, for TLS_RSA_EXPORT_WITH_RC4_40_MD5,
>>  115|      * the authType should be RSA_EXPORT when an ephemeral RSA key is
    116|      * used for the key exchange, and RSA when the key from the server
    117|      * certificate is used. Checking is case-sensitive.
   ---
    118|      * <p>
   ---
    158|      * The authentication type is determined by the actual certificate
    159|      * used. For instance, if RSAPublicKey is used, the authType
>>  160|      * should be "RSA". Checking is case-sensitive.
    161|      * <p>
    162|      * If the {@code engine} parameter is available, and the endpoint
   ---
    198|      * <p>
    199|      * The authentication type is the key exchange algorithm portion
>>  200|      * of the cipher suites represented as a String, such as "RSA",
    201|      * "DHE_DSS". Note: for some exportable cipher suites, the key
    202|      * exchange algorithm is determined at run time during the
   ---
    203|      * handshake. For instance, for TLS_RSA_EXPORT_WITH_RC4_40_MD5,
>>  204|      * the authType should be RSA_EXPORT when an ephemeral RSA key is
    205|      * used for the key exchange, and RSA when the key from the server
    206|      * certificate is used. Checking is case-sensitive.
   ---
    207|      * <p>
   ---
```
## R084 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBES2Core.java | 407 lines | kw_lines=21 | findings=[(77, 'QMIG-R04'), (100, 'QMIG-R12'), (105, 'QMIG-R12'), (341, 'QMIG-R04'), (376, 'QMIG-R04')]
```
     35|  * This class represents password-based encryption as defined by the PKCS #5
     36|  * standard.
>>   37|  * These algorithms implement PBE with HmacSHA1/HmacSHA2-family and AES-CBC.
     38|  * Padding is done as described in PKCS #5.
     39|  *
   ---
     41|  *
     42|  *
>>   43|  * @see javax.crypto.Cipher
     44|  */
     45| abstract class PBES2Core extends CipherSpi {
   ---
     70|         pbeAlgo = "PBEWith" + kdfAlgo + "And" + cipherAlgo + "_" + keyLength;
     71| 
>>   72|         if (cipherAlgo.equals("AES")) {
     73|             blkSize = AESConstants.AES_BLOCK_SIZE;
     74|             cipher = new CipherCore(new AESCrypt(), blkSize);
   ---
     75| 
     76|             switch(kdfAlgo) {
>>   77|             case "HmacSHA1":   <<QMIG-R04
     78|                 kdf = new PBKDF2Core.HmacSHA1();
     79|                 break;
   ---
     80|             case "HmacSHA224":
   ---
     92|             default:
     93|                 throw new NoSuchAlgorithmException(
>>   94|                     "No Cipher implementation for " + kdfAlgo);
     95|             }
     96|         } else {
   ---
>>   97|             throw new NoSuchAlgorithmException("No Cipher implementation for " +
     98|                                                pbeAlgo);
     99|         }
   ---
>>  100|         cipher.setMode("CBC");   <<QMIG-R12
    101|         cipher.setPadding("PKCS5Padding");
    102|     }
   ---
    103| 
    104|     protected void engineSetMode(String mode) throws NoSuchAlgorithmException {
>>  105|         if ((mode != null) && (!mode.equalsIgnoreCase("CBC"))) {   <<QMIG-R12
    106|             throw new NoSuchAlgorithmException("Invalid cipher mode: " + mode);
    107|         }
   ---
    207|             }
    208| 
>>  209|             boolean doEncrypt = ((opmode == Cipher.ENCRYPT_MODE) ||
    210|                         (opmode == Cipher.WRAP_MODE));
    211| 
   ---
    212|             // Extract from the supplied PBE params, if present
   ---
    339|         public HmacSHA1AndAES_128()
    340|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  341|             super("HmacSHA1", "AES", 16);   <<QMIG-R04
    342|         }
    343|     }
   ---
    346|         public HmacSHA224AndAES_128()
    347|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  348|             super("HmacSHA224", "AES", 16);
    349|         }
    350|     }
   ---
    353|         public HmacSHA256AndAES_128()
    354|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  355|             super("HmacSHA256", "AES", 16);
    356|         }
    357|     }
   ---
    360|         public HmacSHA384AndAES_128()
    361|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  362|             super("HmacSHA384", "AES", 16);
    363|         }
    364|     }
   ---
    367|         public HmacSHA512AndAES_128()
    368|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  369|             super("HmacSHA512", "AES", 16);
    370|         }
    371|     }
   ---
    374|         public HmacSHA1AndAES_256()
    375|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  376|             super("HmacSHA1", "AES", 32);   <<QMIG-R04
    377|         }
    378|     }
   ---
    381|         public HmacSHA224AndAES_256()
    382|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  383|             super("HmacSHA224", "AES", 32);
    384|         }
    385|     }
   ---
    388|         public HmacSHA256AndAES_256()
    389|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  390|             super("HmacSHA256", "AES", 32);
    391|         }
    392|     }
   ---
    395|         public HmacSHA384AndAES_256()
    396|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  397|             super("HmacSHA384", "AES", 32);
    398|         }
    399|     }
   ---
    402|         public HmacSHA512AndAES_256()
    403|             throws NoSuchAlgorithmException, NoSuchPaddingException {
>>  404|             super("HmacSHA512", "AES", 32);
    405|         }
    406|     }
   ---
```
## R085 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/spec/RC5ParameterSpec.java | 207 lines | kw_lines=3 | findings=[]
```
     36|  * size, and optionally an initialization vector (IV) (only in feedback mode).
     37|  *
>>   38|  * <p> This class can be used to initialize a {@code Cipher} object that
     39|  * implements the <i>RC5</i> algorithm as supplied by
     40|  * <a href="http://www.rsa.com">RSA Security LLC</a>,
   ---
     41|  * or any parties authorized by RSA Security.
     42|  *
   ---
     43|  * @author Jan Luehe
   ---
```
## R086 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java | 473 lines | kw_lines=11 | findings=[(58, 'QMIG-R04'), (118, 'QMIG-R05'), (162, 'QMIG-R04')]
```
     23| import java.nio.charset.StandardCharsets;
     24| import java.security.InvalidKeyException;
>>   25| import java.security.MessageDigest;
     26| import java.security.NoSuchAlgorithmException;
     27| 
   ---
     34| 
     35| 	/**
>>   36| 	 * Calculates the MD5 digest and returns the value as a 32 character hex string.
     37| 	 *
     38| 	 * @param data Data to digest
   ---
>>   39| 	 * @return MD5 digest as a hex string
     40| 	 */
     41| 	public static String md5Hex(final String data) {
   ---
     44| 
     45| 	/**
>>   46| 	 * Return a hexadecimal string representation of the MD5 digest of the given bytes.
     47| 	 *
     48| 	 * @param bytes the bytes to calculate the digest over
   ---
     55| 	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
     56| 
>>   57| 	public static String sha1(String srcStr) {
     58| 		return hash("SHA-1", srcStr);   <<QMIG-R04
     59| 	}
   ---
     60| 
   ---
     89| 	public static String sha256Hex(final byte[] bytes) {
     90| 		try {
>>   91| 			MessageDigest digest = MessageDigest.getInstance("SHA-256");
     92| 			return toHex(digest.digest(bytes));
     93| 		} catch (NoSuchAlgorithmException e) {
   ---
    160| 	 */
    161| 	public static byte[] hmacSha1(final byte[] bytes, String key) {
>>  162| 		return DigestUtil.digestHmac("HmacSHA1", bytes, key);   <<QMIG-R04
    163| 	}
    164| 
   ---
    423| 	public static String hash(String algorithm, String srcStr) {
    424| 		try {
>>  425| 			MessageDigest md = MessageDigest.getInstance(algorithm);
    426| 			byte[] bytes = md.digest(srcStr.getBytes(Charsets.UTF_8));
    427| 			return toHex(bytes);
   ---
    462| 
    463| 	/**
>>  464| 	 * 自定义加密 先MD5再SHA1
    465| 	 *
    466| 	 * @param data 数据
   ---
    468| 	 */
    469| 	public static String encrypt(String data) {
>>  470| 		return sha1(md5Hex(data));
    471| 	}
    472| 
   ---
```
## R087 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/JavaKeyStore.java | 841 lines | kw_lines=6 | findings=[]
```
    546|              *     }
    547|              *
>>  548|              * ended by a keyed SHA1 hash (bytes only) of
    549|              *     { password + extra data + preceding body }
    550|              */
   ---
    557|             byte[] encoded; // the certificate encoding
    558| 
>>  559|             MessageDigest md = getPreKeyedHash(password);
    560|             DataOutputStream dos
    561|                 = new DataOutputStream(new DigestOutputStream(stream, md));
   ---
    653|         synchronized(entries) {
    654|             DataInputStream dis;
>>  655|             MessageDigest md = null;
    656|             CertificateFactory cf = null;
    657|             Hashtable<String, CertificateFactory> cfs = null;
   ---
    799|                 byte[] computed = md.digest();
    800|                 byte[] actual = IOUtils.readExactlyNBytes(dis, computed.length);
>>  801|                 if (!MessageDigest.isEqual(computed, actual)) {
    802|                     Throwable t = new UnrecoverableKeyException
    803|                             ("Password verification failed");
   ---
    814|      * hash with a bit of extra data.
    815|      */
>>  816|     private MessageDigest getPreKeyedHash(char[] password)
    817|         throws NoSuchAlgorithmException
    818|     {
   ---
    819| 
>>  820|         MessageDigest md = MessageDigest.getInstance("SHA");
    821|         byte[] passwdBytes = convertToBytes(password);
    822|         md.update(passwdBytes);
   ---
```
## R088 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/jca/GetInstance.java | 264 lines | kw_lines=3 | findings=[]
```
    138|     /*
    139|      * For all the getInstance() methods below:
>>  140|      * @param type the type of engine (e.g. MessageDigest)
    141|      * @param clazz the Spi class that the implementation must subclass
    142|      *   (e.g. MessageDigestSpi.class) or null if no superclass check
   ---
    143|      *   is required
    144|      * @param algorithm the name of the algorithm (or alias), e.g. MD5
   ---
    145|      * @param provider the provider (String or Provider object)
    146|      * @param param the parameter to pass to the Spi constructor
   ---
```
## R089 | scholay-xsime/xsime :: platforms/android/app/src/androidTest/java/org/scholay/rimes/android/UpgradeDataContract.java | 70 lines | kw_lines=2 | findings=[]
```
      6| import java.nio.charset.StandardCharsets;
      7| import java.nio.file.Files;
>>    8| import java.security.MessageDigest;
      9| import java.util.Map;
     10| import java.util.TreeMap;
   ---
     62|             for(File child:children) collect(root,child,files);
     63|         } else {
>>   64|             byte[] hash=MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath()));
     65|             StringBuilder text=new StringBuilder();
     66|             for(byte value:hash) text.append(String.format(java.util.Locale.ROOT,"%02x",value&255));
   ---
```
## R090 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/NullCipher.java | 47 lines | kw_lines=1 | findings=[]
```
     37|  */
     38| 
>>   39| public class NullCipher extends Cipher {
     40| 
     41|     /**
   ---
```
## R091 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/tool/guard/guardian/CredentialExposureGuardian.java | 183 lines | kw_lines=1 | findings=[]
```
     45|                     GuardDecision.NEEDS_APPROVAL),
     46|             new CredentialRule("CRED_PRIVATE_KEY",
>>   47|                     "-----BEGIN\\s+(RSA\\s+)?PRIVATE\\s+KEY-----",
     48|                     "私钥泄露",
     49|                     "检测到 PEM 格式私钥",
   ---
```
## R092 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/Security.java | 1002 lines | kw_lines=3 | findings=[]
```
    624|     /**
    625|      * Return the Class object for the given engine type
>>  626|      * (e.g. "MessageDigest"). Works for Spis in the java.security package
    627|      * only.
    628|      */
   ---
    942|      * Returns a Set of {@code String} objects containing the names of all
    943|      * available algorithms or types for the specified Java cryptographic
>>  944|      * service (e.g., {@code Signature}, {@code MessageDigest}, {@code Cipher},
    945|      * {@code Mac}, {@code KeyStore}).
    946|      * Returns an empty set if there is no provider that supports the
   ---
    952|      *
    953|      * @param serviceName the name of the Java cryptographic
>>  954|      * service (e.g., {@code Signature}, {@code MessageDigest}, {@code Cipher},
    955|      * {@code Mac}, {@code KeyStore}).
    956|      * Note: this parameter is case-insensitive.
   ---
```
## R093 | Consensys-Incorporated/teku :: infrastructure/bls-keystore/src/main/java/tech/pegasys/teku/bls/keystore/KeyStore.java | 165 lines | kw_lines=13 | findings=[]
```
     15| 
     16| import static com.google.common.base.Preconditions.checkNotNull;
>>   17| import static javax.crypto.Cipher.DECRYPT_MODE;
     18| import static javax.crypto.Cipher.ENCRYPT_MODE;
     19| import static org.apache.tuweni.bytes.Bytes.concatenate;
   ---
     20| 
   ---
     26| import org.bouncycastle.jce.provider.BouncyCastleProvider;
     27| import tech.pegasys.teku.bls.keystore.model.Checksum;
>>   28| import tech.pegasys.teku.bls.keystore.model.Cipher;
     29| import tech.pegasys.teku.bls.keystore.model.Crypto;
     30| import tech.pegasys.teku.bls.keystore.model.Kdf;
   ---
     61|       final String path,
     62|       final KdfParam kdfParam,
>>   63|       final Cipher cipher) {
     64| 
     65|     checkNotNull(blsPrivateKey, "PrivateKey cannot be null");
   ---
     68|     checkNotNull(path, "Path cannot be null");
     69|     checkNotNull(kdfParam, "KDFParam cannot be null");
>>   70|     checkNotNull(cipher, "Cipher cannot be null");
     71| 
     72|     kdfParam.validate();
   ---
     78| 
     79|   private static Crypto encryptUsingCipherFunction(
>>   80|       final Bytes secret, final String password, final KdfParam kdfParam, final Cipher cipher) {
     81|     final Bytes decryptionKey = kdfParam.generateDecryptionKey(password);
     82|     final Bytes cipherMessage =
   ---
     84|     final Bytes checksumMessage = calculateSHA256Checksum(decryptionKey, cipherMessage);
     85|     final Checksum checksum = new Checksum(checksumMessage);
>>   86|     final Cipher encryptedCipher =
     87|         new Cipher(cipher.getCipherFunction(), cipher.getCipherParam(), cipherMessage);
     88|     final Kdf kdf = new Kdf(kdfParam);
   ---
     89|     return new Crypto(kdf, checksum, encryptedCipher);
   ---
    125|     }
    126| 
>>  127|     final Cipher cipher = keyStoreData.getCrypto().getCipher();
    128|     final byte[] encryptedMessage = cipher.getMessage().toArrayUnsafe();
    129|     return applyCipherFunction(decryptionKey, cipher, false, encryptedMessage);
   ---
    146|   private static Bytes applyCipherFunction(
    147|       final Bytes decryptionKey,
>>  148|       final Cipher cipher,
    149|       final boolean encryptMode,
    150|       final byte[] inputMessage) {
   ---
    151|     // aes-128-ctr needs first 16 bytes for its key. The 2nd 16 bytes are used to create checksum
    152|     final SecretKeySpec secretKey =
>>  153|         new SecretKeySpec(decryptionKey.slice(0, 16).toArrayUnsafe(), "AES");
    154|     final IvParameterSpec ivParameterSpec =
    155|         new IvParameterSpec(cipher.getCipherParam().getIv().toArrayUnsafe());
   ---
    156|     try {
>>  157|       final javax.crypto.Cipher jceCipher =
    158|           javax.crypto.Cipher.getInstance("AES/CTR/NoPadding", BC);
    159|       jceCipher.init(encryptMode ? ENCRYPT_MODE : DECRYPT_MODE, secretKey, ivParameterSpec);
   ---
    160|       return Bytes.wrap(jceCipher.doFinal(inputMessage));
   ---
```
## R094 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/SM4Util.java | 192 lines | kw_lines=1 | findings=[]
```
     48| 
     49| 	/**
>>   50| 	 * CBC 模式初始向量长度，与分组长度一致。
     51| 	 */
     52| 	private static final int IV_LENGTH = 16;
   ---
```
## R095 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/x509/X509Key.java | 446 lines | kw_lines=2 | findings=[]
```
     49|  * <P>While this class can represent any kind of X.509 key, it may be
     50|  * desirable to provide subclasses which understand how to parse keying
>>   51|  * data.   For example, RSA public keys have two members, one for the
     52|  * public modulus and one for the prime exponent.  If such a class is
     53|  * provided, it is used when parsing X.509 keys.  If one is not provided,
   ---
    181|     /**
    182|      * Parse the key bits.  This may be redefined by subclasses to take
>>  183|      * advantage of structure within the key.  For example, RSA public
    184|      * keys encapsulate two unsigned integers (modulus and exponent) as
    185|      * DER values within the <code>key</code> bits; Diffie-Hellman and
   ---
```
## R096 | Nour833/StegoForge :: web/app.py | 994 lines | kw_lines=1 | findings=[]
```
    872|                     extra_notes.append(
    873|                         "⚠ Extracted payload starts with SFRG magic — this is a StegoForge "
>>  874|                         "AES-256-GCM encrypted blob. Use 'stegoforge decode -f <carrier> -k <key>' "
    875|                         "with the correct passphrase to decrypt it."
    876|                     )
   ---
```
## R097 | hdwallet-io/python-hdwallet :: hdwallet/cryptocurrencies/bismuth.py | 83 lines | kw_lines=1 | findings=[]
```
     15| 
     16| 
>>   17| # ECDSA address versions of https://github.com/bismuthfoundation/polysign
     18| # Bismuth has no WIF format of its own, so the Bitcoin WIF prefixes are used.
     19| class Mainnet(INetwork):
   ---
```
## R098 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/skill/runtime/SkillSecurityService.java | 607 lines | kw_lines=1 | findings=[]
```
    199|             "Skills should not install persistence hooks"),
    200|         rule("SECRET_FILE_READ", "DATA_EXFILTRATION", SkillValidationResult.Severity.HIGH,
>>  201|             "(?i)(/etc/shadow|\\.ssh/id_(rsa|ed25519|ecdsa)|\\.aws/credentials|\\.kube/config)",
    202|             "Sensitive credential file access",
    203|             "References well-known secret files (private keys, cloud credentials)",
   ---
```
## R099 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/DHPrivateKey.java | 324 lines | kw_lines=1 | findings=[]
```
     44|  *
     45|  * @see DHPublicKey
>>   46|  * @see javax.crypto.KeyAgreement
     47|  */
     48| final class DHPrivateKey implements PrivateKey,
   ---
```
## R100 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PKCS12PBECipherCore.java | 542 lines | kw_lines=14 | findings=[(65, 'QMIG-R04'), (188, 'QMIG-R04'), (189, 'QMIG-R04'), (190, 'QMIG-R04'), (348, 'QMIG-R12'), (392, 'QMIG-R12'), (412, 'QMIG-R12'), (450, 'QMIG-R12')]
```
     37| /**
     38|  * This class implements password-base encryption algorithm with
>>   39|  * SHA1 digest and the following Ciphers (in CBC mode, where applicable):
     40|  * - DESede cipher and
     41|  * - RC2 Cipher with 40-bit or 128-bit effective key length and
   ---
     42|  * - RC4 Cipher with 40-bit or 128-bit effective key length
     43|  * as defined by PKCS #12 version 1.0 standard.
   ---
     44|  *
   ---
     60|     static final int MAC_KEY = 3;
     61| 
>>   62|     // Uses default hash algorithm (SHA-1)
     63|     static byte[] derive(char[] chars, byte[] salt,
     64|                          int ic, int n, int type) {
   ---
>>   65|         return derive(chars, salt, ic, n, type, "SHA-1", 64);   <<QMIG-R04
     66|     }
     67| 
   ---
     88| 
     89|         try {
>>   90|             MessageDigest sha = MessageDigest.getInstance(hashAlgo);
     91| 
     92|             int v = blockLength;
   ---
    190|             case "RC2" -> "PBEWithSHA1AndRC2_" + keySizeInBits;   <<QMIG-R04
    191|             default -> throw new NoSuchAlgorithmException(
>>  192|                    "No Cipher implementation for PBEWithSHA1And" + algo);
    193|         };
    194|         keySize = keySizeInBits >> 3;
   ---
    198|         AlgorithmParameters params = null;
    199|         if (salt == null) {
>>  200|             // Cipher is not initialized with parameters;
    201|             // follow the recommendation in PKCS12 v1.0
    202|             // section B.4 to generate salt and iCount.
   ---
    250| 
    251|         try {
>>  252|             if (((opmode == Cipher.DECRYPT_MODE) ||
    253|                     (opmode == Cipher.UNWRAP_MODE)) &&
    254|                     ((params == null) && ((salt == null) || (iCount == 0)))) {
   ---
    255|                 throw new InvalidAlgorithmParameterException
   ---
    346|         public PBEWithSHA1AndDESede() throws NoSuchAlgorithmException {
    347|             try {
>>  348|                 super.engineSetMode("CBC");   <<QMIG-R12
    349|                 super.engineSetPadding("PKCS5Padding");
    350|             } catch (NoSuchPaddingException nspe) {
   ---
    390|         protected void engineSetMode(String mode)
    391|                 throws NoSuchAlgorithmException {
>>  392|             if (!"CBC".equalsIgnoreCase(mode)) {   <<QMIG-R12
    393|                 throw new NoSuchAlgorithmException("Unsupported mode: " + mode);
    394|             }
   ---
    410|             core = new PKCS12PBECipherCore("RC2", keysize);
    411|             try {
>>  412|                 super.engineSetMode("CBC");   <<QMIG-R12
    413|                 super.engineSetPadding("PKCS5Padding");
    414|             } catch (NoSuchPaddingException nspe) {
   ---
    448|         protected void engineSetMode(String mode)
    449|                 throws NoSuchAlgorithmException {
>>  450|             if (!"CBC".equalsIgnoreCase(mode)) {   <<QMIG-R12
    451|                 throw new NoSuchAlgorithmException("Unsupported mode: " + mode);
    452|             }
   ---
```
