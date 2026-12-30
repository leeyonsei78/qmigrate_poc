# Precision review sheet (primary) — seed 20261231, population 175, sample 100

## S001 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/sec/SECNamedCurves.java:451
```
    448|     /*
    449|      * secp256r1
    450|      */
>>  451|     static X9ECParametersHolder secp256r1 = new X9ECParametersHolder()
    452|     {
    453|         protected ECCurve createCurve()
    454|         {
```
## S002 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/sec/SECNamedCurves.java:1127
```
   1124|         defineCurve("secp224k1", SECObjectIdentifiers.secp224k1, secp224k1);
   1125|         defineCurve("secp224r1", SECObjectIdentifiers.secp224r1, secp224r1); 
   1126|         defineCurve("secp256k1", SECObjectIdentifiers.secp256k1, secp256k1);
>> 1127|         defineCurve("secp256r1", SECObjectIdentifiers.secp256r1, secp256r1); 
   1128|         defineCurve("secp384r1", SECObjectIdentifiers.secp384r1, secp384r1); 
   1129|         defineCurve("secp521r1", SECObjectIdentifiers.secp521r1, secp521r1); 
   1130| 
```
## S003 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/KeyGenEc.java:18
```
     15| 
     16| @State(Scope.Benchmark)
     17| public class KeyGenEc {
>>   18|   @Param({"secp256r1", "secp384r1", "secp521r1", "X25519"})
     19|   public String curve;
     20| 
     21|   @Param({AmazonCorrettoCryptoProvider.PROVIDER_NAME, "BC", "SunEC", BenchmarkUtils.JOSTLE_PROVIDER_NAME})
```
## S004 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:70
```
     67| 
     68|         elif cp.PROVIDER == cp.PROVIDER_PYCA:
     69|             if not pu.cryptography_old_api():
>>   70|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     71|             else:
     72|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     73| 
```
## S005 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/bc/BcITSPublicVerificationKey.java:87
```
     84|         {
     85|         case PublicVerificationKey.ecdsaNistP256:
     86|             curveID = SECObjectIdentifiers.secp256r1;
>>   87|             params = NISTNamedCurves.getByOID(SECObjectIdentifiers.secp256r1);
     88|             break;
     89|         case PublicVerificationKey.ecdsaBrainpoolP256r1:
     90|             curveID = TeleTrusTObjectIdentifiers.brainpoolP256r1;
```
## S006 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/nist/NISTNamedCurves.java:41
```
     38|         defineCurve("K-163", SECObjectIdentifiers.sect163k1);
     39|         defineCurve("P-521", SECObjectIdentifiers.secp521r1);
     40|         defineCurve("P-384", SECObjectIdentifiers.secp384r1);
>>   41|         defineCurve("P-256", SECObjectIdentifiers.secp256r1);
     42|         defineCurve("P-224", SECObjectIdentifiers.secp224r1);
     43|         defineCurve("P-192", SECObjectIdentifiers.secp192r1);
     44|     }
```
## S007 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/asymmetric/ec.py:22
```
     19|     SECP192R1 = ObjectIdentifier("1.2.840.10045.3.1.1")
     20|     SECP224R1 = ObjectIdentifier("1.3.132.0.33")
     21|     SECP256K1 = ObjectIdentifier("1.3.132.0.10")
>>   22|     SECP256R1 = ObjectIdentifier("1.2.840.10045.3.1.7")
     23|     SECP384R1 = ObjectIdentifier("1.3.132.0.34")
     24|     SECP521R1 = ObjectIdentifier("1.3.132.0.35")
     25|     BRAINPOOLP224R1 = ObjectIdentifier("1.3.36.3.3.2.8.1.1.5")
```
## S008 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/SignatureScheme.java:168
```
    165|         case rsa_pkcs1_sha512:
    166|             return "rsa_pkcs1_sha512";
    167|         case ecdsa_secp256r1_sha256:
>>  168|             return "ecdsa_secp256r1_sha256";
    169|         case ecdsa_secp384r1_sha384:
    170|             return "ecdsa_secp384r1_sha384";
    171|         case ecdsa_secp521r1_sha512:
```
## S009 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/util/SSHNamedCurves.java:45
```
     42|     {
     43|         {
     44|             String[][] curves = {
>>   45|                 {"secp256r1", "nistp256"},
     46|                 {"secp384r1", "nistp384"},
     47|                 {"secp521r1", "nistp521"},
     48|                 {"sect163k1", "nistk163"},
```
## S010 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:261
```
    258| 
    259| SECP256R1_GMP196: LcgConstants = {
    260|     'curve':
>>  261|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    262|     'lcg':
    263|         LcgName.GMP,
    264|     'lcg_size':
```
## S011 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ec_util.py:1092
```
   1089| 
   1090| 
   1091| CURVE_FACTORY = {
>> 1092|     paranoid_pb2.CurveType.CURVE_SECP256R1: EcCurve(
   1093|         name="secp256r1",
   1094|         mod=2**256 - 2**224 + 2**192 + 2**96 - 1,
   1095|         a=-3,
```
## S012 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ec_single_checks.py:168
```
    165|   curve to filter keys in O(log M) time, then reconstructs the exact candidate
    166|   scalar d via debian_openssl_generator.generate_ec_private_key and verifies
    167|   d * G == P on the curve, guaranteeing zero false positives and recovering d.
>>  168|   By default, DefaultStorage provides precomputed tables for secp256r1,
    169|   secp384r1, and secp521r1.
    170|   """
    171| 
```
## S013 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:72
```
     69|             if not pu.cryptography_old_api():
     70|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     71|             else:
>>   72|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     73| 
     74|             decryptor = cipher.decryptor()
     75|             plaintext = decryptor.update(ciphertext) + decryptor.finalize()
```
## S014 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/KeyAgreementEcdh.java:20
```
     17| @State(Scope.Benchmark)
     18| public class KeyAgreementEcdh {
     19| 
>>   20|   @Param({"secp256r1", "secp384r1", "secp521r1", "X25519"})
     21|   public String curve;
     22| 
     23|   @Param({AmazonCorrettoCryptoProvider.PROVIDER_NAME, "BC", "SunEC", BenchmarkUtils.JOSTLE_PROVIDER_NAME})
```
## S015 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:141
```
    138| 
    139|         switch (sigID)
    140|         {
>>  141|         case ecdsa_secp256r1_sha256:
    142|         case ecdsa_secp521r1_sha512:
    143|         case ecdsa_secp384r1_sha384:
    144|             return ((ECPrivateKeyParameters)key).getD().toByteArray();
```
## S016 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/SignatureSchemeInfo.java:49
```
     46|         ed25519(SignatureScheme.ed25519, "Ed25519", true),
     47|         ed448(SignatureScheme.ed448, "Ed448", true),
     48| 
>>   49|         ecdsa_secp256r1_sha256(SignatureScheme.ecdsa_secp256r1_sha256, "SHA256withECDSA", "EC"),
     50|         ecdsa_secp384r1_sha384(SignatureScheme.ecdsa_secp384r1_sha384, "SHA384withECDSA", "EC"),
     51|         ecdsa_secp521r1_sha512(SignatureScheme.ecdsa_secp521r1_sha512, "SHA512withECDSA", "EC"),
     52| 
```
## S017 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/NamedGroupInfo.java:169
```
    166|         NamedGroup.SecP384r1MLKEM1024,
    167|         NamedGroup.x25519,
    168|         NamedGroup.x448,
>>  169|         NamedGroup.secp256r1,
    170|         NamedGroup.secp384r1,
    171|         NamedGroup.secp521r1,
    172|         NamedGroup.brainpoolP256r1tls13,
```
## S018 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/SignatureScheme.java:246
```
    243|             return NamedGroup.brainpoolP384r1tls13;
    244|         case ecdsa_brainpoolP512r1tls13_sha512:
    245|             return NamedGroup.brainpoolP512r1tls13;
>>  246|         case ecdsa_secp256r1_sha256:
    247|             return NamedGroup.secp256r1;
    248|         case ecdsa_secp384r1_sha384:
    249|             return NamedGroup.secp384r1;
```
## S019 | QMIG-R02 ECDSA-P256 | jwtk/jjwt :: api/src/main/java/io/jsonwebtoken/security/Keys.java:220
```
    217|      * <td>ES256</td>
    218|      * <td>256 bits</td>
    219|      * <td>{@code P-256}</td>
>>  220|      * <td>{@code secp256r1}</td>
    221|      * </tr>
    222|      * <tr>
    223|      * <td>ES384</td>
```
## S020 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/math/ec/custom/sec/SecP256R1Curve.java:37
```
     34|         this.order = new BigInteger(1, Hex.decodeStrict("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
     35|         this.cofactor = BigInteger.valueOf(1);
     36| 
>>   37|         this.coord = SECP256R1_DEFAULT_COORDS;
     38|     }
     39| 
     40|     protected ECCurve cloneCurve()
```
## S021 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/SignatureSchemeInfo.java:662
```
    659|         case SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256:
    660|         case SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384:
    661|         case SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512:
>>  662|         case SignatureScheme.ecdsa_secp256r1_sha256:
    663|         case SignatureScheme.ecdsa_secp384r1_sha384:
    664|         case SignatureScheme.ecdsa_secp521r1_sha512:
    665|         case SignatureScheme.ecdsa_sha1:
```
## S022 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/data/debian_openssl_generator.py:206
```
    203|         if i < j:
    204|           out.append(local_md[i + 10])
    205| 
>>  206|     h = hashlib.sha1()
    207|     h.update(pack(md_c0, md_c1))
    208|     h.update(local_md)
    209|     h.update(self.md)
```
## S023 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/AbstractTlsClient.java:419
```
    416|          *
    417|          * A key share is sent for X25519MLKEM768 whenever it is offered, so that a server
    418|          * supporting the hybrid can settle on it without a HelloRetryRequest, together with one
>>  419|          * classical share (x25519, else secp256r1) as a fallback for a server that does not; this
    420|          * is the combination the major browsers send. The shares follow supported_groups order.
    421|          */
    422| 
```
## S024 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/keypair_generator.py:38
```
     35|     Args:
     36|       seed: the initial seed used in the PRNG.
     37|     """
>>   38|     t = hashlib.sha1(seed).digest()
     39|     key = hashlib.sha1(t).digest()
     40|     self.orig_key = key
     41|     seed = hashlib.sha1(key).digest()
```
## S025 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/backends/openssl/backend.py:60
```
     57|     )
     58|     _fips_ecdh_curves = (
     59|         ec.SECP224R1,
>>   60|         ec.SECP256R1,
     61|         ec.SECP384R1,
     62|         ec.SECP521R1,
     63|     )
```
## S026 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/FipsUtils.java:163
```
    160|          */
    161|         switch (namedGroup)
    162|         {
>>  163|         case NamedGroup.secp256r1:
    164|         case NamedGroup.secp384r1:
    165|         case NamedGroup.secp521r1:
    166|         case NamedGroup.ffdhe2048:
```
## S027 | QMIG-R04 SHA-1 | nats-io/nats.java :: src/main/java/io/nats/client/support/WebSocket.java:133
```
    130|         // 4. Sec-WebSocket-Accept: base64(sha1(key + "258EAF..."))
    131|         MessageDigest sha1;
    132|         try {
>>  133|             sha1 = MessageDigest.getInstance("SHA-1");
    134|         } catch (NoSuchAlgorithmException ex) {
    135|             throw new IllegalStateException(ex);
    136|         }
```
## S028 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/keypair_generator.py:41
```
     38|     t = hashlib.sha1(seed).digest()
     39|     key = hashlib.sha1(t).digest()
     40|     self.orig_key = key
>>   41|     seed = hashlib.sha1(key).digest()
     42|     self.key = key[:16]
     43|     self.seed = seed[:16]
     44| 
```
## S029 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/AbstractTlsServer.java:265
```
    262| 
    263|     protected int selectECDHDefault(int minimumCurveBits)
    264|     {
>>  265|         return minimumCurveBits <= 256 ? NamedGroup.secp256r1
    266|             :  minimumCurveBits <= 384 ? NamedGroup.secp384r1
    267|             :  minimumCurveBits <= 521 ? NamedGroup.secp521r1
    268|             :  -1;
```
## S030 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/SignatureEc.java:19
```
     16|   @Param({"SHA1"})
     17|   public String hash;
     18| 
>>   19|   @Param({"secp256r1", "secp384r1", "secp521r1"})
     20|   public String curve;
     21| 
     22|   @Param({AmazonCorrettoCryptoProvider.PROVIDER_NAME, "BC", "SunEC", BenchmarkUtils.JOSTLE_PROVIDER_NAME})
```
## S031 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pgsc-test/src/main/java/org/bouncycastle/openpgp/smartcard/simulator/SimulatorOpenPGPSmartCard.java:206
```
    203|         supported.add(new SupportedAlgorithms.RSA(KEY_REF_DECRYPTION, RSA_GENERAL, 2048));
    204|         supported.add(new SupportedAlgorithms.RSA(KEY_REF_DECRYPTION, RSA_GENERAL, 3072));
    205|         supported.add(new SupportedAlgorithms.RSA(KEY_REF_DECRYPTION, RSA_GENERAL, 4096));
>>  206|         supported.add(new SupportedAlgorithms.EC(KEY_REF_DECRYPTION, ECDH, X9ObjectIdentifiers.prime256v1)); // prime256v1/secp256r1 1.2.840.10045.3.1.7
    207|         supported.add(new SupportedAlgorithms.EC(KEY_REF_DECRYPTION, ECDH, SECObjectIdentifiers.secp384r1)); // secp384r1 1.3.132.0.34
    208|         supported.add(new SupportedAlgorithms.EC(KEY_REF_DECRYPTION, ECDH, SECObjectIdentifiers.secp521r1)); // secp521r1 1.3.132.0.35
    209|         supported.add(new SupportedAlgorithms.EC(KEY_REF_DECRYPTION, ECDH, SECObjectIdentifiers.secp256k1)); // secp256k1 1.3.132.0.10
```
## S032 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:259
```
    256|     ]
    257| }
    258| 
>>  259| SECP256R1_GMP196: LcgConstants = {
    260|     'curve':
    261|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    262|     'lcg':
```
## S033 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1447
```
   1444| 
   1445| CONSTANT_FACTORY: list[LcgConstants] = [
   1446|     SECP256R1_GMP32,
>> 1447|     SECP256R1_GMP40,
   1448|     SECP256R1_GMP64,
   1449|     SECP256R1_GMP128,
   1450|     SECP256R1_GMP196,
```
## S034 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:218
```
    215|     {
    216|         switch (sigID)
    217|         {
>>  218|         case ecdsa_secp256r1_sha256:
    219|             return new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
    220|         case ecdsa_secp521r1_sha512:
    221|             return new DSADigestSigner(new ECDSASigner(), new SHA512Digest());
```
## S035 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/transport/kex/ECDHNistP.java:66
```
     63| 
     64|         @Override
     65|         public KeyExchange create() {
>>   66|             return new ECDHNistP("secp256r1", new SHA256());
     67|         }
     68| 
     69|         @Override
```
## S036 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/math/ec/custom/sec/SecP256R1Curve.java:20
```
     17|     public static final BigInteger q = SecP256R1FieldElement.Q;
     18| 
     19|     private static final int SECP256R1_DEFAULT_COORDS = COORD_JACOBIAN;
>>   20|     private static final ECFieldElement[] SECP256R1_AFFINE_ZS = new ECFieldElement[] { new SecP256R1FieldElement(ECConstants.ONE) }; 
     21| 
     22|     protected SecP256R1Point infinity;
     23| 
```
## S037 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:90
```
     87|             if not pu.cryptography_old_api():
     88|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     89|             else:
>>   90|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     91|             
     92|             encryptor = cipher.encryptor()
     93|             ciphertext = encryptor.update(plaintext) + encryptor.finalize()
```
## S038 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/ec/CustomNamedCurves.java:838
```
    835|         defineCurveWithOID("secp224k1", SECObjectIdentifiers.secp224k1, secp224k1);
    836|         defineCurveWithOID("secp224r1", SECObjectIdentifiers.secp224r1, secp224r1);
    837|         defineCurveWithOID("secp256k1", SECObjectIdentifiers.secp256k1, secp256k1);
>>  838|         defineCurveWithOID("secp256r1", SECObjectIdentifiers.secp256r1, secp256r1);
    839|         defineCurveWithOID("secp384r1", SECObjectIdentifiers.secp384r1, secp384r1);
    840|         defineCurveWithOID("secp521r1", SECObjectIdentifiers.secp521r1, secp521r1);
    841| 
```
## S039 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:239
```
    236|         case GC256C:
    237|         case GC256D:
    238|         case secp256k1:
>>  239|         case secp256r1:
    240|             return 256;
    241| 
    242|         case sect283k1:
```
## S040 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:300
```
    297| 
    298| SECP256R1_GMP200: LcgConstants = {
    299|     'curve':
>>  300|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    301|     'lcg':
    302|         LcgName.GMP,
    303|     'lcg_size':
```
## S041 | QMIG-R01 RSA-2048 | pyca/cryptography :: src/cryptography/hazmat/backends/openssl/backend.py:64
```
     61|         ec.SECP384R1,
     62|         ec.SECP521R1,
     63|     )
>>   64|     _fips_rsa_min_key_size = 2048
     65|     _fips_rsa_min_public_exponent = 65537
     66|     _fips_dsa_min_modulus = 1 << 2048
     67|     _fips_dh_min_key_size = 2048
```
## S042 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/EcUtilsBenchmark.java:33
```
     30|     accpPrivateKey = keyPair.getPrivate();
     31| 
     32|     kpg = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
>>   33|     kpg.initialize(new ECGenParameterSpec("secp256r1"));
     34|     keyPair = kpg.generateKeyPair();
     35|     bcPrivateKey = keyPair.getPrivate();
     36|   }
```
## S043 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:168
```
    165|     {
    166|         switch (sigID)
    167|         {
>>  168|         case ecdsa_secp256r1_sha256:
    169|         case ecdsa_secp521r1_sha512:
    170|         case ecdsa_secp384r1_sha384:
    171|             ECPoint G = domainParams.getCurve().decodePoint(pub);
```
## S044 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/sec/SECObjectIdentifiers.java:88
```
     85|     /**  secp192r1 OID: 1.3.132.0.prime192v1 */
     86|     static final ASN1ObjectIdentifier secp192r1 = X9ObjectIdentifiers.prime192v1;
     87|     /**  secp256r1 OID: 1.3.132.0.prime256v1 */
>>   88|     static final ASN1ObjectIdentifier secp256r1 = X9ObjectIdentifiers.prime256v1;
     89| 
     90|     static final ASN1ObjectIdentifier secg_scheme = certicom.branch("1");
     91| 
```
## S045 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/ec/CustomNamedCurves.java:338
```
    335|     };
    336| 
    337|     /*
>>  338|      * secp256r1
    339|      */
    340|     static X9ECParametersHolder secp256r1 = new X9ECParametersHolder()
    341|     {
```
## S046 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/AesKwp.java:24
```
     21| public class AesKwp {
     22|   private static final int GENERIC_KEY_SIZE = 1024;
     23|   private static final int RSA_BITS = 2048;
>>   24|   private static final String CURVE = "secp256r1";
     25| 
     26|   @Param({"128"})
     27|   public int kekBits;
```
## S047 | QMIG-R01 RSA-2048 | pyca/cryptography :: src/cryptography/hazmat/backends/openssl/backend.py:67
```
     64|     _fips_rsa_min_key_size = 2048
     65|     _fips_rsa_min_public_exponent = 65537
     66|     _fips_dsa_min_modulus = 1 << 2048
>>   67|     _fips_dh_min_key_size = 2048
     68|     _fips_dh_min_modulus = 1 << _fips_dh_min_key_size
     69| 
     70|     def __init__(self) -> None:
```
## S048 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/AesKwp.java:74
```
     71|     wrapper.init(Cipher.WRAP_MODE, kek);
     72|     wrappedRsaKey = wrapper.wrap(unwrappedRsaKey);
     73| 
>>   74|     // SunJCE seems to have somewhat spotty impls. for secp256r1. if not
     75|     // found, set to null so the relevant EC benchmarks are skipped without
     76|     // interfering with the others.
     77|     try {
```
## S049 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/rsa_single_checks.py:206
```
    203|       n = gmpy.mpz(util.Bytes2Int(key.rsa_info.n))
    204|       keytype = "RSA-%d" % gmpy.bit_length(n)
    205|       n_str = "Modulus=%X\n" % n
>>  206|       n_hash = hashlib.sha1(n_str.encode("utf-8")).hexdigest()[20:]
    207|       keystr = "%s:%s" % (keytype, n_hash)
    208|       if keystr in self._weak_keylist:
    209|         logging.warning("OpensslDenylist check failed!\n%s", key.rsa_info)
```
## S050 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:372
```
    369|         switch (namedGroup)
    370|         {
    371|         case curveSM2:
>>  372|         case secp256r1:
    373|             return 65;
    374|         case secp384r1:
    375|             return 97;
```
## S051 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:158
```
    155|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_256: hashes.SHA3_256(),
    156|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_384: hashes.SHA3_384(),
    157|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_512: hashes.SHA3_512(),
>>  158|     SignatureAlgorithmOID.DSA_WITH_SHA1: hashes.SHA1(),
    159|     SignatureAlgorithmOID.DSA_WITH_SHA224: hashes.SHA224(),
    160|     SignatureAlgorithmOID.DSA_WITH_SHA256: hashes.SHA256(),
    161|     SignatureAlgorithmOID.ED25519: None,
```
## S052 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/jcajce/JceITSPublicEncryptionKey.java:90
```
     87|         ASN1ObjectIdentifier curveID = ASN1ObjectIdentifier.getInstance(
     88|             SubjectPublicKeyInfo.getInstance(key.getEncoded()).getAlgorithm().getParameters());
     89| 
>>   90|         if (curveID.equals(SECObjectIdentifiers.secp256r1))
     91|         {
     92|             return new PublicEncryptionKey(
     93|                 SymmAlgorithm.aes128Ccm,
```
## S053 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/sec/SECNamedCurves.java:449
```
    446|     };
    447| 
    448|     /*
>>  449|      * secp256r1
    450|      */
    451|     static X9ECParametersHolder secp256r1 = new X9ECParametersHolder()
    452|     {
```
## S054 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pgsc-yubikit/src/main/java/org/bouncycastle/openpgp/smartcard/yubikey/YubikeyOpenPGPSmartCardBackend.java:259
```
    256|         // Again, since OpenPgpCurve members are private or package-private, we need to manually map known entries.
    257|         if (oid.equals(X9ObjectIdentifiers.prime256v1) || oid.equals(SECObjectIdentifiers.secp256r1))
    258|         {
>>  259|             return OpenPgpCurve.SECP256R1;
    260|         }
    261|         if (oid.equals(SECObjectIdentifiers.secp384r1))
    262|         {
```
## S055 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/serialization/ssh.py:1055
```
   1052|     _SSH_RSA: _SSHFormatRSA(),
   1053|     _SSH_DSA: _SSHFormatDSA(),
   1054|     _SSH_ED25519: _SSHFormatEd25519(),
>> 1055|     _ECDSA_NISTP256: _SSHFormatECDSA(b"nistp256", ec.SECP256R1()),
   1056|     _ECDSA_NISTP384: _SSHFormatECDSA(b"nistp384", ec.SECP384R1()),
   1057|     _ECDSA_NISTP521: _SSHFormatECDSA(b"nistp521", ec.SECP521R1()),
   1058|     _SSH_MLDSA44_ED25519: _SSHFormatMLDSA44Ed25519(),
```
## S056 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/data/debian_openssl_generator.py:104
```
    101|       j = num - i
    102|       if j > _MD_DIGEST_LENGTH:
    103|         j = _MD_DIGEST_LENGTH
>>  104|       h = hashlib.sha1()
    105|       h.update(local_md)
    106|       k = (st_idx + j) - _STATE_SIZE
    107|       if k > 0:
```
## S057 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1451
```
   1448|     SECP256R1_GMP64,
   1449|     SECP256R1_GMP128,
   1450|     SECP256R1_GMP196,
>> 1451|     SECP256R1_GMP200,
   1452|     SECP384R1_GMP32,
   1453|     SECP384R1_GMP40,
   1454|     SECP384R1_GMP56,
```
## S058 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/data/debian_openssl_generator.py:184
```
    181|     while rem > 0:
    182|       j = 10 if rem >= 10 else rem
    183|       rem -= j
>>  184|       h = hashlib.sha1()
    185|       if first and self.pid != 0:
    186|         h.update(self.pack_pid)
    187|       first = False
```
## S059 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:105
```
    102| 
    103|         elif cp.PROVIDER == cp.PROVIDER_PYCA:
    104|             if not pu.cryptography_old_api():
>>  105|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    106|             else:
    107|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    108| 
```
## S060 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/userauth/keyprovider/PuTTYKeyPairParser.java:147
```
    144|         final ECDSACurve ecdsaCurve;
    145|         switch (keyType) {
    146|             case ECDSA256:
>>  147|                 ecdsaCurve = ECDSACurve.SECP256R1;
    148|                 break;
    149|             case ECDSA384:
    150|                 ecdsaCurve = ECDSACurve.SECP384R1;
```
## S061 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/jcajce/JceETSIKeyWrapper.java:67
```
     64|                 .setT(Arrays.copyOfRange(wrappedKey, size + secretKey.length, wrappedKey.length))
     65|                 .createEciesP256EncryptedKey();
     66| 
>>   67|             if (curveID.equals(SECObjectIdentifiers.secp256r1))
     68|             {
     69|                 return EncryptedDataEncryptionKey.eciesNistP256(key);
     70|             }
```
## S062 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/NamedGroupInfo.java:59
```
     56|         secp224k1(NamedGroup.secp224k1, "EC"),
     57|         secp224r1(NamedGroup.secp224r1, "EC"),
     58|         secp256k1(NamedGroup.secp256k1, "EC"),
>>   59|         secp256r1(NamedGroup.secp256r1, "EC"),
     60|         secp384r1(NamedGroup.secp384r1, "EC"),
     61|         secp521r1(NamedGroup.secp521r1, "EC"),
     62| 
```
## S063 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pgsc-yubikit/src/main/java/org/bouncycastle/openpgp/smartcard/yubikey/YubikeyOpenPGPSmartCardBackend.java:257
```
    254|     OpenPgpCurve curveFromOID(ASN1ObjectIdentifier oid)
    255|     {
    256|         // Again, since OpenPgpCurve members are private or package-private, we need to manually map known entries.
>>  257|         if (oid.equals(X9ObjectIdentifiers.prime256v1) || oid.equals(SECObjectIdentifiers.secp256r1))
    258|         {
    259|             return OpenPgpCurve.SECP256R1;
    260|         }
```
## S064 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/MlsCipherSuite.java:106
```
    103|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA256Di
    104|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Di
    105|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES128GCM_SHA256_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES128GCM_SHA256_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
>>  106|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES256GCM_SHA384_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES256GCM_SHA384_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
    107|     public static final MlsCipherSuite BCMLS_192_MLKEM1024P384_AES256GCM_SHA384_P384 = new MlsCipherSuite(MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384, new BcMlsSigner(MlsSigner.ecdsa_secp384r1_sha384), new BcMlsKdf(new S
    108|     public static final MlsCipherSuite BCMLS_128_MLKEM768_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Digest()), new
    109|     public static final MlsCipherSuite BCMLS_128_MLKEM768_AES256GCM_SHA384_P256 = new MlsCipherSuite(MLS_128_MLKEM768_AES256GCM_SHA384_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA384Diges
```
## S065 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/userauth/keyprovider/Pkcs8KeyPairParser.java:409
```
    406|     }
    407| 
    408|     private enum ECNamedCurveObjectIdentifier {
>>  409|         SECP256R1("1.2.840.10045.3.1.7", ECDSACurve.SECP256R1),
    410| 
    411|         SECP384R1("1.3.132.0.34", ECDSACurve.SECP384R1),
    412| 
```
## S066 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:278
```
    275|         byte[] signContentBytes = MLSOutputStream.encode(signContent);
    276|         switch (sigID)
    277|         {
>>  278|         case ecdsa_secp256r1_sha256:
    279|         case ecdsa_secp521r1_sha512:
    280|         case ecdsa_secp384r1_sha384:
    281|             ECPoint G = domainParams.getCurve().decodePoint(pub);
```
## S067 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/asymmetric/ec.py:296
```
    293| 
    294| _CURVE_TYPES: dict[str, EllipticCurve] = {
    295|     "prime192v1": SECP192R1(),
>>  296|     "prime256v1": SECP256R1(),
    297|     "secp192r1": SECP192R1(),
    298|     "secp224r1": SECP224R1(),
    299|     "secp256r1": SECP256R1(),
```
## S068 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1462
```
   1459|     SECP384R1_GMP196,
   1460|     SECP384R1_GMP200,
   1461|     SECP384R1_GMP256,
>> 1462|     SECP256R1_JAVA_UTIL_RANDOM,
   1463|     SECP256K1_JAVA_UTIL_RANDOM,
   1464|     SECP384R1_JAVA_UTIL_RANDOM,
   1465| ]
```
## S069 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:222
```
    219| 
    220| SECP256R1_GMP128: LcgConstants = {
    221|     'curve':
>>  222|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    223|     'lcg':
    224|         LcgName.GMP,
    225|     'lcg_size':
```
## S070 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/compositesignatures/KeyFactorySpi.java:68
```
     65|     //    private static final AlgorithmIdentifier falcon512Identifier = new AlgorithmIdentifier(BCObjectIdentifiers.falcon_512);
     66|     private static final AlgorithmIdentifier ed25519 = new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519);
     67|     private static final AlgorithmIdentifier ed448 = new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed448);
>>   68|     private static final AlgorithmIdentifier ecDsaP256 = createECAlgID(SECObjectIdentifiers.secp256r1);
     69|     private static final AlgorithmIdentifier ecDsaP384 = createECAlgID(SECObjectIdentifiers.secp384r1);
     70|     private static final AlgorithmIdentifier ecDsaP521 = createECAlgID(SECObjectIdentifiers.secp521r1);
     71|     private static final AlgorithmIdentifier ecDsaBrainpoolP256r1 = createECAlgID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
```
## S071 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:175
```
    172| 
    173| SECP256R1_GMP64: LcgConstants = {
    174|     'curve':
>>  175|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    176|     'lcg':
    177|         LcgName.GMP,
    178|     'lcg_size':
```
## S072 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:39
```
     36|     public static final int secp224k1 = 20;
     37|     public static final int secp224r1 = 21;
     38|     public static final int secp256k1 = 22;
>>   39|     public static final int secp256r1 = 23;
     40|     public static final int secp384r1 = 24;
     41|     public static final int secp521r1 = 25;
     42|     
```
## S073 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/serialization/ssh.py:152
```
    149| 
    150| # map local curve name to key type
    151| _ECDSA_KEY_TYPE = {
>>  152|     "secp256r1": _ECDSA_NISTP256,
    153|     "secp384r1": _ECDSA_NISTP384,
    154|     "secp521r1": _ECDSA_NISTP521,
    155| }
```
## S074 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/ProvX509KeyManager.java:184
```
    181| 
    182|         addECFilter13(filters, NamedGroup.curveSM2);
    183| 
>>  184|         addECFilter13(filters, NamedGroup.secp256r1);
    185|         addECFilter13(filters, NamedGroup.secp384r1);
    186|         addECFilter13(filters, NamedGroup.secp521r1);
    187| 
```
## S075 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ecdsa_sig_checks.py:141
```
    138|           # truncated LCGs and large size to catch unknown bugs, biases, subset
    139|           # sums etc.
    140|           # TODO(bleichen): The sizes probably also depend on the curve.
>>  141|           # Currently we have enough results only for secp256r1.
    142|           for size in (24, 48, 120):
    143|             for i in range(0, len(a), size):
    144|               guesses.update(
```
## S076 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/keypair_generator.py:39
```
     36|       seed: the initial seed used in the PRNG.
     37|     """
     38|     t = hashlib.sha1(seed).digest()
>>   39|     key = hashlib.sha1(t).digest()
     40|     self.orig_key = key
     41|     seed = hashlib.sha1(key).digest()
     42|     self.key = key[:16]
```
## S077 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/ec/CustomNamedCurves.java:340
```
    337|     /*
    338|      * secp256r1
    339|      */
>>  340|     static X9ECParametersHolder secp256r1 = new X9ECParametersHolder()
    341|     {
    342|         protected ECCurve createCurve()
    343|         {
```
## S078 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ec_util.py:1093
```
   1090| 
   1091| CURVE_FACTORY = {
   1092|     paranoid_pb2.CurveType.CURVE_SECP256R1: EcCurve(
>> 1093|         name="secp256r1",
   1094|         mod=2**256 - 2**224 + 2**192 + 2**96 - 1,
   1095|         a=-3,
   1096|         b=int(
```
## S079 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/asymmetric/ec.py:369
```
    366|     EllipticCurveOID.SECP192R1: SECP192R1,
    367|     EllipticCurveOID.SECP224R1: SECP224R1,
    368|     EllipticCurveOID.SECP256K1: SECP256K1,
>>  369|     EllipticCurveOID.SECP256R1: SECP256R1,
    370|     EllipticCurveOID.SECP384R1: SECP384R1,
    371|     EllipticCurveOID.SECP521R1: SECP521R1,
    372|     EllipticCurveOID.BRAINPOOLP224R1: BrainpoolP224R1,
```
## S080 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: util/src/main/java/org/bouncycastle/cbor/c509/C509PublicKeyAlgorithm.java:30
```
     27|     /** rsaEncryption (1.2.840.113549.1.1.1); subjectPublicKey encoded as in Section 3.2.1. */
     28|     public static final int RSA = 0;
     29|     /** id-ecPublicKey (1.2.840.10045.2.1) on secp256r1; subjectPublicKey encoded as in Section 3.2.1. */
>>   30|     public static final int EC_SECP256R1 = 1;
     31|     /** id-ecPublicKey (1.2.840.10045.2.1) on secp384r1. */
     32|     public static final int EC_SECP384R1 = 2;
     33|     /** id-ecPublicKey (1.2.840.10045.2.1) on secp521r1. */
```
## S081 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/bc/BcITSPublicEncryptionKey.java:81
```
     78|         switch (baseKey.getChoice())
     79|         {
     80|         case BasePublicEncryptionKey.eciesNistP256:
>>   81|             curveID = SECObjectIdentifiers.secp256r1;
     82|             params = NISTNamedCurves.getByOID(SECObjectIdentifiers.secp256r1);
     83|             break;
     84|         case BasePublicEncryptionKey.eciesBrainpoolP256r1:
```
## S082 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/bc/BcITSPublicEncryptionKey.java:36
```
     33|         ASN1ObjectIdentifier curveID = ((ECNamedDomainParameters)pubKey.getParameters()).getName();
     34|         ECPoint q = pubKey.getQ();
     35| 
>>   36|         if (curveID.equals(SECObjectIdentifiers.secp256r1))
     37|         {
     38|             return new PublicEncryptionKey(
     39|                 SymmAlgorithm.aes128Ccm,
```
## S083 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/compositekem/KeyFactorySpi.java:74
```
     71|     private static final AlgorithmIdentifier x448KEM = new AlgorithmIdentifier(EdECObjectIdentifiers.id_X448);
     72| 
     73|     // ECDH with specific curve parameters (we'll create these as needed)
>>   74|     private static final AlgorithmIdentifier ecDHP256 = createECDHAlgID(SECObjectIdentifiers.secp256r1);
     75|     private static final AlgorithmIdentifier ecDHP384 = createECDHAlgID(SECObjectIdentifiers.secp384r1);
     76|     private static final AlgorithmIdentifier ecDHP521 = createECDHAlgID(SECObjectIdentifiers.secp521r1);
     77|     private static final AlgorithmIdentifier ecDHBrainpoolP256r1 = createECDHAlgID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
```
## S084 | QMIG-R02 ECDSA-P256 | jwtk/jjwt :: impl/src/main/java/io/jsonwebtoken/impl/security/ECCurve.java:46
```
     43| 
     44|     static final String KEY_PAIR_GENERATOR_JCA_NAME = "EC";
     45| 
>>   46|     public static final ECCurve P256 = new ECCurve("P-256", "secp256r1"); // JDK standard
     47|     public static final ECCurve P384 = new ECCurve("P-384", "secp384r1"); // JDK standard
     48|     public static final ECCurve P521 = new ECCurve("P-521", "secp521r1"); // JDK standard
     49| 
```
## S085 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/ec/CustomNamedCurves.java:877
```
    874| 
    875|         defineCurveAlias("P-192", SECObjectIdentifiers.secp192r1);
    876|         defineCurveAlias("P-224", SECObjectIdentifiers.secp224r1);
>>  877|         defineCurveAlias("P-256", SECObjectIdentifiers.secp256r1);
    878|         defineCurveAlias("P-384", SECObjectIdentifiers.secp384r1);
    879|         defineCurveAlias("P-521", SECObjectIdentifiers.secp521r1);
    880|     }
```
## S086 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/jcajce/JceITSPublicEncryptionKey.java:130
```
    127|         {
    128|         case BasePublicEncryptionKey.eciesNistP256:
    129| 
>>  130|             params = NISTNamedCurves.getByOID(SECObjectIdentifiers.secp256r1);
    131|             break;
    132|         case BasePublicEncryptionKey.eciesBrainpoolP256r1:
    133|             params = TeleTrusTNamedCurves.getByOID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
```
## S087 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/operator/ECDSAEncoder.java:144
```
    141|         switch (sigChoice)
    142|         {
    143|         case Signature.ecdsaNistP256Signature:
>>  144|             curveID = SECObjectIdentifiers.secp256r1;
    145|             break;
    146|         case Signature.ecdsaBrainpoolP256r1Signature:
    147|             curveID = TeleTrusTObjectIdentifiers.brainpoolP256r1;
```
## S088 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/MlsCipherSuite.java:76
```
     73|     public static final short MLS_256_DHKEMP384_AES256GCM_SHA384_P384 = 0x0007;
     74| 
     75|     public static final MlsCipherSuite BCMLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA256Digest()
>>   76|     public static final MlsCipherSuite BCMLS_128_DHKEMP256_AES128GCM_SHA256_P256 = new MlsCipherSuite(MLS_128_DHKEMP256_AES128GCM_SHA256_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA256Dig
     77|     public static final MlsCipherSuite BCMLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new 
     78|     public static final MlsCipherSuite BCMLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 = new MlsCipherSuite(MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448, new BcMlsSigner(MlsSigner.ed448), new BcMlsKdf(new SHA512Digest()), new BcM
     79|     public static final MlsCipherSuite BCMLS_256_DHKEMP521_AES256GCM_SHA512_P521 = new MlsCipherSuite(MLS_256_DHKEMP521_AES256GCM_SHA512_P521, new BcMlsSigner(MlsSigner.ecdsa_secp521r1_sha512), new BcMlsKdf(new SHA512Dig
```
## S089 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:53
```
     50| 
     51|         elif cp.PROVIDER == cp.PROVIDER_PYCA:
     52|             if not pu.cryptography_old_api():
>>   53|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     54|             else:
     55|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     56| 
```
## S090 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/serialization/ssh.py:1444
```
   1441| 
   1442| 
   1443| def _get_ec_hash_alg(curve: ec.EllipticCurve) -> hashes.HashAlgorithm:
>> 1444|     if isinstance(curve, ec.SECP256R1):
   1445|         return hashes.SHA256()
   1446|     elif isinstance(curve, ec.SECP384R1):
   1447|         return hashes.SHA384()
```
## S091 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:356
```
    353|         switch (namedGroup)
    354|         {
    355|         case curveSM2:
>>  356|         case secp256r1:
    357|             return 65;
    358|         case secp384r1:
    359|             return 97;
```
## S092 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:139
```
    136| 
    137| _SIG_OIDS_TO_HASH: dict[ObjectIdentifier, hashes.HashAlgorithm | None] = {
    138|     SignatureAlgorithmOID.RSA_WITH_MD5: hashes.MD5(),
>>  139|     SignatureAlgorithmOID.RSA_WITH_SHA1: hashes.SHA1(),
    140|     SignatureAlgorithmOID._RSA_WITH_SHA1: hashes.SHA1(),
    141|     SignatureAlgorithmOID.RSA_WITH_SHA224: hashes.SHA224(),
    142|     SignatureAlgorithmOID.RSA_WITH_SHA256: hashes.SHA256(),
```
## S093 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:124
```
    121| 
    122| SECP256R1_GMP40: LcgConstants = {
    123|     'curve':
>>  124|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    125|     'lcg':
    126|         LcgName.GMP,
    127|     'lcg_size':
```
## S094 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1450
```
   1447|     SECP256R1_GMP40,
   1448|     SECP256R1_GMP64,
   1449|     SECP256R1_GMP128,
>> 1450|     SECP256R1_GMP196,
   1451|     SECP256R1_GMP200,
   1452|     SECP384R1_GMP32,
   1453|     SECP384R1_GMP40,
```
## S095 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/sec/SECObjectIdentifiers.java:87
```
     84| 
     85|     /**  secp192r1 OID: 1.3.132.0.prime192v1 */
     86|     static final ASN1ObjectIdentifier secp192r1 = X9ObjectIdentifiers.prime192v1;
>>   87|     /**  secp256r1 OID: 1.3.132.0.prime256v1 */
     88|     static final ASN1ObjectIdentifier secp256r1 = X9ObjectIdentifiers.prime256v1;
     89| 
     90|     static final ASN1ObjectIdentifier secg_scheme = certicom.branch("1");
```
## S096 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/util/SSHNamedCurves.java:26
```
     23|         Collections.unmodifiableMap(new HashMap<String, ASN1ObjectIdentifier>()
     24|         {
     25|             {
>>   26|                 put("nistp256", SECObjectIdentifiers.secp256r1);
     27|                 put("nistp384", SECObjectIdentifiers.secp384r1);
     28|                 put("nistp521", SECObjectIdentifiers.secp521r1);
     29|                 put("nistk163", SECObjectIdentifiers.sect163k1);
```
## S097 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: src/com/amazon/corretto/crypto/provider/EcGen.java:137
```
    134|           curveName = "secp224r1"; // NIST P-224
    135|           break;
    136|         case 256:
>>  137|           curveName = "secp256r1"; // NIST P-256
    138|           break;
    139|         case 384:
    140|           curveName = "secp384r1"; // NIST P-384
```
## S098 | QMIG-R02 ECDSA-P256 | jwtk/jjwt :: api/src/main/java/io/jsonwebtoken/security/Jwks.java:182
```
    179|         /**
    180|          * {@code P-256} Elliptic Curve defined by
    181|          * <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-6.2.1.1">RFC 7518, Section 6.2.1.1</a>
>>  182|          * using the native Java JCA {@code secp256r1} algorithm.
    183|          *
    184|          * @see <a href="https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html">Java Security Standard Algorithm Names</a>
    185|          */
```
## S099 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/x509/extensions.py:78
```
     75|         )
     76|         data = asn1.parse_spki_for_data(serialized)
     77| 
>>   78|     return hashlib.sha1(data).digest()
     79| 
     80| 
     81| def _make_sequence_methods(field_name: str):
```
## S100 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:339
```
    336| 
    337| SECP256R1_JAVA_UTIL_RANDOM: LcgConstants = {
    338|     'curve':
>>  339|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    340|     'lcg':
    341|         LcgName.JAVA_UTIL_RANDOM,
    342|     'lcg_size':
```
