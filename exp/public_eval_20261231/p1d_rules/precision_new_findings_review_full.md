# E4-P1d new-findings precision review sample (seed 20261231) — population 305, sample 100

## N001 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacSHA1.java:44
```
     41|     /**
     42|      * Standard constructor, creates a new HmacSHA1 instance.
     43|      */
>>   44|     public HmacSHA1() throws NoSuchAlgorithmException {
     45|         super("SHA1", 64);
     46|     }
     47| }
```
## N002 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/JceKeyStore.java:908
```
    905|     {
    906|         int i, j;
    907| 
>>  908|         MessageDigest md = MessageDigest.getInstance("SHA");
    909|         byte[] passwdBytes = new byte[password.length * 2];
    910|         for (i=0, j=0; i<password.length; i++) {
    911|             passwdBytes[j++] = (byte)(password[i] >> 8);
```
## N003 | QMIG-R05 | apache/accumulo :: core/src/main/java/org/apache/accumulo/core/rpc/SaslConnectionParams.java:96
```
     93|    */
     94|   public enum SaslMechanism {
     95|     GSSAPI("GSSAPI"), // Kerberos
>>   96|     DIGEST_MD5("DIGEST-MD5"); // Delegation Tokens
     97| 
     98|     private final String mechanismName;
     99| 
```
## N004 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/validator/EndEntityChecker.java:114
```
    111| 
    112|     // TLS key exchange algorithms requiring digitalSignature key usage
    113|     private static final Collection<String> KU_SERVER_SIGNATURE =
>>  114|         Arrays.asList("DHE_DSS", "DHE_RSA", "ECDHE_ECDSA", "ECDHE_RSA",
    115|             "RSA_EXPORT", "UNKNOWN");
    116| 
    117|     // TLS key exchange algorithms requiring keyEncipherment key usage
```
## N005 | QMIG-R05 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/channel/weixin/ILinkClient.java:674
```
    671| 
    672|     // ==================== 工具方法 ====================
    673| 
>>  674|     private static String md5Hex(byte[] input) {
    675|         try {
    676|             MessageDigest md = MessageDigest.getInstance("MD5");
    677|             byte[] hash = md.digest(input);
```
## N006 | QMIG-R04 | eclipse-milo/milo :: opc-ua-sdk/sdk-server/src/main/java/org/eclipse/milo/opcua/sdk/server/SessionManager.java:860
```
    857|       clientCertificate = secureChannel.getRemoteCertificate();
    858|       clientCertificateChain = secureChannel.getRemoteCertificateChain();
    859| 
>>  860|       ByteString thumbprint = ByteString.of(sha1(secureChannel.getLocalCertificateBytes().bytes()));
    861| 
    862|       keyPair =
    863|           server
```
## N007 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:440
```
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
>>  440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
    443|             'ecdsa': 'ecdsa',
```
## N008 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/MD5.java:68
```
     65|     private static final int S44 = 21;
     66| 
     67|     // Standard constructor, creates a new MD5 instance.
>>   68|     public MD5() {
     69|         super("MD5", 16, 64);
     70|         state = new int[4];
     71|         implReset();
```
## N009 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:373
```
    370|         profiles,
    371|         profile(
    372|             SecurityPolicy.ECC_brainpoolP256r1_ChaChaPoly,
>>  373|             ECDSA_BRAINPOOL_P256R1_SHA256,
    374|             List.of(NodeIds.EccBrainpoolP256r1ApplicationCertificateType),
    375|             ECDH_BRAINPOOL_P256R1,
    376|             CHACHA20_POLY1305,
```
## N010 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:124
```
    121|     ProviderProfile providerProfile = PROVIDER_RESOLVER.resolve(profile);
    122| 
    123|     switch (profile.authAxis()) {
>>  124|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
    125|           verifyEcdsaP256Sha256P1363(providerProfile, publicKey, signatureBytes, buffers);
    126|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
    127|           verifyEcdsaP384Sha384P1363(providerProfile, publicKey, signatureBytes, buffers);
```
## N011 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:65
```
     62|    */
     63|   public static String getSignatureAlgorithmUri(SecurityPolicyProfile profile) throws UaException {
     64|     return switch (profile.authAxis()) {
>>   65|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 -> ECDSA_SHA256_URI;
     66|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 -> ECDSA_SHA384_URI;
     67|       case ED25519 -> ED25519_URI;
     68|       case ED448 -> ED448_URI;
```
## N012 | QMIG-R10 | besu-eth/besu :: crypto/algorithms/src/main/java/org/hyperledger/besu/crypto/AbstractSECP256.java:81
```
     78|     curveOrder = curve.getN();
     79|     halfCurveOrder = curveOrder.shiftRight(1);
     80|     try {
>>   81|       keyPairGenerator = new KeyPairGeneratorSpi.ECDSA();
     82|     } catch (final Exception e) {
     83|       throw new RuntimeException(e);
     84|     }
```
## N013 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:443
```
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
>>  443|             'ecdsa': 'ecdsa',
    444|             'ed25519': 'ed25519',
    445|             'ed448': 'ed448',
    446|         }
```
## N014 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:732
```
    729|     CS_C046("TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",         0xc046),
    730|     CS_C047("TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",         0xc047),
    731|     CS_C048("TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",     0xc048),
>>  732|     CS_C049("TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",     0xc049),
    733|     CS_C04A("TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",      0xc04a),
    734|     CS_C04B("TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",      0xc04b),
    735|     CS_C04C("TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",       0xc04c),
```
## N015 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:333
```
    330|         'sha384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.4',
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
>>  333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
    336|     }
```
## N016 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:319
```
    316|         'sha3_512_dsa': '2.16.840.1.101.3.4.3.8',
    317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
    318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
>>  319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
    320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
    321|         'sha3_224_rsa': '2.16.840.1.101.3.4.3.13',
    322|         'sha3_256_rsa': '2.16.840.1.101.3.4.3.14',
```
## N017 | QMIG-R10 | hdwallet-io/python-hdwallet :: hdwallet/eccs/slip10/secp256k1/__init__.py:52
```
     49| 
     50| if SLIP10_SECP256K1_CONST.USE == "coincurve":
     51|     SLIP10Secp256k1ECC = SLIP10Secp256k1ECCCoincurve
>>   52| elif SLIP10_SECP256K1_CONST.USE == "ecdsa":
     53|     SLIP10Secp256k1ECC = SLIP10Secp256k1ECCECDSA
     54| else:
     55|     raise Exception(
```
## N018 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/SeedGenerator.java:290
```
    287|             MessageDigest digest;
    288| 
    289|             try {
>>  290|                 digest = MessageDigest.getInstance("SHA");
    291|             } catch (NoSuchAlgorithmException e) {
    292|                 throw new InternalError("internal error: SHA-1 not available."
    293|                         , e);
```
## N019 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:335
```
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
>>  335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
    336|     }
    337| 
    338| 
```
## N020 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:44
```
     41|   public static final String ED25519_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
     42|   public static final String ED448_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
     43| 
>>   44|   public static final int ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH = 64;
     45|   public static final int ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH = 96;
     46|   public static final int ED25519_SIGNATURE_LENGTH = 64;
     47|   public static final int ED448_SIGNATURE_LENGTH = 114;
```
## N021 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:367
```
    364|         'sha1_ecdsa_plain': 'sha1',
    365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
>>  367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
```
## N022 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:409
```
    406| 
    407|   private static String ecdsaTransformation(ProviderProfile providerProfile, String digestName) {
    408|     return switch (providerProfile) {
>>  409|       case BOUNCY_CASTLE -> digestName + "WITHPLAIN-ECDSA";
    410|       case JDK -> digestName + "withECDSAinP1363Format";
    411|     };
    412|   }
```
## N023 | QMIG-R05 | chillzhuang/blade-tool :: blade-starter-oss/src/main/java/org/springblade/core/oss/TencentCosTemplate.java:110
```
    107| 		OssFile ossFile = new OssFile();
    108| 		ossFile.setName(fileName);
    109| 		ossFile.setLink(fileLink(ossFile.getName()));
>>  110| 		ossFile.setHash(stat.getContentMD5());
    111| 		ossFile.setLength(stat.getContentLength());
    112| 		ossFile.setPutTime(stat.getLastModified());
    113| 		ossFile.setContentType(stat.getContentType());
```
## N024 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:301
```
    298|         'sha1_ecdsa': '1.2.840.10045.4.1',
    299|         'sha1_rsa': '1.2.840.113549.1.1.5',
    300|         'sha224_dsa': '2.16.840.1.101.3.4.3.1',
>>  301|         'sha224_ecdsa': '1.2.840.10045.4.3.1',
    302|         'sha224_rsa': '1.2.840.113549.1.1.14',
    303|         'sha256_dsa': '2.16.840.1.101.3.4.3.2',
    304|         'sha256_ecdsa': '1.2.840.10045.4.3.2',
```
## N025 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:438
```
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
>>  438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
```
## N026 | QMIG-R04 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/FileBasedTrustListManager.java:836
```
    833|       throw new IOException("Failed to encode CRL", e);
    834|     }
    835| 
>>  836|     String thumbprint = ByteBufUtil.hexDump(sha1(encoded));
    837|     Path target = directory.resolve(thumbprint + ".crl");
    838| 
    839|     writeFileAtomically(target, ".crl-", encoded);
```
## N027 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:371
```
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
>>  371|         'sha384_ecdsa_plain': 'sha384',
    372|         'sha512_ecdsa_plain': 'sha512',
    373|         'sha3_224_dsa': 'sha3_224',
    374|         'sha3_256_dsa': 'sha3_256',
```
## N028 | QMIG-R04 | apache/accumulo :: core/src/main/java/org/apache/accumulo/core/client/sample/AbstractHashSampler.java:112
```
    109|         break;
    110|       case "sha1":
    111|         @SuppressWarnings("deprecation")
>>  112|         HashFunction deprecatedSha1 = Hashing.sha1();
    113|         hashFunction = deprecatedSha1;
    114|         break;
    115|       default:
```
## N029 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/HandshakeHash.java:410
```
    407|                 }
    408|             } else {
    409|                 try {
>>  410|                     shaClone = MessageDigest.getInstance("SHA");
    411|                 } catch (NoSuchAlgorithmException nsae) {
    412|                     throw new RuntimeException(
    413|                         "Hash algorithm SHA is not available", nsae);
```
## N030 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:323
```
    320|         profiles,
    321|         profile(
    322|             SecurityPolicy.ECC_nistP384_ChaChaPoly,
>>  323|             ECDSA_NIST_P384_SHA384,
    324|             List.of(NodeIds.EccNistP384ApplicationCertificateType),
    325|             ECDH_NIST_P384,
    326|             CHACHA20_POLY1305,
```
## N031 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityProviderResolver.java:203
```
    200|         if (providerProfile == ProviderProfile.BOUNCY_CASTLE) {
    201|           Provider bouncyCastleProvider = requireNonNull(provider, "provider");
    202| 
>>  203|           Signature.getInstance("SHA256WITHPLAIN-ECDSA", bouncyCastleProvider);
    204|           validateEc("secp256r1", bouncyCastleProvider);
    205|         } else {
    206|           requireJdkProvider(
```
## N032 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:754
```
    751|     CS_C05C("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",     0xc05c),
    752|     CS_C05D("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",     0xc05d),
    753|     CS_C05E("TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",      0xc05e),
>>  754|     CS_C05F("TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",      0xc05f),
    755|     CS_C060("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",       0xc060),
    756|     CS_C061("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",       0xc061),
    757|     CS_C062("TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",        0xc062),
```
## N033 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:433
```
    430|             'sha3_224_ecdsa': 'ecdsa',
    431|             'sha3_256_ecdsa': 'ecdsa',
    432|             'sha3_384_ecdsa': 'ecdsa',
>>  433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
```
## N034 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/SeedGenerator.java:157
```
    154|         final MessageDigest md;
    155| 
    156|         try {
>>  157|             md = MessageDigest.getInstance("SHA");
    158|         } catch (NoSuchAlgorithmException nsae) {
    159|             throw new InternalError("internal error: SHA-1 not available.",
    160|                     nsae);
```
## N035 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:42
```
     39| 	 * @return MD5 digest as a hex string
     40| 	 */
     41| 	public static String md5Hex(final String data) {
>>   42| 		return DigestUtil.md5DigestAsHex(data.getBytes(Charsets.UTF_8));
     43| 	}
     44| 
     45| 	/**
```
## N036 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/security/ntlm/NTLM.java:359
```
    356| 
    357|     // LMv2/NTLMv2
    358| 
>>  359|     byte[] hmacMD5(byte[] key, byte[] text) {
    360|         try {
    361|             SecretKeySpec skey =
    362|                     new SecretKeySpec(Arrays.copyOf(key, 16), "HmacMD5");
```
## N037 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:379
```
    376|         'sha3_512_dsa': 'sha3_512',
    377|         'sha3_224_ecdsa': 'sha3_224',
    378|         'sha3_256_ecdsa': 'sha3_256',
>>  379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
    382|         'sha3_256_ecdsa_plain': 'sha3_256',
```
## N038 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:551
```
    548|         profiles,
    549|         profile(
    550|             SecurityPolicy.RSA_DH_AesGcm,
>>  551|             RSA_PKCS1_SHA256,
    552|             List.of(NodeIds.RsaSha256ApplicationCertificateType),
    553|             FFDH_3072,
    554|             AES_GCM,
```
## N039 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:914
```
    911| 	 * @return a hexadecimal digest string
    912| 	 */
    913| 	public static String md5Hex(final byte[] bytes) {
>>  914| 		return DigestUtil.md5Hex(bytes);
    915| 	}
    916| 
    917| 	public static String sha1(String srcStr) {
```
## N040 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:442
```
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
>>  442|             'sha3_512_ecdsa_plain': 'ecdsa',
    443|             'ecdsa': 'ecdsa',
    444|             'ed25519': 'ed25519',
    445|             'ed448': 'ed448',
```
## N041 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:734
```
    731|     CS_C048("TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",     0xc048),
    732|     CS_C049("TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",     0xc049),
    733|     CS_C04A("TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",      0xc04a),
>>  734|     CS_C04B("TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",      0xc04b),
    735|     CS_C04C("TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",       0xc04c),
    736|     CS_C04D("TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",       0xc04d),
    737|     CS_C04E("TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",        0xc04e),
```
## N042 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBKDF2Core.java:167
```
    164|                 " key with RAW format is accepted");
    165|     }
    166| 
>>  167|     public static final class HmacSHA1 extends PBKDF2Core {
    168|         public HmacSHA1() {
    169|             super("HmacSHA1");
    170|         }
```
## N043 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBMAC1Core.java:65
```
     62|         PBKDF2Core kdf = null;
     63|         switch(algo) {
     64|         case "HmacSHA1":
>>   65|                 kdf = new PBKDF2Core.HmacSHA1();
     66|                 break;
     67|         case "HmacSHA224":
     68|                 kdf = new PBKDF2Core.HmacSHA224();
```
## N044 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:439
```
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
>>  439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
```
## N045 | QMIG-R04 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:917
```
    914| 		return DigestUtil.md5Hex(bytes);
    915| 	}
    916| 
>>  917| 	public static String sha1(String srcStr) {
    918| 		return DigestUtil.sha1(srcStr);
    919| 	}
    920| 
```
## N046 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:441
```
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
>>  441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
    443|             'ecdsa': 'ecdsa',
    444|             'ed25519': 'ed25519',
```
## N047 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:265
```
    262|         '2.16.840.1.101.3.4.3.8': 'sha3_512_dsa',
    263|         '2.16.840.1.101.3.4.3.9': 'sha3_224_ecdsa',
    264|         '2.16.840.1.101.3.4.3.10': 'sha3_256_ecdsa',
>>  265|         '2.16.840.1.101.3.4.3.11': 'sha3_384_ecdsa',
    266|         '2.16.840.1.101.3.4.3.12': 'sha3_512_ecdsa',
    267|         '2.16.840.1.101.3.4.3.13': 'sha3_224_rsa',
    268|         '2.16.840.1.101.3.4.3.14': 'sha3_256_rsa',
```
## N048 | QMIG-R10 | besu-eth/besu :: crypto/algorithms/src/main/java/org/hyperledger/besu/crypto/SignatureAlgorithm.java:30
```
     27| public interface SignatureAlgorithm {
     28|   /** The constant ALGORITHM. */
     29|   // needs to be known at compile time otherwise triggers InsecureCryptoUsage error
>>   30|   String ALGORITHM = "ECDSA";
     31| 
     32|   /** Disable native. */
     33|   void disableNative();
```
## N049 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/CertificateCompatibility.java:299
```
    296|           throw incompatiblePublicKey(authAxis, publicKey);
    297|         }
    298|       }
>>  299|       case ECDSA_BRAINPOOL_P256R1_SHA256 -> {
    300|         if (!(publicKey instanceof ECPublicKey ecPublicKey)
    301|             || isDifferentParameterSpec(BRAINPOOL_P256R1, ecPublicKey.getParams())) {
    302| 
```
## N050 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:372
```
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
>>  372|         'sha512_ecdsa_plain': 'sha512',
    373|         'sha3_224_dsa': 'sha3_224',
    374|         'sha3_256_dsa': 'sha3_256',
    375|         'sha3_384_dsa': 'sha3_384',
```
## N051 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1059
```
   1056|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1057|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
   1058|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
>> 1059|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
   1060|       case ED25519 -> EccSignatureUtil.ED25519_SIGNATURE_LENGTH;
   1061|       case ED448 -> EccSignatureUtil.ED448_SIGNATURE_LENGTH;
   1062|       case RSA_PKCS1_SHA256 -> {
```
## N052 | QMIG-R04 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/DigestUtil.java:28
```
     25|    * @param input the input to compute the digest for.
     26|    * @return the SHA1 digest of {@code input}.
     27|    */
>>   28|   public static byte[] sha1(byte[] input) {
     29|     MessageDigest messageDigest = sha1Digest.get();
     30| 
     31|     if (messageDigest == null) {
```
## N053 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:37
```
     34| @NullMarked
     35| public final class EccSignatureUtil {
     36| 
>>   37|   public static final String ECDSA_SHA256_URI =
     38|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
     39|   public static final String ECDSA_SHA384_URI =
     40|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
```
## N054 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:52
```
     49| 	 * @return a hexadecimal digest string
     50| 	 */
     51| 	public static String md5Hex(final byte[] bytes) {
>>   52| 		return DigestUtil.md5DigestAsHex(bytes);
     53| 	}
     54| 
     55| 	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
```
## N055 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:436
```
    433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
>>  436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
```
## N056 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:304
```
    301|         'sha224_ecdsa': '1.2.840.10045.4.3.1',
    302|         'sha224_rsa': '1.2.840.113549.1.1.14',
    303|         'sha256_dsa': '2.16.840.1.101.3.4.3.2',
>>  304|         'sha256_ecdsa': '1.2.840.10045.4.3.2',
    305|         'sha256_rsa': '1.2.840.113549.1.1.11',
    306|         'sha384_dsa': '2.16.840.1.101.3.4.3.3',
    307|         'sha384_ecdsa': '1.2.840.10045.4.3.3',
```
## N057 | QMIG-R04 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:918
```
    915| 	}
    916| 
    917| 	public static String sha1(String srcStr) {
>>  918| 		return DigestUtil.sha1(srcStr);
    919| 	}
    920| 
    921| 	public static String sha256(String srcStr) {
```
## N058 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/HandshakeHash.java:469
```
    466|             MessageDigest mdSHA;
    467|             try {
    468|                 mdMD5 = MessageDigest.getInstance("MD5");
>>  469|                 mdSHA = MessageDigest.getInstance("SHA");
    470|             } catch (NoSuchAlgorithmException nsae) {
    471|                 throw new RuntimeException(
    472|                     "Hash algorithm MD5 or SHA is not available", nsae);
```
## N059 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:94
```
     91|     // Not suite B, but we want it to position the suite early in the list
     92|     // of 1.2 suites.
     93|     TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256(
>>   94|             0xCCA9, true, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "",
     95|             ProtocolVersion.PROTOCOLS_OF_12,
     96|             K_ECDHE_ECDSA, B_CC20_P1305, M_NULL, H_SHA256),
     97| 
```
## N060 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:435
```
    432|             'sha3_384_ecdsa': 'ecdsa',
    433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
>>  435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
```
## N061 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:778
```
    775|     CS_C072("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0xc072),
    776|     CS_C073("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0xc073),
    777|     CS_C074("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",  0xc074),
>>  778|     CS_C075("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",  0xc075),
    779|     CS_C076("TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",   0xc076),
    780|     CS_C077("TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",   0xc077),
    781|     CS_C078("TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",    0xc078),
```
## N062 | QMIG-R08 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SignatureAlgorithmsExtension.java:369
```
    366|                 // signature_algorithms extension, listing the algorithms it
    367|                 // is willing to accept.
    368|                 List<SignatureScheme> schemes = Arrays.asList(
>>  369|                         SignatureScheme.RSA_PKCS1_SHA1,
    370|                         SignatureScheme.DSA_SHA1,
    371|                         SignatureScheme.ECDSA_SHA1
    372|                 );
```
## N063 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/channel/SecureChannelStrategies.java:135
```
    132|     return switch (authAxis) {
    133|       case NONE -> NO_AUTHENTICATION;
    134|       case RSA_PKCS1_SHA1, RSA_PKCS1_SHA256, RSA_PSS_SHA256 -> RSA_AUTHENTICATION;
>>  135|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 -> ECDSA_P256_AUTHENTICATION;
    136|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 -> ECDSA_P384_AUTHENTICATION;
    137|       case ED25519 -> ED25519_AUTHENTICATION;
    138|       case ED448 -> ED448_AUTHENTICATION;
```
## N064 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/CertificateValidationUtil.java:2131
```
   2128| 
   2129|     return authAxis == AuthAxis.ECDSA_NIST_P256_SHA256
   2130|         || authAxis == AuthAxis.ECDSA_NIST_P384_SHA384
>> 2131|         || authAxis == AuthAxis.ECDSA_BRAINPOOL_P256R1_SHA256
   2132|         || authAxis == AuthAxis.ECDSA_BRAINPOOL_P384R1_SHA384
   2133|         || authAxis == AuthAxis.ED25519
   2134|         || authAxis == AuthAxis.ED448;
```
## N065 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/validator/EndEntityChecker.java:123
```
    120| 
    121|     // TLS key exchange algorithms requiring keyAgreement key usage
    122|     private static final Collection<String> KU_SERVER_KEY_AGREEMENT =
>>  123|         Arrays.asList("DH_DSS", "DH_RSA", "ECDH_ECDSA", "ECDH_RSA");
    124| 
    125|     // variant of this end entity cert checker
    126|     private final String variant;
```
## N066 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:247
```
    244|         profiles,
    245|         profile(
    246|             SecurityPolicy.ECC_nistP256_AesGcm,
>>  247|             ECDSA_NIST_P256_SHA256,
    248|             List.of(NodeIds.EccNistP256ApplicationCertificateType),
    249|             ECDH_NIST_P256,
    250|             AES_GCM,
```
## N067 | QMIG-R04 | wbond/asn1crypto :: asn1crypto/keys.py:1276
```
   1273|         return int(math.ceil(self.bit_size / 8))
   1274| 
   1275|     @property
>> 1276|     def sha1(self):
   1277|         """
   1278|         :return:
   1279|             The SHA1 hash of the DER-encoded bytes of this public key info
```
## N068 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:117
```
    114|         profiles,
    115|         profile(
    116|             SecurityPolicy.Basic128Rsa15,
>>  117|             RSA_PKCS1_SHA1,
    118|             List.of(
    119|                 NodeIds.RsaSha256ApplicationCertificateType,
    120|                 NodeIds.RsaMinApplicationCertificateType),
```
## N069 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:368
```
    365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
>>  368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
```
## N070 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/CertificateCompatibility.java:292
```
    289|           throw incompatiblePublicKey(authAxis, publicKey);
    290|         }
    291|       }
>>  292|       case ECDSA_NIST_P384_SHA384 -> {
    293|         if (!(publicKey instanceof ECPublicKey ecPublicKey)
    294|             || isDifferentParameterSpec(NIST_P384, ecPublicKey.getParams())) {
    295| 
```
## N071 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBMAC1Core.java:195
```
    192|         super.engineInit(cipherKey, null);
    193|     }
    194| 
>>  195|     public static final class HmacSHA1 extends PBMAC1Core {
    196|         public HmacSHA1() throws NoSuchAlgorithmException {
    197|             super("HmacSHA1", "SHA1", 64);
    198|         }
```
## N072 | QMIG-R08 | wbond/asn1crypto :: asn1crypto/algos.py:62
```
     59|     # https://tools.ietf.org/html/rfc4055#page-15 and
     60|     # https://tools.ietf.org/html/rfc4055#section-2.1
     61|     _null_algos = set([
>>   62|         '1.2.840.113549.1.1.1',    # rsassa_pkcs1v15 / rsaes_pkcs1v15 / rsa
     63|         '1.2.840.113549.1.1.11',   # sha256_rsa
     64|         '1.2.840.113549.1.1.12',   # sha384_rsa
     65|         '1.2.840.113549.1.1.13',   # sha512_rsa
```
## N073 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:188
```
    185|         ecdsaTransformation(providerProfile, "SHA256"),
    186|         publicKey,
    187|         signatureBytes,
>>  188|         ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH,
    189|         buffers);
    190|   }
    191| 
```
## N074 | QMIG-R04 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/FileBasedCertificateQuarantine.java:140
```
    137|   public void removeRejectedCertificate(X509Certificate certificate) {
    138|     ByteString thumbprint;
    139|     try {
>>  140|       thumbprint = ByteString.of(sha1(certificate.getEncoded()));
    141|     } catch (CertificateEncodingException e) {
    142|       throw new UncheckedIOException(new IOException("Failed to encode certificate", e));
    143|     }
```
## N075 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBMAC1Core.java:196
```
    193|     }
    194| 
    195|     public static final class HmacSHA1 extends PBMAC1Core {
>>  196|         public HmacSHA1() throws NoSuchAlgorithmException {
    197|             super("HmacSHA1", "SHA1", 64);
    198|         }
    199|     }
```
## N076 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/HandshakeHash.java:331
```
    328|         }
    329| 
    330|         byte[] digest(boolean useClientLabel, SecretKey masterSecret) {
>>  331|             MessageDigest md5Clone = cloneMd5();
    332|             MessageDigest shaClone = cloneSha();
    333| 
    334|             if (useClientLabel) {
```
## N077 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:156
```
    153|     byte[] signatureBytes =
    154|         sign(providerProfile, ecdsaTransformation(providerProfile, "SHA256"), privateKey, buffers);
    155| 
>>  156|     if (signatureBytes.length != ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH) {
    157|       throw new UaException(
    158|           StatusCodes.Bad_InternalError,
    159|           "ECDSA P-256 P1363 signature was " + signatureBytes.length + " bytes");
```
## N078 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/CertificateCompatibility.java:280
```
    277|   private static void checkPublicKey(AuthAxis authAxis, PublicKey publicKey) throws UaException {
    278|     switch (authAxis) {
    279|       case NONE -> {}
>>  280|       case RSA_PKCS1_SHA1, RSA_PKCS1_SHA256, RSA_PSS_SHA256 -> {
    281|         if (!(publicKey instanceof RSAPublicKey)) {
    282|           throw incompatiblePublicKey(authAxis, publicKey);
    283|         }
```
## N079 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateRequest.java:75
```
     72|         FORTEZZA_DMS        ((byte)0x14, "fortezza_dms"),
     73| 
     74|         // RFC 4492 and 8442
>>   75|         ECDSA_SIGN          ((byte)0x40, "ecdsa_sign",
     76|                                             List.of("EC", "EdDSA"),
     77|                                             JsseJce.isEcAvailable()),
     78|         RSA_FIXED_ECDH      ((byte)0x41, "rsa_fixed_ecdh"),
```
## N080 | QMIG-R05 | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/channel/weixin/ILinkClient.java:453
```
    450|     public UploadResult uploadMedia(byte[] fileBytes, String fileName, int mediaType, String toUserId) throws Exception {
    451|         // 1. 原始文件元数据
    452|         long rawSize = fileBytes.length;
>>  453|         String rawFileMd5 = md5Hex(fileBytes);
    454|         log.info("[weixin] uploadMedia begin: mediaType={}, fileName={}, rawSize={}, rawMd5={}, toUser={}",
    455|                 mediaType, fileName, rawSize, rawFileMd5, maskId(toUserId));
    456| 
```
## N081 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:126
```
    123|     switch (profile.authAxis()) {
    124|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
    125|           verifyEcdsaP256Sha256P1363(providerProfile, publicKey, signatureBytes, buffers);
>>  126|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
    127|           verifyEcdsaP384Sha384P1363(providerProfile, publicKey, signatureBytes, buffers);
    128|       case ED25519 -> verifyEd25519(providerProfile, publicKey, signatureBytes, buffers);
    129|       case ED448 -> verifyEd448(providerProfile, publicKey, signatureBytes, buffers);
```
## N082 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:903
```
    900| 	 * @param data Data to digest
    901| 	 * @return MD5 digest as a hex string
    902| 	 */
>>  903| 	public static String md5Hex(final String data) {
    904| 		return DigestUtil.md5Hex(data);
    905| 	}
    906| 
```
## N083 | QMIG-R10 | hdwallet-io/python-hdwallet :: hdwallet/eccs/slip10/secp256k1/public_key.py:292
```
    289| 
    290| if SLIP10_SECP256K1_CONST.USE == "coincurve":
    291|     SLIP10Secp256k1PublicKey = SLIP10Secp256k1PublicKeyCoincurve
>>  292| elif SLIP10_SECP256K1_CONST.USE == "ecdsa":
    293|     SLIP10Secp256k1PublicKey = SLIP10Secp256k1PublicKeyECDSA
    294| else:
    295|     raise Exception(
```
## N084 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:547
```
    544|             0xC015, false, "TLS_ECDH_anon_WITH_NULL_SHA", "",
    545|             ProtocolVersion.PROTOCOLS_TO_12,
    546|             K_ECDH_ANON, B_NULL, M_SHA, H_SHA256),
>>  547|     SSL_RSA_WITH_NULL_MD5(
    548|             0x0001, false, "SSL_RSA_WITH_NULL_MD5",
    549|                            "TLS_RSA_WITH_NULL_MD5",
    550|             ProtocolVersion.PROTOCOLS_TO_12,
```
## N085 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:796
```
    793|     CS_C084("TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",     0xc084),
    794|     CS_C085("TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",     0xc085),
    795|     CS_C086("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0xc086),
>>  796|     CS_C087("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xc087),
    797|     CS_C088("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",  0xc088),
    798|     CS_C089("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",  0xc089),
    799|     CS_C08A("TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",   0xc08a),
```
## N086 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/security/ntlm/NTLM.java:372
```
    369|     }
    370| 
    371|     byte[] calcV2(byte[] nthash, String text, byte[] blob, byte[] challenge) {
>>  372|         byte[] ntlmv2hash = hmacMD5(nthash, text.getBytes(StandardCharsets.UTF_16LE));
    373|         byte[] cn = new byte[blob.length+8];
    374|         System.arraycopy(challenge, 0, cn, 0, 8);
    375|         System.arraycopy(blob, 0, cn, 8, blob.length);
```
## N087 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:775
```
    772|     CS_C071("TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",       0xc071),
    773| 
    774|     // Unsupported cipher suites from RFC 6367
>>  775|     CS_C072("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0xc072),
    776|     CS_C073("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0xc073),
    777|     CS_C074("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",  0xc074),
    778|     CS_C075("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",  0xc075),
```
## N088 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:996
```
    993|   private static byte[] sign(SecurityPolicyProfile profile, PrivateKey privateKey, ByteBuffer data)
    994|       throws UaException {
    995|     try {
>>  996|       if (profile.authAxis() == SecurityPolicyProfile.AuthAxis.RSA_PKCS1_SHA256) {
    997|         return SignatureUtil.sign(SecurityAlgorithm.RsaSha256, privateKey, data);
    998|       }
    999| 
```
## N089 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:284
```
    281|         '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
>>  284|         '0.4.0.127.0.7.1.1.4.1.8': 'sha3_224_ecdsa_plain',
    285|         '0.4.0.127.0.7.1.1.4.1.9': 'sha3_256_ecdsa_plain',
    286|         '0.4.0.127.0.7.1.1.4.1.10': 'sha3_384_ecdsa_plain',
    287|         '0.4.0.127.0.7.1.1.4.1.11': 'sha3_512_ecdsa_plain',
```
## N090 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:1099
```
   1096| 
   1097|         // These KeyExchanges can use either ECDHE/XDH, so we'll use a
   1098|         // varargs here.
>> 1099|         K_ECDH_ECDSA    ("ECDH_ECDSA",     JsseJce.ALLOW_ECC,  false,
   1100|                 NAMED_GROUP_ECDHE, NAMED_GROUP_XDH),
   1101|         K_ECDH_RSA      ("ECDH_RSA",       JsseJce.ALLOW_ECC,  false,
   1102|             NAMED_GROUP_ECDHE, NAMED_GROUP_XDH),
```
## N091 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:370
```
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
>>  370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
    372|         'sha512_ecdsa_plain': 'sha512',
    373|         'sha3_224_dsa': 'sha3_224',
```
## N092 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:332
```
    329|         'sha256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.3',
    330|         'sha384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.4',
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
>>  332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
```
## N093 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/CertificateValidationUtil.java:2130
```
   2127|     AuthAxis authAxis = securityPolicyProfile.authAxis();
   2128| 
   2129|     return authAxis == AuthAxis.ECDSA_NIST_P256_SHA256
>> 2130|         || authAxis == AuthAxis.ECDSA_NIST_P384_SHA384
   2131|         || authAxis == AuthAxis.ECDSA_BRAINPOOL_P256R1_SHA256
   2132|         || authAxis == AuthAxis.ECDSA_BRAINPOOL_P384R1_SHA384
   2133|         || authAxis == AuthAxis.ED25519
```
## N094 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java:461
```
    458|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
    459|                     break;
    460|                 case "EC":
>>  461|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);
    462|                     break;
    463|                 case "EdDSA":
    464|                     signer = Signature.getInstance(JsseJce.SIGNATURE_EDDSA);
```
## N095 | QMIG-R10 | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/libp2p/LibP2PNetworkBuilder.java:338
```
    335|             b.getTransports().add(TcpTransport::new);
    336|           }
    337|           if (config.isQuicEnabled()) {
>>  338|             b.getSecureTransports().add(QuicTransport::ECDSA);
    339|           }
    340|           b.getSecureChannels().add(NoiseXXSecureChannel::new);
    341| 
```
## N096 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1015
```
   1012|       SecurityPolicyProfile profile, PublicKey publicKey, byte[] signature, ByteBuffer data)
   1013|       throws UaException {
   1014|     try {
>> 1015|       if (profile.authAxis() == SecurityPolicyProfile.AuthAxis.RSA_PKCS1_SHA256) {
   1016|         Signature verifier =
   1017|             SignatureFactory.createForVerification(SecurityAlgorithm.RsaSha256, publicKey);
   1018|         verifier.update(data);
```
## N097 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:378
```
    375|         'sha3_384_dsa': 'sha3_384',
    376|         'sha3_512_dsa': 'sha3_512',
    377|         'sha3_224_ecdsa': 'sha3_224',
>>  378|         'sha3_256_ecdsa': 'sha3_256',
    379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
```
## N098 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:128
```
    125| 	 * @param key  key
    126| 	 * @return digest as a hex string
    127| 	 */
>>  128| 	public static String hmacMd5Hex(String data, String key) {
    129| 		return DigestUtil.encodeHex(hmacMd5(data.getBytes(Charsets.UTF_8), key));
    130| 	}
    131| 
```
## N099 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfile.java:272
```
    269|     RSA_PKCS1_SHA1,
    270|     RSA_PKCS1_SHA256,
    271|     RSA_PSS_SHA256,
>>  272|     ECDSA_NIST_P256_SHA256,
    273|     ECDSA_NIST_P384_SHA384,
    274|     ECDSA_BRAINPOOL_P256R1_SHA256,
    275|     ECDSA_BRAINPOOL_P384R1_SHA384,
```
## N100 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityProviderResolver.java:244
```
    241|         if (providerProfile == ProviderProfile.BOUNCY_CASTLE) {
    242|           Provider bouncyCastleProvider = requireNonNull(provider, "provider");
    243| 
>>  244|           Signature.getInstance("SHA384WITHPLAIN-ECDSA", bouncyCastleProvider);
    245|           validateEc("brainpoolP384r1", bouncyCastleProvider);
    246|         } else {
    247|           throw new GeneralSecurityException(
```
