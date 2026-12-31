# E4-P1d new-findings precision review sample (seed 20261231) — population 196, sample 100

## N001 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/JavaKeyStore.java:820
```
    817|         throws NoSuchAlgorithmException
    818|     {
    819| 
>>  820|         MessageDigest md = MessageDigest.getInstance("SHA");
    821|         byte[] passwdBytes = convertToBytes(password);
    822|         md.update(passwdBytes);
    823|         Arrays.fill(passwdBytes, (byte) 0x00);
```
## N002 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateRequest.java:75
```
     72|         FORTEZZA_DMS        ((byte)0x14, "fortezza_dms"),
     73| 
     74|         // RFC 4492 and 8442
>>   75|         ECDSA_SIGN          ((byte)0x40, "ecdsa_sign",
     76|                                             List.of("EC", "EdDSA"),
     77|                                             JsseJce.isEcAvailable()),
     78|         RSA_FIXED_ECDH      ((byte)0x41, "rsa_fixed_ecdh"),
```
## N003 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:433
```
    430|             'sha3_224_ecdsa': 'ecdsa',
    431|             'sha3_256_ecdsa': 'ecdsa',
    432|             'sha3_384_ecdsa': 'ecdsa',
>>  433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
```
## N004 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:378
```
    375|         'sha3_384_dsa': 'sha3_384',
    376|         'sha3_512_dsa': 'sha3_512',
    377|         'sha3_224_ecdsa': 'sha3_224',
>>  378|         'sha3_256_ecdsa': 'sha3_256',
    379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
```
## N005 | QMIG-R10 | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/network/config/PrivateKeySource.java:28
```
     25| 
     26|   enum Type {
     27|     SECP256K1,
>>   28|     ECDSA
     29|   }
     30| }
```
## N006 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SSLAlgorithmDecomposer.java:105
```
    102|             case K_ECDH_ECDSA:
    103|                 components.add("ECDH");
    104|                 components.add("ECDSA");
>>  105|                 components.add("ECDH_ECDSA");
    106|                 break;
    107|             case K_ECDH_RSA:
    108|                 components.add("ECDH");
```
## N007 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBES2Parameters.java:120
```
    117| 
    118|     // the key derivation function (default is HmacSHA1)
    119|     private ObjectIdentifier kdfAlgo_OID =
>>  120|             ObjectIdentifier.of(KnownOIDs.HmacSHA1);
    121| 
    122|     // the encryption function
    123|     private ObjectIdentifier cipherAlgo_OID = null;
```
## N008 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:443
```
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
>>  443|             'ecdsa': 'ecdsa',
    444|             'ed25519': 'ed25519',
    445|             'ed448': 'ed448',
    446|         }
```
## N009 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:140
```
    137| 	 * @return digest as a hex string
    138| 	 */
    139| 	public static String hmacMd5Hex(final byte[] bytes, String key) {
>>  140| 		return DigestUtil.encodeHex(hmacMd5(bytes, key));
    141| 	}
    142| 
    143| 	/**
```
## N010 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:310
```
    307|         'sha384_ecdsa': '1.2.840.10045.4.3.3',
    308|         'sha384_rsa': '1.2.840.113549.1.1.12',
    309|         'sha512_dsa': '2.16.840.1.101.3.4.3.4',
>>  310|         'sha512_ecdsa': '1.2.840.10045.4.3.4',
    311|         'sha512_rsa': '1.2.840.113549.1.1.13',
    312|         # Source: NIST CSOR Algorithm Registrations
    313|         'sha3_224_dsa': '2.16.840.1.101.3.4.3.5',
```
## N011 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:198
```
    195| 
    196|     // AES_128(GCM)
    197|     TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256(
>>  198|             0xC02D, true, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "",
    199|             ProtocolVersion.PROTOCOLS_OF_12,
    200|             K_ECDH_ECDSA, B_AES_128_GCM, M_NULL, H_SHA256),
    201|     TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256(
```
## N012 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:169
```
    166|         profiles,
    167|         profile(
    168|             SecurityPolicy.Basic256Sha256,
>>  169|             RSA_PKCS1_SHA256,
    170|             List.of(NodeIds.RsaSha256ApplicationCertificateType),
    171|             RSA_NONCE,
    172|             CBC_HMAC,
```
## N013 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:65
```
     62|    */
     63|   public static String getSignatureAlgorithmUri(SecurityPolicyProfile profile) throws UaException {
     64|     return switch (profile.authAxis()) {
>>   65|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 -> ECDSA_SHA256_URI;
     66|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 -> ECDSA_SHA384_URI;
     67|       case ED25519 -> ED25519_URI;
     68|       case ED448 -> ED448_URI;
```
## N014 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:44
```
     41|   public static final String ED25519_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
     42|   public static final String ED448_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
     43| 
>>   44|   public static final int ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH = 64;
     45|   public static final int ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH = 96;
     46|   public static final int ED25519_SIGNATURE_LENGTH = 64;
     47|   public static final int ED448_SIGNATURE_LENGTH = 114;
```
## N015 | QMIG-R02 | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/BesuCommand.java:1636
```
   1633|       logger.info("Using the native BoringSSL implementation of p256verify");
   1634|     } else {
   1635|       P256VerifyPrecompiledContract.disableNativeBoringSSL();
>> 1636|       if (SECP256R1.isNativeAvailable()) {
   1637|         logger.info("Using the native secp256r1 signature algorithm implementation of p256verify");
   1638|       } else {
   1639|         logger.info("Using the Java secp256r1 implementation of p256verify");
```
## N016 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:439
```
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
>>  439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
```
## N017 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:733
```
    730|     CS_C047("TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",         0xc047),
    731|     CS_C048("TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",     0xc048),
    732|     CS_C049("TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",     0xc049),
>>  733|     CS_C04A("TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",      0xc04a),
    734|     CS_C04B("TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",      0xc04b),
    735|     CS_C04C("TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",       0xc04c),
    736|     CS_C04D("TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",       0xc04d),
```
## N018 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:264
```
    261|         '2.16.840.1.101.3.4.3.7': 'sha3_384_dsa',
    262|         '2.16.840.1.101.3.4.3.8': 'sha3_512_dsa',
    263|         '2.16.840.1.101.3.4.3.9': 'sha3_224_ecdsa',
>>  264|         '2.16.840.1.101.3.4.3.10': 'sha3_256_ecdsa',
    265|         '2.16.840.1.101.3.4.3.11': 'sha3_384_ecdsa',
    266|         '2.16.840.1.101.3.4.3.12': 'sha3_512_ecdsa',
    267|         '2.16.840.1.101.3.4.3.13': 'sha3_224_rsa',
```
## N019 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:256
```
    253|         '1.2.840.10045.4.1': 'sha1_ecdsa',
    254|         '1.2.840.10045.4.3.1': 'sha224_ecdsa',
    255|         '1.2.840.10045.4.3.2': 'sha256_ecdsa',
>>  256|         '1.2.840.10045.4.3.3': 'sha384_ecdsa',
    257|         '1.2.840.10045.4.3.4': 'sha512_ecdsa',
    258|         # Source: NIST CSOR Algorithm Registrations
    259|         '2.16.840.1.101.3.4.3.5': 'sha3_224_dsa',
```
## N020 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:317
```
    314|         'sha3_256_dsa': '2.16.840.1.101.3.4.3.6',
    315|         'sha3_384_dsa': '2.16.840.1.101.3.4.3.7',
    316|         'sha3_512_dsa': '2.16.840.1.101.3.4.3.8',
>>  317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
    318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
    319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
    320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
```
## N021 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacMD5KeyGenerator.java:52
```
     49|     /**
     50|      * Empty constructor
     51|      */
>>   52|     public HmacMD5KeyGenerator() {
     53|     }
     54| 
     55|     /**
```
## N022 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:428
```
    425| 
    426|     // RC4
    427|     TLS_ECDHE_ECDSA_WITH_RC4_128_SHA(
>>  428|             0xC007, false, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "",
    429|             ProtocolVersion.PROTOCOLS_TO_TLS12,
    430|             K_ECDHE_ECDSA, B_RC4_128, M_SHA, H_SHA256),
    431|     TLS_ECDHE_RSA_WITH_RC4_128_SHA(
```
## N023 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:265
```
    262|         '2.16.840.1.101.3.4.3.8': 'sha3_512_dsa',
    263|         '2.16.840.1.101.3.4.3.9': 'sha3_224_ecdsa',
    264|         '2.16.840.1.101.3.4.3.10': 'sha3_256_ecdsa',
>>  265|         '2.16.840.1.101.3.4.3.11': 'sha3_384_ecdsa',
    266|         '2.16.840.1.101.3.4.3.12': 'sha3_512_ecdsa',
    267|         '2.16.840.1.101.3.4.3.13': 'sha3_224_rsa',
    268|         '2.16.840.1.101.3.4.3.14': 'sha3_256_rsa',
```
## N024 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:39
```
     36| 
     37|   public static final String ECDSA_SHA256_URI =
     38|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
>>   39|   public static final String ECDSA_SHA384_URI =
     40|       "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
     41|   public static final String ED25519_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
     42|   public static final String ED448_URI = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
```
## N025 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:274
```
    271|         # For when the digest is specified elsewhere in a Sequence
    272|         '1.2.840.113549.1.1.1': 'rsassa_pkcs1v15',
    273|         '1.2.840.10040.4.1': 'dsa',
>>  274|         '1.2.840.10045.4': 'ecdsa',
    275|         # RFC 8410 -- https://tools.ietf.org/html/rfc8410
    276|         '1.3.101.112': 'ed25519',
    277|         '1.3.101.113': 'ed448',
```
## N026 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:94
```
     91|     return switch (profile.authAxis()) {
     92|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
     93|           signEcdsaP256Sha256P1363(providerProfile, privateKey, buffers);
>>   94|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
     95|           signEcdsaP384Sha384P1363(providerProfile, privateKey, buffers);
     96|       case ED25519 -> signEd25519(providerProfile, privateKey, buffers);
     97|       case ED448 -> signEd448(providerProfile, privateKey, buffers);
```
## N027 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:139
```
    136| 	 * @param key   key
    137| 	 * @return digest as a hex string
    138| 	 */
>>  139| 	public static String hmacMd5Hex(final byte[] bytes, String key) {
    140| 		return DigestUtil.encodeHex(hmacMd5(bytes, key));
    141| 	}
    142| 
```
## N028 | QMIG-R04 | wbond/asn1crypto :: asn1crypto/algos.py:67
```
     64|         '1.2.840.113549.1.1.12',   # sha384_rsa
     65|         '1.2.840.113549.1.1.13',   # sha512_rsa
     66|         '1.2.840.113549.1.1.14',   # sha224_rsa
>>   67|         '1.3.14.3.2.26',           # sha1
     68|         '2.16.840.1.101.3.4.2.4',  # sha224
     69|         '2.16.840.1.101.3.4.2.1',  # sha256
     70|         '2.16.840.1.101.3.4.2.2',  # sha384
```
## N029 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:432
```
    429|             'sha512_ecdsa': 'ecdsa',
    430|             'sha3_224_ecdsa': 'ecdsa',
    431|             'sha3_256_ecdsa': 'ecdsa',
>>  432|             'sha3_384_ecdsa': 'ecdsa',
    433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
```
## N030 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:126
```
    123|     switch (profile.authAxis()) {
    124|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
    125|           verifyEcdsaP256Sha256P1363(providerProfile, publicKey, signatureBytes, buffers);
>>  126|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
    127|           verifyEcdsaP384Sha384P1363(providerProfile, publicKey, signatureBytes, buffers);
    128|       case ED25519 -> verifyEd25519(providerProfile, publicKey, signatureBytes, buffers);
    129|       case ED448 -> verifyEd448(providerProfile, publicKey, signatureBytes, buffers);
```
## N031 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:281
```
    278|         # Source: BSI TR-03111 V-2
    279|         '0.4.0.127.0.7.1.1.4.1.1': 'sha1_ecdsa_plain',
    280|         '0.4.0.127.0.7.1.1.4.1.2': 'sha224_ecdsa_plain',
>>  281|         '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
    284|         '0.4.0.127.0.7.1.1.4.1.8': 'sha3_224_ecdsa_plain',
```
## N032 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:441
```
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
>>  441|             'sha3_384_ecdsa_plain': 'ecdsa',
    442|             'sha3_512_ecdsa_plain': 'ecdsa',
    443|             'ecdsa': 'ecdsa',
    444|             'ed25519': 'ed25519',
```
## N033 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:798
```
    795|     CS_C086("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0xc086),
    796|     CS_C087("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xc087),
    797|     CS_C088("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",  0xc088),
>>  798|     CS_C089("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",  0xc089),
    799|     CS_C08A("TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",   0xc08a),
    800|     CS_C08B("TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",   0xc08b),
    801|     CS_C08C("TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",    0xc08c),
```
## N034 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:143
```
    140|         profiles,
    141|         profile(
    142|             SecurityPolicy.Basic256,
>>  143|             RSA_PKCS1_SHA1,
    144|             List.of(
    145|                 NodeIds.RsaSha256ApplicationCertificateType,
    146|                 NodeIds.RsaMinApplicationCertificateType),
```
## N035 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:349
```
    346|         profiles,
    347|         profile(
    348|             SecurityPolicy.ECC_brainpoolP256r1_AesGcm,
>>  349|             ECDSA_BRAINPOOL_P256R1_SHA256,
    350|             List.of(NodeIds.EccBrainpoolP256r1ApplicationCertificateType),
    351|             ECDH_BRAINPOOL_P256R1,
    352|             AES_GCM,
```
## N036 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:752
```
    749|     CS_C05A("TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",         0xc05a),
    750|     CS_C05B("TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",         0xc05b),
    751|     CS_C05C("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",     0xc05c),
>>  752|     CS_C05D("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",     0xc05d),
    753|     CS_C05E("TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",      0xc05e),
    754|     CS_C05F("TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",      0xc05f),
    755|     CS_C060("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",       0xc060),
```
## N037 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:428
```
    425|             'sha1_ecdsa': 'ecdsa',
    426|             'sha224_ecdsa': 'ecdsa',
    427|             'sha256_ecdsa': 'ecdsa',
>>  428|             'sha384_ecdsa': 'ecdsa',
    429|             'sha512_ecdsa': 'ecdsa',
    430|             'sha3_224_ecdsa': 'ecdsa',
    431|             'sha3_256_ecdsa': 'ecdsa',
```
## N038 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:404
```
    401| 
    402|     // 3DES_EDE, not forward secrecy.
    403|     TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA(
>>  404|             0xC003, false, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", "",
    405|             ProtocolVersion.PROTOCOLS_TO_12,
    406|             K_ECDH_ECDSA, B_3DES, M_SHA, H_SHA256),
    407|     TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA(
```
## N039 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:42
```
     39| 	 * @return MD5 digest as a hex string
     40| 	 */
     41| 	public static String md5Hex(final String data) {
>>   42| 		return DigestUtil.md5DigestAsHex(data.getBytes(Charsets.UTF_8));
     43| 	}
     44| 
     45| 	/**
```
## N040 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:292
```
    289| 
    290|     _reverse_map = {
    291|         'dsa': '1.2.840.10040.4.1',
>>  292|         'ecdsa': '1.2.840.10045.4',
    293|         'md2_rsa': '1.2.840.113549.1.1.2',
    294|         'md5_rsa': '1.2.840.113549.1.1.4',
    295|         'rsassa_pkcs1v15': '1.2.840.113549.1.1.1',
```
## N041 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:83
```
     80|     // so that applications can make use of Suite-B compliant cipher
     81|     // suite firstly.
     82|     TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384(
>>   83|             0xC02C, true, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "",
     84|             ProtocolVersion.PROTOCOLS_OF_12,
     85|             K_ECDHE_ECDSA, B_AES_256_GCM, M_NULL, H_SHA384),
     86|     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256(
```
## N042 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:365
```
    362|         'sha512_dsa': 'sha512',
    363|         'sha1_ecdsa': 'sha1',
    364|         'sha1_ecdsa_plain': 'sha1',
>>  365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
```
## N043 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:247
```
    244|         profiles,
    245|         profile(
    246|             SecurityPolicy.ECC_nistP256_AesGcm,
>>  247|             ECDSA_NIST_P256_SHA256,
    248|             List.of(NodeIds.EccNistP256ApplicationCertificateType),
    249|             ECDH_NIST_P256,
    250|             AES_GCM,
```
## N044 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:128
```
    125| 	 * @param key  key
    126| 	 * @return digest as a hex string
    127| 	 */
>>  128| 	public static String hmacMd5Hex(String data, String key) {
    129| 		return DigestUtil.encodeHex(hmacMd5(data.getBytes(Charsets.UTF_8), key));
    130| 	}
    131| 
```
## N045 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:437
```
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
>>  437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
```
## N046 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:734
```
    731|     CS_C048("TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",     0xc048),
    732|     CS_C049("TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",     0xc049),
    733|     CS_C04A("TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",      0xc04a),
>>  734|     CS_C04B("TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",      0xc04b),
    735|     CS_C04C("TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",       0xc04c),
    736|     CS_C04D("TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",       0xc04d),
    737|     CS_C04E("TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",        0xc04e),
```
## N047 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateRequest.java:83
```
     80| 
     81|         private static final byte[] CERT_TYPES =
     82|                 JsseJce.isEcAvailable() ? new byte[] {
>>   83|                         ECDSA_SIGN.id,
     84|                         RSA_SIGN.id,
     85|                         DSS_SIGN.id
     86|                     } :  new byte[] {
```
## N048 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java:208
```
    205|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
    206|                     break;
    207|                 case "EC":
>>  208|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);
    209|                     break;
    210|                 default:
    211|                     throw new SignatureException("Unrecognized algorithm: "
```
## N049 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:438
```
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
>>  438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
    440|             'sha3_256_ecdsa_plain': 'ecdsa',
    441|             'sha3_384_ecdsa_plain': 'ecdsa',
```
## N050 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:304
```
    301|         'sha224_ecdsa': '1.2.840.10045.4.3.1',
    302|         'sha224_rsa': '1.2.840.113549.1.1.14',
    303|         'sha256_dsa': '2.16.840.1.101.3.4.3.2',
>>  304|         'sha256_ecdsa': '1.2.840.10045.4.3.2',
    305|         'sha256_rsa': '1.2.840.113549.1.1.11',
    306|         'sha384_dsa': '2.16.840.1.101.3.4.3.3',
    307|         'sha384_ecdsa': '1.2.840.10045.4.3.3',
```
## N051 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:129
```
    126| 	 * @return digest as a hex string
    127| 	 */
    128| 	public static String hmacMd5Hex(String data, String key) {
>>  129| 		return DigestUtil.encodeHex(hmacMd5(data.getBytes(Charsets.UTF_8), key));
    130| 	}
    131| 
    132| 	/**
```
## N052 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:435
```
    432|             'sha3_384_ecdsa': 'ecdsa',
    433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
>>  435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
```
## N053 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureUtil.java:119
```
    116| 
    117|             if (sigName.contains("RSA")) {
    118|                 paramSpec = RSAUtil.getParamSpec(params);
>>  119|             } else if (sigName.contains("ECDSA")) {
    120|                 try {
    121|                     paramSpec = params.getParameterSpec(ECParameterSpec.class);
    122|                 } catch (Exception e) {
```
## N054 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:41
```
     38| 	 * @param data Data to digest
     39| 	 * @return MD5 digest as a hex string
     40| 	 */
>>   41| 	public static String md5Hex(final String data) {
     42| 		return DigestUtil.md5DigestAsHex(data.getBytes(Charsets.UTF_8));
     43| 	}
     44| 
```
## N055 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1045
```
   1042|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1043|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
   1044|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
>> 1045|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
   1046|       case ED25519 -> EccSignatureUtil.ED25519_SIGNATURE_LENGTH;
   1047|       case ED448 -> EccSignatureUtil.ED448_SIGNATURE_LENGTH;
   1048|       case RSA_PKCS1_SHA256 -> signatureSize(profile, certificate.getPublicKey());
```
## N056 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:379
```
    376|         'sha3_512_dsa': 'sha3_512',
    377|         'sha3_224_ecdsa': 'sha3_224',
    378|         'sha3_256_ecdsa': 'sha3_256',
>>  379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
    382|         'sha3_256_ecdsa_plain': 'sha3_256',
```
## N057 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:366
```
    363|         'sha1_ecdsa': 'sha1',
    364|         'sha1_ecdsa_plain': 'sha1',
    365|         'sha224_ecdsa': 'sha224',
>>  366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
```
## N058 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:523
```
    520|         profiles,
    521|         profile(
    522|             SecurityPolicy.ECC_brainpoolP384r1_AesGcm,
>>  523|             ECDSA_BRAINPOOL_P384R1_SHA384,
    524|             List.of(NodeIds.EccBrainpoolP384r1ApplicationCertificateType),
    525|             ECDH_BRAINPOOL_P384R1,
    526|             AES_GCM,
```
## N059 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SSLAlgorithmDecomposer.java:115
```
    112|             case K_ECDHE_ECDSA:
    113|                 components.add("ECDHE");
    114|                 components.add("ECDSA");
>>  115|                 components.add("ECDHE_ECDSA");
    116|                 break;
    117|             case K_ECDHE_RSA:
    118|                 components.add("ECDHE");
```
## N060 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityPolicyProfiles.java:575
```
    572|         profiles,
    573|         profile(
    574|             SecurityPolicy.RSA_DH_ChaChaPoly,
>>  575|             RSA_PKCS1_SHA256,
    576|             List.of(NodeIds.RsaSha256ApplicationCertificateType),
    577|             FFDH_3072,
    578|             CHACHA20_POLY1305,
```
## N061 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:320
```
    317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
    318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
    319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
>>  320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
    321|         'sha3_224_rsa': '2.16.840.1.101.3.4.3.13',
    322|         'sha3_256_rsa': '2.16.840.1.101.3.4.3.14',
    323|         'sha3_384_rsa': '2.16.840.1.101.3.4.3.15',
```
## N062 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:52
```
     49| 	 * @return a hexadecimal digest string
     50| 	 */
     51| 	public static String md5Hex(final byte[] bytes) {
>>   52| 		return DigestUtil.md5DigestAsHex(bytes);
     53| 	}
     54| 
     55| 	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
```
## N063 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:369
```
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
>>  369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
    372|         'sha512_ecdsa_plain': 'sha512',
```
## N064 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1059
```
   1056|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1057|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
   1058|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
>> 1059|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
   1060|       case ED25519 -> EccSignatureUtil.ED25519_SIGNATURE_LENGTH;
   1061|       case ED448 -> EccSignatureUtil.ED448_SIGNATURE_LENGTH;
   1062|       case RSA_PKCS1_SHA256 -> {
```
## N065 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:370
```
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
>>  370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
    372|         'sha512_ecdsa_plain': 'sha512',
    373|         'sha3_224_dsa': 'sha3_224',
```
## N066 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:261
```
    258|     // digestAlgs 1.2.840.113549.2.*
    259|     MD2("1.2.840.113549.2.2"),
    260|     MD5("1.2.840.113549.2.5"),
>>  261|     HmacSHA1("1.2.840.113549.2.7"),
    262|     HmacSHA224("1.2.840.113549.2.8"),
    263|     HmacSHA256("1.2.840.113549.2.9"),
    264|     HmacSHA384("1.2.840.113549.2.10"),
```
## N067 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:334
```
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
>>  334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
    336|     }
    337| 
```
## N068 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:332
```
    329|         'sha256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.3',
    330|         'sha384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.4',
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
>>  332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
```
## N069 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:536
```
    533|             ProtocolVersion.PROTOCOLS_TO_12,
    534|             K_RSA, B_NULL, M_SHA, H_SHA256),
    535|     TLS_ECDH_ECDSA_WITH_NULL_SHA(
>>  536|             0xC001, false, "TLS_ECDH_ECDSA_WITH_NULL_SHA", "",
    537|             ProtocolVersion.PROTOCOLS_TO_12,
    538|             K_ECDH_ECDSA, B_NULL, M_SHA, H_SHA256),
    539|     TLS_ECDH_RSA_WITH_NULL_SHA(
```
## N070 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:333
```
    330|         'sha384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.4',
    331|         'sha512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.5',
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
>>  333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
    335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
    336|     }
```
## N071 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:285
```
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
    284|         '0.4.0.127.0.7.1.1.4.1.8': 'sha3_224_ecdsa_plain',
>>  285|         '0.4.0.127.0.7.1.1.4.1.9': 'sha3_256_ecdsa_plain',
    286|         '0.4.0.127.0.7.1.1.4.1.10': 'sha3_384_ecdsa_plain',
    287|         '0.4.0.127.0.7.1.1.4.1.11': 'sha3_512_ecdsa_plain',
    288|     }
```
## N072 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:436
```
    433|             'sha3_512_ecdsa': 'ecdsa',
    434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
>>  436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
    438|             'sha512_ecdsa_plain': 'ecdsa',
    439|             'sha3_224_ecdsa_plain': 'ecdsa',
```
## N073 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:381
```
    378|         'sha3_256_ecdsa': 'sha3_256',
    379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
>>  381|         'sha3_224_ecdsa_plain': 'sha3_224',
    382|         'sha3_256_ecdsa_plain': 'sha3_256',
    383|         'sha3_384_ecdsa_plain': 'sha3_384',
    384|         'sha3_512_ecdsa_plain': 'sha3_512',
```
## N074 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:92
```
     89|     ProviderProfile providerProfile = PROVIDER_RESOLVER.resolve(profile);
     90| 
     91|     return switch (profile.authAxis()) {
>>   92|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
     93|           signEcdsaP256Sha256P1363(providerProfile, privateKey, buffers);
     94|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
     95|           signEcdsaP384Sha384P1363(providerProfile, privateKey, buffers);
```
## N075 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:124
```
    121|     ProviderProfile providerProfile = PROVIDER_RESOLVER.resolve(profile);
    122| 
    123|     switch (profile.authAxis()) {
>>  124|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
    125|           verifyEcdsaP256Sha256P1363(providerProfile, publicKey, signatureBytes, buffers);
    126|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
    127|           verifyEcdsaP384Sha384P1363(providerProfile, publicKey, signatureBytes, buffers);
```
## N076 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java:461
```
    458|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
    459|                     break;
    460|                 case "EC":
>>  461|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);
    462|                     break;
    463|                 case "EdDSA":
    464|                     signer = Signature.getInstance(JsseJce.SIGNATURE_EDDSA);
```
## N077 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:797
```
    794|     CS_C085("TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",     0xc085),
    795|     CS_C086("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0xc086),
    796|     CS_C087("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xc087),
>>  797|     CS_C088("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",  0xc088),
    798|     CS_C089("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",  0xc089),
    799|     CS_C08A("TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",   0xc08a),
    800|     CS_C08B("TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",   0xc08b),
```
## N078 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:66
```
     63|   public static String getSignatureAlgorithmUri(SecurityPolicyProfile profile) throws UaException {
     64|     return switch (profile.authAxis()) {
     65|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 -> ECDSA_SHA256_URI;
>>   66|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 -> ECDSA_SHA384_URI;
     67|       case ED25519 -> ED25519_URI;
     68|       case ED448 -> ED448_URI;
     69|       default ->
```
## N079 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1044
```
   1041|     return switch (profile.authAxis()) {
   1042|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1043|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
>> 1044|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
   1045|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
   1046|       case ED25519 -> EccSignatureUtil.ED25519_SIGNATURE_LENGTH;
   1047|       case ED448 -> EccSignatureUtil.ED448_SIGNATURE_LENGTH;
```
## N080 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:382
```
    379|         'sha3_384_ecdsa': 'sha3_384',
    380|         'sha3_512_ecdsa': 'sha3_512',
    381|         'sha3_224_ecdsa_plain': 'sha3_224',
>>  382|         'sha3_256_ecdsa_plain': 'sha3_256',
    383|         'sha3_384_ecdsa_plain': 'sha3_384',
    384|         'sha3_512_ecdsa_plain': 'sha3_512',
    385|         'sha3_224_rsa': 'sha3_224',
```
## N081 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:429
```
    426|             'sha224_ecdsa': 'ecdsa',
    427|             'sha256_ecdsa': 'ecdsa',
    428|             'sha384_ecdsa': 'ecdsa',
>>  429|             'sha512_ecdsa': 'ecdsa',
    430|             'sha3_224_ecdsa': 'ecdsa',
    431|             'sha3_256_ecdsa': 'ecdsa',
    432|             'sha3_384_ecdsa': 'ecdsa',
```
## N082 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:260
```
    257| 
    258|     // digestAlgs 1.2.840.113549.2.*
    259|     MD2("1.2.840.113549.2.2"),
>>  260|     MD5("1.2.840.113549.2.5"),
    261|     HmacSHA1("1.2.840.113549.2.7"),
    262|     HmacSHA224("1.2.840.113549.2.8"),
    263|     HmacSHA256("1.2.840.113549.2.9"),
```
## N083 | QMIG-R05 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:117
```
    114| 	 * @param key   key
    115| 	 * @return digest as a byte array
    116| 	 */
>>  117| 	public static byte[] hmacMd5(final byte[] bytes, String key) {
    118| 		return DigestUtil.digestHmac("HmacMD5", bytes, key);
    119| 	}
    120| 
```
## N084 | QMIG-R04 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacSHA1.java:40
```
     37|  *
     38|  * @author Jan Luehe
     39|  */
>>   40| public final class HmacSHA1 extends HmacCore {
     41|     /**
     42|      * Standard constructor, creates a new HmacSHA1 instance.
     43|      */
```
## N085 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:732
```
    729|     CS_C046("TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",         0xc046),
    730|     CS_C047("TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",         0xc047),
    731|     CS_C048("TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",     0xc048),
>>  732|     CS_C049("TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",     0xc049),
    733|     CS_C04A("TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",      0xc04a),
    734|     CS_C04B("TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",      0xc04b),
    735|     CS_C04C("TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",       0xc04c),
```
## N086 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:775
```
    772|     CS_C071("TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",       0xc071),
    773| 
    774|     // Unsupported cipher suites from RFC 6367
>>  775|     CS_C072("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0xc072),
    776|     CS_C073("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0xc073),
    777|     CS_C074("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",  0xc074),
    778|     CS_C075("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",  0xc075),
```
## N087 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:87
```
     84|             ProtocolVersion.PROTOCOLS_OF_12,
     85|             K_ECDHE_ECDSA, B_AES_256_GCM, M_NULL, H_SHA384),
     86|     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256(
>>   87|             0xC02B, true, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "",
     88|             ProtocolVersion.PROTOCOLS_OF_12,
     89|             K_ECDHE_ECDSA, B_AES_128_GCM, M_NULL, H_SHA256),
     90| 
```
## N088 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:753
```
    750|     CS_C05B("TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",         0xc05b),
    751|     CS_C05C("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",     0xc05c),
    752|     CS_C05D("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",     0xc05d),
>>  753|     CS_C05E("TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",      0xc05e),
    754|     CS_C05F("TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",      0xc05f),
    755|     CS_C060("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",       0xc060),
    756|     CS_C061("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",       0xc061),
```
## N089 | QMIG-R08 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1048
```
   1045|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
   1046|       case ED25519 -> EccSignatureUtil.ED25519_SIGNATURE_LENGTH;
   1047|       case ED448 -> EccSignatureUtil.ED448_SIGNATURE_LENGTH;
>> 1048|       case RSA_PKCS1_SHA256 -> signatureSize(profile, certificate.getPublicKey());
   1049|       default -> throw unsupported(profile, "signature size");
   1050|     };
   1051|   }
```
## N090 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:837
```
    834|     CS_C0AB("TLS_PSK_DHE_WITH_AES_256_CCM_8",               0xc0Ab),
    835| 
    836|     // Unsupported cipher suites from RFC 7251
>>  837|     CS_C0AC("TLS_ECDHE_ECDSA_WITH_AES_128_CCM",             0xc0Ac),
    838|     CS_C0AD("TLS_ECDHE_ECDSA_WITH_AES_256_CCM",             0xc0Ad),
    839|     CS_C0AE("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",           0xc0Ae),
    840|     CS_C0AF("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",           0xc0Af),
```
## N091 | QMIG-R10 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:795
```
    792|     CS_C083("TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",      0xc083),
    793|     CS_C084("TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",     0xc084),
    794|     CS_C085("TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",     0xc085),
>>  795|     CS_C086("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0xc086),
    796|     CS_C087("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xc087),
    797|     CS_C088("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",  0xc088),
    798|     CS_C089("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",  0xc089),
```
## N092 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:335
```
    332|         'sha3_224_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.8',
    333|         'sha3_256_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.9',
    334|         'sha3_384_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.10',
>>  335|         'sha3_512_ecdsa_plain': '0.4.0.127.0.7.1.1.4.1.11',
    336|     }
    337| 
    338| 
```
## N093 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:318
```
    315|         'sha3_384_dsa': '2.16.840.1.101.3.4.3.7',
    316|         'sha3_512_dsa': '2.16.840.1.101.3.4.3.8',
    317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
>>  318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
    319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
    320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
    321|         'sha3_224_rsa': '2.16.840.1.101.3.4.3.13',
```
## N094 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:280
```
    277|         '1.3.101.113': 'ed448',
    278|         # Source: BSI TR-03111 V-2
    279|         '0.4.0.127.0.7.1.1.4.1.1': 'sha1_ecdsa_plain',
>>  280|         '0.4.0.127.0.7.1.1.4.1.2': 'sha224_ecdsa_plain',
    281|         '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
```
## N095 | QMIG-R05 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:448
```
    445|             0xC00C, false, "TLS_ECDH_RSA_WITH_RC4_128_SHA", "",
    446|             ProtocolVersion.PROTOCOLS_TO_TLS12,
    447|             K_ECDH_RSA, B_RC4_128, M_SHA, H_SHA256),
>>  448|     SSL_RSA_WITH_RC4_128_MD5(
    449|             0x0004, false, "SSL_RSA_WITH_RC4_128_MD5",
    450|                            "TLS_RSA_WITH_RC4_128_MD5",
    451|             ProtocolVersion.PROTOCOLS_TO_TLS12,
```
## N096 | QMIG-R10 | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/libp2p/LibP2PPrivateKeyLoader.java:54
```
     51|     return type.map(
     52|             value ->
     53|                 switch (value) {
>>   54|                   case ECDSA -> unmarshalEcdsaPrivateKey(privKeyBytes.toArrayUnsafe());
     55|                   case SECP256K1 -> unmarshalSecp256k1PrivateKey(privKeyBytes.toArrayUnsafe());
     56|                 })
     57|         .orElseGet(() -> KeyKt.unmarshalPrivateKey(privKeyBytes.toArrayUnsafe()));
```
## N097 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1056
```
   1053|   private static int signatureSize(SecurityPolicyProfile profile, PublicKey publicKey)
   1054|       throws UaException {
   1055|     return switch (profile.authAxis()) {
>> 1056|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1057|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
   1058|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
   1059|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
```
## N098 | QMIG-R10 | wbond/asn1crypto :: asn1crypto/algos.py:368
```
    365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
>>  368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
```
## N099 | QMIG-R04 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:57
```
     54| 
     55| 	private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
     56| 
>>   57| 	public static String sha1(String srcStr) {
     58| 		return hash("SHA-1", srcStr);
     59| 	}
     60| 
```
## N100 | QMIG-R10 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccSignatureUtil.java:243
```
    240|         ecdsaTransformation(providerProfile, "SHA384"),
    241|         publicKey,
    242|         signatureBytes,
>>  243|         ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH,
    244|         buffers);
    245|   }
    246| 
```
