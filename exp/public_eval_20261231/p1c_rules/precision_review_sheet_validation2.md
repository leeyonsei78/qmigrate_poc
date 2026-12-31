# Precision review sheet (validation2) — seed 20261231, population 1380, sample 100

## S001 | QMIG-R02 ECDSA-P256 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/PresentedChainLimits.java:404
```
    401|   private static List<ECParameterSpec> allowedEcCurves() {
    402|     var curves = new ArrayList<ECParameterSpec>(6);
    403| 
>>  404|     addEcCurve(curves, "secp256r1", null);
    405|     addEcCurve(curves, "secp384r1", null);
    406|     addEcCurve(curves, "secp521r1", null);
    407| 
```
## S002 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/PresentedChainLimits.java:422
```
    419|     try {
    420|       AlgorithmParameters parameters =
    421|           provider != null
>>  422|               ? AlgorithmParameters.getInstance("EC", provider)
    423|               : AlgorithmParameters.getInstance("EC");
    424|       parameters.init(new ECGenParameterSpec(curveName));
    425|       curves.add(parameters.getParameterSpec(ECParameterSpec.class));
```
## S003 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:790
```
    787|         else:
    788|             raise ValueError(unwrap(
    789|                 '''
>>  790|                 algorithm must be one of "rsa", "dsa", "ec", not %s
    791|                 ''',
    792|                 repr(algorithm)
    793|             ))
```
## S004 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/checks.py:91
```
     88|         "desc": "RSA key size and exponent warnings",
     89|     },
     90|     "rsabias": {
>>   91|         "type": "rsa",
     92|         "function": rsabias,
     93|         "desc": "RSA modulus with bias of 0/1 bits",
     94|     },
```
## S005 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSAPSSSignature.java:67
```
     64|         } else {
     65|             if (stdAlg.equals("SHA-1")) {
     66|                 return (givenAlg.equalsIgnoreCase("SHA")
>>   67|                         || givenAlg.equalsIgnoreCase("SHA1"));
     68|             } else {
     69|                 StringBuilder sb = new StringBuilder(givenAlg);
     70|                 // case-insensitive check
```
## S006 | QMIG-R04 SHA-1 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/SelfSignedCertificateBuilder.java:50
```
     47|    *
     48|    * <p>SHA1 was broken in 2017 and this algorithm should not be used.
     49|    */
>>   50|   public static final String SA_SHA1_RSA = "SHA1withRSA";
     51| 
     52|   /** Signature algorithm name for SHA256 with RSA. */
     53|   public static final String SA_SHA256_RSA = "SHA256withRSA";
```
## S007 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:309
```
    306|         Bytes.fromHexString(
    307|             "0x3554e827c700000000e1e75e624a06b3a0a353171160858129e15c544e4f0e65ed66dc34f551ac82f63d4aa4f81fe2cb0031a91d1314f835027bca0f1ceeaa0399ca123aa09b13cd194a422e18d5fda167623c3f6e5d4d6abb8953d67c0c48c72927b10512bae
    308|     testCases.put(
>>  309|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json",
    310|         Bytes.fromHexString(
    311|             "0x9b6cd3b812610000000026941a0f0bb53255ea4c9fd0cb3426e3a54b9fc6965c060b700bef665c68899d44f2356a578d126b062023ccc3c056bf0f60a237012b8d186c027832965f4fcc78a3366ca95dedbb410cbef3f26d6be5d581c11d36102927b10512bae
    312|     testCases.put(
```
## S008 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SecurityProviderConstants.java:269
```
    266|         store("SHA1withDSA", KnownOIDs.SHA1withDSA,
    267|                 KnownOIDs.OIW_JDK_SHA1withDSA.value(),
    268|                 KnownOIDs.OIW_SHA1withDSA.value(),
>>  269|                 "DSA", "SHA/DSA", "SHA-1/DSA",
    270|                 "SHA1/DSA", "SHAwithDSA", "DSAWithSHA1");
    271| 
    272|         store("DSA", KnownOIDs.DSA, KnownOIDs.OIW_DSA.value());
```
## S009 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/tests.py:278
```
    275|     "keys": [
    276|         {
    277|             "kty": "EC",
>>  278|             "crv": "secp256k1",
    279|             "x": "Ss6na3mcci8Ud4lQrjaB_T40sfKApEcl2RLIWOJdjow",
    280|             "y": "7l9qIKtKPW6oEiOYBt7r22Sm0mtFJU-yBkkvMvpscd8"
    281|         },
```
## S010 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1385
```
   1382|         Bytes.fromHexString(
   1383|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd7fffffffaaaaaaaaffffffffffffffffe9a2538f37b28a2c513dee40fecbb71a67e6f659cdde8
   1384|     testCases.put(
>> 1385|         "wycheproof/ecdsa_secp256r1_sha256_test120.json",
   1386|         Bytes.fromHexString(
   1387|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdb62f26b5f2a2b26f6de86d42ad8a13da3ab3cccd0459b201de009e526adf21f22eb6412505aec
   1388|     testCases.put(
```
## S011 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:893
```
    890|         Bytes.fromHexString(
    891|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91caa797da65b320ab0d5c470cda0b36b294359c7db9841d679174db34c4855743cf543a62f23e212745391aaf7505f345123d2685ee3b941d3de6d9b36242e5a0bcbb2914c79f0
    892|     testCases.put(
>>  893|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test207.json",
    894|         Bytes.fromHexString(
    895|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f917e5f0ab5d900d3d3d7867657e5d6d36519bc54084536e7d21c336ed8001859459450c07f201faec94b82dfb322e5ac676688294aad35aa72e727ff0b19b646aabcbb2914c79f0
    896|     testCases.put(
```
## S012 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:841
```
    838|         Bytes.fromHexString(
    839|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f911158a08d291500b4cabed3346d891eee57c176356a2624fb011f8fbbf3466830228a8c486a736006e082325b85290c5bc91f378b75d487dda46798c18f2855193cf03d614d893
    840|     testCases.put(
>>  841|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test194.json",
    842|         Bytes.fromHexString(
    843|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91b1db9289649f59410ea36b0c0fc8d6aa2687b29176939dd23e0dde56d309fa9d3e1535e4280559015b0dbd987366dcf43a6d1af5c23c7d584e1c3f48a12513363cf03d614d893
    844|     testCases.put(
```
## S013 | QMIG-R02 ECDSA-P256 | badkeys/badkeys :: badkeys/jwk.py:7
```
      4| from .checks import checkall, checkec, checkrsa
      5| 
      6| # See https://www.iana.org/assignments/jose/jose.xhtml
>>    7| VALIDCURVES = ["P-256", "P-384", "P-521", "Ed25519", "Ed448", "X25519", "X448", "secp256k1"]
      8| 
      9| 
     10| def _ub64toint(b64):
```
## S014 | QMIG-R04 SHA-1 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/DigestUtil.java:33
```
     30| 
     31|     if (messageDigest == null) {
     32|       try {
>>   33|         messageDigest = MessageDigest.getInstance("SHA1");
     34|         sha1Digest.set(messageDigest);
     35|       } catch (NoSuchAlgorithmException e) {
     36|         throw new UaRuntimeException(StatusCodes.Bad_InternalError, e);
```
## S015 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:67
```
     64|         validTypes.add("PBEWithSHA1AndRC4_40".toUpperCase(Locale.ENGLISH));
     65|         validTypes.add("PBEWithSHA1AndRC4_128".toUpperCase(Locale.ENGLISH));
     66|         // Proprietary algorithm.
>>   67|         validTypes.add("PBEWithMD5AndTripleDES".toUpperCase(Locale.ENGLISH));
     68|         validTypes.add("PBEWithHmacSHA1AndAES_128".toUpperCase(Locale.ENGLISH));
     69|         validTypes.add("PBEWithHmacSHA224AndAES_128".toUpperCase(Locale.ENGLISH));
     70|         validTypes.add("PBEWithHmacSHA256AndAES_128".toUpperCase(Locale.ENGLISH));
```
## S016 | QMIG-R09 EC (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/NamedGroup.java:174
```
    171|             CurveDB.lookup("secp256r1")),
    172| 
    173|     // NIST P-384
>>  174|     SECP384_R1(0x0018, "secp384r1",
    175|             NamedGroupSpec.NAMED_GROUP_ECDHE,
    176|             ProtocolVersion.PROTOCOLS_TO_13,
    177|             CurveDB.lookup("secp384r1")),
```
## S017 | QMIG-R09 EC (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/ECDHKeyExchange.java:132
```
    129|         ECDHEPossession(ECDHECredentials credentials, SecureRandom random) {
    130|             ECParameterSpec params = credentials.popPublicKey.getParams();
    131|             try {
>>  132|                 KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    133|                 kpg.initialize(params, random);
    134|                 KeyPair kp = kpg.generateKeyPair();
    135|                 privateKey = kp.getPrivate();
```
## S018 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureUtil.java:247
```
    244|                     throw new AssertionError("Unknown curve name: " + kAlg);
    245|             }
    246|         } else {
>>  247|             if (sigalg.equalsIgnoreCase("RSASSA-PSS")) {
    248|                 try {
    249|                     digAlgID = AlgorithmId.get(signer.getParameters()
    250|                             .getParameterSpec(PSSParameterSpec.class)
```
## S019 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccPublicKeyCodec.java:204
```
    201|         NIST_P384,
    202|         NIST_P384_COORDINATE_LENGTH,
    203|         NIST_P384_PUBLIC_KEY_LENGTH,
>>  204|         "NIST P-384");
    205|   }
    206| 
    207|   /**
```
## S020 | QMIG-R02 ECDSA-P256 | latchset/jwcrypto :: jwcrypto/tests.py:673
```
    670|         # whole set.
    671|         incomplete_keys = [
    672|             {'kty': 'RSA', 'kid': 'rsa', 'e': 'AQAB'},
>>  673|             {'kty': 'EC', 'kid': 'ec', 'crv': 'P-256', 'y': 'AAAA'},
    674|             {'kty': 'oct', 'kid': 'oct'},
    675|             {'kty': 'OKP', 'kid': 'okp', 'crv': 'Ed25519'},
    676|             {'kty': 'AKP', 'kid': 'akp-no-alg', 'pub': 'AAAA'},
```
## S021 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/RSAKeyExchange.java:166
```
    163|             if (needFailover) {
    164|                 // The cipher might be spoiled by unsuccessful call to init(),
    165|                 // so request a fresh instance
>>  166|                 cipher = Cipher.getInstance(JsseJce.CIPHER_RSA_PKCS1);
    167| 
    168|                 // Use DECRYPT_MODE and dispose the previous initialization.
    169|                 cipher.init(Cipher.DECRYPT_MODE, privateKey);
```
## S022 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:797
```
    794|         Bytes.fromHexString(
    795|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca60502344a5ad0ad0636d9f12bc9e0a6bdd5e1cbcb012ea7bf091fcec15b0c43202d52e249249246db6db6ddb6db6db6db6db6dad4591868595a8ee6bf5f864ff7be0c26b17d1f2e12c4
    796|     testCases.put(
>>  797|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test183.json",
    798|         Bytes.fromHexString(
    799|             "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855b292a619339f6e567a305c951c0dcbcc42d16e47f219f9e98e76e09d8770b34a0177e60492c5a8242f76f07bfe3661bde59ec2a17ce5bd2dab2abebdf89a62e204aaec7363572
    800|     testCases.put(
```
## S023 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SSLAlgorithmDecomposer.java:67
```
     64|                 components.add("RSA_EXPORT");
     65|                 break;
     66|             case K_DH_RSA:
>>   67|                 components.add("RSA");
     68|                 components.add("DH");
     69|                 components.add("DiffieHellman");
     70|                 components.add("DH_RSA");
```
## S024 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:997
```
    994|         Bytes.fromHexString(
    995|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550ffffffff000000010000000000000000000000010000000000000000000000002927b10512bae
    996|     testCases.put(
>>  997|         "wycheproof/ecdsa_secp256r1_sha256_test23.json",
    998|         Bytes.fromHexString(
    999|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325512927b10512bae
   1000|     testCases.put(
```
## S025 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:293
```
    290|         Bytes.fromHexString(
    291|             "0x7300000000213f2a525c6035725235c2f696ad3ebb5ee47f140697ad25770d919cc98be2347d469bf476dfc26b9b733df2d26d6ef524af917c665baccb23c882093496459effe2d8d70727b82462f61d0ec1b7847929d10ea631dacb16b56c322927b10512bae
    292|     testCases.put(
>>  293|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test57.json",
    294|         Bytes.fromHexString(
    295|             "0xddf2000000005e0be0635b245f0b97978afd25daadeb3edb4a0161c27fe0604573b3c90ecd390028058164524dde892703dce3dea0d53fa8093999f07ab8aa432f67b0b8e20636695bb7d8bf0a651c802ed25a395387b5f4188c0c4075c886342927b10512bae
    296|     testCases.put(
```
## S026 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:637
```
    634|     CS_0036("TLS_DH_DSS_WITH_AES_256_CBC_SHA",              0x0036),
    635|     CS_0037("TLS_DH_RSA_WITH_AES_256_CBC_SHA",              0x0037),
    636|     CS_003E("TLS_DH_DSS_WITH_AES_128_CBC_SHA256",           0x003e),
>>  637|     CS_003F("TLS_DH_RSA_WITH_AES_128_CBC_SHA256",           0x003f),
    638|     CS_0068("TLS_DH_DSS_WITH_AES_256_CBC_SHA256",           0x0068),
    639|     CS_0069("TLS_DH_RSA_WITH_AES_256_CBC_SHA256",           0x0069),
    640| 
```
## S027 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:901
```
    898|         Bytes.fromHexString(
    899|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91d7d70c581ae9e3f66dc6a480bf037ae23f8a1e4a2136fe4b03aa69f0ca25b35689c460f8a5a5c2bbba962c8a3ee833a413e85658e62a59e2af41d9127cc47224bcbb2914c79f0
    900|     testCases.put(
>>  901|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test209.json",
    902|         Bytes.fromHexString(
    903|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91341c1b9ff3c83dd5e0dfa0bf68bcdf4bb7aa20c625975e5eeee34bb396266b3472b69f061b750fd5121b22b11366fad549c634e77765a017902a67099e0a4469bcbb2914c79f0
    904|     testCases.put(
```
## S028 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1065
```
   1062|         Bytes.fromHexString(
   1063|             "0x00000000690ed426ccf17803ebe2bd0884bcd58a1bb5e7477ead3645f356e7a916aea964a2f6506d6f78c81c91fc7e8bded7d397738448de1e19a0ec580bf266252cd762130c6667cfe8b7bc47d27d78391e8e80c578d1cd38c3ff033be928e92927b10512bae
   1064|     testCases.put(
>> 1065|         "wycheproof/ecdsa_secp256r1_sha256_test40.json",
   1066|         Bytes.fromHexString(
   1067|             "0x7300000000213f2a525c6035725235c2f696ad3ebb5ee47f140697ad25770d919cc98be2347d469bf476dfc26b9b733df2d26d6ef524af917c665baccb23c882093496459effe2d8d70727b82462f61d0ec1b7847929d10ea631dacb16b56c322927b10512bae
   1068|     testCases.put(
```
## S029 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SSLKeyExchange.java:339
```
    336|     }
    337| 
    338|     private enum T12KeyAgreement implements SSLKeyAgreement {
>>  339|         RSA             ("rsa",         null,
    340|                                         RSAKeyExchange.kaGenerator),
    341|         RSA_EXPORT      ("rsa_export",  RSAKeyExchange.poGenerator,
    342|                                         RSAKeyExchange.kaGenerator),
```
## S030 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/checks.py:48
```
     45|         "desc": "0-byte pattern in modulus allowing polynomial factoring",
     46|     },
     47|     "sharedprimes": {
>>   48|         "type": "rsa",
     49|         "function": sharedprimes,
     50|         "desc": "Shared prime factors (batchgcd)",
     51|     },
```
## S031 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:599
```
    596|                 "com.sun.crypto.provider.PBEKeyFactory$PBEWithHmacSHA512AndAES_128");
    597| 
    598|         ps("SecretKeyFactory", "PBEWithHmacSHA1AndAES_256",
>>  599|                 "com.sun.crypto.provider.PBEKeyFactory$PBEWithHmacSHA1AndAES_256");
    600| 
    601|         ps("SecretKeyFactory", "PBEWithHmacSHA224AndAES_256",
    602|                 "com.sun.crypto.provider.PBEKeyFactory$PBEWithHmacSHA224AndAES_256");
```
## S032 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1341
```
   1338|         Bytes.fromHexString(
   1339|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd4dfbc401f971cd304b33dfdb17d0fed0fe4c1a88ae648e0d2847f74977534989a0a44ca947d66
   1340|     testCases.put(
>> 1341|         "wycheproof/ecdsa_secp256r1_sha256_test109.json",
   1342|         Bytes.fromHexString(
   1343|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdbc4024761cd2ffd43dfdb17d0fed112b988977055cd3a8e54971eba9cda5ca71c9c2115290d00
   1344|     testCases.put(
```
## S033 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1553
```
   1550|         Bytes.fromHexString(
   1551|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91e56c6ea2d1b017091c44d8b6cb62b9f460e3ce9aed5e5fd41e8added97c56c04a308ec31f281e955be20b457e463440b4fcf2b80258078207fc1378180f89b553cf03d614d893
   1552|     testCases.put(
>> 1553|         "wycheproof/ecdsa_secp256r1_sha256_test162.json",
   1554|         Bytes.fromHexString(
   1555|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f911158a08d291500b4cabed3346d891eee57c176356a2624fb011f8fbbf3466830228a8c486a736006e082325b85290c5bc91f378b75d487dda46798c18f2855193cf03d614d893
   1556|     testCases.put(
```
## S034 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBES2Parameters.java:164
```
    161|         }
    162| 
    163|         switch (kdfAlgo) {
>>  164|         case "HmacSHA1":
    165|         case "HmacSHA224":
    166|         case "HmacSHA256":
    167|         case "HmacSHA384":
```
## S035 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:65
```
     62|         validTypes.add("PBEWithSHA1AndRC2_40".toUpperCase(Locale.ENGLISH));
     63|         validTypes.add("PBEWithSHA1AndRC2_128".toUpperCase(Locale.ENGLISH));
     64|         validTypes.add("PBEWithSHA1AndRC4_40".toUpperCase(Locale.ENGLISH));
>>   65|         validTypes.add("PBEWithSHA1AndRC4_128".toUpperCase(Locale.ENGLISH));
     66|         // Proprietary algorithm.
     67|         validTypes.add("PBEWithMD5AndTripleDES".toUpperCase(Locale.ENGLISH));
     68|         validTypes.add("PBEWithHmacSHA1AndAES_128".toUpperCase(Locale.ENGLISH));
```
## S036 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/tests.py:504
```
    501|         krsa2 = jwk.JWK.from_pyca(rsa1.public_key())
    502|         self.assertEqual(krsa1.get_op_key('verify').public_numbers().n,
    503|                          krsa2.get_op_key('verify').public_numbers().n)
>>  504|         ec1 = ec.generate_private_key(ec.SECP256R1(), default_backend())
    505|         kec1 = jwk.JWK.from_pyca(ec1)
    506|         self.assertEqual(kec1['kty'], 'EC')
    507|         kec2 = jwk.JWK.from_pyca(ec1.public_key())
```
## S037 | QMIG-R09 EC (legacy API) | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/config/NativeRequirement.java:50
```
     47|             new NativeRequirementResult(
     48|                 secp256k1.maybeEnableNative(),
     49|                 "secp256k1",
>>   50|                 secp256k1.maybeEnableNative()
     51|                     ? Optional.empty()
     52|                     : Optional.of("secp256k1: Native secp256k1 failed to load")));
     53| 
```
## S038 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/AlgorithmDecomposer.java:44
```
     41|     // so that a constraint can match for example, "SHA-1" and also
     42|     // "SHA1withRSA".
     43|     private static final Map<String, String> DECOMPOSED_DIGEST_NAMES =
>>   44|         Map.of("SHA-1", "SHA1", "SHA-224", "SHA224", "SHA-256", "SHA256",
     45|                "SHA-384", "SHA384", "SHA-512", "SHA512", "SHA-512/224",
     46|                "SHA512/224", "SHA-512/256", "SHA512/256");
     47| 
```
## S039 | QMIG-R02 ECDSA-P256 | latchset/jwcrypto :: jwcrypto/jwk.py:580
```
    577| 
    578|         # Return a curve object
    579|         if cname == 'P-256':
>>  580|             return ec.SECP256R1()
    581|         elif cname == 'P-384':
    582|             return ec.SECP384R1()
    583|         elif cname == 'P-521':
```
## S040 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1429
```
   1426|         Bytes.fromHexString(
   1427|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd7fffffff55555555ffffffffffffffffd344a71e6f651458a27bdc81fd976e378651ce490f1b4
   1428|     testCases.put(
>> 1429|         "wycheproof/ecdsa_secp256r1_sha256_test131.json",
   1430|         Bytes.fromHexString(
   1431|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd3fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192aa6d8e1b12c831a
   1432|     testCases.put(
```
## S041 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:229
```
    226|         Bytes.fromHexString(
    227|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000000ffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000002927b10512bae
    228|     testCases.put(
>>  229|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test41.json",
    230|         Bytes.fromHexString(
    231|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000000ffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000012927b10512bae
    232|     testCases.put(
```
## S042 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:313
```
    310|         Bytes.fromHexString(
    311|             "0x9b6cd3b812610000000026941a0f0bb53255ea4c9fd0cb3426e3a54b9fc6965c060b700bef665c68899d44f2356a578d126b062023ccc3c056bf0f60a237012b8d186c027832965f4fcc78a3366ca95dedbb410cbef3f26d6be5d581c11d36102927b10512bae
    312|     testCases.put(
>>  313|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test62.json",
    314|         Bytes.fromHexString(
    315|             "0x883ae39f50bf0100000000e7561c26fc82a52baa51c71ca877162f93c4ae01869f6adfe8d5eb5b2c24d7aa7934b6cf29c93ea76cd313c9132bb0c8e38c96831db26a9c9e40e55ee0890c944cf271756c906a33e66b5bd15e051593883b5e99022927b10512bae
    316|     testCases.put(
```
## S043 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:434
```
    431|             'sha3_256_ecdsa': 'ecdsa',
    432|             'sha3_384_ecdsa': 'ecdsa',
    433|             'sha3_512_ecdsa': 'ecdsa',
>>  434|             'sha1_ecdsa_plain': 'ecdsa',
    435|             'sha224_ecdsa_plain': 'ecdsa',
    436|             'sha256_ecdsa_plain': 'ecdsa',
    437|             'sha384_ecdsa_plain': 'ecdsa',
```
## S044 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:97
```
     94|     public static final class PBEWithSHA1AndRC2_40
     95|             extends PBEKeyFactory {
     96|         public PBEWithSHA1AndRC2_40()  {
>>   97|             super("PBEWithSHA1AndRC2_40");
     98|         }
     99|     }
    100| 
```
## S045 | QMIG-R08 RSA (legacy API) | latchset/jwcrypto :: jwcrypto/jwa.py:444
```
    441| class _Rsa15(_RSA, JWAAlgorithm):
    442| 
    443|     name = 'RSA1_5'
>>  444|     description = "RSAES-PKCS1-v1_5"
    445|     keysize = 2048
    446|     algorithm_usage_location = 'alg'
    447|     algorithm_use = 'kex'
```
## S046 | QMIG-R08 RSA (legacy API) | latchset/jwcrypto :: jwcrypto/jwe.py:45
```
     42| 
     43| default_allowed_algs = [
     44|     # Key Management Algorithms
>>   45|     'RSA-OAEP', 'RSA-OAEP-256',
     46|     'A128KW', 'A192KW', 'A256KW',
     47|     'dir',
     48|     'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
```
## S047 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SecurityProviderConstants.java:291
```
    288|         store("ARCFOUR", KnownOIDs.ARCFOUR);
    289|         // For backward compatibility, refer to PKCS1 mapping for RSA
    290|         // KeyPairGenerator and KeyFactory
>>  291|         store("PKCS1", KnownOIDs.PKCS1, KnownOIDs.RSA.value());
    292| 
    293|         store("AES/KW/NoPadding", null, "AESWrap");
    294|         store("AES/KWP/NoPadding", null, "AESWrapPad");
```
## S048 | QMIG-R09 EC (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:340
```
    337|     secp112r2("1.3.132.0.7"),
    338|     secp160r1("1.3.132.0.8"),
    339|     secp160k1("1.3.132.0.9"),
>>  340|     secp256k1("1.3.132.0.10"),
    341|     sect163r2("1.3.132.0.15", "sect163r2", "NIST B-163"),
    342|     sect283k1("1.3.132.0.16", "sect283k1", "NIST K-283"),
    343|     sect283r1("1.3.132.0.17", "sect283r1", "NIST B-283"),
```
## S049 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:249
```
    246|         Bytes.fromHexString(
    247|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000000ffffffffffffffffffffffffffffffff00000001000000000000000000000000ffffffffffffffffffffffff2927b10512bae
    248|     testCases.put(
>>  249|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test46.json",
    250|         Bytes.fromHexString(
    251|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000000ffffffffffffffffffffffffffffffff000000010000000000000000000000010000000000000000000000002927b10512bae
    252|     testCases.put(
```
## S050 | QMIG-R02 ECDSA-P256 | latchset/jwcrypto :: jwcrypto/tests.py:396
```
    393| """
    394| 
    395| ECPublicJWK = {
>>  396|     "crv": "P-256",
    397|     "kid": "MWhDfZyDWdx6Fpk3N00ZMShuKhDRXw1fN4ZSfqzeAWY",
    398|     "kty": "EC",
    399|     "x": "hvGzt82WMJxqTuXCZxnvwrx4enQj6xc-erlhbTq8gTM",
```
## S051 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java:454
```
    451|                 Key key) throws GeneralSecurityException {
    452|             Signature signer;
    453|             switch (algorithm) {
>>  454|                 case "RSA":
    455|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWRSA);
    456|                     break;
    457|                 case "DSA":
```
## S052 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/jwk.py:32
```
     29|             if "n" not in key or "e" not in key or key["n"] == "" or key["e"] == "" \
     30|                or not isinstance(key["n"], str) or not isinstance(key["e"], str):
     31|                 return {"type": "unparseable", "results": {}}
>>   32|             r["type"] = "rsa"
     33|             r["n"] = _ub64toint(key["n"])
     34|             r["e"] = _ub64toint(key["e"])
     35|             r["bits"] = r["n"].bit_length()
```
## S053 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:549
```
    546|         Bytes.fromHexString(
    547|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca60502300000000000000000000000000000000000000000000000000000000000001008f1e3c7862c58b16bb76eddbb76eddbb516af4f63f2d74d76e0d28c9bb75ea88d0f7379220371
    548|     testCases.put(
>>  549|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test121.json",
    550|         Bytes.fromHexString(
    551|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023000000000000000000000000000000000000000000000000002d9b4d347952d6ef3043e7329581dbb3974497710ab11505ee1c87ff907beebadd195a0ffe6d7a4838b2be35a62
    552|     testCases.put(
```
## S054 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1345
```
   1342|         Bytes.fromHexString(
   1343|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdbc4024761cd2ffd43dfdb17d0fed112b988977055cd3a8e54971eba9cda5ca71c9c2115290d00
   1344|     testCases.put(
>> 1345|         "wycheproof/ecdsa_secp256r1_sha256_test110.json",
   1346|         Bytes.fromHexString(
   1347|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd788048ed39a5ffa77bfb62fa1fda2257742bf35d128fb3459f2a0c909ee86f915eca1ef4c287d
   1348|     testCases.put(
```
## S055 | QMIG-R09 EC (legacy API) | besu-eth/besu :: ethereum/p2p/src/main/java/org/hyperledger/besu/ethereum/p2p/discovery/dns/DNSEntry.java:203
```
    200|   class ENRTreeLink implements DNSEntry {
    201|     private final String domainName;
    202|     private final String encodedPubKey;
>>  203|     private final SECP256K1.PublicKey pubKey;
    204| 
    205|     /**
    206|      * Creates a new ENRTreeLink
```
## S056 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/SunRsaSignEntries.java:66
```
     63|         add(p, "KeyFactory", "RSA",
     64|                 "sun.security.rsa.RSAKeyFactory$Legacy",
     65|                 getAliases("PKCS1"), null);
>>   66|         add(p, "KeyPairGenerator", "RSA",
     67|                 "sun.security.rsa.RSAKeyPairGenerator$Legacy",
     68|                 getAliases("PKCS1"), null);
     69|         addA(p, "Signature", "MD2withRSA",
```
## S057 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: testfuzz/src/main/java/org/hyperledger/besu/testfuzz/P256VerifyFuzzTarget.java:80
```
     77|   private static final Logger LOG = LoggerFactory.getLogger(P256VerifyFuzzTarget.class);
     78| 
     79|   // SECP256R1 curve parameters
>>   80|   private static final X9ECParameters R1_PARAMS = SECNamedCurves.getByName("secp256r1");
     81|   private static final BigInteger N = R1_PARAMS.getN(); // Order of the curve
     82|   private static final BigInteger P =
     83|       R1_PARAMS.getCurve().getField().getCharacteristic(); // Field prime
```
## S058 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:213
```
    210|         Bytes.fromHexString(
    211|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325502927b10512bae
    212|     testCases.put(
>>  213|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test37.json",
    214|         Bytes.fromHexString(
    215|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325522927b10512bae
    216|     testCases.put(
```
## S059 | QMIG-R08 RSA (legacy API) | besu-eth/besu :: ethereum/api/src/test-support/java/org/hyperledger/besu/ethereum/api/tls/SelfSignedP12Certificate.java:135
```
    132|   }
    133| 
    134|   private static KeyPair generateKeyPair() throws GeneralSecurityException {
>>  135|     final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
    136|     keyPairGenerator.initialize(2048, createSecureRandom());
    137|     return keyPairGenerator.generateKeyPair();
    138|   }
```
## S060 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSAUtil.java:46
```
     43| public class RSAUtil {
     44| 
     45|     public enum KeyType {
>>   46|         RSA ("RSA", AlgorithmId.RSAEncryption_oid, null),
     47|         PSS ("RSASSA-PSS", AlgorithmId.RSASSA_PSS_oid, PSSParameterSpec.class)
     48|         ;
     49| 
```
## S061 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:705
```
    702|         Bytes.fromHexString(
    703|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdbfffffff2aaaaaab7fffffffffffffffc815d0e60b3e596ecb1ad3a27cfd49c4d35ba58da3019
    704|     testCases.put(
>>  705|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test160.json",
    706|         Bytes.fromHexString(
    707|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd7fffffff55555555ffffffffffffffffd344a71e6f651458a27bdc81fd976e378651ce490f1b4
    708|     testCases.put(
```
## S062 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:1032
```
   1029| 
   1030|     _map = {
   1031|         # https://tools.ietf.org/html/rfc3279#page-19
>> 1032|         '1.2.840.113549.1.1.1': 'rsa',
   1033|         # https://tools.ietf.org/html/rfc3447#page-47
   1034|         '1.2.840.113549.1.1.7': 'rsaes_oaep',
   1035|         # https://tools.ietf.org/html/rfc4055#page-8
```
## S063 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/RSAClientKeyExchange.java:267
```
    264| 
    265|             PrivateKey privateKey = (rsaPossession != null) ?
    266|                     rsaPossession.popPrivateKey : x509Possession.popPrivateKey;
>>  267|             if (!privateKey.getAlgorithm().equals("RSA")) {     // unlikely
    268|                 throw shc.conContext.fatal(Alert.ILLEGAL_PARAMETER,
    269|                     "Not RSA private key for client key exchange");
    270|             }
```
## S064 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1041
```
   1038|         Bytes.fromHexString(
   1039|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000001000000000000000000000000ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325512927b10512bae
   1040|     testCases.put(
>> 1041|         "wycheproof/ecdsa_secp256r1_sha256_test34.json",
   1042|         Bytes.fromHexString(
   1043|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000001000000000000000000000001000000000000000000000000ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325502927b10512bae
   1044|     testCases.put(
```
## S065 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateRequest.java:64
```
     61|     // TLS 1.2 and prior versions
     62|     private enum ClientCertificateType {
     63|         // RFC 2246
>>   64|         RSA_SIGN            ((byte)0x01, "rsa_sign", List.of("RSA"), true),
     65|         DSS_SIGN            ((byte)0x02, "dss_sign", List.of("DSA"), true),
     66|         RSA_FIXED_DH        ((byte)0x03, "rsa_fixed_dh"),
     67|         DSS_FIXED_DH        ((byte)0x04, "dss_fixed_dh"),
```
## S066 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:62
```
     59|         validTypes = HashSet.newHashSet(17);
     60|         validTypes.add("PBEWithMD5AndDES".toUpperCase(Locale.ENGLISH));
     61|         validTypes.add("PBEWithSHA1AndDESede".toUpperCase(Locale.ENGLISH));
>>   62|         validTypes.add("PBEWithSHA1AndRC2_40".toUpperCase(Locale.ENGLISH));
     63|         validTypes.add("PBEWithSHA1AndRC2_128".toUpperCase(Locale.ENGLISH));
     64|         validTypes.add("PBEWithSHA1AndRC4_40".toUpperCase(Locale.ENGLISH));
     65|         validTypes.add("PBEWithSHA1AndRC4_128".toUpperCase(Locale.ENGLISH));
```
## S067 | QMIG-R09 EC (legacy API) | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/options/NativeLibraryOptions.java:24
```
     21| 
     22|   @CommandLine.Option(
     23|       hidden = true,
>>   24|       names = {"--Xsecp-native-enabled", "--Xsecp256k1-native-enabled"},
     25|       description =
     26|           "Per default a native library is used for the signature algorithm. "
     27|               + "If the Java implementation should be used instead, this option must be set to false",
```
## S068 | QMIG-R08 RSA (legacy API) | mateaix/mateclaw :: mateclaw-server/src/main/java/vip/mate/tool/mcp/runtime/McpIdentityForwardService.java:246
```
    243|                         .replaceAll("-----END (.*)-----", "")
    244|                         .replaceAll("\\s", "");
    245|                 byte[] der = Base64.getDecoder().decode(body);
>>  246|                 signingKey = KeyFactory.getInstance("RSA")
    247|                         .generatePrivate(new PKCS8EncodedKeySpec(der));
    248|                 log.info("[McpIdentity] loaded RS256 signing key (kid={})", properties.getToken().getKeyId());
    249|             } catch (Exception e) {
```
## S069 | QMIG-R12 AES-CBC | wbond/asn1crypto :: asn1crypto/algos.py:775
```
    772|         '2.16.840.1.101.3.4.1.27': 'aes192_ccm',
    773|         '2.16.840.1.101.3.4.1.28': 'aes192_wrap_pad',
    774|         '2.16.840.1.101.3.4.1.41': 'aes256_ecb',
>>  775|         '2.16.840.1.101.3.4.1.42': 'aes256_cbc',
    776|         '2.16.840.1.101.3.4.1.43': 'aes256_ofb',
    777|         '2.16.840.1.101.3.4.1.44': 'aes256_cfb',
    778|         '2.16.840.1.101.3.4.1.45': 'aes256_wrap',
```
## S070 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1249
```
   1246|         Bytes.fromHexString(
   1247|             "0x3c80de54cd9226989443d593fa4fd6597e280ebeffffffffc1847eb76c217a95479e1ded14bcaed0379ba8e1b73d3115d84d31d4b7c30e1f05e1fc0d5957cfb0918f79e35b3d89487cf634a4f05b2e0c30857ca879f97c771e877027355b24432927b10512bae
   1248|     testCases.put(
>> 1249|         "wycheproof/ecdsa_secp256r1_sha256_test86.json",
   1250|         Bytes.fromHexString(
   1251|             "0xde21754e29b85601980bef3d697ea2770ce891a8cdffffffffc7906aa794b39b43dfccd0edb9e280d9a58f01164d55c3d711e14b12ac5cf3b64840ead512a0a31dbe33fa8ba84533cd5c4934365b3442ca1174899b78ef9a3199f495843897722927b10512bae
   1252|     testCases.put(
```
## S071 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:184
```
    181| 
    182|     // RSASecurity
    183|     // PKCS1 1.2.840.113549.1.1.*
>>  184|     PKCS1("1.2.840.113549.1.1", "RSA") { // RSA KeyPairGenerator and KeyFactory
    185|         @Override
    186|         boolean registerNames() { return false; }
    187|     },
```
## S072 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/jwa.py:337
```
    334|     algorithm_use = 'sig'
    335| 
    336|     def __init__(self):
>>  337|         super(_ES384, self).__init__('P-384', hashes.SHA384())
    338| 
    339| 
    340| class _ES512(_RawEC, JWAAlgorithm):
```
## S073 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/jwk.py:581
```
    578|         # Return a curve object
    579|         if cname == 'P-256':
    580|             return ec.SECP256R1()
>>  581|         elif cname == 'P-384':
    582|             return ec.SECP384R1()
    583|         elif cname == 'P-521':
    584|             return ec.SECP521R1()
```
## S074 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:278
```
    275|     // ANSI --
    276|     // X9 1.2.840.10040.4.*
    277|     DSA("1.2.840.10040.4.1"),
>>  278|     SHA1withDSA("1.2.840.10040.4.3", "SHA1withDSA", "DSS"),
    279|     // X9.62 1.2.840.10045.*
    280|     EC("1.2.840.10045.2.1"),
    281| 
```
## S075 | QMIG-R09 EC (legacy API) | hdwallet-io/python-hdwallet :: hdwallet/eccs/slip10/secp256k1/private_key.py:154
```
    151|         try:
    152|             return cls(
    153|                 SigningKey.from_string(
>>  154|                     key_bytes, curve=curves.SECP256k1
    155|                 )
    156|             )
    157|         except keys.MalformedPointError as ex:
```
## S076 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1169
```
   1166|         Bytes.fromHexString(
   1167|             "0x62aac98818b3b84a2c214f0d5e72ef286e1030cb53d9a82b690e00000000cd15a54c5062648339d2bff06f71c88216c26c6e19b4d80a8c602990ac82707efdfce99bbe7fcfafae3e69fd016777517aa01056317f467ad09aff09be73c9731b0d2927b10512bae
   1168|     testCases.put(
>> 1169|         "wycheproof/ecdsa_secp256r1_sha256_test66.json",
   1170|         Bytes.fromHexString(
   1171|             "0x3760a7f37cf96218f29ae43732e513efd2b6f552ea4b6895464b9300000000c8975bd7157a8d363b309f1f444012b1a1d23096593133e71b4ca8b059cff37eaf7faa7a28b1c822baa241793f2abc930bd4c69840fe090f2aacc46786bf9196222927b10512bae
   1172|     testCases.put(
```
## S077 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:831
```
    828|         'pbes1_md2_rc2': Pbes1Params,
    829|         'pbes1_md5_rc2': Pbes1Params,
    830|         'pbes1_sha1_des': Pbes1Params,
>>  831|         'pbes1_sha1_rc2': Pbes1Params,
    832|         # From PKCS#12
    833|         'pkcs12_sha1_rc4_128': Pbes1Params,
    834|         'pkcs12_sha1_rc4_40': Pbes1Params,
```
## S078 | QMIG-R09 EC (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/NamedGroup.java:180
```
    177|             CurveDB.lookup("secp384r1")),
    178| 
    179|     // NIST P-521
>>  180|     SECP521_R1(0x0019, "secp521r1",
    181|             NamedGroupSpec.NAMED_GROUP_ECDHE,
    182|             ProtocolVersion.PROTOCOLS_TO_13,
    183|             CurveDB.lookup("secp521r1")),
```
## S079 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/PresentedChainLimits.java:406
```
    403| 
    404|     addEcCurve(curves, "secp256r1", null);
    405|     addEcCurve(curves, "secp384r1", null);
>>  406|     addEcCurve(curves, "secp521r1", null);
    407| 
    408|     Provider bc = CertificateValidationUtil.bouncyCastleProvider();
    409|     addEcCurve(curves, "brainpoolP256r1", bc);
```
## S080 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:541
```
    538|         Bytes.fromHexString(
    539|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325560000000000000000000000000000000000000000000000000000000000000006cbe0c29132cd7
    540|     testCases.put(
>>  541|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test119.json",
    542|         Bytes.fromHexString(
    543|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050230000000000000000000000000000000000000000000000000000000000000005ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc75fbd84be4178097002
    544|     testCases.put(
```
## S081 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:704
```
    701|     CS_C01E("TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",         0xc01e),
    702|     CS_C01F("TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",         0xc01f),
    703|     CS_C020("TLS_SRP_SHA_WITH_AES_256_CBC_SHA",             0xc020),
>>  704|     CS_C021("TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",         0xc021),
    705|     CS_C022("TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",         0xc022),
    706| 
    707|     // Unsupported cipher suites from RFC 5489
```
## S082 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureUtil.java:488
```
    485|         String kAlg = k.getAlgorithm().toUpperCase(Locale.ENGLISH);
    486|         return switch (kAlg) {
    487|             case "DSA" -> "SHA256withDSA";
>>  488|             case "RSA" -> ifcFfcStrength(KeyUtil.getKeySize(k)) + "withRSA";
    489|             case "EC" -> ecStrength(KeyUtil.getKeySize(k)) + "withECDSA";
    490|             case "EDDSA" -> k instanceof EdECPrivateKey
    491|                     ? ((EdECPrivateKey) k).getParams().getName()
```
## S083 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1329
```
   1326|         Bytes.fromHexString(
   1327|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffde91e1ba60fdedb76a46bcb51dc0b8b4b7e019f0a28721885fa5d3a8196623397db7a2c8a1ab57
   1328|     testCases.put(
>> 1329|         "wycheproof/ecdsa_secp256r1_sha256_test106.json",
   1330|         Bytes.fromHexString(
   1331|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdfdea5843ffeb73af94313ba4831b53fe24f799e525b1e8e8c87b59b95b430ad9dead11c7a5b39
   1332|     testCases.put(
```
## S084 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/SunRsaSignEntries.java:81
```
     78|                 "sun.security.rsa.RSASignature$SHA256withRSA", attrs);
     79|         addA(p, "Signature", "SHA384withRSA",
     80|                 "sun.security.rsa.RSASignature$SHA384withRSA", attrs);
>>   81|         addA(p, "Signature", "SHA512withRSA",
     82|                 "sun.security.rsa.RSASignature$SHA512withRSA", attrs);
     83|         addA(p, "Signature", "SHA512/224withRSA",
     84|                 "sun.security.rsa.RSASignature$SHA512_224withRSA", attrs);
```
## S085 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:1221
```
   1218|                 'pkcs12_sha1_rc4_128': 0,
   1219|                 'pkcs12_sha1_rc4_40': 0,
   1220|                 'pkcs12_sha1_tripledes_3key': 8,
>> 1221|                 'pkcs12_sha1_tripledes_2key': 8,
   1222|                 'pkcs12_sha1_rc2_128': 8,
   1223|                 'pkcs12_sha1_rc2_40': 8,
   1224|             }[encryption_algo]
```
## S086 | QMIG-R09 EC (legacy API) | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/network/config/NetworkConfig.java:322
```
    319| 
    320|     private Optional<PrivateKeySource> createSecp256k1FileKeySource() {
    321|       return privateKeyFileSecp256k1.map(
>>  322|           path -> new TypedFilePrivateKeySource(path, PrivateKeySource.Type.SECP256K1));
    323|     }
    324| 
    325|     private Optional<PrivateKeySource> createEcdsaFileKeySource() {
```
## S087 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1373
```
   1370|         Bytes.fromHexString(
   1371|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd16e1e458f021248a5b9434ae23f474b43ee55ba37ea585fef95c90416600f1baf19b78928720d
   1372|     testCases.put(
>> 1373|         "wycheproof/ecdsa_secp256r1_sha256_test117.json",
   1374|         Bytes.fromHexString(
   1375|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050237ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd2252d6856831b6cf895e4f0535eeaf0e5e5809753df848fe760ad86219016a9783a744459ecdf
   1376|     testCases.put(
```
## S088 | QMIG-R09 EC (legacy API) | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/config/NativeRequirement.java:48
```
     45|         var secp256k1 = new SECP256K1();
     46|         requirements.add(
     47|             new NativeRequirementResult(
>>   48|                 secp256k1.maybeEnableNative(),
     49|                 "secp256k1",
     50|                 secp256k1.maybeEnableNative()
     51|                     ? Optional.empty()
```
## S089 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:393
```
    390|         Bytes.fromHexString(
    391|             "0x62aac98818b3b84a2c214f0d5e72ef286e1030cb53d9a82b690e00000000cd15a54c5062648339d2bff06f71c88216c26c6e19b4d80a8c602990ac82707efdfce99bbe7fcfafae3e69fd016777517aa01056317f467ad09aff09be73c9731b0d2927b10512bae
    392|     testCases.put(
>>  393|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test82.json",
    394|         Bytes.fromHexString(
    395|             "0x3760a7f37cf96218f29ae43732e513efd2b6f552ea4b6895464b9300000000c8975bd7157a8d363b309f1f444012b1a1d23096593133e71b4ca8b059cff37eaf7faa7a28b1c822baa241793f2abc930bd4c69840fe090f2aacc46786bf9196222927b10512bae
    396|     testCases.put(
```
## S090 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/tests.py:1229
```
   1226| A4_payload = [80, 97, 121, 108, 111, 97, 100]
   1227| A4_key = \
   1228|     {"kty": "EC",
>> 1229|      "crv": "P-521",
   1230|      "x": "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_"
   1231|           "NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
   1232|      "y": "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDl"
```
## S091 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSAPSSSignature.java:680
```
    677|         AlgorithmParameters ap = null;
    678|         if (this.sigParams != null) {
    679|             try {
>>  680|                 ap = AlgorithmParameters.getInstance("RSASSA-PSS");
    681|                 ap.init(this.sigParams);
    682|             } catch (GeneralSecurityException gse) {
    683|                 throw new ProviderException(gse.getMessage());
```
## S092 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SignatureScheme.java:135
```
    132|     DSA_SHA224              (0x0302, "dsa_sha224", "SHA224withDSA",
    133|                                     "DSA",
    134|                                     ProtocolVersion.PROTOCOLS_TO_12),
>>  135|     ECDSA_SHA1              (0x0203, "ecdsa_sha1", "SHA1withECDSA",
    136|                                     "EC",
    137|                                     ProtocolVersion.PROTOCOLS_TO_13),
    138|     RSA_PKCS1_SHA1          (0x0201, "rsa_pkcs1_sha1", "SHA1withRSA",
```
## S093 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:245
```
    242|         '1.2.840.113549.1.1.12': 'sha384_rsa',
    243|         '1.2.840.113549.1.1.13': 'sha512_rsa',
    244|         '1.2.840.113549.1.1.10': 'rsassa_pss',
>>  245|         '1.2.840.10040.4.3': 'sha1_dsa',
    246|         '1.3.14.3.2.13': 'sha1_dsa',
    247|         '1.3.14.3.2.27': 'sha1_dsa',
    248|         # Source: NIST CSOR Algorithm Registrations
```
## S094 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/SunRsaSignEntries.java:77
```
     74|                 "sun.security.rsa.RSASignature$SHA1withRSA", attrs);
     75|         addA(p, "Signature", "SHA224withRSA",
     76|                 "sun.security.rsa.RSASignature$SHA224withRSA", attrs);
>>   77|         addA(p, "Signature", "SHA256withRSA",
     78|                 "sun.security.rsa.RSASignature$SHA256withRSA", attrs);
     79|         addA(p, "Signature", "SHA384withRSA",
     80|                 "sun.security.rsa.RSASignature$SHA384withRSA", attrs);
```
## S095 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:314
```
    311| 
    312|     // RSA, AES_128(CBC)
    313|     TLS_RSA_WITH_AES_128_CBC_SHA256(
>>  314|             0x003C, true, "TLS_RSA_WITH_AES_128_CBC_SHA256", "",
    315|             ProtocolVersion.PROTOCOLS_OF_12,
    316|             K_RSA, B_AES_128, M_SHA256, H_SHA256),
    317| 
```
## S096 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:1533
```
   1530|         Bytes.fromHexString(
   1531|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f91d434e262a49eab7781e353a3565e482550dd0fd5defa013c7f29745eff3569f19b0c0a93f267fb6052fd8077be769c2b98953195d7bc10de844218305c6ba17a4f337ccfd6772
   1532|     testCases.put(
>> 1533|         "wycheproof/ecdsa_secp256r1_sha256_test157.json",
   1534|         Bytes.fromHexString(
   1535|             "0x2f77668a9dfbf8d5848b9eeb4a7145ca94c6ed9236e4a773f6dcafa5132b2f910fe774355c04d060f76d79fd7a772e421463489221bf0a33add0be9b1979110b500dcba1c69a8fbd43fa4f57f743ce124ca8b91a1f325f3fac6181175df557374f337ccfd6772
   1536|     testCases.put(
```
## S097 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:572
```
    569|                 null);
    570| 
    571|         psA("SecretKeyFactory", "PBEWithSHA1AndRC2_128",
>>  572|                 "com.sun.crypto.provider.PBEKeyFactory$PBEWithSHA1AndRC2_128",
    573|                 null);
    574| 
    575|         psA("SecretKeyFactory", "PBEWithSHA1AndRC4_40",
```
## S098 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: ethereum/evmtool/src/main/java/org/hyperledger/besu/evmtool/benchmarks/P256VerifyBenchmark.java:257
```
    254|         Bytes.fromHexString(
    255|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff0000000100000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000002927b10512bae
    256|     testCases.put(
>>  257|         "wycheproof/ecdsa_secp256r1_sha256_p1363_test48.json",
    258|         Bytes.fromHexString(
    259|             "0xbb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023ffffffff0000000100000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000012927b10512bae
    260|     testCases.put(
```
## S099 | QMIG-R08 RSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/SelfSignedHttpsCertificateBuilder.java:26
```
     23| public class SelfSignedHttpsCertificateBuilder {
     24| 
     25|   /** Signature Algorithm for SHA256 with RSA. */
>>   26|   private static final String SA_SHA256_RSA = "SHA256withRSA";
     27| 
     28|   private final HttpsCertificateGenerator generator = new HttpsCertificateGenerator();
     29| 
```
## S100 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:294
```
    291|         'dsa': '1.2.840.10040.4.1',
    292|         'ecdsa': '1.2.840.10045.4',
    293|         'md2_rsa': '1.2.840.113549.1.1.2',
>>  294|         'md5_rsa': '1.2.840.113549.1.1.4',
    295|         'rsassa_pkcs1v15': '1.2.840.113549.1.1.1',
    296|         'rsassa_pss': '1.2.840.113549.1.1.10',
    297|         'sha1_dsa': '1.2.840.10040.4.3',
```
