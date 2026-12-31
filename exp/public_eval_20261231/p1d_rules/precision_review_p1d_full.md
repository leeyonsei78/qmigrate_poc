# E4-P1d full-population precision review sheet (seed 20261231) — population 1214, sample 100

## S001 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/net/www/protocol/http/DigestAuthentication.java:470
```
    467|         String algorithm = p.findValue("algorithm");
    468|         String digestName = algorithm;
    469|         if (algorithm == null || algorithm.isEmpty()) {
>>  470|             algorithm = "MD5";  // The default, according to rfc2069
    471|             digestName = "MD5";
    472|         } else {
    473|             algorithm = algorithm.toUpperCase(Locale.ROOT);
```
## S002 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/jca/ProviderList.java:664
```
    661|     private static final String[] HMACSHA2_GROUP = { "HmacSHA224",
    662|             "HmacSHA256", "HmacSHA384", "HmacSHA512"};
    663|     private static final String[] SHA2RSA_GROUP = { "SHA224withRSA",
>>  664|             "SHA256withRSA", "SHA384withRSA", "SHA512withRSA"};
    665|     private static final String[] SHA2DSA_GROUP = { "SHA224withDSA",
    666|             "SHA256withDSA", "SHA384withDSA", "SHA512withDSA"};
    667|     private static final String[] SHA2ECDSA_GROUP = { "SHA224withECDSA",
```
## S003 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/checks.py:48
```
     45|         "desc": "0-byte pattern in modulus allowing polynomial factoring",
     46|     },
     47|     "sharedprimes": {
>>   48|         "type": "rsa",
     49|         "function": sharedprimes,
     50|         "desc": "Shared prime factors (batchgcd)",
     51|     },
```
## S004 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:260
```
    257| 
    258|     // digestAlgs 1.2.840.113549.2.*
    259|     MD2("1.2.840.113549.2.2"),
>>  260|     MD5("1.2.840.113549.2.5"),
    261|     HmacSHA1("1.2.840.113549.2.7"),
    262|     HmacSHA224("1.2.840.113549.2.8"),
    263|     HmacSHA256("1.2.840.113549.2.9"),
```
## S005 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/Signature.java:216
```
    213|     private static final List<ServiceId> rsaIds = List.of(
    214|         new ServiceId("Signature", "NONEwithRSA"),
    215|         new ServiceId("Cipher", "RSA/ECB/PKCS1Padding"),
>>  216|         new ServiceId("Cipher", "RSA/ECB"),
    217|         new ServiceId("Cipher", "RSA//PKCS1Padding"),
    218|         new ServiceId("Cipher", "RSA"));
    219| 
```
## S006 | QMIG-R10 ECDSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/AbstractCertificateFactory.java:524
```
    521|             sanUri,
    522|             dnsNames,
    523|             ipAddresses,
>>  524|             "SHA256withECDSA",
    525|             KeyUsage.digitalSignature,
    526|             null);
    527| 
```
## S007 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:676
```
    673|         # https://tools.ietf.org/html/rfc3279#page-19
    674|         '1.2.840.113549.1.1.1': 'rsa',
    675|         # https://tools.ietf.org/html/rfc4055#page-8
>>  676|         '1.2.840.113549.1.1.10': 'rsassa_pss',
    677|         # https://tools.ietf.org/html/rfc3279#page-18
    678|         '1.2.840.10040.4.1': 'dsa',
    679|         # https://tools.ietf.org/html/rfc3279#page-13
```
## S008 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/Authenticator.java:472
```
    469|             String algorithm;
    470|             switch (macAlg) {
    471|                 case M_MD5:
>>  472|                     algorithm = useSSLMac ? "SslMacMD5" : "HmacMD5";
    473|                     break;
    474|                 case M_SHA:
    475|                     algorithm = useSSLMac ? "SslMacSHA1" : "HmacSHA1";
```
## S009 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:62
```
     59|         validTypes = HashSet.newHashSet(17);
     60|         validTypes.add("PBEWithMD5AndDES".toUpperCase(Locale.ENGLISH));
     61|         validTypes.add("PBEWithSHA1AndDESede".toUpperCase(Locale.ENGLISH));
>>   62|         validTypes.add("PBEWithSHA1AndRC2_40".toUpperCase(Locale.ENGLISH));
     63|         validTypes.add("PBEWithSHA1AndRC2_128".toUpperCase(Locale.ENGLISH));
     64|         validTypes.add("PBEWithSHA1AndRC4_40".toUpperCase(Locale.ENGLISH));
     65|         validTypes.add("PBEWithSHA1AndRC4_128".toUpperCase(Locale.ENGLISH));
```
## S010 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/PresentedChainLimits.java:406
```
    403| 
    404|     addEcCurve(curves, "secp256r1", null);
    405|     addEcCurve(curves, "secp384r1", null);
>>  406|     addEcCurve(curves, "secp521r1", null);
    407| 
    408|     Provider bc = CertificateValidationUtil.bouncyCastleProvider();
    409|     addEcCurve(curves, "brainpoolP256r1", bc);
```
## S011 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/SelfSignedCertificateGenerator.java:87
```
     84|    * @throws GeneralSecurityException if no provider supports EC generation for {@code curveName}.
     85|    */
     86|   public static KeyPair generateEcKeyPair(String curveName) throws GeneralSecurityException {
>>   87|     KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
     88|     generator.initialize(new ECGenParameterSpec(curveName), new SecureRandom());
     89| 
     90|     return generator.generateKeyPair();
```
## S012 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/dkim.py:42
```
     39|     if dkim["p"] == "":
     40|         return False
     41|     if "k" not in dkim:
>>   42|         dkim["k"] = "rsa"
     43| 
     44|     if dkim["k"] == "rsa":
     45|         try:
```
## S013 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/java/security/Signature.java:210
```
    207|     private static final String RSA_SIGNATURE = "NONEwithRSA";
    208| 
    209|     // name of the equivalent cipher alg
>>  210|     private static final String RSA_CIPHER = "RSA/ECB/PKCS1Padding";
    211| 
    212|     // all the services we need to lookup for compatibility with Cipher
    213|     private static final List<ServiceId> rsaIds = List.of(
```
## S014 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:775
```
    772|     CS_C071("TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",       0xc071),
    773| 
    774|     // Unsupported cipher suites from RFC 6367
>>  775|     CS_C072("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0xc072),
    776|     CS_C073("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0xc073),
    777|     CS_C074("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",  0xc074),
    778|     CS_C075("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",  0xc075),
```
## S015 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:364
```
    361|         'sha384_dsa': 'sha384',
    362|         'sha512_dsa': 'sha512',
    363|         'sha1_ecdsa': 'sha1',
>>  364|         'sha1_ecdsa_plain': 'sha1',
    365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
```
## S016 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:317
```
    314|         'sha3_256_dsa': '2.16.840.1.101.3.4.3.6',
    315|         'sha3_384_dsa': '2.16.840.1.101.3.4.3.7',
    316|         'sha3_512_dsa': '2.16.840.1.101.3.4.3.8',
>>  317|         'sha3_224_ecdsa': '2.16.840.1.101.3.4.3.9',
    318|         'sha3_256_ecdsa': '2.16.840.1.101.3.4.3.10',
    319|         'sha3_384_ecdsa': '2.16.840.1.101.3.4.3.11',
    320|         'sha3_512_ecdsa': '2.16.840.1.101.3.4.3.12',
```
## S017 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:1068
```
   1065|         'ec': ECDomainParameters,
   1066|         'dh': DomainParameters,
   1067|         'rsaes_oaep': RSAESOAEPParams,
>> 1068|         'rsassa_pss': RSASSAPSSParams,
   1069|     }
   1070| 
   1071| 
```
## S018 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:572
```
    569|                 null);
    570| 
    571|         psA("SecretKeyFactory", "PBEWithSHA1AndRC2_128",
>>  572|                 "com.sun.crypto.provider.PBEKeyFactory$PBEWithSHA1AndRC2_128",
    573|                 null);
    574| 
    575|         psA("SecretKeyFactory", "PBEWithSHA1AndRC4_40",
```
## S019 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:144
```
    141| 
    142|     // AES_256(CBC) - ECDHE
    143|     TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384(
>>  144|             0xC024, true, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "",
    145|             ProtocolVersion.PROTOCOLS_OF_12,
    146|             K_ECDHE_ECDSA, B_AES_256, M_SHA384, H_SHA384),
    147|     TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384(
```
## S020 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:371
```
    368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
>>  371|         'sha384_ecdsa_plain': 'sha384',
    372|         'sha512_ecdsa_plain': 'sha512',
    373|         'sha3_224_dsa': 'sha3_224',
    374|         'sha3_256_dsa': 'sha3_256',
```
## S021 | QMIG-R04 SHA-1 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/CertificateUtil.java:686
```
    683| 
    684|   public static ByteString thumbprint(X509Certificate certificate) throws UaException {
    685|     try {
>>  686|       return ByteString.of(sha1(certificate.getEncoded()));
    687|     } catch (CertificateEncodingException e) {
    688|       throw new UaException(StatusCodes.Bad_CertificateInvalid, e);
    689|     }
```
## S022 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:403
```
    400| 
    401|         algo_map = {
    402|             'md2_rsa': 'rsassa_pkcs1v15',
>>  403|             'md5_rsa': 'rsassa_pkcs1v15',
    404|             'sha1_rsa': 'rsassa_pkcs1v15',
    405|             'sha224_rsa': 'rsassa_pkcs1v15',
    406|             'sha256_rsa': 'rsassa_pkcs1v15',
```
## S023 | QMIG-R08 RSA (legacy API) | latchset/jwcrypto :: jwcrypto/jwa.py:472
```
    469| 
    470| class _RsaOaep(_RSA, JWAAlgorithm):
    471| 
>>  472|     name = 'RSA-OAEP'
    473|     description = "RSAES OAEP using default parameters"
    474|     keysize = 2048
    475|     algorithm_usage_location = 'alg'
```
## S024 | QMIG-R10 ECDSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/channel/SecureChannelStrategies.java:136
```
    133|       case NONE -> NO_AUTHENTICATION;
    134|       case RSA_PKCS1_SHA1, RSA_PKCS1_SHA256, RSA_PSS_SHA256 -> RSA_AUTHENTICATION;
    135|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 -> ECDSA_P256_AUTHENTICATION;
>>  136|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 -> ECDSA_P384_AUTHENTICATION;
    137|       case ED25519 -> ED25519_AUTHENTICATION;
    138|       case ED448 -> ED448_AUTHENTICATION;
    139|     };
```
## S025 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:280
```
    277|         '1.3.101.113': 'ed448',
    278|         # Source: BSI TR-03111 V-2
    279|         '0.4.0.127.0.7.1.1.4.1.1': 'sha1_ecdsa_plain',
>>  280|         '0.4.0.127.0.7.1.1.4.1.2': 'sha224_ecdsa_plain',
    281|         '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',
    282|         '0.4.0.127.0.7.1.1.4.1.4': 'sha384_ecdsa_plain',
    283|         '0.4.0.127.0.7.1.1.4.1.5': 'sha512_ecdsa_plain',
```
## S026 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/PresentedChainLimits.java:423
```
    420|       AlgorithmParameters parameters =
    421|           provider != null
    422|               ? AlgorithmParameters.getInstance("EC", provider)
>>  423|               : AlgorithmParameters.getInstance("EC");
    424|       parameters.init(new ECGenParameterSpec(curveName));
    425|       curves.add(parameters.getParameterSpec(ECParameterSpec.class));
    426|     } catch (GeneralSecurityException ignored) {
```
## S027 | QMIG-R09 EC (legacy API) | latchset/jwcrypto :: jwcrypto/jwk.py:263
```
    260| 
    261| JWKpycaCurveMap = {'secp256r1': 'P-256',
    262|                    'secp384r1': 'P-384',
>>  263|                    'secp521r1': 'P-521',
    264|                    'secp256k1': 'secp256k1',
    265|                    'brainpoolP256r1': 'BP-256',
    266|                    'brainpoolP384r1': 'BP-384',
```
## S028 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:427
```
    424|             'dsa': 'dsa',
    425|             'sha1_ecdsa': 'ecdsa',
    426|             'sha224_ecdsa': 'ecdsa',
>>  427|             'sha256_ecdsa': 'ecdsa',
    428|             'sha384_ecdsa': 'ecdsa',
    429|             'sha512_ecdsa': 'ecdsa',
    430|             'sha3_224_ecdsa': 'ecdsa',
```
## S029 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/checks.py:28
```
     25| # List of available checks
     26| defaultchecks = {
     27|     "fermat": {
>>   28|         "type": "rsa",
     29|         "function": fermat,
     30|         "desc": "Fermat factorization / close prime vulnerability",
     31|     },
```
## S030 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SignatureScheme.java:56
```
     53|                                     NamedGroup.SECP256_R1,
     54|                                     ProtocolVersion.PROTOCOLS_TO_13),
     55|     ECDSA_SECP384R1_SHA384  (0x0503, "ecdsa_secp384r1_sha384",
>>   56|                                     "SHA384withECDSA",
     57|                                     "EC",
     58|                                     NamedGroup.SECP384_R1,
     59|                                     ProtocolVersion.PROTOCOLS_TO_13),
```
## S031 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/KeyProtector.java:347
```
    344| 
    345|             // seal key
    346|             PBEWithMD5AndTripleDESCipher cipherSpi;
>>  347|             cipherSpi = new PBEWithMD5AndTripleDESCipher();
    348|             cipher = new CipherForKeyProtector(cipherSpi, SunJCE.getInstance(),
    349|                                                "PBEWithMD5AndTripleDES");
    350|             cipher.init(Cipher.ENCRYPT_MODE, sKey, pbeSpec);
```
## S032 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBKDF2Core.java:168
```
    165|     }
    166| 
    167|     public static final class HmacSHA1 extends PBKDF2Core {
>>  168|         public HmacSHA1() {
    169|             super("HmacSHA1");
    170|         }
    171|     }
```
## S033 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/ECDHServerKeyExchange.java:439
```
    436|             Signature signer;
    437|             switch (keyAlgorithm) {
    438|                 case "EC":
>>  439|                     signer = Signature.getInstance(JsseJce.SIGNATURE_ECDSA);
    440|                     break;
    441|                 case "EdDSA":
    442|                     signer = Signature.getInstance(JsseJce.SIGNATURE_EDDSA);
```
## S034 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:754
```
    751|     CS_C05C("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",     0xc05c),
    752|     CS_C05D("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",     0xc05d),
    753|     CS_C05E("TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",      0xc05e),
>>  754|     CS_C05F("TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",      0xc05f),
    755|     CS_C060("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",       0xc060),
    756|     CS_C061("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",       0xc061),
    757|     CS_C062("TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",        0xc062),
```
## S035 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateVerify.java:455
```
    452|             Signature signer;
    453|             switch (algorithm) {
    454|                 case "RSA":
>>  455|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWRSA);
    456|                     break;
    457|                 case "DSA":
    458|                     signer = Signature.getInstance(JsseJce.SIGNATURE_RAWDSA);
```
## S036 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/scanssh.py:17
```
     14|     allkeytypes = paramiko.Transport._preferred_keys
     15| 
     16|     keys = []
>>   17|     for keytype in ["rsa", "dss", "ecdsa", "ed25519"]:
     18|         try:
     19|             xnot = [x for x in allkeytypes if keytype not in x]
     20| 
```
## S037 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:1089
```
   1086|                 'pkcs12_sha1_tripledes_3key': 24,
   1087|                 'pkcs12_sha1_tripledes_2key': 16,
   1088|                 'pkcs12_sha1_rc2_128': 16,
>> 1089|                 'pkcs12_sha1_rc2_40': 5,
   1090|             }[encryption_algo]
   1091| 
   1092|         raise ValueError(unwrap(
```
## S038 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSAPadding.java:163
```
    160|             maxDataSize = paddedSize;
    161|             break;
    162|         case PAD_OAEP_MGF1:
>>  163|             String mdName = "SHA-1";
    164|             String mgfMdName = mdName;
    165|             byte[] digestInput = null;
    166|             try {
```
## S039 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:97
```
     94|     public static final class PBEWithSHA1AndRC2_40
     95|             extends PBEKeyFactory {
     96|         public PBEWithSHA1AndRC2_40()  {
>>   97|             super("PBEWithSHA1AndRC2_40");
     98|         }
     99|     }
    100| 
```
## S040 | QMIG-R05 MD5 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:913
```
    910| 	 * @param bytes the bytes to calculate the digest over
    911| 	 * @return a hexadecimal digest string
    912| 	 */
>>  913| 	public static String md5Hex(final byte[] bytes) {
    914| 		return DigestUtil.md5Hex(bytes);
    915| 	}
    916| 
```
## S041 | QMIG-R10 ECDSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/AbstractCertificateFactory.java:558
```
    555|             sanUri,
    556|             dnsNames,
    557|             ipAddresses,
>>  558|             "SHA384withECDSA",
    559|             KeyUsage.digitalSignature,
    560|             null);
    561| 
```
## S042 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:798
```
    795|     CS_C086("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0xc086),
    796|     CS_C087("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xc087),
    797|     CS_C088("TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",  0xc088),
>>  798|     CS_C089("TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",  0xc089),
    799|     CS_C08A("TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",   0xc08a),
    800|     CS_C08B("TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",   0xc08b),
    801|     CS_C08C("TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",    0xc08c),
```
## S043 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/MD5.java:69
```
     66| 
     67|     // Standard constructor, creates a new MD5 instance.
     68|     public MD5() {
>>   69|         super("MD5", 16, 64);
     70|         state = new int[4];
     71|         implReset();
     72|     }
```
## S044 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/SunEntries.java:137
```
    134| 
    135|         attrs.put("KeySize", "1024"); // for NONE and SHA1 DSA signatures
    136| 
>>  137|         addWithAlias(p, "Signature", "SHA1withDSA",
    138|                 "sun.security.provider.DSA$SHA1withDSA", attrs);
    139|         addWithAlias(p, "Signature", "NONEwithDSA",
    140|                 "sun.security.provider.DSA$RawDSA", attrs);
```
## S045 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:923
```
    920|         """
    921| 
    922|         if self._bit_size is None:
>>  923|             if self.algorithm == 'rsa' or self.algorithm == 'rsassa_pss':
    924|                 prime = self['private_key'].parsed['modulus'].native
    925|             elif self.algorithm == 'dsa':
    926|                 prime = self['private_key_algorithm']['parameters']['p'].native
```
## S046 | QMIG-R12 AES-CBC | wbond/asn1crypto :: asn1crypto/algos.py:1255
```
   1252|             'tripledes_3key',
   1253|             'aes128_cbc',
   1254|             'aes192_cbc',
>> 1255|             'aes256_cbc',
   1256|             'aes128_ofb',
   1257|             'aes192_ofb',
   1258|             'aes256_ofb',
```
## S047 | QMIG-R05 MD5 | chillzhuang/blade-tool :: blade-starter-oss/src/main/java/org/springblade/core/oss/AliossTemplate.java:103
```
    100| 		OssFile ossFile = new OssFile();
    101| 		ossFile.setName(fileName);
    102| 		ossFile.setLink(fileLink(ossFile.getName()));
>>  103| 		ossFile.setHash(stat.getContentMD5());
    104| 		ossFile.setLength(stat.getContentLength());
    105| 		ossFile.setPutTime(stat.getLastModified());
    106| 		ossFile.setContentType(stat.getContentType());
```
## S048 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CertificateMessage.java:660
```
    657|             String keyAlgorithm = key.getAlgorithm();
    658|             String authType;
    659|             switch (keyAlgorithm) {
>>  660|                 case "RSA":
    661|                 case "DSA":
    662|                 case "EC":
    663|                 case "RSASSA-PSS":
```
## S049 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/validator/EndEntityChecker.java:119
```
    116| 
    117|     // TLS key exchange algorithms requiring keyEncipherment key usage
    118|     private static final Collection<String> KU_SERVER_ENCRYPTION =
>>  119|         List.of("RSA");
    120| 
    121|     // TLS key exchange algorithms requiring keyAgreement key usage
    122|     private static final Collection<String> KU_SERVER_KEY_AGREEMENT =
```
## S050 | QMIG-R09 EC (legacy API) | badkeys/badkeys :: badkeys/eckeys/ecwarnings.py:8
```
      5| 
      6| def ecwarnings(x, curve=None, y=None):  # noqa: ARG001
      7| 
>>    8|     if curve in {"p192", "p224", "p256", "secp256k1", "brainpoolP224r1",
      9|                  "brainpoolP256r1", "ed25519", "x25519"}:
     10|         return {"subtest": "smallcurve"}
     11| 
```
## S051 | QMIG-R04 SHA-1 | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityAlgorithm.java:45
```
     42|   Aes256("http://www.w3.org/2001/04/xmlenc#aes256-cbc", "AES/CBC/NoPadding"),
     43| 
     44|   /** Asymmetric Signature; transformation to be used with {@link Signature#getInstance(String)}. */
>>   45|   RsaSha1("http://www.w3.org/2000/09/xmldsig#rsa-sha1", "SHA1withRSA"),
     46| 
     47|   /** Asymmetric Signature; transformation to be used with {@link Signature#getInstance(String)}. */
     48|   RsaSha256("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "SHA256withRSA"),
```
## S052 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/KeyProtector.java:349
```
    346|             PBEWithMD5AndTripleDESCipher cipherSpi;
    347|             cipherSpi = new PBEWithMD5AndTripleDESCipher();
    348|             cipher = new CipherForKeyProtector(cipherSpi, SunJCE.getInstance(),
>>  349|                                                "PBEWithMD5AndTripleDES");
    350|             cipher.init(Cipher.ENCRYPT_MODE, sKey, pbeSpec);
    351|         } finally {
    352|             if (sKey != null) sKey.destroy();
```
## S053 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:209
```
    206|                 "com.sun.crypto.provider.AESCipher$AES128_ECB_NoPadding",
    207|                 attrs);
    208|         psA("Cipher", "AES_128/CBC/NoPadding",
>>  209|                 "com.sun.crypto.provider.AESCipher$AES128_CBC_NoPadding",
    210|                 attrs);
    211|         psA("Cipher", "AES_128/OFB/NoPadding",
    212|                 "com.sun.crypto.provider.AESCipher$AES128_OFB_NoPadding",
```
## S054 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SecurityProviderConstants.java:219
```
    216|                         dsaKeySize = value;
    217|                     } else if (algoName.equals("RSA")) {
    218|                         rsaKeySize = value;
>>  219|                     } else if (algoName.equals("RSASSA-PSS")) {
    220|                         rsaSsaPssKeySize = value;
    221|                     } else if (algoName.equals("DH")) {
    222|                         dhKeySize = value;
```
## S055 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:336
```
    333| 
    334|         // PBES2
    335|         ps("Cipher", "PBEWithHmacSHA1AndAES_128",
>>  336|                 "com.sun.crypto.provider.PBES2Core$HmacSHA1AndAES_128");
    337| 
    338|         ps("Cipher", "PBEWithHmacSHA224AndAES_128",
    339|                 "com.sun.crypto.provider.PBES2Core$HmacSHA224AndAES_128");
```
## S056 | QMIG-R04 SHA-1 | chillzhuang/blade-tool :: blade-core-tool/src/main/java/org/springblade/core/tool/utils/DigestUtil.java:470
```
    467| 	 * @return String
    468| 	 */
    469| 	public static String encrypt(String data) {
>>  470| 		return sha1(md5Hex(data));
    471| 	}
    472| 
    473| }
```
## S057 | QMIG-R02 ECDSA-P256 | besu-eth/besu :: crypto/algorithms/src/main/java/org/hyperledger/besu/crypto/SECP256R1.java:45
```
     42|   private final LibSECP256R1 libSECP256R1 = new LibSECP256R1();
     43| 
     44|   /** Instantiates a new SECP256R1. */
>>   45|   public SECP256R1() {
     46|     super(CURVE_NAME, SecP256R1Curve.q);
     47|     try {
     48|       useNative = BesuNativeEC.ENABLED;
```
## S058 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:386
```
    383| 
    384|     DESede("1.3.14.3.2.17", "DESede"),
    385| 
>>  386|     SHA_1("1.3.14.3.2.26", "SHA-1", "SHA", "SHA1"),
    387| 
    388|     OIW_SHA1withDSA("1.3.14.3.2.27", "SHA1withDSA") {
    389|         @Override
```
## S059 | QMIG-R08 RSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityProviderResolver.java:194
```
    191|     switch (axis) {
    192|       case RSA_PKCS1_SHA256 -> {
    193|         if (providerProfile == ProviderProfile.BOUNCY_CASTLE) {
>>  194|           Signature.getInstance("SHA256withRSA", requireNonNull(provider, "provider"));
    195|         } else {
    196|           requireJdkProvider("SHA256withRSA", p -> Signature.getInstance("SHA256withRSA", p));
    197|         }
```
## S060 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:368
```
    365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
>>  368|         'sha512_ecdsa': 'sha512',
    369|         'sha224_ecdsa_plain': 'sha224',
    370|         'sha256_ecdsa_plain': 'sha256',
    371|         'sha384_ecdsa_plain': 'sha384',
```
## S061 | QMIG-R02 ECDSA-P256 | latchset/jwcrypto :: jwcrypto/jwk.py:213
```
    210| 
    211| # RFC 7518 - 7.6 , RFC 8037 - 5
    212| # RFC 8812 - 4.4
>>  213| JWKEllipticCurveRegistry = {'P-256': 'P-256 curve',
    214|                             'P-384': 'P-384 curve',
    215|                             'P-521': 'P-521 curve',
    216|                             'secp256k1': 'SECG secp256k1 curve',
```
## S062 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureUtil.java:433
```
    430|         switch (sAlg) {
    431|             case "RSASSA-PSS" -> {
    432|                 if (!kAlg.equals("RSASSA-PSS")
>>  433|                         && !kAlg.equals("RSA")) {
    434|                     throw new IllegalArgumentException(
    435|                             "key algorithm not compatible with signature algorithm");
    436|                 }
```
## S063 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:751
```
    748|     CS_C059("TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",          0xc059),
    749|     CS_C05A("TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",         0xc05a),
    750|     CS_C05B("TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",         0xc05b),
>>  751|     CS_C05C("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",     0xc05c),
    752|     CS_C05D("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",     0xc05d),
    753|     CS_C05E("TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",      0xc05e),
    754|     CS_C05F("TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",      0xc05f),
```
## S064 | QMIG-R09 EC (legacy API) | besu-eth/besu :: app/src/main/java/org/hyperledger/besu/cli/config/NativeRequirement.java:49
```
     46|         requirements.add(
     47|             new NativeRequirementResult(
     48|                 secp256k1.maybeEnableNative(),
>>   49|                 "secp256k1",
     50|                 secp256k1.maybeEnableNative()
     51|                     ? Optional.empty()
     52|                     : Optional.of("secp256k1: Native secp256k1 failed to load")));
```
## S065 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:616
```
    613|     CS_008A("TLS_PSK_WITH_RC4_128_SHA",                     0x008a),
    614|     CS_008B("TLS_PSK_WITH_3DES_EDE_CBC_SHA",                0x008b),
    615|     CS_008C("TLS_PSK_WITH_AES_128_CBC_SHA",                 0x008c),
>>  616|     CS_008D("TLS_PSK_WITH_AES_256_CBC_SHA",                 0x008d),
    617|     CS_008E("TLS_DHE_PSK_WITH_RC4_128_SHA",                 0x008e),
    618|     CS_008F("TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",            0x008f),
    619|     CS_0090("TLS_DHE_PSK_WITH_AES_128_CBC_SHA",             0x0090),
```
## S066 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/CipherCore.java:167
```
    164|         }
    165| 
    166|         SymmetricCipher rawImpl = cipher.getEmbeddedCipher();
>>  167|         if (modeUpperCase.equals("CBC")) {
    168|             cipherMode = CBC_MODE;
    169|             cipher = new CipherBlockChaining(rawImpl);
    170|         } else if (modeUpperCase.equals("CTS")) {
```
## S067 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:1217
```
   1214|                 'pbes1_md2_rc2': 8,
   1215|                 'pbes1_md5_rc2': 8,
   1216|                 'pbes1_sha1_des': 8,
>> 1217|                 'pbes1_sha1_rc2': 8,
   1218|                 'pkcs12_sha1_rc4_128': 0,
   1219|                 'pkcs12_sha1_rc4_40': 0,
   1220|                 'pkcs12_sha1_tripledes_3key': 8,
```
## S068 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/DSA.java:652
```
    649|      */
    650|     public static final class SHA1withDSA extends DSA {
    651|         public SHA1withDSA() throws NoSuchAlgorithmException {
>>  652|             super(MessageDigest.getInstance("SHA-1"));
    653|         }
    654|     }
    655| 
```
## S069 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSAPadding.java:184
```
    181|                     }
    182|                     digestInput = ((PSource.PSpecified) pSrc).getValue();
    183|                 }
>>  184|                 md = MessageDigest.getInstance(mdName);
    185|                 mgf = new MGF1(mgfMdName);
    186|             } catch (NoSuchAlgorithmException e) {
    187|                 throw new InvalidKeyException("Digest not available", e);
```
## S070 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:1223
```
   1220|                 'pkcs12_sha1_tripledes_3key': 8,
   1221|                 'pkcs12_sha1_tripledes_2key': 8,
   1222|                 'pkcs12_sha1_rc2_128': 8,
>> 1223|                 'pkcs12_sha1_rc2_40': 8,
   1224|             }[encryption_algo]
   1225| 
   1226|         raise ValueError(unwrap(
```
## S071 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/jca/ProviderList.java:720
```
    717|             // If the algorithm name given is SHA1
    718|             } else if (algorithm.compareToIgnoreCase("SHA1") == 0) {
    719|                 alternateNames = new String[] { "SHA-1" };
>>  720|             } else if (algorithm.compareToIgnoreCase("SHA-1") == 0) {
    721|                 alternateNames = new String[] { "SHA1" };
    722|             } else {
    723|                 alternateNames = null;
```
## S072 | QMIG-R09 EC (legacy API) | lschoe/mpyc :: demos/elgamal.py:154
```
    151|     args = parser.parse_args()
    152| 
    153|     if args.group == 1:
>>  154|         secgrp = mpc.SecEllipticCurve('secp256k1', 'projective')
    155|     elif args.group == 2:
    156|         if args.no_public_output:
    157|             secgrp = mpc.SecHyperellipticCurve('kummer1271')
```
## S073 | QMIG-R10 ECDSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:365
```
    362|         'sha512_dsa': 'sha512',
    363|         'sha1_ecdsa': 'sha1',
    364|         'sha1_ecdsa_plain': 'sha1',
>>  365|         'sha224_ecdsa': 'sha224',
    366|         'sha256_ecdsa': 'sha256',
    367|         'sha384_ecdsa': 'sha384',
    368|         'sha512_ecdsa': 'sha512',
```
## S074 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/jca/ProviderList.java:663
```
    660|             "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256" };
    661|     private static final String[] HMACSHA2_GROUP = { "HmacSHA224",
    662|             "HmacSHA256", "HmacSHA384", "HmacSHA512"};
>>  663|     private static final String[] SHA2RSA_GROUP = { "SHA224withRSA",
    664|             "SHA256withRSA", "SHA384withRSA", "SHA512withRSA"};
    665|     private static final String[] SHA2DSA_GROUP = { "SHA224withDSA",
    666|             "SHA256withDSA", "SHA384withDSA", "SHA512withDSA"};
```
## S075 | QMIG-R12 AES-CBC | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/SecurityAlgorithm.java:39
```
     36|   HmacSha384("http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "HmacSHA384"),
     37| 
     38|   /** Symmetric Encryption; transformation to be used with {@link Cipher#getInstance(String)}. */
>>   39|   Aes128("http://www.w3.org/2001/04/xmlenc#aes128-cbc", "AES/CBC/NoPadding"),
     40| 
     41|   /** Symmetric Encryption; transformation to be used with {@link Cipher#getInstance(String)}. */
     42|   Aes256("http://www.w3.org/2001/04/xmlenc#aes256-cbc", "AES/CBC/NoPadding"),
```
## S076 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:298
```
    295|         'rsassa_pkcs1v15': '1.2.840.113549.1.1.1',
    296|         'rsassa_pss': '1.2.840.113549.1.1.10',
    297|         'sha1_dsa': '1.2.840.10040.4.3',
>>  298|         'sha1_ecdsa': '1.2.840.10045.4.1',
    299|         'sha1_rsa': '1.2.840.113549.1.1.5',
    300|         'sha224_dsa': '2.16.840.1.101.3.4.3.1',
    301|         'sha224_ecdsa': '1.2.840.10045.4.3.1',
```
## S077 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/keys.py:1255
```
   1252|             if self.algorithm == 'ec':
   1253|                 self._bit_size = int(((len(self['public_key'].native) - 1) / 2) * 8)
   1254|             else:
>> 1255|                 if self.algorithm == 'rsa' or self.algorithm == 'rsassa_pss':
   1256|                     prime = self['public_key'].parsed['modulus'].native
   1257|                 elif self.algorithm == 'dsa':
   1258|                     prime = self['algorithm']['parameters']['p'].native
```
## S078 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/KeyProtector.java:253
```
    250|         int xorOffset; // offset in xorKey where next digest will be stored
    251|         int encrKeyLen; // the length of the encrpyted key
    252| 
>>  253|         MessageDigest md = MessageDigest.getInstance("SHA");
    254| 
    255|         // Get the salt associated with this key (the first SALT_LEN bytes of
    256|         // <code>protectedKey</code>)
```
## S079 | QMIG-R08 RSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SignatureFileVerifier.java:172
```
    169|      */
    170|     public static String getBlockExtension(PrivateKey key) {
    171|         String keyAlgorithm = key.getAlgorithm().toUpperCase(Locale.ENGLISH);
>>  172|         if (keyAlgorithm.equals("RSASSA-PSS")) {
    173|             return "RSA";
    174|         } else if (keyAlgorithm.equals("EDDSA")
    175|                 || keyAlgorithm.equals("ED25519")
```
## S080 | QMIG-R09 EC (legacy API) | Consensys-Incorporated/teku :: networking/p2p/src/main/java/tech/pegasys/teku/networking/p2p/libp2p/LibP2PPrivateKeyLoader.java:65
```
     62|     final Bytes privateKey;
     63|     final Optional<Bytes> generatedKeyBytes = keyValueStore.get(GENERATED_NODE_KEY_KEY);
     64|     if (generatedKeyBytes.isEmpty()) {
>>   65|       final PrivKey privKey = KeyKt.generateKeyPair(KeyType.SECP256K1).component1();
     66|       privateKey = Bytes.wrap(KeyKt.marshalPrivateKey(privKey));
     67|       keyValueStore.put(GENERATED_NODE_KEY_KEY, privateKey);
     68|       STATUS_LOG.usingGeneratedP2pPrivateKey(GENERATED_NODE_KEY_KEY, true);
```
## S081 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/OAEPParameters.java:128
```
    125|                         "Unrecognized message digest algorithm");
    126|             };
    127|         } else {
>>  128|             mgfSpec = MGF1ParameterSpec.SHA1;
    129|         }
    130|         sub = der.getOptionalExplicitContextSpecific(2);
    131|         if (sub.isPresent()) {
```
## S082 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/jwk.py:32
```
     29|             if "n" not in key or "e" not in key or key["n"] == "" or key["e"] == "" \
     30|                or not isinstance(key["n"], str) or not isinstance(key["e"], str):
     31|                 return {"type": "unparseable", "results": {}}
>>   32|             r["type"] = "rsa"
     33|             r["n"] = _ub64toint(key["n"])
     34|             r["e"] = _ub64toint(key["e"])
     35|             r["bits"] = r["n"].bit_length()
```
## S083 | QMIG-R10 ECDSA (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/security/EccEncryptedSecret.java:1056
```
   1053|   private static int signatureSize(SecurityPolicyProfile profile, PublicKey publicKey)
   1054|       throws UaException {
   1055|     return switch (profile.authAxis()) {
>> 1056|       case ECDSA_NIST_P256_SHA256, ECDSA_BRAINPOOL_P256R1_SHA256 ->
   1057|           EccSignatureUtil.ECDSA_P256_SHA256_P1363_SIGNATURE_LENGTH;
   1058|       case ECDSA_NIST_P384_SHA384, ECDSA_BRAINPOOL_P384R1_SHA384 ->
   1059|           EccSignatureUtil.ECDSA_P384_SHA384_P1363_SIGNATURE_LENGTH;
```
## S084 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/CipherSuite.java:272
```
    269| 
    270|     // AES_256(CBC) - using SHA, not forward secrecy
    271|     TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA(
>>  272|             0xC005, true, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", "",
    273|             ProtocolVersion.PROTOCOLS_TO_12,
    274|             K_ECDH_ECDSA, B_AES_256, M_SHA, H_SHA256),
    275|     TLS_ECDH_RSA_WITH_AES_256_CBC_SHA(
```
## S085 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/KnownOIDs.java:261
```
    258|     // digestAlgs 1.2.840.113549.2.*
    259|     MD2("1.2.840.113549.2.2"),
    260|     MD5("1.2.840.113549.2.5"),
>>  261|     HmacSHA1("1.2.840.113549.2.7"),
    262|     HmacSHA224("1.2.840.113549.2.8"),
    263|     HmacSHA256("1.2.840.113549.2.9"),
    264|     HmacSHA384("1.2.840.113549.2.10"),
```
## S086 | QMIG-R04 SHA-1 | wbond/asn1crypto :: asn1crypto/algos.py:793
```
    790|         # From PKCS#12
    791|         '1.2.840.113549.1.12.1.1': 'pkcs12_sha1_rc4_128',
    792|         '1.2.840.113549.1.12.1.2': 'pkcs12_sha1_rc4_40',
>>  793|         '1.2.840.113549.1.12.1.3': 'pkcs12_sha1_tripledes_3key',
    794|         '1.2.840.113549.1.12.1.4': 'pkcs12_sha1_tripledes_2key',
    795|         '1.2.840.113549.1.12.1.5': 'pkcs12_sha1_rc2_128',
    796|         '1.2.840.113549.1.12.1.6': 'pkcs12_sha1_rc2_40',
```
## S087 | QMIG-R05 MD5 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SecurityProviderConstants.java:279
```
    276| 
    277|         store("SHA-1", KnownOIDs.SHA_1);
    278| 
>>  279|         store("PBEWithMD5AndDES", KnownOIDs.PBEWithMD5AndDES, "PBE");
    280| 
    281|         store("DiffieHellman", KnownOIDs.DiffieHellman);
    282| 
```
## S088 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:242
```
    239|         '1.2.840.113549.1.1.5': 'sha1_rsa',
    240|         '1.2.840.113549.1.1.14': 'sha224_rsa',
    241|         '1.2.840.113549.1.1.11': 'sha256_rsa',
>>  242|         '1.2.840.113549.1.1.12': 'sha384_rsa',
    243|         '1.2.840.113549.1.1.13': 'sha512_rsa',
    244|         '1.2.840.113549.1.1.10': 'rsassa_pss',
    245|         '1.2.840.10040.4.3': 'sha1_dsa',
```
## S089 | QMIG-R12 AES-CBC | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEWithMD5AndDESCipher.java:72
```
     69|      * invalid
     70|      */
     71|     protected void engineSetMode(String mode) throws NoSuchAlgorithmException {
>>   72|         if ((mode != null) && (!mode.equalsIgnoreCase("CBC"))) {
     73|             throw new NoSuchAlgorithmException("Invalid cipher mode: " + mode);
     74|         }
     75|     }
```
## S090 | QMIG-R10 ECDSA (legacy API) | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SSLSessionImpl.java:817
```
    814|     private static final ArrayList<SignatureScheme> defaultPeerSupportedSignAlgs =
    815|             new ArrayList<>(Arrays.asList(SignatureScheme.RSA_PKCS1_SHA1,
    816|                     SignatureScheme.DSA_SHA1,
>>  817|                     SignatureScheme.ECDSA_SHA1));
    818| 
    819|     void setUseDefaultPeerSignAlgs() {
    820|         useDefaultPeerSignAlgs = true;
```
## S091 | QMIG-R04 SHA-1 | eclipse-milo/milo :: opc-ua-sdk/sdk-server/src/main/java/org/eclipse/milo/opcua/sdk/server/SessionManager.java:860
```
    857|       clientCertificate = secureChannel.getRemoteCertificate();
    858|       clientCertificateChain = secureChannel.getRemoteCertificateChain();
    859| 
>>  860|       ByteString thumbprint = ByteString.of(sha1(secureChannel.getLocalCertificateBytes().bytes()));
    861| 
    862|       keyPair =
    863|           server
```
## S092 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/javax/crypto/spec/OAEPParameterSpec.java:108
```
    105|      */
    106|     @Deprecated(since="19")
    107|     public static final OAEPParameterSpec DEFAULT = new OAEPParameterSpec(
>>  108|             "SHA-1", "MGF1", MGF1ParameterSpec.SHA1,
    109|             PSource.PSpecified.DEFAULT);
    110| 
    111|     /**
```
## S093 | QMIG-R09 EC (legacy API) | eclipse-milo/milo :: opc-ua-stack/stack-core/src/main/java/org/eclipse/milo/opcua/stack/core/util/validation/CertificateValidationUtil.java:2312
```
   2309|   private static ECParameterSpec brainpoolParameterSpec(String curveName) {
   2310|     try {
   2311|       AlgorithmParameters parameters =
>> 2312|           AlgorithmParameters.getInstance("EC", new BouncyCastleProvider());
   2313|       parameters.init(new ECGenParameterSpec(curveName));
   2314| 
   2315|       return parameters.getParameterSpec(ECParameterSpec.class);
```
## S094 | QMIG-R10 ECDSA (legacy API) | besu-eth/besu :: crypto/algorithms/src/main/java/org/hyperledger/besu/crypto/AbstractSECP256.java:401
```
    398|    */
    399|   @Override
    400|   public boolean verify(final Bytes data, final SECPSignature signature, final SECPPublicKey pub) {
>>  401|     final ECDSASigner signer = new ECDSASigner();
    402|     final Bytes toDecode = Bytes.wrap(Bytes.of((byte) 4), pub.getEncodedBytes());
    403|     final ECPublicKeyParameters params =
    404|         new ECPublicKeyParameters(curve.getCurve().decodePoint(toDecode.toArrayUnsafe()), curve);
```
## S095 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SunJCE.java:320
```
    317|         psA("Cipher", "PBEWithSHA1AndDESede",
    318|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndDESede",
    319|                 null);
>>  320|         psA("Cipher", "PBEWithSHA1AndRC2_40",
    321|                 "com.sun.crypto.provider.PKCS12PBECipherCore$PBEWithSHA1AndRC2_40",
    322|                 null);
    323|         psA("Cipher", "PBEWithSHA1AndRC2_128",
```
## S096 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/ssl/SunJSSE.java:82
```
     79|     }
     80| 
     81|     private void doRegister() {
>>   82|         ps("Signature", "MD5andSHA1withRSA",
     83|             "sun.security.ssl.RSASignature", null, null);
     84| 
     85|         ps("KeyManagerFactory", "SunX509",
```
## S097 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/util/SecurityProviderConstants.java:270
```
    267|                 KnownOIDs.OIW_JDK_SHA1withDSA.value(),
    268|                 KnownOIDs.OIW_SHA1withDSA.value(),
    269|                 "DSA", "SHA/DSA", "SHA-1/DSA",
>>  270|                 "SHA1/DSA", "SHAwithDSA", "DSAWithSHA1");
    271| 
    272|         store("DSA", KnownOIDs.DSA, KnownOIDs.OIW_DSA.value());
    273| 
```
## S098 | QMIG-R08 RSA (legacy API) | badkeys/badkeys :: badkeys/checks.py:106
```
    103|         "desc": "Implausible repetition pattern in modulus",
    104|     },
    105|     "xzbackdoor": {
>>  106|         "type": "rsa",
    107|         "function": xzbackdoor,
    108|         "desc": "xz backdoor payload in RSA n",
    109|     },
```
## S099 | QMIG-R04 SHA-1 | mirkosertic/Bytecoder :: classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBES2Core.java:78
```
     75| 
     76|             switch(kdfAlgo) {
     77|             case "HmacSHA1":
>>   78|                 kdf = new PBKDF2Core.HmacSHA1();
     79|                 break;
     80|             case "HmacSHA224":
     81|                 kdf = new PBKDF2Core.HmacSHA224();
```
## S100 | QMIG-R08 RSA (legacy API) | wbond/asn1crypto :: asn1crypto/algos.py:357
```
    354|         'sha224_rsa': 'sha224',
    355|         'sha256_rsa': 'sha256',
    356|         'sha384_rsa': 'sha384',
>>  357|         'sha512_rsa': 'sha512',
    358|         'sha1_dsa': 'sha1',
    359|         'sha224_dsa': 'sha224',
    360|         'sha256_dsa': 'sha256',
```
