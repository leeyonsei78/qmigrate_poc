# Precision review sheet (validation) — seed 20261231, population 790, sample 100

## S001 | QMIG-R05 MD5 | apache/camel :: core/camel-main/src/main/java/org/apache/camel/main/JasyptConfigurationProperties.java:45
```
     42|                             + " recommended, so the password is not in the configuration.")
     43|     private String password;
     44| 
>>   45|     @Metadata(defaultValue = "PBEWithMD5AndDES",
     46|               description = "The algorithm to decrypt with. The default with Spring Boot is PBEWITHHMACSHA256ANDAES_256;"
     47|                             + " set this option when the same encrypted values are used on several runtimes.")
     48|     private String algorithm;
```
## S002 | QMIG-R09 EC (legacy API) | apache/camel :: core/camel-main/src/main/java/org/apache/camel/main/SelfSignedCertificateGenerator.java:79
```
     76| 
     77|         KeyPairGenerator keyGen;
     78|         if ("EC".equals(type)) {
>>   79|             keyGen = KeyPairGenerator.getInstance("EC");
     80|             keyGen.initialize(new ECGenParameterSpec("secp256r1"), SecureRandomHelper.getSecureRandom());
     81|         } else if ("RSA".equals(type)) {
     82|             keyGen = KeyPairGenerator.getInstance("RSA");
```
## S003 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1441
```
   1438|         oidToNameMapping.put("1.3.36.3.3.1.1.512.5", "RsaSignatureWithsha1_l512_l5");
   1439|         oidToNameMapping.put("1.3.36.3.3.1.1.512.9", "RsaSignatureWithsha1_l512_l9");
   1440|         oidToNameMapping.put("1.3.36.3.3.1.1.640.11", "RsaSignatureWithsha1_l640_l11");
>> 1441|         oidToNameMapping.put("1.3.36.3.3.1.1.640.2", "RsaSignatureWithsha1_l640_l2");
   1442|         oidToNameMapping.put("1.3.36.3.3.1.1.640.3", "RsaSignatureWithsha1_l640_l3");
   1443|         oidToNameMapping.put("1.3.36.3.3.1.1.640.5", "RsaSignatureWithsha1_l640_l5");
   1444|         oidToNameMapping.put("1.3.36.3.3.1.1.640.9", "RsaSignatureWithsha1_l640_l9");
```
## S004 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:275
```
    272|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.4.4", "BsiPACE_ECDH_IM_AES_CBC_CMAC_256");
    273|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5", "BsiRI");
    274|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1", "BsiRI_DH");
>>  275|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.1", "BsiRI_DH_SHA1");
    276|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.2", "BsiRI_DH_SHA224");
    277|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.3", "BsiRI_DH_SHA256");
    278|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.4", "BsiRI_DH_SHA384");
```
## S005 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/psbt.py:2258
```
   2255|         if len(target_pk) == 65:
   2256|             # P2PK with uncompressed pubkey: re-serialize node's pubkey in
   2257|             # uncompressed form for direct comparison.
>> 2258|             pu = ngu.secp256k1.pubkey(pu).to_bytes(True)
   2259| 
   2260|         if target_pk == pu:
   2261|             return node
```
## S006 | QMIG-R12 AES-CBC | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/aspnet_viewstate.py:294
```
    291|                 elif dec_algo == "DES":
    292|                     block_size = DES.block_size
    293|                     iv = viewstate_bytes[0:block_size]
>>  294|                     cipher = DES.new(derived_ekey[:8], DES.MODE_CBC, iv)
    295|                     blockpadlen = 0
    296| 
    297|                 encrypted_raw = viewstate_bytes[block_size:-hash_size]
```
## S007 | QMIG-R09 EC (legacy API) | apache/camel :: core/camel-api/src/main/java/org/apache/camel/support/jsse/SSLContextParameters.java:61
```
     58|     /**
     59|      * The classical groups kept after the hybrids, as fallbacks for a peer that cannot negotiate a hybrid.
     60|      */
>>   61|     private static final List<String> CLASSICAL_FALLBACK_NAMED_GROUPS = List.of("x25519", "secp256r1", "secp384r1");
     62| 
     63|     /**
     64|      * The preferred named group ordering when PQC groups are available: the hybrids, then the classical fallbacks, so
```
## S008 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1440
```
   1437|         oidToNameMapping.put("1.3.36.3.3.1.1.512.3", "RsaSignatureWithsha1_l512_l3");
   1438|         oidToNameMapping.put("1.3.36.3.3.1.1.512.5", "RsaSignatureWithsha1_l512_l5");
   1439|         oidToNameMapping.put("1.3.36.3.3.1.1.512.9", "RsaSignatureWithsha1_l512_l9");
>> 1440|         oidToNameMapping.put("1.3.36.3.3.1.1.640.11", "RsaSignatureWithsha1_l640_l11");
   1441|         oidToNameMapping.put("1.3.36.3.3.1.1.640.2", "RsaSignatureWithsha1_l640_l2");
   1442|         oidToNameMapping.put("1.3.36.3.3.1.1.640.3", "RsaSignatureWithsha1_l640_l3");
   1443|         oidToNameMapping.put("1.3.36.3.3.1.1.640.5", "RsaSignatureWithsha1_l640_l5");
```
## S009 | QMIG-R05 MD5 | M66B/FairEmail :: app/src/main/java/com/sun/mail/imap/protocol/IMAPSaslAuthenticator.java:60
```
     57|             final String authzid, final String u,
     58|             final String p) throws ProtocolException {
     59| 
>>   60|         boolean isCramMD5 = pr.hasCapability("AUTH=CRAM-MD5");
     61|         boolean isExternal = pr.hasCapability("AUTH=EXTERNAL");
     62| 
     63|         if (!isCramMD5 && !isExternal)
```
## S010 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:79
```
     76|     SHA256_RSA("SHA256withRSA", "1.2.840.113549.1.1.11", SHA256, "SignatureType.Sha256WithRsa"),
     77|     SHA384_RSA("SHA384withRSA", "1.2.840.113549.1.1.12", SHA384, "SignatureType.Sha384WithRsa"),
     78|     SHA512_RSA("SHA512withRSA", "1.2.840.113549.1.1.13", SHA512, "SignatureType.Sha512WithRsa"),
>>   79|     SHA3_224_RSA("SHA3-224withRSA", "2.16.840.1.101.3.4.3.13", SHA3_224, "SignatureType.Sha3_224WithRsa"),
     80|     SHA3_256_RSA("SHA3-256withRSA", "2.16.840.1.101.3.4.3.14", SHA3_256, "SignatureType.Sha3_256WithRsa"),
     81|     SHA3_384_RSA("SHA3-384withRSA", "2.16.840.1.101.3.4.3.15", SHA3_384, "SignatureType.Sha3_384WithRsa"),
     82|     SHA3_512_RSA("SHA3-512withRSA", "2.16.840.1.101.3.4.3.16", SHA3_512, "SignatureType.Sha3_512WithRsa"),
```
## S011 | QMIG-R05 MD5 | apache/hadoop :: hadoop-tools/hadoop-azure/src/main/java/org/apache/hadoop/fs/azurebfs/constants/HttpHeaderConfigurations.java:84
```
     81|   public static final String X_MS_PROPOSED_LEASE_ID = "x-ms-proposed-lease-id";
     82|   public static final String X_MS_LEASE_BREAK_PERIOD = "x-ms-lease-break-period";
     83|   public static final String EXPECT = "Expect";
>>   84|   public static final String X_MS_RANGE_GET_CONTENT_MD5 = "x-ms-range-get-content-md5";
     85| 
     86|   /**
     87|    * Http Response Header for denoting directory.
```
## S012 | QMIG-R05 MD5 | apache/camel :: components/camel-google/camel-google-storage/src/main/java/org/apache/camel/component/google/storage/GoogleCloudStorageProducer.java:130
```
    127|             if (ce != null) {
    128|                 builder.setContentEncoding(ce);
    129|             }
>>  130|             String md5 = objectMetadata.remove("Content-Md5");
    131|             if (md5 != null) {
    132|                 builder.setMd5(md5);
    133|             }
```
## S013 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:86
```
     83|     SHA3_384withRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_384), "SHA3-384", "RSA"),
     84|     SHA3_512WITHRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_512), "SHA3-512", "RSA"),
     85|     MD5WITHRSA(new AlgorithmIdentifier(OIWObjectIdentifiers.md5WithRSA), "MD5", "RSA"),
>>   86|     SHA1WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption), "SHA1", "RSA"),
     87|     MD2WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.md2WithRSAEncryption), "MD2", "RSA"),
     88|     SHA224WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha224WithRSAEncryption), "SHA224", "RSA"),
     89|     SHA256WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption), "SHA256", "RSA"),
```
## S014 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:81
```
     78| 
     79| public enum AS2SignatureAlgorithm {
     80| 
>>   81|     SHA3_224WITHRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_224), "SHA3-224", "RSA"),
     82|     SHA3_256WITHRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_256), "SHA3-256", "RSA"),
     83|     SHA3_384withRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_384), "SHA3-384", "RSA"),
     84|     SHA3_512WITHRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_512), "SHA3-512", "RSA"),
```
## S015 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/teleport.py:79
```
     76| 
     77|     if not rx_key:
     78|         # pick a random key pair, just for this session
>>   79|         kp = ngu.secp256k1.keypair()
     80| 
     81|         settings.set("ktrx", b2a_hex(kp.privkey()))
     82|         settings.save()
```
## S016 | QMIG-R02 ECDSA-P256 | apache/camel :: core/camel-api/src/main/java/org/apache/camel/support/jsse/SSLContextParameters.java:61
```
     58|     /**
     59|      * The classical groups kept after the hybrids, as fallbacks for a peer that cannot negotiate a hybrid.
     60|      */
>>   61|     private static final List<String> CLASSICAL_FALLBACK_NAMED_GROUPS = List.of("x25519", "secp256r1", "secp384r1");
     62| 
     63|     /**
     64|      * The preferred named group ordering when PQC groups are available: the hybrids, then the classical fallbacks, so
```
## S017 | QMIG-R04 SHA-1 | binref/refinery :: refinery/lib/asn1/values.py:161
```
    158|     '1.3.6.1.4.1.311.2.4.1'      : 'microsoftNestedSignature',
    159|     '1.3.6.1.5.5.7.48.1.1'       : 'ocspBasic',
    160|     '1.3.6.1.5.5.7.48.1.2'       : 'ocspNonce',
>>  161|     '1.2.840.113549.2.7'         : 'hmacWithSHA1',
    162|     '1.2.840.113549.2.9'         : 'hmacWithSHA256',
    163|     '1.2.840.113549.2.10'        : 'hmacWithSHA384',
    164|     '1.2.840.113549.2.11'        : 'hmacWithSHA512',
```
## S018 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/keypair/KeyPairType.java:31
```
     28|  * Enumeration of Key Pair Types supported by the KeyPairUtil class.
     29|  */
     30| public enum KeyPairType {
>>   31|     RSA("RSA", "1.2.840.113549.1.1.1", 512, 16384, 8),
     32|     DSA("DSA", "1.2.840.10040.4.1", 512, 3072, 64),
     33|     EC("EC", "1.2.840.10045.2.1", 160, 571, 32),
     34|     ECDSA("ECDSA", "1.2.840.10045.2.1", 160, 571, 32),
```
## S019 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/digest/DigestType.java:39
```
     36| 
     37|     RIPEMD160("RIPEMD160", "1.3.36.3.2.1", "RIPEMD-160"),
     38| 
>>   39|     SHA1("SHA1", "1.3.14.3.2.26", "SHA-1"),
     40| 
     41|     SHA224("SHA-224", "2.16.840.1.101.3.4.2.4", "SHA-224"),
     42|     SHA256("SHA-256", "2.16.840.1.101.3.4.2.1", "SHA-256"),
```
## S020 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:98
```
     95|     SHA3_512WITHRSAANDMGF1("SHA3-512WITHRSAANDMGF1", id_RSASSA_PSS.getId(), SHA3_512, "SignatureType.Sha3_512WithRsaAndMGF1"),
     96| 
     97|     // ECDSA
>>   98|     SHA1_ECDSA("SHA1withECDSA", "1.2.840.10045.4.1", SHA1, "SignatureType.Sha1WithEcDsa"),
     99|     SHA224_ECDSA("SHA224withECDSA", "1.2.840.10045.4.3.1", SHA224, "SignatureType.Sha224WithEcDsa"),
    100|     SHA256_ECDSA("SHA256withECDSA", "1.2.840.10045.4.3.2", SHA256, "SignatureType.Sha256WithEcDsa"),
    101|     SHA384_ECDSA("SHA384withECDSA", "1.2.840.10045.4.3.3", SHA384, "SignatureType.Sha384WithEcDsa"),
```
## S021 | QMIG-R05 MD5 | apache/camel :: components/camel-telemetry/src/main/java/org/apache/camel/telemetry/decorators/AwsSqsSpanDecorator.java:25
```
     22| 
     23| public class AwsSqsSpanDecorator extends AbstractMessagingSpanDecorator {
     24| 
>>   25|     static final String SQS_MD5_OF_BODY = "md5OfBody";
     26|     static final String SQS_RECEIPT_HANDLE = "receiptHandle";
     27|     static final String SQS_DELAY_SECONDS = "delaySeconds";
     28|     static final String SQS_OPERATION = "operation";
```
## S022 | QMIG-R08 RSA (legacy API) | apache/hadoop :: hadoop-yarn-project/hadoop-yarn/hadoop-yarn-server/hadoop-yarn-server-web-proxy/src/main/java/org/apache/hadoop/yarn/server/webproxy/ProxyCA.java:100
```
     97|   private X509KeyManager x509KeyManager;
     98|   private HostnameVerifier hostnameVerifier;
     99|   private static final AlgorithmIdentifier SIG_ALG_ID =
>>  100|       new DefaultSignatureAlgorithmIdentifierFinder().find("SHA512WITHRSA");
    101| 
    102|   public ProxyCA() {
    103|     srand = new SecureRandom();
```
## S023 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/keystore/kdb/KdbKeyDatabase.java:79
```
     76| 
     77|     /** Container format versions, distinguished by the third magic byte. */
     78|     public enum Version {
>>   79|         V4((byte) 0x04, "HmacSHA1"),     // older GSKit releases
     80|         V6((byte) 0x06, "HmacSHA384");   // current
     81|         final byte magic3; final String hmacAlg; final int macLen;
     82|         Version(byte m, String alg) {
```
## S024 | QMIG-R04 SHA-1 | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2MicAlgorithm.java:23
```
     20| import java.util.Optional;
     21| 
     22| interface Constants {
>>   23|     String SHA_1_AS2_ALGORITHM_NAME = "sha1";
     24|     String SHA_256_AS2_ALGORITHM_NAME = "sha256";
     25|     String SHA_384_AS2_ALGORITHM_NAME = "sha384";
     26|     String SHA_512_AS2_ALGORITHM_NAME = "sha512";
```
## S025 | QMIG-R12 AES-CBC | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/privatekey/OpenSslPbeType.java:42
```
     39|     /**
     40|      * 128 bit AES CBC
     41|      */
>>   42|     AES_128BIT_CBC("AES-128-CBC", "AES/CBC/PKCS5Padding", 128, 128, "OpenSslPbeType.PbeWith128BitAesCbc"),
     43| 
     44|     /**
     45|      * 192 bit AES CBC
```
## S026 | QMIG-R10 ECDSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:109
```
    106|     SHA3_224WITHECDSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ecdsa_with_sha3_224), "SHA3-224", "ECDSA"),
    107|     SHA3_256WITHECDSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ecdsa_with_sha3_256), "SHA3-256", "ECDSA"),
    108|     SHA3_384WITHECDSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ecdsa_with_sha3_384), "SHA3-384", "ECDSA"),
>>  109|     SHA3_512WITHECDSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ecdsa_with_sha3_512), "SHA3-512", "ECDSA"),
    110|     SHA1WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA1), "SHA1", "ECDSA"),
    111|     SHA224WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA224), "SHA224", "ECDSA"),
    112|     SHA256WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256), "SHA256", "ECDSA"),
```
## S027 | QMIG-R05 MD5 | M66B/FairEmail :: app/src/main/java/com/sun/mail/imap/IMAPBodyPart.java:453
```
    450| 			headers.addHeader("Content-ID", bs.id);
    451| 		    // Content-MD5
    452| 		    if (bs.md5 != null)
>>  453| 			headers.addHeader("Content-MD5", bs.md5);
    454| 		}
    455| 	    } catch (ConnectionException cex) {
    456| 		throw new FolderClosedException(
```
## S028 | QMIG-R08 RSA (legacy API) | dbeaver/dbeaver :: plugins/org.jkiss.dbeaver.model/src/org/jkiss/dbeaver/model/impl/app/PKCS1Util.java:45
```
     42|             if (seq.size() < 9) {
     43|                 throw new GeneralSecurityException("Could not parse a PKCS1 private key.");
     44|             }
>>   45|             return KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(
     46|                 // skip version at seq.getObjectAt(0);
     47|                 getInteger(seq.getObjectAt(1)),
     48|                 getInteger(seq.getObjectAt(2)),
```
## S029 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:87
```
     84|     SHA3_512WITHRSA(new AlgorithmIdentifier(NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_512), "SHA3-512", "RSA"),
     85|     MD5WITHRSA(new AlgorithmIdentifier(OIWObjectIdentifiers.md5WithRSA), "MD5", "RSA"),
     86|     SHA1WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption), "SHA1", "RSA"),
>>   87|     MD2WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.md2WithRSAEncryption), "MD2", "RSA"),
     88|     SHA224WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha224WithRSAEncryption), "SHA224", "RSA"),
     89|     SHA256WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption), "SHA256", "RSA"),
     90|     SHA384WITHRSA(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha384WithRSAEncryption), "SHA384", "RSA"),
```
## S030 | QMIG-R04 SHA-1 | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:123
```
    120|     SHA512WITHPLAIN_ECDSA(new AlgorithmIdentifier(BSIObjectIdentifiers.ecdsa_plain_SHA512), "SHA512", "ECDSA"),
    121|     RIPEMD160WITHPLAIN_ECDSA(new AlgorithmIdentifier(BSIObjectIdentifiers.ecdsa_plain_RIPEMD160), "RIPEMD160", "ECDSA"),
    122| 
>>  123|     SHA1WITHRSAANDMGF1(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, AS2SignatureAlgorithmParams.SHA1ALGPARAMS), "SHA1",
    124|                        "RSA"),
    125|     SHA224WITHRSAANDMGF1(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha224, AS2SignatureAlgorithmParams.SHA224ALGPARAMS),
    126|                          "SHA224", "RSA"),
```
## S031 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/privatekey/Pkcs8PbeType.java:48
```
     45|     SHA1_40BIT_RC4(pbeWithSHAAnd40BitRC4, "Pkcs8PbeType.PbeWithSha1And40BitRc4"),
     46|     SHA1_3KEY_DESEDE(pbeWithSHAAnd3_KeyTripleDES_CBC, "Pkcs8PbeType.PbeWithSha1And3KeyDesede"),
     47|     SHA1_2KEY_DESEDE(pbeWithSHAAnd2_KeyTripleDES_CBC, "Pkcs8PbeType.PbeWithSha1And2KeyDesede"),
>>   48|     SHA1_128BIT_RC2(pbeWithSHAAnd128BitRC2_CBC, "Pkcs8PbeType.PbeWithSha1And128BitRc2"),
     49|     SHA1_40BIT_RC2(pbeWithSHAAnd40BitRC2_CBC, "Pkcs8PbeType.PbeWithSha1And40bitRc2"),
     50| 
     51|     // PKCS#5 2.0/2.1 PBES2 algorithms
```
## S032 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/paper.py:94
```
     91|             if not have_key:
     92|                 # get some random bytes
     93|                 await ux_dramatic_pause("Picking key...", 2)
>>   94|                 pair = ngu.secp256k1.keypair()
     95|             else:
     96|                 # caller must range check this already: 0 < privkey < order
     97|                 # - actually libsecp256k1 will check it again anyway
```
## S033 | QMIG-R12 AES-CBC | binref/refinery :: samples/__init__.py:100
```
     97|         if key is None:
     98|             key = 'REFINERYTESTDATA'
     99|         _DECODED_IN.add(_current_test())
>>  100|         result = data | aes(mode='CBC', key=key.encode('latin1')) | bytearray
    101|         return result
    102| 
    103|     def download(self, sha256hash: str, key: str | None = None):
```
## S034 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-box/camel-box-component/src/main/java/org/apache/camel/component/box/BoxConfiguration.java:52
```
     49|      */
     50|     public static final String RSA_SHA_512 = "RSA_SHA_512";
     51|     public static final String RSA_SHA_384 = "RSA_SHA_384";
>>   52|     public static final String RSA_SHA_256 = "RSA_SHA_256";
     53| 
     54|     @UriPath(description = "The Box API to use: collaborations, comments, event-logs, events, files, folders, groups,"
     55|                            + " search, tasks or users.")
```
## S035 | QMIG-R09 EC (legacy API) | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/PQCClassicalKEMAlgorithms.java:28
```
     25|     // ECDH variants
     26|     ECDH_P256("ECDH", "secp256r1", 256),
     27|     ECDH_P384("ECDH", "secp384r1", 384),
>>   28|     ECDH_P521("ECDH", "secp521r1", 521),
     29| 
     30|     // X25519/X448 key agreement
     31|     X25519("X25519", null, 256),
```
## S036 | QMIG-R05 MD5 | binref/refinery :: refinery/lib/meta.py:1176
```
   1173|         import hashlib
   1174|         return hashlib.sha512(self.chunk).hexdigest()
   1175| 
>> 1176|     @_derivation('md5', True)
   1177|     def _derive_md5(self):
   1178|         import hashlib
   1179|         return hashlib.md5(self.chunk).hexdigest()
```
## S037 | QMIG-R12 AES-CBC | binref/refinery :: refinery/lib/asn1/values.py:148
```
    145|     '2.16.840.1.101.3.4.1.6'     : 'aes128-GCM',
    146|     '2.16.840.1.101.3.4.1.22'    : 'aes192-CBC',
    147|     '2.16.840.1.101.3.4.1.26'    : 'aes192-GCM',
>>  148|     '2.16.840.1.101.3.4.1.42'    : 'aes256-CBC',
    149|     '2.16.840.1.101.3.4.1.46'    : 'aes256-GCM',
    150|     '1.2.840.113549.1.9.16.1.4'  : 'tstInfo',
    151|     '1.2.840.113549.1.9.16.2.12' : 'signingCertificate',
```
## S038 | QMIG-R05 MD5 | apache/hadoop :: hadoop-tools/hadoop-fs2img/src/main/java/org/apache/hadoop/hdfs/server/namenode/ImageWriter.java:325
```
    322|     }
    323|     MD5Hash md5 = new MD5Hash(digest.digest());
    324|     String digestString = StringUtils.byteToHexString(md5.getDigest());
>>  325|     Path chk = new Path(outdir, imagename + ".md5");
    326|     try (OutputStream out = outfs.create(chk)) {
    327|       String md5Line = digestString + " *" + imagename + "\n";
    328|       out.write(md5Line.getBytes(StandardCharsets.UTF_8));
```
## S039 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/usb.py:883
```
    880|             pk = sv.node.privkey()
    881|             sv.register(pk)
    882| 
>>  883|             signature = ngu.secp256k1.sign(pk, self.session_key, 0).to_bytes()
    884| 
    885|             assert len(signature) == 65
    886| 
```
## S040 | QMIG-R12 AES-CBC | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/secretkey/PasswordType.java:71
```
     68|     PBEWithSHA1AndRC4_40("PBEWithSHA1AndRC4_40", "PasswordType.PbeWithSha1AndRC440"),
     69|     PBEWITHSHAANDTWOFISH_CBC("PBEWITHSHAANDTWOFISH-CBC", "PasswordType.PbeWithShaAndTwofishCbc"),
     70|     PBEWITHSHA256AND128BITAES_CBC_BC("PBEWITHSHA256AND128BITAES-CBC-BC", "PasswordType.PbeWithSha256And128bitAesCbcBC"),
>>   71|     PBEWITHSHA256AND192BITAES_CBC_BC("PBEWITHSHA256AND192BITAES-CBC-BC", "PasswordType.PbeWithSha256And192bitAesCbcBC"),
     72|     PBEWITHSHA256AND256BITAES_CBC_BC("PBEWITHSHA256AND256BITAES-CBC-BC", "PasswordType.PbeWithSha256And256bitAesCbcBC");
     73| 
     74|     private static ResourceBundle res = ResourceBundle.getBundle("org/kse/crypto/secretkey/resources");
```
## S041 | QMIG-R05 MD5 | apache/hadoop :: hadoop-hdfs-project/hadoop-hdfs/src/main/java/org/apache/hadoop/hdfs/server/namenode/NNStorage.java:72
```
     69| @InterfaceAudience.Private
     70| public class NNStorage extends Storage implements Closeable,
     71|     StorageErrorReporter {
>>   72|   static final String DEPRECATED_MESSAGE_DIGEST_PROPERTY = "imageMD5Digest";
     73|   static final String LOCAL_URI_SCHEME = "file";
     74| 
     75|   /**
```
## S042 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1518
```
   1515|         oidToNameMapping.put("1.3.36.7.1", "Keyagree");
   1516|         oidToNameMapping.put("1.3.36.7.1.1", "BsiPKE");
   1517|         oidToNameMapping.put("1.3.36.7.2", "Keytrans");
>> 1518|         oidToNameMapping.put("1.3.36.7.2.1", "EncISO9796-2Withrsa");
   1519|         oidToNameMapping.put("1.3.36.8.1.1", "Teletrust SigGConform policyIdentifier");
   1520|         oidToNameMapping.put("1.3.36.8.2.1", "DirectoryService");
   1521|         oidToNameMapping.put("1.3.36.8.3.1", "DateOfCertGen");
```
## S043 | QMIG-R05 MD5 | apache/camel :: components/camel-ibm/camel-ibm-cos/src/main/java/org/apache/camel/component/ibm/cos/IBMCOSConstants.java:70
```
     67|      */
     68|     @Metadata(description = "The base64 encoded 128-bit MD5 digest of the object. Not used: the component does not set or read this header",
     69|               javaType = "String")
>>   70|     String CONTENT_MD5 = "CamelIBMCOSContentMD5";
     71|     /**
     72|      * The Content-Type of the object. The consumer and getObject set it, and putObject stores it with the object
     73|      */
```
## S044 | QMIG-R05 MD5 | KnifeXRage/Godot-Secure :: Godot Secure Scripts/universal/Godot Secure Camellia-256 Universal v6.py:148
```
    145| 
    146| def apply_buffer_scramble(filepath, buffer_seed):
    147|     
>>  148|     seed_hash = int(hashlib.md5(buffer_seed.encode()).hexdigest(), 16)
    149|     random.seed(seed_hash)
    150|     
    151|     if not os.path.exists(filepath):
```
## S045 | QMIG-R08 RSA (legacy API) | pyca/pyopenssl :: src/OpenSSL/SSL.py:77
```
     74|     "OP_EPHEMERAL_RSA",
     75|     "OP_MICROSOFT_BIG_SSLV3_BUFFER",
     76|     "OP_MICROSOFT_SESS_ID_BUG",
>>   77|     "OP_MSIE_SSLV2_RSA_PADDING",
     78|     "OP_NETSCAPE_CA_DN_BUG",
     79|     "OP_NETSCAPE_CHALLENGE_BUG",
     80|     "OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG",
```
## S046 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/sign/DSignCsr.java:769
```
    766|         JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(
    767|                 new X500Name("cn=test"), keyPair.getPublic());
    768|         PKCS10CertificationRequest csr = csrBuilder.build(
>>  769|                 new JcaContentSignerBuilder("SHA256withRSA").setProvider(KSE.BC).build(keyPair.getPrivate()));
    770| 
    771|         DSignCsr dialog = new DSignCsr(new JFrame(), csr, keyPair.getPublic(), KeyPairType.RSA, null);
    772|         DialogViewer.run(dialog);
```
## S047 | QMIG-R08 RSA (legacy API) | binref/refinery :: refinery/lib/crypto/mscrypto.py:172
```
    169|         self.modulus = reader.read_integer(self.size)
    170| 
    171|     def convert(self):
>>  172|         return RSA.construct((self.modulus, self.exponent))
    173| 
    174|     def __str__(self):
    175|         return self.key().export_key(format='PEM')
```
## S048 | QMIG-R05 MD5 | apache/hadoop :: hadoop-cloud-storage-project/hadoop-tos/src/main/java/org/apache/hadoop/fs/tosfs/object/FileStore.java:465
```
    462| 
    463|   private static byte[] getFileMD5(Path keyPath) {
    464|     try {
>>  465|       return DigestUtils.md5(Files.readAllBytes(keyPath));
    466|     } catch (IOException e) {
    467|       throw new RuntimeException(e);
    468|     }
```
## S049 | QMIG-R05 MD5 | apache/hadoop :: hadoop-common-project/hadoop-common/src/main/java/org/apache/hadoop/io/MD5Hash.java:43
```
     40|     @Override
     41|     protected MessageDigest initialValue() {
     42|       try {
>>   43|         return MessageDigest.getInstance("MD5");
     44|       } catch (NoSuchAlgorithmException e) {
     45|         throw new RuntimeException(e);
     46|       }
```
## S050 | QMIG-R09 EC (legacy API) | nucypher/nucypher :: nucypher/crypto/tls.py:42
```
     39|         private_bn = int.from_bytes(secret_seed[: _TLS_CURVE.key_size // 8], "big")
     40|         private_key = ec.derive_private_key(private_value=private_bn, curve=curve())
     41|     else:
>>   42|         private_key = ec.generate_private_key(curve(), default_backend())
     43|     public_key = private_key.public_key()
     44| 
     45|     now = datetime.datetime.now(datetime.timezone.utc)
```
## S051 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1350
```
   1347|         oidToNameMapping.put("1.3.14.3.2.28", "DsaWithCommonSHA1");
   1348|         oidToNameMapping.put("1.3.14.3.2.29", "Sha-1WithRSAEncryption");
   1349|         oidToNameMapping.put("1.3.14.3.2.3", "Md5WithRSA");
>> 1350|         oidToNameMapping.put("1.3.14.3.2.3.1", "Sqmod-NwithRSA");
   1351|         oidToNameMapping.put("1.3.14.3.2.4", "Md4WithRSAEncryption");
   1352|         oidToNameMapping.put("1.3.14.3.2.6", "DesECB");
   1353|         oidToNameMapping.put("1.3.14.3.2.7", "DesCBC");
```
## S052 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:82
```
     79|     SHA3_224_RSA("SHA3-224withRSA", "2.16.840.1.101.3.4.3.13", SHA3_224, "SignatureType.Sha3_224WithRsa"),
     80|     SHA3_256_RSA("SHA3-256withRSA", "2.16.840.1.101.3.4.3.14", SHA3_256, "SignatureType.Sha3_256WithRsa"),
     81|     SHA3_384_RSA("SHA3-384withRSA", "2.16.840.1.101.3.4.3.15", SHA3_384, "SignatureType.Sha3_384WithRsa"),
>>   82|     SHA3_512_RSA("SHA3-512withRSA", "2.16.840.1.101.3.4.3.16", SHA3_512, "SignatureType.Sha3_512WithRsa"),
     83| 
     84|     // RSASSA-PSS (there is only one OID for the PSS signature scheme, the parameters define the exact algorithm)
     85|     SHA1WITHRSAANDMGF1("SHA1WITHRSAANDMGF1", id_RSASSA_PSS.getId(), SHA1, "SignatureType.Sha1WithRsaAndMGF1"),
```
## S053 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:73
```
     70| 
     71|     // RSA
     72|     MD5_RSA("MD5withRSA", "1.2.840.113549.1.1.4", MD5, "SignatureType.Md5WithRsa"),
>>   73|     RIPEMD160_RSA("RIPEMD160withRSA", "1.3.36.3.3.1.2", RIPEMD160, "SignatureType.Ripemd160WithRsa"),
     74|     SHA1_RSA("SHA1withRSA", "1.2.840.113549.1.1.5", SHA1, "SignatureType.Sha1WithRsa"),
     75|     SHA224_RSA("SHA224withRSA", "1.2.840.113549.1.1.14", SHA224, "SignatureType.Sha224WithRsa"),
     76|     SHA256_RSA("SHA256withRSA", "1.2.840.113549.1.1.11", SHA256, "SignatureType.Sha256WithRsa"),
```
## S054 | QMIG-R05 MD5 | M66B/FairEmail :: app/src/extra/java/eu/faircode/email/Avatar.java:49
```
     46|         return new Callable<ContactInfo.Favicon>() {
     47|             @Override
     48|             public ContactInfo.Favicon call() throws Exception {
>>   49|                 String hash = Helper.md5(email.getBytes());
     50|                 URL url = new URL(GRAVATAR_URI + hash + "?d=404");
     51|                 Log.i("Gravatar key=" + email + " url=" + url);
     52| 
```
## S055 | QMIG-R05 MD5 | apache/hadoop :: hadoop-tools/hadoop-azure/src/main/java/org/apache/hadoop/fs/azurebfs/constants/HttpHeaderConfigurations.java:108
```
    105|    * Http Request Header for denoting MD5 hash of the blob content.
    106|    * {@value}
    107|    */
>>  108|   public static final String X_MS_BLOB_CONTENT_MD5 = "x-ms-blob-content-md5";
    109| 
    110|   /**
    111|    * Http Request Header for denoting blob type.
```
## S056 | QMIG-R04 SHA-1 | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/rack2_signedcookies.py:36
```
     33|         decoded_data = base64.b64decode(data)
     34| 
     35|         if decoded_data.startswith(b"\x04\x08"):
>>   36|             return {"hash_algorithm": "SHA1"}
     37| 
     38|     def check_secret(self, rack_cookie):
     39|         if not self.identify(rack_cookie):
```
## S057 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/teleport.py:204
```
    201|     dis.progress_bar_show(0.25)
    202| 
    203|     # all new EC key
>>  204|     my_keypair = kp or ngu.secp256k1.keypair()
    205| 
    206|     dis.progress_bar_show(0.75)
    207| 
```
## S058 | QMIG-R08 RSA (legacy API) | M66B/FairEmail :: app/src/main/java/eu/faircode/email/MessageHelper.java:2564
```
   2561|             salgo = "SHA1withRSA";
   2562|         } else if ("rsa-sha256".equals(a)) {
   2563|             halgo = "SHA-256";
>> 2564|             salgo = "SHA256withRSA";
   2565|         } else if ("ed25519-sha256".equals(a)) {
   2566|             halgo = "SHA-256";
   2567|             salgo = "Ed25519";
```
## S059 | QMIG-R12 AES-CBC | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:2397
```
   2394|         oidToNameMapping.put("2.16.840.1.101.3.4.1.1", "Aes128-ECB");
   2395|         oidToNameMapping.put("2.16.840.1.101.3.4.1.2", "Aes128-CBC");
   2396|         oidToNameMapping.put("2.16.840.1.101.3.4.1.21", "Aes192-ECB");
>> 2397|         oidToNameMapping.put("2.16.840.1.101.3.4.1.22", "Aes192-CBC");
   2398|         oidToNameMapping.put("2.16.840.1.101.3.4.1.23", "Aes192-OFB");
   2399|         oidToNameMapping.put("2.16.840.1.101.3.4.1.24", "Aes192-CFB");
   2400|         oidToNameMapping.put("2.16.840.1.101.3.4.1.25", "Aes192-wrap");
```
## S060 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1558
```
   1555|         oidToNameMapping.put("1.3.36.8.3.9", "RetrieveIfAllowed");
   1556|         oidToNameMapping.put("1.3.36.8.4.1", "PersonalData");
   1557|         oidToNameMapping.put("1.3.36.8.4.8", "Restriction");
>> 1558|         oidToNameMapping.put("1.3.36.8.5.1.1.1", "RsaIndicateSHA1");
   1559|         oidToNameMapping.put("1.3.36.8.5.1.1.2", "RsaIndicateRIPEMD160");
   1560|         oidToNameMapping.put("1.3.36.8.5.1.1.3", "RsaWithSHA1");
   1561|         oidToNameMapping.put("1.3.36.8.5.1.1.4", "RsaWithRIPEMD160");
```
## S061 | QMIG-R02 ECDSA-P256 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/PQCClassicalSignatureAlgorithms.java:102
```
     99|         }
    100| 
    101|         return switch (parameterSpec) {
>>  102|             case "secp256r1" -> 256;
    103|             case "secp384r1" -> 384;
    104|             case "secp521r1" -> 521;
    105|             default -> 0;
```
## S062 | QMIG-R08 RSA (legacy API) | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/generic_jwt.py:26
```
     23|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": "ES512",
     24|     "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": "PS256",
     25|     "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": "PS384",
>>   26|     "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": "PS512",
     27| }
     28| 
     29| 
```
## S063 | QMIG-R02 ECDSA-P256 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/crypto/hybrid/PQCDefaultECDSAMLDSAMaterial.java:53
```
     50|             // Generate ECDSA P-256 key pair
     51|             KeyPairGenerator ecKpg
     52|                     = KeyPairGenerator.getInstance("EC", BouncyCastleSupport.getProvider("KeyPairGenerator", "EC"));
>>   53|             ecKpg.initialize(new ECGenParameterSpec("secp256r1"), SecureRandomHelper.getSecureRandom());
     54|             classicalKeyPair = ecKpg.generateKeyPair();
     55|             classicalSigner
     56|                     = Signature.getInstance("SHA256withECDSA", BouncyCastleSupport.getProvider("Signature", "SHA256withECDSA"));
```
## S064 | QMIG-R09 EC (legacy API) | JHUISI/charm :: charm/toolbox/threshold_sharing.py:32
```
     29| from typing import Dict, List, Tuple, Any, Optional
     30| 
     31| from charm.toolbox.ecgroup import ECGroup, ZR, G
>>   32| from charm.toolbox.eccurve import secp256k1
     33| from charm.toolbox.secretshare import SecretShare
     34| 
     35| # Type alias for ZR elements (scalar field elements)
```
## S065 | QMIG-R09 EC (legacy API) | JHUISI/charm :: charm/schemes/threshold/__init__.py:42
```
     39|     get_x_address,
     40|     decode_x_address,
     41|     compute_signing_hash,
>>   42|     get_secp256k1_generator,
     43|     # Memo helpers
     44|     encode_memo_data,
     45|     decode_memo_data,
```
## S066 | QMIG-R08 RSA (legacy API) | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/generic_jwt.py:20
```
     17|     "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512": "HS512",
     18|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "RS256",
     19|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": "RS384",
>>   20|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": "RS512",
     21|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": "ES256",
     22|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": "ES384",
     23|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": "ES512",
```
## S067 | QMIG-R08 RSA (legacy API) | Taku-OS/taku-os :: system/localapp-installer/src/org/agentos/localinstaller/DeviceIdentity.java:29
```
     26|         KeyStore store = KeyStore.getInstance("AndroidKeyStore");
     27|         store.load(null);
     28|         if (!store.containsAlias(ALIAS)) {
>>   29|             KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
     30|             generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
     31|                     .setKeySize(3072)
     32|                     .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
```
## S068 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:281
```
    278|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.4", "BsiRI_DH_SHA384");
    279|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.1.5", "BsiRI_DH_SHA512");
    280|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.2", "BsiRI_ECDH");
>>  281|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.2.1", "BsiRI_ECDH_SHA1");
    282|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.2.2", "BsiRI_ECDH_SHA224");
    283|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.2.3", "BsiRI_ECDH_SHA256");
    284|         oidToNameMapping.put("0.4.0.127.0.7.2.2.5.2.4", "BsiRI_ECDH_SHA384");
```
## S069 | QMIG-R10 ECDSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/keypair/KeyPairUtil.java:391
```
    388|                 return verify(toSign, signature, publicKey, signatureAlgorithm);
    389|             } else if (privateAlgorithm.equals(EC.jce()) || privateAlgorithm.equals(ECDSA.jce())
    390|                     || privateAlgorithm.equals(ECGOST3410.jce()) || privateAlgorithm.equals(ECGOST3410_2012.jce())) {
>>  391|                 String signatureAlgorithm = "SHA256withECDSA";
    392|                 byte[] signature = sign(toSign, privateKey, signatureAlgorithm);
    393|                 return verify(toSign, signature, publicKey, signatureAlgorithm);
    394|             } else if (privateAlgorithm.equals(ED25519.jce())) {
```
## S070 | QMIG-R10 ECDSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignatureAlgorithm.java:113
```
    110|     SHA1WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA1), "SHA1", "ECDSA"),
    111|     SHA224WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA224), "SHA224", "ECDSA"),
    112|     SHA256WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256), "SHA256", "ECDSA"),
>>  113|     SHA384WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384), "SHA384", "ECDSA"),
    114|     SHA512WITHECDSA(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA512), "SHA512", "ECDSA"),
    115| 
    116|     SHA1WITHPLAIN_ECDSA(new AlgorithmIdentifier(BSIObjectIdentifiers.ecdsa_plain_SHA1), "SHA1", "ECDSA"),
```
## S071 | QMIG-R12 AES-CBC | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/ltpa_token.py:96
```
     93|             return None
     94|         iv = aes_key
     95|         try:
>>   96|             cipher = AES.new(aes_key, AES.MODE_CBC, iv=iv)
     97|             pt = cipher.decrypt(raw)
     98|         except (ValueError, KeyError):
     99|             return None
```
## S072 | QMIG-R12 AES-CBC | binref/refinery :: refinery/lib/asn1/values.py:146
```
    143|     '1.2.840.113549.1.12.10.1.6' : 'safeContentsBag',
    144|     '2.16.840.1.101.3.4.1.2'     : 'aes128-CBC',
    145|     '2.16.840.1.101.3.4.1.6'     : 'aes128-GCM',
>>  146|     '2.16.840.1.101.3.4.1.22'    : 'aes192-CBC',
    147|     '2.16.840.1.101.3.4.1.26'    : 'aes192-GCM',
    148|     '2.16.840.1.101.3.4.1.42'    : 'aes256-CBC',
    149|     '2.16.840.1.101.3.4.1.46'    : 'aes256-GCM',
```
## S073 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/wif.py:33
```
     30|         compressed = True
     31| 
     32|     sk = raw[1:33]
>>   33|     kp = ngu.secp256k1.keypair(sk)  # catches wrong private keys
     34| 
     35|     return kp, testnet, compressed
     36| 
```
## S074 | QMIG-R04 SHA-1 | binref/refinery :: refinery/lib/asn1/signatures.py:189
```
    186| 
    187| _DIGESTS = {
    188|     '1.2.840.113549.2.5'     : _digest(MD5, '2a864886f70d0205'),
>>  189|     '1.3.14.3.2.26'          : _digest(SHA1, '2b0e03021a'),
    190|     '2.16.840.1.101.3.4.2.4' : _digest(SHA224, '608648016503040204'),
    191|     '2.16.840.1.101.3.4.2.1' : _digest(SHA256, '608648016503040201'),
    192|     '2.16.840.1.101.3.4.2.2' : _digest(SHA384, '608648016503040202'),
```
## S075 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/table/TableUtil.java:97
```
     94|                                      res.getString("KeyStoreTableModel.SubjectDNColumn"),
     95|                                      res.getString("KeyStoreTableModel.LastModifiedColumn"), };
     96|             Object[][] data = {
>>   97|                     { "KEY_PAIR", false, "NOT_EXPIRED", "mykey", "RSA", "2048", "2035-12-31",
     98|                       "CN=Subject A, O=Organisation A, C=UK", "2034-01-15" },
     99|                     { "TRUST_CERT", null, "NOT_EXPIRED", "trustedcert", "RSA", "4096", "2026-06-30",
    100|                       "CN=Subject A, OU=Organizational Unit A, O=Organisation A, C=UK", "2024-01-10" },
```
## S076 | QMIG-R10 ECDSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignedDataGenerator.java:83
```
     80|      */
     81|     public static final String[] EC_SIGNING_ALGORITHMS = {
     82|             "SHA512WITHECDSA",
>>   83|             "SHA384WITHECDSA",
     84|             "SHA256WITHECDSA",
     85|             "SHA224WITHECDSA",
     86|             "SHA1WITHECDSA",
```
## S077 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/MidletSigner.java:63
```
     60|     private static final String SUB_MIDLET_CERTIFICATE_ATTR = "MIDlet-Certificate-{0}-";
     61| 
     62|     // MIDlet JAR Manifest attribute
>>   63|     private static final String MIDLET_JAR_RSA_SHA1_ATTR = "MIDlet-Jar-RSA-SHA1";
     64| 
     65|     private MidletSigner() {
     66|     }
```
## S078 | QMIG-R05 MD5 | apache/hadoop :: hadoop-cloud-storage-project/hadoop-cos/src/main/java/org/apache/hadoop/fs/cosn/CosNOutputStream.java:105
```
    102|     }
    103| 
    104|     try {
>>  105|       this.digest = MessageDigest.getInstance("MD5");
    106|       this.currentBlockOutputStream = new DigestOutputStream(
    107|           new ByteBufferOutputStream(this.currentBlockBuffer.getByteBuffer()),
    108|           this.digest);
```
## S079 | QMIG-R04 SHA-1 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:1452
```
   1449|         oidToNameMapping.put("1.3.36.3.3.1.1.768.9", "RsaSignatureWithsha1_l768_l9");
   1450|         oidToNameMapping.put("1.3.36.3.3.1.1.896.11", "RsaSignatureWithsha1_l896_l11");
   1451|         oidToNameMapping.put("1.3.36.3.3.1.1.896.2", "RsaSignatureWithsha1_l896_l2");
>> 1452|         oidToNameMapping.put("1.3.36.3.3.1.1.896.3", "RsaSignatureWithsha1_l896_l3");
   1453|         oidToNameMapping.put("1.3.36.3.3.1.1.896.5", "RsaSignatureWithsha1_l896_l5");
   1454|         oidToNameMapping.put("1.3.36.3.3.1.1.896.9", "RsaSignatureWithsha1_l896_l9");
   1455|         oidToNameMapping.put("1.3.36.3.3.1.2", "RsaSignatureWithripemd160");
```
## S080 | QMIG-R05 MD5 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:72
```
     69|     SHA3_512_DSA("SHA3-512withDSA", "2.16.840.1.101.3.4.3.8", SHA3_512, "SignatureType.Sha3_512WithDsa"),
     70| 
     71|     // RSA
>>   72|     MD5_RSA("MD5withRSA", "1.2.840.113549.1.1.4", MD5, "SignatureType.Md5WithRsa"),
     73|     RIPEMD160_RSA("RIPEMD160withRSA", "1.3.36.3.3.1.2", RIPEMD160, "SignatureType.Ripemd160WithRsa"),
     74|     SHA1_RSA("SHA1withRSA", "1.2.840.113549.1.1.5", SHA1, "SignatureType.Sha1WithRsa"),
     75|     SHA224_RSA("SHA224withRSA", "1.2.840.113549.1.1.14", SHA224, "SignatureType.Sha224WithRsa"),
```
## S081 | QMIG-R08 RSA (legacy API) | apache/camel :: core/camel-main/src/main/java/org/apache/camel/main/SelfSignedCertificateGenerator.java:81
```
     78|         if ("EC".equals(type)) {
     79|             keyGen = KeyPairGenerator.getInstance("EC");
     80|             keyGen.initialize(new ECGenParameterSpec("secp256r1"), SecureRandomHelper.getSecureRandom());
>>   81|         } else if ("RSA".equals(type)) {
     82|             keyGen = KeyPairGenerator.getInstance("RSA");
     83|             keyGen.initialize(2048, SecureRandomHelper.getSecureRandom());
     84|         } else {
```
## S082 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/AS2SignedDataGenerator.java:69
```
     66|      * Signing algorithms for RSA keys in order of preference
     67|      */
     68|     public static final String[] RSA_SIGNING_ALGORITHMS = {
>>   69|             "SHA512WITHRSA",
     70|             "SHA384WITHRSA",
     71|             "SHA256WITHRSA",
     72|             "SHA224WITHRSA",
```
## S083 | QMIG-R10 ECDSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:189
```
    186|         oidToNameMapping.put("0.4.0.127.0.7.1.1.2.3.3", "BsiPpBasis");
    187|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1", "BsiEcdsaSignatures");
    188|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1.1", "BsiEcdsaWithSHA1");
>>  189|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1.2", "BsiEcdsaWithSHA224");
    190|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1.3", "BsiEcdsaWithSHA256");
    191|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1.4", "BsiEcdsaWithSHA384");
    192|         oidToNameMapping.put("0.4.0.127.0.7.1.1.4.1.5", "BsiEcdsaWithSHA512");
```
## S084 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/keypair/KeyPairUtil.java:382
```
    379|             // Match private and public keys by signing some data and verifying the signature with the public key
    380|             byte[] toSign = "Some random text".getBytes();
    381|             if (privateAlgorithm.equals(RSA.jce())) {
>>  382|                 String signatureAlgorithm = "SHA256withRSA";
    383|                 byte[] signature = sign(toSign, privateKey, signatureAlgorithm);
    384|                 return verify(toSign, signature, publicKey, signatureAlgorithm);
    385|             } else if (privateAlgorithm.equals(DSA.jce())) {
```
## S085 | QMIG-R08 RSA (legacy API) | apache/camel :: core/camel-main/src/main/java/org/apache/camel/main/SSLConfigurationProperties.java:144
```
    141|                             + " regenerated on each restart.")
    142|     private boolean selfSigned;
    143| 
>>  144|     @Metadata(label = "advanced", defaultValue = "EC", enums = "EC,RSA",
    145|               description = "The key algorithm to use when generating the self-signed certificate for development use"
    146|                             + " (requires selfSigned to be enabled). Supported values are EC (default, NIST P-256) and RSA"
    147|                             + " (2048-bit).")
```
## S086 | QMIG-R08 RSA (legacy API) | M66B/FairEmail :: app/src/main/java/eu/faircode/email/MessageHelper.java:2562
```
   2559|         if ("rsa-sha1".equals(a)) {
   2560|             halgo = "SHA-1";
   2561|             salgo = "SHA1withRSA";
>> 2562|         } else if ("rsa-sha256".equals(a)) {
   2563|             halgo = "SHA-256";
   2564|             salgo = "SHA256withRSA";
   2565|         } else if ("ed25519-sha256".equals(a)) {
```
## S087 | QMIG-R08 RSA (legacy API) | dbeaver/dbeaver :: tools/maven/babel-patcher/src/main/java/org/jkiss/dbeaver/tools/babel/BabelPatcher.java:253
```
    250|         if (!upper.startsWith("META-INF/") || upper.indexOf('/', "META-INF/".length()) >= 0) {
    251|             return false;
    252|         }
>>  253|         return upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC")
    254|             || upper.startsWith("META-INF/SIG-");
    255|     }
    256| }
```
## S088 | QMIG-R10 ECDSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/signing/SignatureType.java:100
```
     97|     // ECDSA
     98|     SHA1_ECDSA("SHA1withECDSA", "1.2.840.10045.4.1", SHA1, "SignatureType.Sha1WithEcDsa"),
     99|     SHA224_ECDSA("SHA224withECDSA", "1.2.840.10045.4.3.1", SHA224, "SignatureType.Sha224WithEcDsa"),
>>  100|     SHA256_ECDSA("SHA256withECDSA", "1.2.840.10045.4.3.2", SHA256, "SignatureType.Sha256WithEcDsa"),
    101|     SHA384_ECDSA("SHA384withECDSA", "1.2.840.10045.4.3.3", SHA384, "SignatureType.Sha384WithEcDsa"),
    102|     SHA512_ECDSA("SHA512withECDSA", "1.2.840.10045.4.3.4", SHA512, "SignatureType.Sha512WithEcDsa"),
    103|     SHA3_224_ECDSA("SHA3-224withECDSA", "2.16.840.1.101.3.4.3.9", SHA3_224, "SignatureType.Sha3_224WithEcDsa"),
```
## S089 | QMIG-R08 RSA (legacy API) | apache/camel :: components/camel-box/camel-box-component/src/main/java/org/apache/camel/component/box/BoxConfiguration.java:50
```
     47|     /**
     48|      * Encryption Algorithm Types for Server Authentication.
     49|      */
>>   50|     public static final String RSA_SHA_512 = "RSA_SHA_512";
     51|     public static final String RSA_SHA_384 = "RSA_SHA_384";
     52|     public static final String RSA_SHA_256 = "RSA_SHA_256";
     53| 
```
## S090 | QMIG-R12 AES-CBC | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/jsf_viewstate.py:111
```
    108|                 if str(dec_algo.__name__) == "Crypto.Cipher.AES" and len(password_bytes) not in [16, 32, 64]:
    109|                     continue
    110| 
>>  111|                 for cipher_mode in ["CBC", "ECB"]:
    112|                     if cipher_mode == "ECB":
    113|                         cipher = dec_algo.new(password_bytes, dec_algo.MODE_ECB)
    114|                         try:
```
## S091 | QMIG-R12 AES-CBC | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/utilities/oid/ObjectIdUtil.java:255
```
    252|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4", "BsiPACE");
    253|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.1", "BsiPACE_DH_GM");
    254|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.1.1", "BsiPACE_DH_GM_3DES_CBC_CBC");
>>  255|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.1.2", "BsiPACE_DH_GM_AES_CBC_CMAC_128");
    256|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.1.3", "BsiPACE_DH_GM_AES_CBC_CMAC_192");
    257|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.1.4", "BsiPACE_DH_GM_AES_CBC_CMAC_256");
    258|         oidToNameMapping.put("0.4.0.127.0.7.2.2.4.2", "BsiPACE_ECDH_GM");
```
## S092 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: cli/signit.py:62
```
     59| 
     60|     from ecdsa.util import randrange_from_seed__trytryagain
     61| 
>>   62|     def make_key_from_seed(seed, curve=SECP256k1):
     63|         secexp = randrange_from_seed__trytryagain(seed, curve.order)
     64|         return SigningKey.from_secret_exponent(secexp, curve)
     65| 
```
## S093 | QMIG-R05 MD5 | apache/camel :: components/camel-google/camel-google-storage/src/main/java/org/apache/camel/component/google/storage/GoogleCloudStorageConstants.java:126
```
    123|                             + " string. On upload, it sets the MD5 hash of the object, which the library expects base64"
    124|                             + " encoded. As the two formats differ, do not pass the consumed value as is to an upload.",
    125|               javaType = "String")
>>  126|     public static final String CONTENT_MD5 = "CamelGoogleCloudStorageContentMd5";
    127|     /**
    128|      * The name of the object. The consumer sets it only when downloadFileName is set, as the ${file:name} of that
    129|      * expression.
```
## S094 | QMIG-R09 EC (legacy API) | Coldcard/firmware :: shared/usb.py:825
```
    822|         glob.ALLOWED_DOWNLOAD = None
    823| 
    824|         # pick a random key pair, just for this session
>>  825|         pair = ngu.secp256k1.keypair()
    826|         my_pubkey = pair.pubkey().to_bytes(True)        # un-compressed
    827| 
    828|         #print('my pubkey = ' + str(b2a_hex(my_pubkey)))
```
## S095 | QMIG-R05 MD5 | M66B/FairEmail :: app/src/main/java/eu/faircode/email/EmailService.java:189
```
    186|             Pattern.compile(".*(_DES|DH_|DSS|EXPORT|MD5|NULL|RC4|TLS_FALLBACK_SCSV).*");
    187| 
    188|     private static final Pattern SSL_CIPHER_BLACKLIST_STRICT =
>>  189|             Pattern.compile("(.*(_DES|DH_|DSS|EXPORT|MD5|NULL|RC4|TLS_FALLBACK_SCSV|RSA).*)|(.*SHA$)");
    190| 
    191|     // TLS_FALLBACK_SCSV https://tools.ietf.org/html/rfc7507
    192|     // TLS_EMPTY_RENEGOTIATION_INFO_SCSV https://tools.ietf.org/html/rfc5746
```
## S096 | QMIG-R05 MD5 | apache/spark :: common/utils-java/src/main/java/org/apache/spark/network/util/JavaUtils.java:813
```
    810|    * and returns the result as a lowercase hex string.
    811|    */
    812|   public static String md5Hex(String input) {
>>  813|     return digestToHexString("MD5", input);
    814|   }
    815| 
    816|   /**
```
## S097 | QMIG-R08 RSA (legacy API) | pyca/pyopenssl :: src/OpenSSL/crypto.py:112
```
    109| # TODO This was an API mistake.  OpenSSL has no such constant.
    110| FILETYPE_TEXT = 2**16 - 1
    111| 
>>  112| TYPE_RSA: int = _lib.EVP_PKEY_RSA
    113| TYPE_DSA: int = _lib.EVP_PKEY_DSA
    114| TYPE_DH: int = _lib.EVP_PKEY_DH
    115| TYPE_EC: int = _lib.EVP_PKEY_EC
```
## S098 | QMIG-R05 MD5 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/secretkey/PasswordType.java:53
```
     50|     PBEWITHMD5AND192BITAES_CBC_OPENSSL("PBEWITHMD5AND192BITAES-CBC-OPENSSL", "PasswordType.PbeWithMD5And192bitAesCbcOpenssl"),
     51|     PBEWITHMD5AND256BITAES_CBC_OPENSSL("PBEWITHMD5AND256BITAES-CBC-OPENSSL", "PasswordType.PbeWithMD5And256bitAesCbcOpenssl"),
     52|     PBEWithMD5AndDES("PBEWithMD5AndDES", "PasswordType.PbeWithMD5AndDes"),
>>   53|     PBEWithMD5AndTripleDES("PBEWithMD5AndTripleDES", "PasswordType.PbeWithMD5AndTripleDes"),
     54|     PBEWITHMD5ANDRC2("PBEWITHMD5ANDRC2", "PasswordType.PbeWithMD5AndRC2"),
     55|     PBEWITHSHAAND2_KEYTRIPLEDES_CBC("PBEWITHSHAAND2-KEYTRIPLEDES-CBC", "PasswordType.PbeWithShaAnd2KeyTripleDesCbc"),
     56|     PBEWITHSHAAND3_KEYTRIPLEDES_CBC("PBEWITHSHAAND3-KEYTRIPLEDES-CBC", "PasswordType.PbeWithShaAnd3KeyTripleDesCbc"),
```
## S099 | QMIG-R08 RSA (legacy API) | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/DProperties.java:387
```
    384|                     "0x" + rsaPublicKey.getPublicExponent().toString(16).toUpperCase());
    385|             publicKeyNode.add(new DefaultMutableTreeNode(publicExponent));
    386| 
>>  387|             String modulus = MessageFormat.format(res.getString("DProperties.properties.public.rsa.Modulus"),
    388|                                                   "0x" + rsaPublicKey.getModulus().toString(16).toUpperCase());
    389|             publicKeyNode.add(new DefaultMutableTreeNode(modulus));
    390| 
```
## S100 | QMIG-R12 AES-CBC | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/jsf_viewstate.py:65
```
     62|         # We really only have to check the signature to know we can decrypt, since the HMAC and AES keys are derived from the same password
     63|         if h.digest() == sig:
     64|             # We decrypt anyway, just so we can determine compression
>>   65|             cipher = AES.new(password_bytes, AES.MODE_CBC, iv)
     66|             pt_b64 = unpad(cipher.decrypt(data), AES.block_size)
     67|             return pt_b64
     68| 
```
