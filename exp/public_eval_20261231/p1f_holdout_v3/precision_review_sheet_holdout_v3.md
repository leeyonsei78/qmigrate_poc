# Precision review sheet (p1f holdout v3) — seed 20270301, population 111, sample 100, cap 20/repo

## S001 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:257
```
    254| 
    255|         with oqs.KeyEncapsulation(kemalg) as client:
    256|             public_key = client.generate_keypair()
>>  257|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".pub")
    258|             cursor = connect.cursor()
    259|             cursor.execute("""create table map (
    260|                         algo  varchar(25) not null,
```
## S002 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:279
```
    276|             aesgcm = AESGCM(key)
    277|             ciphertext = aesgcm.encrypt(iv, secret_key, salt + bytes(kemalg, "utf-8"))
    278| 
>>  279|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".sec")
    280|             cursor = connect.cursor()
    281|             cursor.execute("""create table map (
    282|                         algo varchar(25),
```
## S003 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:298
```
    295| 
    296|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    297|             if choice.lower() == "y":
>>  298|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
    299|                 os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    300|             complete()
    301| 
```
## S004 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:299
```
    296|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    297|             if choice.lower() == "y":
    298|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
>>  299|                 os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    300|             complete()
    301| 
    302|     # Encryption Function
```
## S005 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:569
```
    566|         public_key = content[0][3]
    567| 
    568|         if secretkey.endswith(".sec"):
>>  569|             check(hashlib.md5(public_key).hexdigest() + ".pub")
    570|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".pub")
    571|             count = 1
    572|         elif secretkey.endswith(".ssec"):
```
## S006 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:573
```
    570|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".pub")
    571|             count = 1
    572|         elif secretkey.endswith(".ssec"):
>>  573|             check(hashlib.md5(public_key).hexdigest() + ".spub")
    574|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".spub")
    575|             count = 2
    576|         cursor = connect.cursor()
```
## S007 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:593
```
    590|     choice = input("Do you need ASCII armoured public key?(Y/N):")
    591|     if choice.lower() == "y":
    592|         if count == 1:
>>  593|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
    594|             os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    595|         elif count == 2:
    596|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
```
## S008 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:594
```
    591|     if choice.lower() == "y":
    592|         if count == 1:
    593|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
>>  594|             os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    595|         elif count == 2:
    596|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
    597|             os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
```
## S009 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:596
```
    593|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
    594|             os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    595|         elif count == 2:
>>  596|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
    597|             os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    598|     complete()
    599| 
```
## S010 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:597
```
    594|             os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    595|         elif count == 2:
    596|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
>>  597|             os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    598|     complete()
    599| 
    600| 
```
## S011 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:615
```
    612| 
    613|         with oqs.Signature(sigalg) as client:
    614|             public_key = client.generate_keypair()
>>  615|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".spub")
    616|             cursor = connect.cursor()
    617|             cursor.execute("""create table map (
    618|                         algo  varchar(25) not null,
```
## S012 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:637
```
    634|             aesgcm = AESGCM(key)
    635|             ciphertext = aesgcm.encrypt(iv, secret_key, salt + bytes(sigalg, "utf-8"))
    636| 
>>  637|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".ssec")
    638|             cursor = connect.cursor()
    639|             cursor.execute("""create table map (
    640|                         algo varchar(25),
```
## S013 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:656
```
    653| 
    654|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    655|             if choice.lower() == "y":
>>  656|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
    657|                 os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    658|             complete()
    659| 
```
## S014 | QMIG-R05 MD5 | Anish-M-code/pqcrypt :: pqcrypt.py:657
```
    654|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    655|             if choice.lower() == "y":
    656|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
>>  657|                 os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    658|             complete()
    659| 
    660|     # Function to Verify Digital Signature
```
## S015 | QMIG-R05 MD5 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/utils/StringUtils.java:403
```
    400| 	@Nonnull
    401| 	public static String hashChars(@Nonnull String string) {
    402| 		try {
>>  403| 			final MessageDigest md5 = MessageDigest.getInstance("MD5");
    404| 			md5.update(string.getBytes(StandardCharsets.UTF_8));
    405| 			return HexFormat.of().formatHex(md5.digest());
    406| 		} catch (NoSuchAlgorithmException e) {
```
## S016 | QMIG-R05 MD5 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/utils/StringUtils.java:405
```
    402| 		try {
    403| 			final MessageDigest md5 = MessageDigest.getInstance("MD5");
    404| 			md5.update(string.getBytes(StandardCharsets.UTF_8));
>>  405| 			return HexFormat.of().formatHex(md5.digest());
    406| 		} catch (NoSuchAlgorithmException e) {
    407| 			throw new RuntimeException(e);
    408| 		}
```
## S017 | QMIG-R08 RSA (legacy API) | FgForrest/evitaDB :: evita_external_api/evita_external_api_core/src/main/java/io/evitadb/externalApi/certificate/CertificatesLoader.java:94
```
     91| 		Assert.isTrue(certificatePrivateKey.exists(), () -> "Certificate private key file `" + certificatePath.privateKey() + "` doesn't exists!");
     92| 		try (PemReader privateKeyReader = new PemReader(new FileReader(certificatePrivateKey))) {
     93| 			final PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyReader.readPemObject().getContent());
>>   94| 			final KeyFactory keyFactory = KeyFactory.getInstance("RSA");
     95| 			privateKey = keyFactory.generatePrivate(keySpec);
     96| 		} catch (IOException | NoSuchAlgorithmException | InvalidKeySpecException e) {
     97| 			throw new EvitaInvalidUsageException(
```
## S018 | QMIG-R10 ECDSA (legacy API) | Omophagos/International-Dollar :: operator_tools/gossip_archive.py:26
```
     23| GOSSIP_ARCHIVE_SIGNATURE_DOMAIN = "IND_PUBLIC_GOSSIP_ARCHIVE_MANIFEST_V3"
     24| SEGMENT_HASH_ALGORITHM = "sha3_256"
     25| SIGNATURE_ALGORITHM = "ED25519_BASE85"
>>   26| LEGACY_SIGNATURE_ALGORITHM = "ECDSA_SECP256K1_SHA3_256_BASE85"
     27| DEFAULT_ARCHIVE_DIR = "operator_tools/gossip-archive"
     28| DEFAULT_SEGMENT_SIZE = 1000
     29| 
```
## S019 | QMIG-R12 AES-CBC | dispel/jak :: jak/aes_cipher.py:18
```
     15| class AES256Cipher:
     16|     """AES256 using CBC mode and a 16bit block size."""
     17| 
>>   18|     def __init__(self, key, mode=AES.MODE_CBC):
     19|         """You can override the mode if you want, But you had better know
     20|         what you are doing."""
     21| 
```
## S020 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:88
```
     85| 
     86|     public static final String AES = "AES";
     87|     public static final String DES = "DES";
>>   88|     public static final String RSA_ECB_PKCS1 = "RSA/ECB/PKCS1Padding";
     89|     public static final String RSA = "RSA";
     90|     public static final String PRIVATE_KEY = "privateKey";
     91|     public static final String PUBLIC_KEY = "publicKey";
```
## S021 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:89
```
     86|     public static final String AES = "AES";
     87|     public static final String DES = "DES";
     88|     public static final String RSA_ECB_PKCS1 = "RSA/ECB/PKCS1Padding";
>>   89|     public static final String RSA = "RSA";
     90|     public static final String PRIVATE_KEY = "privateKey";
     91|     public static final String PUBLIC_KEY = "publicKey";
     92|     public static final String AES_ECB_PKCS5 = "AES/ECB/PKCS5Padding";
```
## S022 | QMIG-R12 AES-CBC | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:93
```
     90|     public static final String PRIVATE_KEY = "privateKey";
     91|     public static final String PUBLIC_KEY = "publicKey";
     92|     public static final String AES_ECB_PKCS5 = "AES/ECB/PKCS5Padding";
>>   93|     public static final String AES_CBC_PKCS5 = "AES/CBC/PKCS5Padding";
     94|     public static final String AES_CTR = "AES/CTR/NoPadding";
     95|     public static final String AES_GCM = "AES/GCM/NoPadding";
     96|     public static final String AES_CFB_PKCS5 = "AES/CFB/PKCS5Padding";
```
## S023 | QMIG-R12 AES-CBC | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:194
```
    191|      */
    192|     public static String encryptAES(String secretKey, IvParameterSpec iv, String data) {
    193|         try {
>>  194|             Cipher cipher = Cipher.getInstance(AES_CBC_PKCS5);
    195|             cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, AES), iv);
    196|             byte[] encryptByte = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
    197|             return base64Encode(encryptByte);
```
## S024 | QMIG-R12 AES-CBC | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:234
```
    231|     public static String decryptAES(String secretKey, IvParameterSpec iv, String base64Data) {
    232|         try {
    233|             byte[] data = base64Decode(base64Data);
>>  234|             Cipher cipher = Cipher.getInstance(AES_CBC_PKCS5);
    235|             cipher.init(Cipher.DECRYPT_MODE, getSecretKey(secretKey, AES), iv);
    236|             byte[] result = cipher.doFinal(data);
    237|             return new String(result, StandardCharsets.UTF_8);
```
## S025 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:655
```
    652|         // 简体中文：为RSA算法创建一个KeyPairGenerator对象
    653|         KeyPairGenerator kpg;
    654|         try {
>>  655|             kpg = KeyPairGenerator.getInstance(RSA);
    656|         } catch (NoSuchAlgorithmException e) {
    657|             throw new IllegalArgumentException("No such algorithm-->[RSA]");
    658|         }
```
## S026 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:689
```
    686|     public static String encryptByPublic(String rsaPublic, String content) {
    687|         try {
    688|             RSAPublicKey publicKey = getPublicKey(rsaPublic);
>>  689|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    690|             cipher.init(Cipher.ENCRYPT_MODE, publicKey);
    691|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8),
    692|                     publicKey.getModulus().bitLength()));
```
## S027 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:690
```
    687|         try {
    688|             RSAPublicKey publicKey = getPublicKey(rsaPublic);
    689|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
>>  690|             cipher.init(Cipher.ENCRYPT_MODE, publicKey);
    691|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8),
    692|                     publicKey.getModulus().bitLength()));
    693|         } catch (Exception e) {
```
## S028 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:708
```
    705|     public static String decryptByPrivate(String rsaPrivate, String content) {
    706|         try {
    707|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
>>  708|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    709|             cipher.init(Cipher.DECRYPT_MODE, privateKey);
    710|             return new String(rsaSplitCodec(cipher, Cipher.DECRYPT_MODE, base64Decode(content), privateKey.getModulus().bitLength()),
    711|                     StandardCharsets.UTF_8);
```
## S029 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:709
```
    706|         try {
    707|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
    708|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
>>  709|             cipher.init(Cipher.DECRYPT_MODE, privateKey);
    710|             return new String(rsaSplitCodec(cipher, Cipher.DECRYPT_MODE, base64Decode(content), privateKey.getModulus().bitLength()),
    711|                     StandardCharsets.UTF_8);
    712|         } catch (Exception e) {
```
## S030 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:728
```
    725|     public static String encryptByPrivate(String rsaPrivate, String content) {
    726|         try {
    727|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
>>  728|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    729|             cipher.init(Cipher.ENCRYPT_MODE, privateKey);
    730|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8), privateKey.getModulus().bitLength()));
    731|         } catch (Exception e) {
```
## S031 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:729
```
    726|         try {
    727|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
    728|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
>>  729|             cipher.init(Cipher.ENCRYPT_MODE, privateKey);
    730|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8), privateKey.getModulus().bitLength()));
    731|         } catch (Exception e) {
    732|             e.printStackTrace();
```
## S032 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:748
```
    745|         try {
    746|             RSAPublicKey publicKey = getPublicKey(rsaPublic);
    747|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
>>  748|             cipher.init(Cipher.DECRYPT_MODE, publicKey);
    749|             return new String(rsaSplitCodec(cipher, Cipher.DECRYPT_MODE, base64Decode(content),
    750|                     publicKey.getModulus().bitLength()), StandardCharsets.UTF_8);
    751|         } catch (Exception e) {
```
## S033 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:763
```
    760|     public static RSAPublicKey getPublicKey(String publicKey) throws NoSuchAlgorithmException, InvalidKeySpecException {
    761|         // Obtain the public key object from the Key instruction encoded in X509 format.
    762|         // 简体中文：通过X509编码的Key指令获得公钥对象
>>  763|         KeyFactory keyFactory = KeyFactory.getInstance(RSA);
    764|         X509EncodedKeySpec x509KeySpec = new X509EncodedKeySpec(base64Decode(publicKey));
    765|         return (RSAPublicKey) keyFactory.generatePublic(x509KeySpec);
    766|     }
```
## S034 | QMIG-R08 RSA (legacy API) | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java:776
```
    773|         // Obtain a private key object through a Key instruction encoded in PKCS#8 format; PKCS#1
    774|         // is not currently considered in Android.
    775|         // 简体中文：通过PKCS#8编码的Key指令获得私钥对象，安卓中暂不考虑PKCS#1
>>  776|         KeyFactory keyFactory = KeyFactory.getInstance(RSA);
    777|         PKCS8EncodedKeySpec pkcs8KeySpec = new PKCS8EncodedKeySpec(base64Decode(privateKey));
    778|         return (RSAPrivateKey) keyFactory.generatePrivate(pkcs8KeySpec);
    779|     }
```
## S035 | QMIG-R05 MD5 | dora4/dora :: dora-mvvm/src/main/java/dora/util/IoUtils.java:802
```
    799|     public static String getMD5(File file) {
    800|         FileInputStream fis = null;
    801|         try {
>>  802|             MessageDigest md = MessageDigest.getInstance("MD5");
    803|             fis = new FileInputStream(file);
    804|             byte[] buffer = new byte[2048];
    805|             int length;
```
## S036 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:24
```
     21| 
     22|     ED25519("Ed25519", Type.ASYMMETRIC, false),
     23| 
>>   24|     ECDSA_P256_SHA256("SHA256withECDSA", Type.ASYMMETRIC, true),
     25|     ECDSA_P384_SHA384("SHA384withECDSA", Type.ASYMMETRIC, true),
     26|     ECDSA_P521_SHA512("SHA512withECDSA", Type.ASYMMETRIC, true),
     27| 
```
## S037 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:26
```
     23| 
     24|     ECDSA_P256_SHA256("SHA256withECDSA", Type.ASYMMETRIC, true),
     25|     ECDSA_P384_SHA384("SHA384withECDSA", Type.ASYMMETRIC, true),
>>   26|     ECDSA_P521_SHA512("SHA512withECDSA", Type.ASYMMETRIC, true),
     27| 
     28|     RSA_PSS_SHA256("RSASSA-PSS", Type.ASYMMETRIC, false),
     29|     RSA_PSS_SHA384("RSASSA-PSS", Type.ASYMMETRIC, false),
```
## S038 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:28
```
     25|     ECDSA_P384_SHA384("SHA384withECDSA", Type.ASYMMETRIC, true),
     26|     ECDSA_P521_SHA512("SHA512withECDSA", Type.ASYMMETRIC, true),
     27| 
>>   28|     RSA_PSS_SHA256("RSASSA-PSS", Type.ASYMMETRIC, false),
     29|     RSA_PSS_SHA384("RSASSA-PSS", Type.ASYMMETRIC, false),
     30|     RSA_PSS_SHA512("RSASSA-PSS", Type.ASYMMETRIC, false),
     31| 
```
## S039 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:30
```
     27| 
     28|     RSA_PSS_SHA256("RSASSA-PSS", Type.ASYMMETRIC, false),
     29|     RSA_PSS_SHA384("RSASSA-PSS", Type.ASYMMETRIC, false),
>>   30|     RSA_PSS_SHA512("RSASSA-PSS", Type.ASYMMETRIC, false),
     31| 
     32|     RSA_V1_5_SHA256("SHA256withRSA", Type.ASYMMETRIC, false),
     33|     RSA_V1_5_SHA384("SHA384withRSA", Type.ASYMMETRIC, false),
```
## S040 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:32
```
     29|     RSA_PSS_SHA384("RSASSA-PSS", Type.ASYMMETRIC, false),
     30|     RSA_PSS_SHA512("RSASSA-PSS", Type.ASYMMETRIC, false),
     31| 
>>   32|     RSA_V1_5_SHA256("SHA256withRSA", Type.ASYMMETRIC, false),
     33|     RSA_V1_5_SHA384("SHA384withRSA", Type.ASYMMETRIC, false),
     34|     RSA_V1_5_SHA512("SHA512withRSA", Type.ASYMMETRIC, false);
     35| 
```
## S041 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:33
```
     30|     RSA_PSS_SHA512("RSASSA-PSS", Type.ASYMMETRIC, false),
     31| 
     32|     RSA_V1_5_SHA256("SHA256withRSA", Type.ASYMMETRIC, false),
>>   33|     RSA_V1_5_SHA384("SHA384withRSA", Type.ASYMMETRIC, false),
     34|     RSA_V1_5_SHA512("SHA512withRSA", Type.ASYMMETRIC, false);
     35| 
     36|     public enum Type { SYMMETRIC, ASYMMETRIC }
```
## S042 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java:34
```
     31| 
     32|     RSA_V1_5_SHA256("SHA256withRSA", Type.ASYMMETRIC, false),
     33|     RSA_V1_5_SHA384("SHA384withRSA", Type.ASYMMETRIC, false),
>>   34|     RSA_V1_5_SHA512("SHA512withRSA", Type.ASYMMETRIC, false);
     35| 
     36|     public enum Type { SYMMETRIC, ASYMMETRIC }
     37| 
```
## S043 | QMIG-R04 SHA-1 | enkan/enkan :: enkan-repl-server/src/main/java/enkan/system/repl/websocket/WebSocketServer.java:183
```
    180| 
    181|     private static String computeAcceptKey(String wsKey) {
    182|         try {
>>  183|             MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
    184|             byte[] hash = sha1.digest((wsKey + WS_MAGIC_STRING).getBytes(StandardCharsets.UTF_8));
    185|             return Base64.getEncoder().encodeToString(hash);
    186|         } catch (NoSuchAlgorithmException e) {
```
## S044 | QMIG-R04 SHA-1 | enkan/enkan :: enkan-repl-server/src/main/java/enkan/system/repl/websocket/WebSocketServer.java:184
```
    181|     private static String computeAcceptKey(String wsKey) {
    182|         try {
    183|             MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
>>  184|             byte[] hash = sha1.digest((wsKey + WS_MAGIC_STRING).getBytes(StandardCharsets.UTF_8));
    185|             return Base64.getEncoder().encodeToString(hash);
    186|         } catch (NoSuchAlgorithmException e) {
    187|             throw new RuntimeException("SHA-1 not available", e);
```
## S045 | QMIG-R05 MD5 | enkan/enkan :: enkan-web/src/main/java/enkan/web/collection/Headers.java:21
```
     18|  * @author kawasima
     19|  */
     20| public class Headers extends Parameters {
>>   21|     private static final Map<String, String> KEYWORDS = Stream.of("CSP", "ATT", "WAP", "IP", "HTTP", "CPU", "DNT", "SSL", "UA", "TE", "WWW", "XSS", "MD5")
     22|             .collect(Collectors.toMap(k -> k, k -> k));
     23| 
     24|     private static final Pattern HYPHEN = Pattern.compile("-");
```
## S046 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/jwt/JwsAlgorithm.java:28
```
     25|     PS384("PS384", CryptoAlgorithm.RSA_PSS_SHA384),
     26|     PS512("PS512", CryptoAlgorithm.RSA_PSS_SHA512),
     27| 
>>   28|     ES256("ES256", CryptoAlgorithm.ECDSA_P256_SHA256),
     29|     ES384("ES384", CryptoAlgorithm.ECDSA_P384_SHA384),
     30|     ES512("ES512", CryptoAlgorithm.ECDSA_P521_SHA512),
     31| 
```
## S047 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/jwt/JwsAlgorithm.java:30
```
     27| 
     28|     ES256("ES256", CryptoAlgorithm.ECDSA_P256_SHA256),
     29|     ES384("ES384", CryptoAlgorithm.ECDSA_P384_SHA384),
>>   30|     ES512("ES512", CryptoAlgorithm.ECDSA_P521_SHA512),
     31| 
     32|     EdDSA("EdDSA", CryptoAlgorithm.ED25519);
     33| 
```
## S048 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:19
```
     16| 
     17|     ED25519("ed25519", CryptoAlgorithm.ED25519),
     18| 
>>   19|     ECDSA_P256_SHA256("ecdsa-p256-sha256", CryptoAlgorithm.ECDSA_P256_SHA256),
     20|     ECDSA_P384_SHA384("ecdsa-p384-sha384", CryptoAlgorithm.ECDSA_P384_SHA384),
     21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
     22| 
```
## S049 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:20
```
     17|     ED25519("ed25519", CryptoAlgorithm.ED25519),
     18| 
     19|     ECDSA_P256_SHA256("ecdsa-p256-sha256", CryptoAlgorithm.ECDSA_P256_SHA256),
>>   20|     ECDSA_P384_SHA384("ecdsa-p384-sha384", CryptoAlgorithm.ECDSA_P384_SHA384),
     21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
     22| 
     23|     RSA_PSS_SHA256("rsa-pss-sha256", CryptoAlgorithm.RSA_PSS_SHA256),
```
## S050 | QMIG-R10 ECDSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:21
```
     18| 
     19|     ECDSA_P256_SHA256("ecdsa-p256-sha256", CryptoAlgorithm.ECDSA_P256_SHA256),
     20|     ECDSA_P384_SHA384("ecdsa-p384-sha384", CryptoAlgorithm.ECDSA_P384_SHA384),
>>   21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
     22| 
     23|     RSA_PSS_SHA256("rsa-pss-sha256", CryptoAlgorithm.RSA_PSS_SHA256),
     24|     RSA_PSS_SHA384("rsa-pss-sha384", CryptoAlgorithm.RSA_PSS_SHA384),
```
## S051 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:23
```
     20|     ECDSA_P384_SHA384("ecdsa-p384-sha384", CryptoAlgorithm.ECDSA_P384_SHA384),
     21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
     22| 
>>   23|     RSA_PSS_SHA256("rsa-pss-sha256", CryptoAlgorithm.RSA_PSS_SHA256),
     24|     RSA_PSS_SHA384("rsa-pss-sha384", CryptoAlgorithm.RSA_PSS_SHA384),
     25|     RSA_PSS_SHA512("rsa-pss-sha512", CryptoAlgorithm.RSA_PSS_SHA512),
     26| 
```
## S052 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:24
```
     21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
     22| 
     23|     RSA_PSS_SHA256("rsa-pss-sha256", CryptoAlgorithm.RSA_PSS_SHA256),
>>   24|     RSA_PSS_SHA384("rsa-pss-sha384", CryptoAlgorithm.RSA_PSS_SHA384),
     25|     RSA_PSS_SHA512("rsa-pss-sha512", CryptoAlgorithm.RSA_PSS_SHA512),
     26| 
     27|     RSA_V1_5_SHA256("rsa-v1_5-sha256", CryptoAlgorithm.RSA_V1_5_SHA256),
```
## S053 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:27
```
     24|     RSA_PSS_SHA384("rsa-pss-sha384", CryptoAlgorithm.RSA_PSS_SHA384),
     25|     RSA_PSS_SHA512("rsa-pss-sha512", CryptoAlgorithm.RSA_PSS_SHA512),
     26| 
>>   27|     RSA_V1_5_SHA256("rsa-v1_5-sha256", CryptoAlgorithm.RSA_V1_5_SHA256),
     28|     RSA_V1_5_SHA384("rsa-v1_5-sha384", CryptoAlgorithm.RSA_V1_5_SHA384),
     29|     RSA_V1_5_SHA512("rsa-v1_5-sha512", CryptoAlgorithm.RSA_V1_5_SHA512);
     30| 
```
## S054 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:28
```
     25|     RSA_PSS_SHA512("rsa-pss-sha512", CryptoAlgorithm.RSA_PSS_SHA512),
     26| 
     27|     RSA_V1_5_SHA256("rsa-v1_5-sha256", CryptoAlgorithm.RSA_V1_5_SHA256),
>>   28|     RSA_V1_5_SHA384("rsa-v1_5-sha384", CryptoAlgorithm.RSA_V1_5_SHA384),
     29|     RSA_V1_5_SHA512("rsa-v1_5-sha512", CryptoAlgorithm.RSA_V1_5_SHA512);
     30| 
     31|     private final String sfName;
```
## S055 | QMIG-R08 RSA (legacy API) | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java:29
```
     26| 
     27|     RSA_V1_5_SHA256("rsa-v1_5-sha256", CryptoAlgorithm.RSA_V1_5_SHA256),
     28|     RSA_V1_5_SHA384("rsa-v1_5-sha384", CryptoAlgorithm.RSA_V1_5_SHA384),
>>   29|     RSA_V1_5_SHA512("rsa-v1_5-sha512", CryptoAlgorithm.RSA_V1_5_SHA512);
     30| 
     31|     private final String sfName;
     32|     private final CryptoAlgorithm crypto;
```
## S056 | QMIG-R04 SHA-1 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/AirPlayAuth.java:120
```
    117| 
    118|         final SRP6ClientSession srp6ClientSession = new AppleSRP6ClientSessionImpl();
    119|         srp6ClientSession.step1(clientId, pin);
>>  120|         srp6ClientSession.step2(SRP6CryptoParams.getInstance(2048, "SHA-1"), BigIntegerUtils.bigIntegerFromBytes(pairSetupPin1Response.SALT), BigIntegerUtils.bigIntegerFromBytes(pairSetupPin1Response.PK));
    121| 
    122|         PairSetupPin2Response pairSetupPin2Response = doPairSetupPin2(socket, BigIntegerUtils.bigIntegerToBytes(srp6ClientSession.getPublicClientValue()), BigIntegerUtils.bigIntegerToBytes(srp6ClientSession.getClientEvid
    123| 
```
## S057 | QMIG-R04 SHA-1 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/webos/lgcast/common/utils/AppUtil.java:135
```
    132|             Signature[] signatures = (packageInfo != null) ? packageInfo.signatures : new Signature[0];
    133| 
    134|             for (Signature signature : signatures) {
>>  135|                 java.security.MessageDigest md = java.security.MessageDigest.getInstance((algorithm == null) ? "SHA-1" : algorithm);
    136|                 md.update(signature.toByteArray());
    137|                 return md.digest();
    138|             }
```
## S058 | QMIG-R08 RSA (legacy API) | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/ssl/KeyStoreManager.java:124
```
    121|     }
    122| 
    123|     private void createIdentity(KeyStore keyStore, String str, String str2) throws GeneralSecurityException {
>>  124|         KeyPair generateKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
    125|         try {
    126|             keyStore.setKeyEntry(str, generateKeyPair.getPrivate(), null, new Certificate[]{SslUtil.generateX509V3Certificate(generateKeyPair, getCertificateName(str2))});
    127|         } catch (IllegalArgumentException unused) {
```
## S059 | QMIG-R08 RSA (legacy API) | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/ssl/SslUtil.java:122
```
    119| 		certGen.setNotAfter(expiryDate);
    120| 		certGen.setSubjectDN(dnName); // note: same as issuer
    121| 		certGen.setPublicKey(pair.getPublic());
>>  122| 		certGen.setSignatureAlgorithm("SHA256WithRSAEncryption");
    123| 
    124| 		// This method is deprecated, but Android Eclair does not provide the
    125| 		// generate() methods.
```
## S060 | QMIG-R08 RSA (legacy API) | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/ssl/SslUtil.java:166
```
    163| 		certGen.setNotBefore(notBefore);
    164| 		certGen.setNotAfter(notAfter);
    165| 		certGen.setPublicKey(pair.getPublic());
>>  166| 		certGen.setSignatureAlgorithm("SHA256WithRSAEncryption");
    167| 
    168| 		// For self-signed certificates, OpenSSL 0.9.6 has specific requirements
    169| 		// about certificate and extension content. Quoting the `man verify`:
```
## S061 | QMIG-R12 AES-CBC | marcocorvi/topodroid :: src/com/topodroid/util/TDKey.java:49
```
     46|     SecretKey sk = (SecretKey)key_store.getKey( GEMINI_KEY_ALIAS, null );
     47| 
     48|     // TDLog.v("Encrypting <" + plain + ">" );
>>   49|     Cipher cipher = Cipher.getInstance( "AES/CBC/PKCS7Padding" );
     50|     cipher.init( Cipher.ENCRYPT_MODE, sk );
     51|     byte[] iv = cipher.getIV();
     52|     byte[] enc = cipher.doFinal( plain.getBytes("UTF-8") );
```
## S062 | QMIG-R12 AES-CBC | marcocorvi/topodroid :: src/com/topodroid/util/TDKey.java:68
```
     65|     checkKey( key_store );
     66|     SecretKey sk = (SecretKey)key_store.getKey( GEMINI_KEY_ALIAS, null );
     67| 
>>   68|     Cipher cipher = Cipher.getInstance( "AES/CBC/PKCS7Padding" );
     69|     IvParameterSpec spec = new IvParameterSpec( iv );
     70|     cipher.init( Cipher.DECRYPT_MODE, sk, spec );
     71|     return new String( cipher.doFinal( enc ), "UTF-8" );
```
## S063 | QMIG-R02 ECDSA-P256 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:94
```
     91| 
     92| 
     93| def ec_curve_from_name(name: str) -> EllipticCurve:
>>   94|     if name == "P-256":
     95|         return ec.SECP256R1()
     96|     elif name == "P-384":
     97|         return ec.SECP384R1()
```
## S064 | QMIG-R02 ECDSA-P256 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:95
```
     92| 
     93| def ec_curve_from_name(name: str) -> EllipticCurve:
     94|     if name == "P-256":
>>   95|         return ec.SECP256R1()
     96|     elif name == "P-384":
     97|         return ec.SECP384R1()
     98|     else:
```
## S065 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:96
```
     93| def ec_curve_from_name(name: str) -> EllipticCurve:
     94|     if name == "P-256":
     95|         return ec.SECP256R1()
>>   96|     elif name == "P-384":
     97|         return ec.SECP384R1()
     98|     else:
     99|         raise ValueError(f"Unsupported EC curve: {name}")
```
## S066 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:97
```
     94|     if name == "P-256":
     95|         return ec.SECP256R1()
     96|     elif name == "P-384":
>>   97|         return ec.SECP384R1()
     98|     else:
     99|         raise ValueError(f"Unsupported EC curve: {name}")
    100| 
```
## S067 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:106
```
    103|     if isinstance(curve, ec.SECP256R1):
    104|         return ("P-256", P256)
    105|     elif isinstance(curve, ec.SECP384R1):
>>  106|         return ("P-384", P384)
    107|     else:
    108|         raise ValueError(f"Unsupported EC curve: {curve}")
    109| 
```
## S068 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:112
```
    109| 
    110| 
    111| def generate_rsa_keypair() -> Tuple[Pem, Pem]:
>>  112|     priv = rsa.generate_private_key(
    113|         public_exponent=RECOMMENDED_RSA_PUBLIC_EXPONENT,
    114|         key_size=2048,
    115|     )
```
## S069 | QMIG-R01 RSA-2048 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:114
```
    111| def generate_rsa_keypair() -> Tuple[Pem, Pem]:
    112|     priv = rsa.generate_private_key(
    113|         public_exponent=RECOMMENDED_RSA_PUBLIC_EXPONENT,
>>  114|         key_size=2048,
    115|     )
    116|     pub = priv.public_key()
    117|     priv_pem = priv.private_bytes(
```
## S070 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:127
```
    124| 
    125| 
    126| def generate_ec_keypair(curve_name: str) -> Tuple[Pem, Pem]:
>>  127|     priv = ec.generate_private_key(curve=ec_curve_from_name(curve_name))
    128|     pub = priv.public_key()
    129|     priv_pem = priv.private_bytes(
    130|         Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
```
## S071 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:157
```
    154|     *,
    155|     ec_curve: Optional[str] = None,
    156| ) -> Tuple[str, str]:
>>  157|     if kty == "rsa":
    158|         return generate_rsa_keypair()
    159|     elif kty == "ec":
    160|         return generate_ec_keypair(ec_curve or "P-256")
```
## S072 | QMIG-R02 ECDSA-P256 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:160
```
    157|     if kty == "rsa":
    158|         return generate_rsa_keypair()
    159|     elif kty == "ec":
>>  160|         return generate_ec_keypair(ec_curve or "P-256")
    161|     elif kty == "ed25519":
    162|         return generate_ed25519_keypair()
    163|     else:
```
## S073 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:273
```
    270| def get_priv_key_type(priv_pem: str) -> str:
    271|     key = load_pem_private_key(priv_pem.encode("ascii"), None)
    272|     if isinstance(key, RSAPrivateKey):
>>  273|         return "rsa"
    274|     elif isinstance(key, EllipticCurvePrivateKey):
    275|         return "ec"
    276|     elif isinstance(key, Ed25519PrivateKey):
```
## S074 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:284
```
    281| def get_pub_key_type(pub_pem: str) -> str:
    282|     key = load_pem_public_key(pub_pem.encode("ascii"))
    283|     if isinstance(key, RSAPublicKey):
>>  284|         return "rsa"
    285|     elif isinstance(key, EllipticCurvePublicKey):
    286|         return "ec"
    287|     elif isinstance(key, Ed25519PublicKey):
```
## S075 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:370
```
    367| 
    368| def create_jwks(cert_pem: str, kid: str):
    369|     der_b64 = base64.b64encode(cert_pem_to_der(cert_pem)).decode("ascii")
>>  370|     return {"keys": [{"kty": "RSA", "kid": kid, "x5c": [der_b64]}]}
    371| 
    372| 
    373| def default_algorithm_for_key(key) -> str:
```
## S076 | QMIG-R08 RSA (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py:518
```
    515|             return base64.urlsafe_b64encode(b).decode("ascii")
    516| 
    517|         jwk = {
>>  518|             "kty": "RSA",
    519|             "n": encode_pub_num_jwk(pub_nums.n),
    520|             "e": encode_pub_num_jwk(pub_nums.e),
    521|         }
```
## S077 | QMIG-R02 ECDSA-P256 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/verify.py:149
```
    146| 
    147|         # Map COSE curve to cryptography curve
    148|         curve_map = {
>>  149|             P256: SECP256R1(),
    150|             P384: SECP384R1(),
    151|             P521: SECP521R1(),
    152|         }
```
## S078 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/verify.py:150
```
    147|         # Map COSE curve to cryptography curve
    148|         curve_map = {
    149|             P256: SECP256R1(),
>>  150|             P384: SECP384R1(),
    151|             P521: SECP521R1(),
    152|         }
    153| 
```
## S079 | QMIG-R09 EC (legacy API) | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/verify.py:151
```
    148|         curve_map = {
    149|             P256: SECP256R1(),
    150|             P384: SECP384R1(),
>>  151|             P521: SECP521R1(),
    152|         }
    153| 
    154|         curve = curve_map.get(cose_key.crv)  # type: ignore[attr-defined] # CodeQL [SM04458] The curve_map is using the approved cryptographic curves P256, P384, and P521. Anything other than it will be rejected and not 
```
## S080 | QMIG-R02 ECDSA-P256 | philterd/philter :: src/main/java/ai/philterd/philter/config/ApiDocumentationConfig.java:99
```
     96|                             "changes", new ArraySchema().items(change))));
     97|             // A JSON Web Key (RFC 7517) for the P-256 key Philter signs with.
     98|             final Schema<?> jwk = object("kid", new StringSchema(), "kty", new StringSchema().example("EC"),
>>   99|                     "crv", new StringSchema().example("P-256"), "x", new StringSchema(), "y", new StringSchema());
    100|             response(op(api, "/api/signing-key", "get"), "200", "Active public signing key.",
    101|                     content("application/json", object("keyId", new StringSchema(), "pem", new StringSchema(),
    102|                             "jwk", jwk, "fingerprint", new StringSchema())));
```
## S081 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/mongodb/MongoImport.java:574
```
    571|         for (final Document key : keys.find()) {
    572|             final String keyId = key.getString("key_id");
    573|             try {
>>  574|                 KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
    575|                         SigningKeyDocuments.publicPartFromDocument(key).getPublicKeyEncoded()));
    576|             } catch (final Exception ex) {
    577|                 problems.add("The public half of signing key " + keyId + " cannot be read: " + ex.getMessage());
```
## S082 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/mongodb/MongoImport.java:592
```
    589|         }
    590|         try {
    591|             final SigningKeyEntity entity = SigningKeyDocuments.fromDocument(key, encryptionService);
>>  592|             KeyFactory.getInstance("EC").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(entity.getPrivateKeyEncoded()));
    593|         } catch (final Exception ex) {
    594|             problems.add("The active signing key " + activeKeyId + " cannot be decrypted: " + ex.getMessage());
    595|         }
```
## S083 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/mongodb/MongoImport.java:704
```
    701|                 return null;
    702|             }
    703|             try {
>>  704|                 return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
    705|                         SigningKeyDocuments.publicPartFromDocument(key).getPublicKeyEncoded()));
    706|             } catch (final Exception ex) {
    707|                 return null;
```
## S084 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:211
```
    208|             return null;
    209|         }
    210|         try {
>>  211|             return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    212|         } catch (final Exception e) {
    213|             LOGGER.warn("Stored signing key {} could not be read.", keyId, e);
    214|             return null;
```
## S085 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:220
```
    217| 
    218|     private ActiveKey generateAndPersist() {
    219|         try {
>>  220|             final KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    221|             kpg.initialize(new ECGenParameterSpec("secp256r1"));
    222|             final KeyPair kp = kpg.generateKeyPair();
    223| 
```
## S086 | QMIG-R02 ECDSA-P256 | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:221
```
    218|     private ActiveKey generateAndPersist() {
    219|         try {
    220|             final KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
>>  221|             kpg.initialize(new ECGenParameterSpec("secp256r1"));
    222|             final KeyPair kp = kpg.generateKeyPair();
    223| 
    224|             final SigningKeyEntity entity = new SigningKeyEntity();
```
## S087 | QMIG-R09 EC (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:241
```
    238| 
    239|     private static KeyPair fromEntity(final SigningKeyEntity entity) {
    240|         try {
>>  241|             final KeyFactory kf = KeyFactory.getInstance("EC");
    242|             final PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(entity.getPrivateKeyEncoded()));
    243|             final PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(entity.getPublicKeyEncoded()));
    244|             return new KeyPair(publicKey, privateKey);
```
## S088 | QMIG-R02 ECDSA-P256 | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:268
```
    265|         // Derive Q = s * G using BouncyCastle's secp256r1 parameters (bcprov-jdk18on is already a dependency).
    266|         final ECPrivateKey ecPriv = (ECPrivateKey) privateKey;
    267|         final BigInteger s = ecPriv.getS();
>>  268|         final X9ECParameters x9 = CustomNamedCurves.getByName("secp256r1");
    269|         final org.bouncycastle.math.ec.ECPoint Q = x9.getG().multiply(s).normalize();
    270|         final BigInteger qx = Q.getAffineXCoord().toBigInteger();
    271|         final BigInteger qy = Q.getAffineYCoord().toBigInteger();
```
## S089 | QMIG-R04 SHA-1 | philterd/philter :: src/main/java/ai/philterd/philter/services/mfa/TotpService.java:40
```
     37| public class TotpService {
     38| 
     39|     private static final String ISSUER = "Philter";
>>   40|     private static final String HMAC_ALGORITHM = "HmacSHA1";
     41|     private static final long TIME_STEP_SECONDS = 30L;
     42|     private static final int DIGITS = 6;
     43|     /** How many adjacent 30-second windows on each side of "now" are accepted (clock-skew tolerance). */
```
## S090 | QMIG-R04 SHA-1 | philterd/philter :: src/main/java/ai/philterd/philter/services/mfa/TotpService.java:64
```
     61|         return "otpauth://totp/" + label
     62|                 + "?secret=" + secret
     63|                 + "&issuer=" + encode(ISSUER)
>>   64|                 + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + TIME_STEP_SECONDS;
     65|     }
     66| 
     67|     /** The code matched no step. */
```
## S091 | QMIG-R04 SHA-1 | philterd/philter :: src/main/java/ai/philterd/philter/services/mfa/TotpService.java:115
```
    112|     private String generateCode(final byte[] key, final long timeStep) {
    113|         try {
    114|             final byte[] data = ByteBuffer.allocate(Long.BYTES).putLong(timeStep).array();
>>  115|             final Mac mac = Mac.getInstance(HMAC_ALGORITHM);
    116|             mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
    117|             final byte[] hash = mac.doFinal(data);
    118|             final int offset = hash[hash.length - 1] & 0x0F;
```
## S092 | QMIG-R10 ECDSA (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/services/signing/SigningService.java:95
```
     92| 
     93|         final String signingInput = header + "." + payload;
     94| 
>>   95|         final Signature signer = Signature.getInstance("SHA256withECDSA");
     96|         signer.initSign(key.privateKey());
     97|         signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
     98|         final byte[] derSig = signer.sign();
```
## S093 | QMIG-R10 ECDSA (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/services/signing/SigningService.java:118
```
    115|         // One read: taken separately, a rotation between them stamps the wrong id.
    116|         final SigningKeyDataService.SigningKey key = signingKeyDataService.currentSigningKey();
    117| 
>>  118|         final Signature signer = Signature.getInstance("SHA256withECDSA");
    119|         signer.initSign(key.privateKey());
    120|         signer.update(entryHash.getBytes(StandardCharsets.UTF_8));
    121| 
```
## S094 | QMIG-R10 ECDSA (legacy API) | philterd/philter :: src/main/java/ai/philterd/philter/services/signing/SigningService.java:149
```
    146|             return false;
    147|         }
    148|         try {
>>  149|             final Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
    150|             verifier.initVerify(publicKey);
    151|             verifier.update(entryHash.getBytes(StandardCharsets.UTF_8));
    152|             return verifier.verify(Base64.getUrlDecoder().decode(signature));
```
## S095 | QMIG-R02 ECDSA-P256 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/ClassicalRetry.java:74
```
     71|  */
     72| final class ClassicalRetry implements Interceptor, EventListener.Factory {
     73|     /** The groups of the retry: the hybrid one left out, the classical ones in the same order. */
>>   74|     static final String[] CLASSICAL_GROUPS = { "X25519", "P-256", "P-384" };
     75| 
     76|     /** At most this many hosts are remembered; the oldest goes first. */
     77|     static final int MAX_HOSTS = 256;
```
## S096 | QMIG-R09 EC (legacy API) | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/ClassicalRetry.java:74
```
     71|  */
     72| final class ClassicalRetry implements Interceptor, EventListener.Factory {
     73|     /** The groups of the retry: the hybrid one left out, the classical ones in the same order. */
>>   74|     static final String[] CLASSICAL_GROUPS = { "X25519", "P-256", "P-384" };
     75| 
     76|     /** At most this many hosts are remembered; the oldest goes first. */
     77|     static final int MAX_HOSTS = 256;
```
## S097 | QMIG-R05 MD5 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/DavAuth.java:302
```
    299|             if (realm == null || nonce == null || nonce.isEmpty()) return null;
    300|             if (realm.indexOf('\uFFFD') >= 0 || nonce.indexOf('\uFFFD') >= 0 || (opaque != null && opaque.indexOf('\uFFFD') >= 0)) return null;
    301|             String name = p.get("algorithm");
>>  302|             String algorithm = (name == null ? "md5" : name).toLowerCase(Locale.ROOT);
    303|             boolean sess = algorithm.endsWith("-sess");
    304|             if (sess) algorithm = algorithm.substring(0, algorithm.length() - 5);
    305|             switch (algorithm) {
```
## S098 | QMIG-R05 MD5 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/DavAuth.java:306
```
    303|             boolean sess = algorithm.endsWith("-sess");
    304|             if (sess) algorithm = algorithm.substring(0, algorithm.length() - 5);
    305|             switch (algorithm) {
>>  306|                 case "md5": algorithm = "MD5"; break;
    307|                 case "sha-256": algorithm = "SHA-256"; break;
    308|                 case "sha-512-256": algorithm = "SHA-512-256"; break;
    309|                 default: return null;
```
## S099 | QMIG-R02 ECDSA-P256 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/TlsProvider.java:61
```
     58|      * than left to the library's default, so that an update of it or a
     59|      * {@code jdk.tls.namedGroups} property cannot change what goes out.
     60|      */
>>   61|     static final String[] NAMED_GROUPS = { "X25519MLKEM768", "X25519", "P-256", "P-384" };
     62| 
     63|     /** The socket factory chosen, and why. */
     64|     static final class Choice {
```
## S100 | QMIG-R09 EC (legacy API) | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/TlsProvider.java:61
```
     58|      * than left to the library's default, so that an update of it or a
     59|      * {@code jdk.tls.namedGroups} property cannot change what goes out.
     60|      */
>>   61|     static final String[] NAMED_GROUPS = { "X25519MLKEM768", "X25519", "P-256", "P-384" };
     62| 
     63|     /** The socket factory chosen, and why. */
     64|     static final class Choice {
```
