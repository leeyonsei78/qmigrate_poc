# Recall review sheet (primary) — seed 20261231, pool 1587 files, sample 100

## R001 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/jcajce/JcePBEKeyEncryptionMethodGenerator.java | 241 lines | kw_lines=11 | findings=[]
```
      8| 
      9| import javax.crypto.BadPaddingException;
>>   10| import javax.crypto.Cipher;
     11| import javax.crypto.IllegalBlockSizeException;
     12| import javax.crypto.SecretKey;
   ---
     46| 
     47|     /**
>>   48|      * Create a PBE encryption method generator using the default SHA-1 digest and the default S2K
     49|      * count for key generation.
     50|      *
   ---
     70| 
     71|     /**
>>   72|      * Create a PBE encryption method generator using the default SHA-1 digest calculator and a S2K
     73|      * count other than the default for key generation.
     74|      *
   ---
    143|         {
    144|             String cName = PGPUtil.getSymmetricCipherName(encAlgorithm);
>>  145|             Cipher c = helper.createCipher(cName + "/CFB/NoPadding");
    146|             SecretKey sKey = new SecretKeySpec(key, PGPUtil.getSymmetricCipherName(encAlgorithm));
    147|             c.init(Cipher.ENCRYPT_MODE, sKey, new IvParameterSpec(new byte[c.getBlockSize()]));
   ---
    148| 
    149|             return c.doFinal(sessionInfo, 0, sessionInfo.length);
   ---
    178|         String algorithm = getBaseAEADAlgorithm(kekAlgorithm);
    179| 
>>  180|         Cipher aeadCipher = createAEADCipher(algorithm, aeadAlgorithm);
    181| 
    182|         try
   ---
    183|         {
>>  184|             aeadCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, algorithm), new AEADParameterSpec(iv, 128, info));
    185|             int outLen = aeadCipher.getOutputSize(sessionKey.length);
    186|             byte[] eskAndTag = new byte[outLen];
   ---
    212|             || encAlgorithm == SymmetricKeyAlgorithmTags.AES_256)
    213|         {
>>  214|             return "AES";
    215|         }
    216|         else if (encAlgorithm == SymmetricKeyAlgorithmTags.CAMELLIA_128
   ---
    220|             return "Camellia";
    221|         }
>>  222|         throw new PGPException("AEAD only supported for AES and Camellia based algorithms");
    223|     }
    224| 
   ---
>>  225|     private Cipher createAEADCipher(String algorithm, int aeadAlgorithm)
    226|         throws PGPException
    227|     {
   ---
>>  228|         // Block Cipher must work on 16 byte blocks
    229|         switch (aeadAlgorithm)
    230|         {
   ---
```
## R002 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/jcajce/JcePBESecretKeyEncryptorBuilder.java | 178 lines | kw_lines=6 | findings=[]
```
      7| 
      8| import javax.crypto.BadPaddingException;
>>    9| import javax.crypto.Cipher;
     10| import javax.crypto.IllegalBlockSizeException;
     11| import javax.crypto.spec.IvParameterSpec;
   ---
     41| 
     42|     /**
>>   43|      * Create a builder which will make encryptors using the passed in digest calculator. If a MD5 calculator is
     44|      * passed in the builder will assume the encryptors are for use with version 3 keys.
     45|      *
   ---
     54|     /**
     55|      * Create an SecretKeyEncryptorBuilder with the S2k count different to the default of 0x60, and the S2K digest
>>   56|      * different from SHA-1.
     57|      *
     58|      * @param encAlgorithm encryption algorithm to use.
   ---
    109|         return new PBESecretKeyEncryptor(encAlgorithm, s2kDigestCalculator, s2kCount, random, passPhrase)
    110|         {
>>  111|             private Cipher c;
    112|             private byte[] iv;
    113| 
   ---
    119|                     c = helper.createCipher(PGPUtil.getSymmetricCipherName(this.encAlgorithm) + "/CFB/NoPadding");
    120| 
>>  121|                     c.init(Cipher.ENCRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(this.encAlgorithm, key), this.random);
    122| 
    123|                     iv = c.getIV();
   ---
    146|                     c = helper.createCipher(PGPUtil.getSymmetricCipherName(this.encAlgorithm) + "/CFB/NoPadding");
    147| 
>>  148|                     c.init(Cipher.ENCRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(this.encAlgorithm, key), new IvParameterSpec(iv));
    149| 
    150|                     this.iv = iv;
   ---
```
## R003 | jvdsn/crypto-attacks :: shared/small_roots/howgrave_graham.py | 40 lines | kw_lines=1 | findings=[]
```
      9|     """
     10|     Computes small modular roots of a univariate polynomial.
>>   11|     More information: May A., "New RSA Vulnerabilities Using Lattice Reduction Methods" (Section 3.2)
     12|     :param f: the polynomial
     13|     :param N: the modulus
   ---
```
## R004 | hierynomus/sshj :: src/main/java/com/hierynomus/sshj/transport/cipher/ChachaPolyCiphers.java | 56 lines | kw_lines=3 | findings=[]
```
     16| package com.hierynomus.sshj.transport.cipher;
     17| 
>>   18| import net.schmizz.sshj.transport.cipher.Cipher;
     19| 
     20| public class ChachaPolyCiphers {
   ---
     25| 
     26|     public static class Factory
>>   27|             implements net.schmizz.sshj.common.Factory.Named<Cipher> {
     28| 
     29|         private final int authSize;
   ---
     40| 
     41|         @Override
>>   42|         public Cipher create() {
     43|             return new ChachaPolyCipher(authSize, keySize / 8, cipher);
     44|         }
   ---
```
## R005 | Legrandin/pycryptodome :: lib/Crypto/Cipher/_mode_eax.py | 433 lines | kw_lines=3 | findings=[]
```
     16| from binascii import unhexlify
     17| 
>>   18| from Crypto.Cipher._state_machine import Method
     19| from Crypto.Hash import CMAC
     20| from Crypto.Random import get_random_bytes
   ---
    400|     Args:
    401|         factory (module):
>>  402|             A symmetric cipher module from `Crypto.Cipher` (like
    403|             `Crypto.Cipher.AES`).
    404| 
   ---
    405|     Keyword Args:
   ---
```
## R006 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/keystore/bcfks/BcFKSKeyStoreSpi.java | 2249 lines | kw_lines=21 | findings=[]
```
     39| 
     40| import javax.crypto.BadPaddingException;
>>   41| import javax.crypto.Cipher;
     42| import javax.crypto.IllegalBlockSizeException;
     43| import javax.crypto.Mac;
   ---
    129|     static
    130|     {
>>  131|         // Note: AES handled inline
    132|         oidMap.put("DESEDE", OIWObjectIdentifiers.desEDE);
    133|         oidMap.put("TRIPLEDES", OIWObjectIdentifiers.desEDE);
   ---
    134|         oidMap.put("TDEA", OIWObjectIdentifiers.desEDE);
>>  135|         oidMap.put("HMACSHA1", PKCSObjectIdentifiers.id_hmacWithSHA1);
    136|         oidMap.put("HMACSHA224", PKCSObjectIdentifiers.id_hmacWithSHA224);
    137|         oidMap.put("HMACSHA256", PKCSObjectIdentifiers.id_hmacWithSHA256);
   ---
    158|         oidMap.put("ARIA.256", NSRIObjectIdentifiers.id_aria256_cbc);
    159| 
>>  160|         publicAlgMap.put(PKCSObjectIdentifiers.rsaEncryption, "RSA");
    161|         publicAlgMap.put(X9ObjectIdentifiers.id_ecPublicKey, "EC");
    162|         publicAlgMap.put(OIWObjectIdentifiers.elGamalAlgorithm, "DH");
   ---
    452|                     if (storeEncryptionAlgorithm.equals(NISTObjectIdentifiers.id_aes256_CCM))
    453|                     {
>>  454|                         Cipher c = createCipher("AES/CCM/NoPadding", keyBytes);
    455| 
    456|                         byte[] encryptedKey = c.doFinal(encodedKey);
   ---
    464|                     else
    465|                     {
>>  466|                         Cipher c = createCipher("AESKWP", keyBytes);
    467| 
    468|                         byte[] encryptedKey = c.doFinal(encodedKey);
   ---
    519|                     if (storeEncryptionAlgorithm.equals(NISTObjectIdentifiers.id_aes256_CCM))
    520|                     {
>>  521|                         Cipher c = createCipher("AES/CCM/NoPadding", keyBytes);
    522| 
    523|                         byte[] encryptedKey = c.doFinal(plaintext);
   ---
    531|                     else
    532|                     {
>>  533|                         Cipher c = createCipher("AESKWP", keyBytes);
    534| 
    535|                         byte[] encryptedKey = c.doFinal(plaintext);
   ---
    577|                     SecretKeyData secKeyData;
    578| 
>>  579|                     if (keyAlg.indexOf("AES") > -1)
    580|                     {
    581|                         secKeyData = new SecretKeyData(NISTObjectIdentifiers.aes, encodedKey);
   ---
    606|                     if (storeEncryptionAlgorithm.equals(NISTObjectIdentifiers.id_aes256_CCM))
    607|                     {
>>  608|                         Cipher c = createCipher("AES/CCM/NoPadding", keyBytes);
    609| 
    610|                         byte[] encryptedKey = c.doFinal(plaintext);
   ---
    618|                     else
    619|                     {
>>  620|                         Cipher c = createCipher("AESKWP", keyBytes);
    621| 
    622|                         byte[] encryptedKey = c.doFinal(plaintext);
   ---
    648|     }
    649| 
>>  650|     private Cipher createCipher(String algorithm, byte[] keyBytes)
    651|         throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException, NoSuchProviderException
    652|     {
   ---
>>  653|         Cipher c = helper.createCipher(algorithm);
    654| 
    655|         c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"));
   ---
    656| 
    657|         return c;
   ---
   1344|             if (storeEncryptionAlgorithm.equals(NISTObjectIdentifiers.id_aes256_CCM))
   1345|             {
>> 1346|                 Cipher c = createCipher("AES/CCM/NoPadding", keyBytes);
   1347| 
   1348|                 byte[] encOut = c.doFinal(storeData.getEncoded());
   ---
   1356|             else
   1357|             {
>> 1358|                 Cipher c = createCipher("AESKWP", keyBytes);
   1359| 
   1360|                 byte[] encOut = c.doFinal(storeData.getEncoded());
   ---
   1778|         try
   1779|         {
>> 1780|             Cipher c;
   1781|             AlgorithmParameters algParams;
   1782|             if (algId.getAlgorithm().equals(NISTObjectIdentifiers.id_aes256_CCM))
   ---
   1783|             {
>> 1784|                 c = helper.createCipher("AES/CCM/NoPadding");
   1785|                 algParams = helper.createAlgorithmParameters("CCM");
   1786| 
   ---
   1801|             keyBytes = generateKey(pbes2Parameters.getKeyDerivationFunc(), purpose, ((password != null) ? password : new char[0]), 32, legacyScryptParallelization);
   1802| 
>> 1803|             c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), algParams);
   1804| 
   1805|             byte[] rv = c.doFinal(encryptedData);
   ---
   1832|             if (sigAlg == BCFKSLoadStoreParameter.SignatureAlgorithm.SHA512withECDSA)
   1833|             {
>> 1834|                 return new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA512);
   1835|             }
   1836|             else if (sigAlg == BCFKSLoadStoreParameter.SignatureAlgorithm.SHA3_512withECDSA)
   ---
   1837|             {
>> 1838|                 return new AlgorithmIdentifier(NISTObjectIdentifiers.id_ecdsa_with_sha3_512);
   1839|             }
   1840|         }
   ---
```
## R007 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/bc/RFC6637KDFCalculator.java | 132 lines | kw_lines=1 | findings=[]
```
     57|      *
     58|      * @param algorithm    The algorithm to use for key derivation, such as SHA256 or SHA512.
>>   59|      * @param keyAlgorithm The key algorithm identifier, representing AES-128 or AES-256.
     60|      * @param prepend      The bytes to prepend before deriving the key, which should include:
     61|      *                     - 32/56 octets of the ephemeral X25519 or X448 public key
   ---
```
## R008 | jvdsn/crypto-attacks :: shared/small_roots/ernst.py | 146 lines | kw_lines=2 | findings=[]
```
     11|     """
     12|     Computes small integer roots of a trivariate polynomial.
>>   13|     More information: Ernst M. et al., "Partial Key Exposure Attacks on RSA Up to Full Size Exponents" (Section 4.1.1)
     14|     :param f: the polynomial
     15|     :param m: the parameter m
   ---
     79|     """
     80|     Computes small integer roots of a trivariate polynomial.
>>   81|     More information: Ernst M. et al., "Partial Key Exposure Attacks on RSA Up to Full Size Exponents" (Section 4.1.2)
     82|     :param f: the polynomial
     83|     :param m: the parameter m
   ---
```
## R009 | apache/ofbiz-framework :: framework/entityext/src/main/java/org/apache/ofbiz/entityext/data/EntityDataServices.java | 622 lines | kw_lines=1 | findings=[]
```
    505|     /**
    506|      * Implements the {@code reencryptPrivateKeys} service: re-encrypts every key in {@code EntityKeyStore}, decrypting
>>  507|      * it with {@code oldKey} and encrypting it with {@code newKey} (both Base64 AES keys), then clears all entity
    508|      * caches. A missing {@code oldKey} means the stored keys are not encrypted; a missing {@code newKey} stores them
    509|      * unencrypted. Requires the {@code ENTITY_MAINT} permission.
   ---
```
## R010 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/impl/bc/BcTlsRSAPSSSigner.java | 59 lines | kw_lines=1 | findings=[]
```
     29|         {
     30|             throw new IllegalArgumentException(
>>   31|                 "'signatureScheme' " + SignatureScheme.getText(signatureScheme) + " is not RSA/PSS");
     32|         }
     33| 
   ---
```
## R011 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cms/CMSAlgorithm.java | 137 lines | kw_lines=2 | findings=[]
```
    104|     public static final ASN1ObjectIdentifier  RSA_KEM = PKCSObjectIdentifiers.id_rsa_KEM;
    105| 
>>  106|     public static final ASN1ObjectIdentifier  SHA1 = OIWObjectIdentifiers.idSHA1.intern();
    107|     public static final ASN1ObjectIdentifier  SHA224 = NISTObjectIdentifiers.id_sha224.intern();
    108|     public static final ASN1ObjectIdentifier  SHA256 = NISTObjectIdentifiers.id_sha256.intern();
   ---
    109|     public static final ASN1ObjectIdentifier  SHA384 = NISTObjectIdentifiers.id_sha384.intern();
    110|     public static final ASN1ObjectIdentifier  SHA512 = NISTObjectIdentifiers.id_sha512.intern();
>>  111|     public static final ASN1ObjectIdentifier  MD5 = PKCSObjectIdentifiers.md5.intern();
    112|     public static final ASN1ObjectIdentifier  GOST3411 = CryptoProObjectIdentifiers.gostR3411.intern();
    113|     public static final ASN1ObjectIdentifier  GOST3411_2012_256 = RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256.intern();
   ---
```
## R012 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/snova/SnovaPrivateKeyParameters.java | 130 lines | kw_lines=5 | findings=[]
```
     71|             byte[] pk = publicKey.getEncoded();
     72|             if (!holdsHashOf(privateKey, pk)
>>   73|                 || !Arrays.constantTimeAreEqual(SnovaKeyPairGenerator.derivePublicKey(parameters, privateKey), pk))
     74|             {
     75|                 throw new IllegalArgumentException("'publicKey' is not the public key of 'privateKey'");
   ---
    104|         if (publicKey == null)
    105|         {
>>  106|             byte[] pk = SnovaKeyPairGenerator.derivePublicKey(parameters, privateKey);
    107|             if (!holdsHashOf(privateKey, pk))
    108|             {
   ---
    122|     private static boolean holdsHashOf(byte[] privateKey, byte[] pk)
    123|     {
>>  124|         byte[] pkHash = new byte[SnovaKeyPairGenerator.publicKeyHashLength];
    125|         SnovaKeyPairGenerator.hashPublicKey(pk, pkHash, 0);
    126| 
   ---
    127|         int hashOff = SnovaKeyPairGenerator.publicSeedLength + SnovaKeyPairGenerator.privateSeedLength;
   ---
    128|         return Arrays.constantTimeAreEqual(pkHash.length, pkHash, 0, privateKey, hashOff);
    129|     }
   ---
```
## R013 | pyca/cryptography :: src/cryptography/hazmat/primitives/ciphers/algorithms.py | 140 lines | kw_lines=5 | findings=[]
```
     34| 
     35| 
>>   36| class AES(BlockCipherAlgorithm):
     37|     name = "AES"
     38|     block_size = 128
   ---
     39|     # 512 added to support AES-256-XTS, which uses 512-bit keys
   ---
     40|     key_sizes = frozenset([128, 192, 256, 512])
     41| 
   ---
     49| 
     50| class AES128(BlockCipherAlgorithm):
>>   51|     name = "AES"
     52|     block_size = 128
     53|     key_sizes = frozenset([128])
   ---
     59| 
     60| class AES256(BlockCipherAlgorithm):
>>   61|     name = "AES"
     62|     block_size = 128
     63|     key_sizes = frozenset([256])
   ---
```
## R014 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/modes/CFBBlockCipher.java | 287 lines | kw_lines=1 | findings=[]
```
      9| 
     10| /**
>>   11|  * implements a Cipher-FeedBack (CFB) mode on top of a simple cipher.
     12|  */
     13| public class CFBBlockCipher
   ---
```
## R015 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/kems/frodo/FrodoMatrixGenerator.java | 102 lines | kw_lines=2 | findings=[]
```
     10|  * Generation of the public matrix A for the standardised FrodoKEM parameter sets
     11|  * (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14). Two variants are defined: the SHAKE128 variant
>>   12|  * (Clause 14.5.8.3, OIDs {@code id-kem-frodokem*-shake}) and the AES-128 variant
     13|  * (OIDs {@code id-kem-frodokem*-aes}, {@code 1.0.18033.2.2.7.5}-{@code .8}).
     14|  */
   ---
     71|         short[] genMatrix(byte[] seed, int seedOff, int seedLen)
     72|         {
>>   73|             // Generate matrix A using AES-128 (FrodoKEM specification, Algorithm 7).
     74|             short[] A = new short[n * n];
     75|             byte[] b = new byte[16];
   ---
```
## R016 | Legrandin/pycryptodome :: lib/Crypto/Cipher/_mode_xts.py | 265 lines | kw_lines=10 | findings=[]
```
     14| 
     15| from Crypto import MessageTooLongError
>>   16| from Crypto.Cipher._state_machine import Method
     17| from Crypto.Util._raw_api import (
     18|     SmartPointer,
   ---
     30| 
     31| raw_xts_lib = load_pycryptodome_raw_lib(
>>   32|     "Crypto.Cipher._raw_xts",
     33|     """
     34|                     int XTS_start_operation(void *cipher,
   ---
     77|         Args:
     78|             factory (module):
>>   79|                 The underlying block cipher, a module from ``Crypto.Cipher``.
     80|             key (bytes/bytearray/memoryview):
     81|                 The two AES keys, concatenated.
   ---
     82|             tweak (bytes/bytearray/memoryview):
     83|                 The 16-byte tweak of the data unit.
   ---
     84|             use_aesni (bool):
>>   85|                 Whether the AES instructions of the CPU can be used.
     86|         """
     87| 
   ---
     88|         if len(key) not in (32, 64):
>>   89|             raise ValueError("Incorrect key length for AES-XTS (%d bytes)" % len(key))
     90| 
     91|         half = len(key) // 2
   ---
     94|         # With two equal keys, XTS loses its security properties
     95|         if compare_digest(key_1, key_2):
>>   96|             raise ValueError("The two halves of an AES-XTS key must be different")
     97| 
     98|         if not is_buffer(tweak):
   ---
    237|     Args:
    238|         factory (module):
>>  239|             The underlying block cipher, a module from ``Crypto.Cipher``.
    240| 
    241|     Keyword Args:
   ---
    242|         key (bytes/bytearray/memoryview):
>>  243|             The two AES keys, concatenated (32 or 64 bytes).
    244|         tweak (bytes/bytearray/memoryview):
    245|             The 16-byte tweak of the data unit.
   ---
    246|         use_aesni (bool):
>>  247|             Whether the AES instructions of the CPU can be used.
    248|     """
    249| 
   ---
```
## R017 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/bc/BcPublicKeyDataDecryptorFactory.java | 502 lines | kw_lines=1 | findings=[]
```
    284|      * The decryption procedure of RFC 9980 sec. 4.2.4: parse ecdhCipherText || mlkemCipherText || len ||
    285|      * [symAlgId] || C, decapsulate both components, recombine the key shares into the KEK (sec. 4.2.1) and
>>  286|      * unwrap the session key with AES-256 key wrap. For a v3 packet the symmetric algorithm MUST be AES and
    287|      * the unwrapped key length MUST match it (sec. 4.3.1).
    288|      */
   ---
```
## R018 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/tsp/cms/TimeStampDataUtil.java | 268 lines | kw_lines=2 | findings=[]
```
    244|     {
    245|         TimeStampTokenInfo info = timeStampToken.getTimeStampInfo();
>>  246|         byte[] tsrMessageDigest = info.getMessageImprintDigest();
    247| 
    248|         if (!Arrays.areEqual(digest, tsrMessageDigest))
   ---
    249|         {
    250|             throw new ImprintDigestInvalidException("hash calculated is different from MessageImprintDigest found in TimeStampToken", timeStampToken);
   ---
```
## R019 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/x509/X509Util.java | 404 lines | kw_lines=21 | findings=[]
```
     70|         algorithms.put("RIPEMD256WITHRSAENCRYPTION", TeleTrusTObjectIdentifiers.rsaSignatureWithripemd256);
     71|         algorithms.put("RIPEMD256WITHRSA", TeleTrusTObjectIdentifiers.rsaSignatureWithripemd256);
>>   72|         algorithms.put("SHA1WITHDSA", X9ObjectIdentifiers.id_dsa_with_sha1);
     73|         algorithms.put("DSAWITHSHA1", X9ObjectIdentifiers.id_dsa_with_sha1);
     74|         algorithms.put("SHA224WITHDSA", NISTObjectIdentifiers.dsa_with_sha224);
   ---
     75|         algorithms.put("SHA256WITHDSA", NISTObjectIdentifiers.dsa_with_sha256);
   ---
     76|         algorithms.put("SHA384WITHDSA", NISTObjectIdentifiers.dsa_with_sha384);
     77|         algorithms.put("SHA512WITHDSA", NISTObjectIdentifiers.dsa_with_sha512);
>>   78|         algorithms.put("SHA1WITHECDSA", X9ObjectIdentifiers.ecdsa_with_SHA1);
     79|         algorithms.put("ECDSAWITHSHA1", X9ObjectIdentifiers.ecdsa_with_SHA1);
     80|         algorithms.put("SHA224WITHECDSA", X9ObjectIdentifiers.ecdsa_with_SHA224);
   ---
     81|         algorithms.put("SHA256WITHECDSA", X9ObjectIdentifiers.ecdsa_with_SHA256);
   ---
     82|         algorithms.put("SHA384WITHECDSA", X9ObjectIdentifiers.ecdsa_with_SHA384);
   ---
     83|         algorithms.put("SHA512WITHECDSA", X9ObjectIdentifiers.ecdsa_with_SHA512);
   ---
     84|         algorithms.put("GOST3411WITHGOST3410", CryptoProObjectIdentifiers.gostR3411_94_with_gostR3410_94);
   ---
     85|         algorithms.put("GOST3411WITHGOST3410-94", CryptoProObjectIdentifiers.gostR3411_94_with_gostR3410_94);
   ---
     89| 
     90|         //
>>   91|         // According to RFC 3279, the ASN.1 encoding SHALL (id-dsa-with-sha1) or MUST (ecdsa-with-SHA*) omit the parameters field. 
     92|         // The parameters field SHALL be NULL for RSA based signature algorithms.
     93|         //
   ---
     94|         noParams.add(X9ObjectIdentifiers.ecdsa_with_SHA1);
   ---
     95|         noParams.add(X9ObjectIdentifiers.ecdsa_with_SHA224);
     96|         noParams.add(X9ObjectIdentifiers.ecdsa_with_SHA256);
   ---
     97|         noParams.add(X9ObjectIdentifiers.ecdsa_with_SHA384);
   ---
     98|         noParams.add(X9ObjectIdentifiers.ecdsa_with_SHA512);
   ---
     99|         noParams.add(X9ObjectIdentifiers.id_dsa_with_sha1);
   ---
    100|         noParams.add(OIWObjectIdentifiers.dsaWithSHA1);
   ---
    101|         noParams.add(NISTObjectIdentifiers.dsa_with_sha224);
   ---
    102|         noParams.add(NISTObjectIdentifiers.dsa_with_sha256);
   ---
    113|         // explicit params
    114|         //
>>  115|         AlgorithmIdentifier sha1AlgId = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE);
    116|         params.put("SHA1WITHRSAANDMGF1", creatPSSParams(sha1AlgId, 20));
    117| 
   ---
    189|         throws NoSuchAlgorithmException
    190|     {
>>  191|         return Signature.getInstance(algorithm);
    192|     }
    193| 
   ---
    199|         if (provider != null)
    200|         {
>>  201|             return Signature.getInstance(algorithm, provider);
    202|         }
    203|         else
   ---
    204|         {
>>  205|             return Signature.getInstance(algorithm);
    206|         }
    207|     }
   ---
```
## R020 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/pqc/jcajce/provider/ntru/NTRUCipherSpi.java | 320 lines | kw_lines=6 | findings=[]
```
     11| 
     12| import javax.crypto.BadPaddingException;
>>   13| import javax.crypto.Cipher;
     14| import javax.crypto.CipherSpi;
     15| import javax.crypto.IllegalBlockSizeException;
   ---
    129|         {
    130|             // TODO: default should probably use shake.
>>  131|             kemParameterSpec = new KEMParameterSpec("AES-KWP");
    132|         }
    133|         else
   ---
    141|         }
    142| 
>>  143|         if (opmode == Cipher.WRAP_MODE)
    144|         {
    145|             if (key instanceof BCNTRUPublicKey)
   ---
    153|             }
    154|         }
>>  155|         else if (opmode == Cipher.UNWRAP_MODE)
    156|         {
    157|             if (key instanceof BCNTRUPrivateKey)
   ---
    166|         else
    167|         {
>>  168|             throw new InvalidParameterException("Cipher only valid for wrapping/unwrapping");
    169|         }
    170|     }
   ---
    273|     {
    274|         // TODO: add support for other types.
>>  275|         if (wrappedKeyType != Cipher.SECRET_KEY)
    276|         {
    277|             throw new InvalidKeyException("only SECRET_KEY supported");
   ---
```
## R021 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/impl/jcajce/JcaTlsCryptoProvider.java | 214 lines | kw_lines=5 | findings=[]
```
      3| import java.security.DigestException;
      4| import java.security.GeneralSecurityException;
>>    5| import java.security.MessageDigest;
      6| import java.security.Provider;
      7| import java.security.SecureRandom;
   ---
    102|                 else
    103|                 {
>>  104|                     random = SecureRandom.getInstance("DEFAULT", helper.createMessageDigest("SHA-512").getProvider());
    105|                 }
    106|             }
   ---
    143|             throws GeneralSecurityException
    144|         {
>>  145|             super(new NonceEntropySourceSpi(random, helper.createMessageDigest("SHA-512")), random.getProvider());
    146|         }
    147| 
   ---
    150|         {
    151|             private final SecureRandom source;
>>  152|             private final MessageDigest digest;
    153| 
    154|             private final byte[] seed;
   ---
    155|             private final byte[] state;
    156| 
>>  157|             NonceEntropySourceSpi(SecureRandom source, MessageDigest digest)
    158|             {
    159|                 this.source = source;
   ---
```
## R022 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/PGPSignature.java | 1204 lines | kw_lines=4 | findings=[]
```
    526|     private static boolean isForbiddenPQCBindingHash(int hashAlgorithm)
    527|     {
>>  528|         return hashAlgorithm == HashAlgorithmTags.MD5
    529|             || hashAlgorithm == HashAlgorithmTags.SHA1
    530|             || hashAlgorithm == HashAlgorithmTags.RIPEMD160;
   ---
    531|     }
   ---
    575|             && isForbiddenPQCBindingHash(getHashAlgorithm()))
    576|         {
>>  577|             // RFC 9980 sec. 7.2: a subkey binding signature over a PQ(/T) key MUST NOT be made with MD5, SHA-1 or
    578|             // RIPEMD-160 and a receiving implementation MUST treat such a signature as invalid
    579|             return false;
   ---
    838|         if (sigValues != null)
    839|         {
>>  840|             if (sigValues.length == 1)    // an RSA signature
    841|             {
    842|                 signature = BigIntegers.asUnsignedByteArray(sigValues[0].getValue());
   ---
```
## R023 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cms/jcajce/JceCMSMacCalculatorBuilder.java | 224 lines | kw_lines=3 | findings=[]
```
     26|  * Builder for the MAC calculator of a CMS AuthenticatedData message.
     27|  * <p>
>>   28|  * Prefer an HMAC, such as {@code PKCSObjectIdentifiers.id_hmacWithSHA256}, or KMAC. The CBC-MACs
     29|  * named by {@link org.bouncycastle.cms.CMSAlgorithm#DES_EDE3_CBC} and
     30|  * {@link org.bouncycastle.cms.CMSAlgorithm#RC2_CBC} are kept for compatibility: they produce a
   ---
     97|      * Provide a set of algorithm parameters for the content MAC calculator to use.
     98|      * <p>
>>   99|      * For a CBC-MAC (des-ede3-cbc or rc2-cbc) parameters carrying a non-zero IV can only be used for
    100|      * a message with authenticated attributes, which bind the content; without them the generator
    101|      * refuses the IV, as it is not covered by the MAC.
   ---
    149|                 if (CMSAlgorithm.DES_EDE3_CBC.equals(macOID) || CMSAlgorithm.RC2_CBC.equals(macOID))
    150|                 {
>>  151|                     // a CBC-MAC IV is not covered by the MAC when authAttrs are absent (RFC 5652 sec. 9.2), so start from zero
    152|                     params = createZeroIVParameters(macOID, encKey);
    153|                 }
   ---
```
## R024 | bcgit/bc-java :: prov/src/main/jdk1.1/org/bouncycastle/jcajce/util/DefaultJcaJceHelper.java | 130 lines | kw_lines=16 | findings=[]
```
      5| import java.security.InvalidAlgorithmParameterException;
      6| import java.security.KeyFactory;
>>    7| import java.security.KeyPairGenerator;
      8| import java.security.KeyStore;
      9| import java.security.KeyStoreException;
   ---
>>   10| import java.security.MessageDigest;
     11| import java.security.NoSuchAlgorithmException;
     12| import java.security.SecureRandom;
   ---
     19| import java.security.cert.CertificateFactory;
     20| 
>>   21| import javax.crypto.Cipher;
     22| import javax.crypto.ExemptionMechanism;
     23| import javax.crypto.KeyAgreement;
   ---
     24| import javax.crypto.KeyGenerator;
     25| import javax.crypto.Mac;
   ---
     37|     implements JcaJceHelper
     38| {
>>   39|     public Cipher createCipher(
     40|         String algorithm)
     41|         throws NoSuchAlgorithmException, NoSuchPaddingException
   ---
     42|     {
>>   43|         return Cipher.getInstance(algorithm);
     44|     }
     45| 
   ---
     50|     }
     51| 
>>   52|     public KeyAgreement createKeyAgreement(String algorithm)
     53|         throws NoSuchAlgorithmException
     54|     {
   ---
>>   55|         return KeyAgreement.getInstance(algorithm);
     56|     }
     57| 
   ---
     86|     }
     87| 
>>   88|     public KeyPairGenerator createKeyPairGenerator(String algorithm)
     89|         throws NoSuchAlgorithmException
     90|     {
   ---
>>   91|         return KeyPairGenerator.getInstance(algorithm);
     92|     }
     93| 
   ---
>>   94|     /** @deprecated Use createMessageDigest instead */
     95|     public MessageDigest createDigest(String algorithm)
     96|         throws NoSuchAlgorithmException
   ---
     97|     {
   ---
>>   98|         return MessageDigest.getInstance(algorithm);
     99|     }
    100| 
   ---
>>  101|     public MessageDigest createMessageDigest(String algorithm)
    102|         throws NoSuchAlgorithmException
    103|     {
   ---
>>  104|         return MessageDigest.getInstance(algorithm);
    105|     }
    106| 
   ---
    108|         throws NoSuchAlgorithmException
    109|     {
>>  110|         return Signature.getInstance(algorithm);
    111|     }
    112| 
   ---
```
## R025 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/hpke/DHKEM.java | 492 lines | kw_lines=16 | findings=[]
```
      5| 
      6| import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
>>    7| import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
      8| import org.bouncycastle.crypto.CryptoServicesRegistrar;
      9| import org.bouncycastle.crypto.RawAgreement;
   ---
     12| import org.bouncycastle.crypto.agreement.X448Agreement;
     13| import org.bouncycastle.crypto.ec.CustomNamedCurves;
>>   14| import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
     15| import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
     16| import org.bouncycastle.crypto.generators.X448KeyPairGenerator;
   ---
     17| import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
   ---
     18| import org.bouncycastle.crypto.params.ECDomainParameters;
   ---
     37| 
     38| /**
>>   39|  * The Diffie-Hellman-based KEMs registered by RFC 9180 &sect;7.1: DHKEM(P-256, HKDF-SHA256),
     40|  * DHKEM(P-384, HKDF-SHA384), DHKEM(P-521, HKDF-SHA512), DHKEM(X25519, HKDF-SHA256),
     41|  * DHKEM(X448, HKDF-SHA512). Concrete {@link KEM} subclass selected by the {@code kemId}
   ---
     45|     extends KEM
     46| {
>>   47|     private AsymmetricCipherKeyPairGenerator kpGen;
     48| 
     49|     private RawAgreement rawAgreement;
   ---
     68|         case HPKE.kem_P256_SHA256:
     69|             this.hkdf = new HKDF(HPKE.kdf_HKDF_SHA256);
>>   70|             domainParams = getDomainParameters("P-256");
     71|             rawAgreement = new ECDHCRawAgreement();
     72|             bitmask = (byte)0xff;
   ---
     75|             Nenc = 65;
     76| 
>>   77|             this.kpGen = new ECKeyPairGenerator();
     78|             this.kpGen.init(new ECKeyGenerationParameters(domainParams, getSecureRandom()));
     79| 
   ---
     88|             Nenc = 97;
     89| 
>>   90|             this.kpGen = new ECKeyPairGenerator();
     91|             this.kpGen.init(new ECKeyGenerationParameters(domainParams, getSecureRandom()));
     92| 
   ---
    101|             Nenc = 133;
    102| 
>>  103|             this.kpGen = new ECKeyPairGenerator();
    104|             this.kpGen.init(new ECKeyGenerationParameters(domainParams, getSecureRandom()));
    105| 
   ---
    112|             Nenc = 32;
    113| 
>>  114|             this.kpGen = new X25519KeyPairGenerator();
    115|             this.kpGen.init(new X25519KeyGenerationParameters(getSecureRandom()));
    116| 
   ---
    123|             Nenc = 56;
    124| 
>>  125|             this.kpGen = new X448KeyPairGenerator();
    126|             this.kpGen.init(new X448KeyGenerationParameters(getSecureRandom()));
    127| 
   ---
    140|         case HPKE.kem_P521_SHA512:
    141|             /*
>>  142|              * RFC 9180 7.1.1. For P-256, P-384, and P-521, the SerializePublicKey() function of the KEM performs
    143|              * the uncompressed Elliptic-Curve-Point-to-Octet-String conversion according to [SECG].
    144|              */
   ---
    162|         {
    163|             /*
>>  164|              * RFC 9180 7.1.2. For P-256, P-384, and P-521, the SerializePrivateKey() function of the KEM
    165|              * performs the Field-Element-to-Octet-String conversion according to [SECG].
    166|              */
   ---
    214|         case HPKE.kem_P521_SHA512:
    215|             /*
>>  216|              * RFC 9180 7.1.1. For P-256, P-384, and P-521 [..]. DeserializePublicKey() performs the
    217|              * uncompressed Octet-String-to-Elliptic-Curve-Point conversion.
    218|              */
   ---
    257|         case HPKE.kem_P521_SHA512:
    258|             /*
>>  259|              * RFC 9180 7.1.2. For P-256, P-384, and P-521 [..]. DeserializePrivateKey() performs the Octet-
    260|              * String-to-Field-Element conversion according to [SECG].
    261|              */
   ---
```
## R026 | bcgit/bc-java :: prov/src/main/jdk1.3/org/bouncycastle/jcajce/provider/asymmetric/mldsa/MLDSAKeyPairGeneratorSpi.java | 264 lines | kw_lines=14 | findings=[]
```
     16| import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
     17| import org.bouncycastle.crypto.CryptoServicesRegistrar;
>>   18| import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
     19| import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
     20| import org.bouncycastle.crypto.params.MLDSAParameters;
   ---
     41|  * </p>
     42|  */
>>   43| public class MLDSAKeyPairGeneratorSpi
     44|     extends java.security.KeyPairGenerator
     45| {
   ---
     46|     private final MLDSAParameters mldsaParameters;
   ---
     47|     MLDSAKeyGenerationParameters param;
>>   48|     MLDSAKeyPairGenerator engine = new MLDSAKeyPairGenerator();
     49| 
     50|     boolean initialised = false;
   ---
     51| 
>>   52|     public MLDSAKeyPairGeneratorSpi(String name)
     53|     {
     54|         super(name);
   ---
     56|     }
     57| 
>>   58|     protected MLDSAKeyPairGeneratorSpi(MLDSAParameterSpec paramSpec)
     59|     {
     60|         super(Strings.toUpperCase(paramSpec.getName()));
   ---
    184| 
    185|     public static class Pure
>>  186|         extends MLDSAKeyPairGeneratorSpi
    187|     {
    188|         public Pure()
   ---
    194| 
    195|     public static class MLDSA44
>>  196|         extends MLDSAKeyPairGeneratorSpi
    197|     {
    198|         public MLDSA44()
   ---
    204| 
    205|     public static class MLDSA65
>>  206|         extends MLDSAKeyPairGeneratorSpi
    207|     {
    208|         public MLDSA65()
   ---
    214| 
    215|     public static class MLDSA87
>>  216|         extends MLDSAKeyPairGeneratorSpi
    217|     {
    218|         public MLDSA87()
   ---
    224| 
    225|     public static class Hash
>>  226|         extends MLDSAKeyPairGeneratorSpi
    227|     {
    228|         public Hash()
   ---
    234| 
    235|     public static class MLDSA44withSHA512
>>  236|         extends MLDSAKeyPairGeneratorSpi
    237|     {
    238|         public MLDSA44withSHA512()
   ---
    244| 
    245|     public static class MLDSA65withSHA512
>>  246|         extends MLDSAKeyPairGeneratorSpi
    247|     {
    248|         public MLDSA65withSHA512()
   ---
    254| 
    255|     public static class MLDSA87withSHA512
>>  256|         extends MLDSAKeyPairGeneratorSpi
    257|     {
    258|         public MLDSA87withSHA512()
   ---
```
## R027 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/prng/drbg/Utils.java | 103 lines | kw_lines=1 | findings=[]
```
     13|     static
     14|     {
>>   15|         maxSecurityStrengths.put("SHA-1", Integers.valueOf(128));
     16| 
     17|         maxSecurityStrengths.put("SHA-224", Integers.valueOf(192));
   ---
```
## R028 | apache/ofbiz-framework :: framework/base/src/main/java/org/apache/ofbiz/base/secret/SecretProvider.java | 113 lines | kw_lines=1 | findings=[]
```
     39|  * <h2>Optional client-side encryption ({@code ENC(...)})</h2>
     40|  * <p>Any provider implementation may store secret values wrapped in
>>   41|  * {@code ENC(<base64>)} to add a client-side AES-256-GCM encryption layer on
     42|  * top of whatever the remote vault already provides. Call
     43|  * {@code ConfigCryptoUtil.decryptIfEncrypted()} on the raw value returned by
   ---
```
## R029 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/pqc/jcajce/provider/NH.java | 32 lines | kw_lines=2 | findings=[]
```
     21|         {
     22|             provider.addAlgorithm("KeyFactory.NH", PREFIX + "NHKeyFactorySpi");
>>   23|             provider.addAlgorithm("KeyPairGenerator.NH", PREFIX + "NHKeyPairGeneratorSpi");
     24| 
     25|             provider.addAlgorithm("KeyAgreement.NH", PREFIX + "KeyAgreementSpi");
   ---
     26| 
     27|             AsymmetricKeyInfoConverter keyFact = new NHKeyFactorySpi();
   ---
```
## R030 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/modes/EAXBlockCipher.java | 458 lines | kw_lines=1 | findings=[]
```
    151|         byte[] tag = new byte[blockSize];
    152| 
>>  153|         // Key reuse implemented in CBC mode of underlying CMac
    154|         mac.init(keyParam);
    155| 
   ---
```
## R031 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/signers/lms/HSSSignature.java | 147 lines | kw_lines=2 | findings=[]
```
     53|                 for (int t = 0; t < signedPubKeys.length; t++)
     54|                 {
>>   55|                     signedPubKeys[t] = new LMSSignedPubKey(LMSSignature.getInstance(src), LMSPublicKeyParameters.getInstance(src));
     56|                 }
     57|             }
   ---
>>   58|             LMSSignature sig = LMSSignature.getInstance(src);
     59| 
     60|             return new HSSSignature(lminus, signedPubKeys, sig);
   ---
```
## R032 | bcgit/bc-java :: prov/src/main/jdk1.3/org/bouncycastle/jce/provider/JCESecretKeyFactory.java | 557 lines | kw_lines=26 | findings=[]
```
    288|        public PBEWithMD5AndDES()
    289|        {
>>  290|            super("PBEwithMD5andDES", null, true, PKCS5S1, MD5, 64, 64);
    291|        }
    292|    }
   ---
    300|        public PBEWithMD5AndRC2()
    301|        {
>>  302|            super("PBEwithMD5andRC2", null, true, PKCS5S1, MD5, 64, 64);
    303|        }
    304|    }
   ---
    312|        public PBEWithSHA1AndDES()
    313|        {
>>  314|            super("PBEwithSHA1andDES", null, true, PKCS5S1, SHA1, 64, 64);
    315|        }
    316|    }
   ---
    324|        public PBEWithSHA1AndRC2()
    325|        {
>>  326|            super("PBEwithSHA1andRC2", null, true, PKCS5S1, SHA1, 64, 64);
    327|        }
    328|    }
   ---
    329| 
    330|    /**
>>  331|     * PBEWithSHAAnd3-KeyTripleDES-CBC
    332|     */
    333|    static public class PBEWithSHAAndDES3Key
   ---
    336|        public PBEWithSHAAndDES3Key()
    337|        {
>>  338|            super("PBEwithSHAandDES3Key-CBC", PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC, true, PKCS12, SHA1, 192, 64);
    339|        }
    340|    }
   ---
    341| 
    342|    /**
>>  343|     * PBEWithSHAAnd2-KeyTripleDES-CBC
    344|     */
    345|    static public class PBEWithSHAAndDES2Key
   ---
    348|        public PBEWithSHAAndDES2Key()
    349|        {
>>  350|            super("PBEwithSHAandDES2Key-CBC", PKCSObjectIdentifiers.pbeWithSHAAnd2_KeyTripleDES_CBC, true, PKCS12, SHA1, 128, 64);
    351|        }
    352|    }
   ---
    353| 
    354|    /**
>>  355|     * PBEWithSHAAnd128BitRC2-CBC
    356|     */
    357|    static public class PBEWithSHAAnd128BitRC2
   ---
    360|        public PBEWithSHAAnd128BitRC2()
    361|        {
>>  362|            super("PBEwithSHAand128BitRC2-CBC", PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC, true, PKCS12, SHA1, 128, 64);
    363|        }
    364|    }
   ---
    365| 
    366|    /**
>>  367|     * PBEWithSHAAnd40BitRC2-CBC
    368|     */
    369|    static public class PBEWithSHAAnd40BitRC2
   ---
    372|        public PBEWithSHAAnd40BitRC2()
    373|        {
>>  374|            super("PBEwithSHAand40BitRC2-CBC", PKCSObjectIdentifiers.pbewithSHAAnd40BitRC2_CBC, true, PKCS12, SHA1, 40, 64);
    375|        }
    376|    }
   ---
    377| 
    378|    /**
>>  379|     * PBEWithSHAAndTwofish-CBC
    380|     */
    381|    static public class PBEWithSHAAndTwofish
   ---
    384|        public PBEWithSHAAndTwofish()
    385|        {
>>  386|            super("PBEwithSHAandTwofish-CBC", null, true, PKCS12, SHA1, 256, 128);
    387|        }
    388|    }
   ---
    396|        public PBEWithSHAAnd128BitRC4()
    397|        {
>>  398|            super("PBEWithSHAAnd128BitRC4", PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC4, true, PKCS12, SHA1, 128, 0);
    399|        }
    400|    }
   ---
    408|        public PBEWithSHAAnd40BitRC4()
    409|        {
>>  410|            super("PBEWithSHAAnd128BitRC4", PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC4, true, PKCS12, SHA1, 40, 0);
    411|        }
    412|    }
   ---
    432|        public PBEWithSHA()
    433|        {
>>  434|            super("PBEwithHmacSHA", null, false, PKCS12, SHA1, 160, 0);
    435|        }
    436|    }
   ---
    456|        public PBEWithSHAAnd128BitAESBC()
    457|        {
>>  458|            super("PBEWithSHA1And128BitAES-CBC-BC", null, true, PKCS12, SHA1, 128, 128);
    459|        }
    460|    }
   ---
    468|        public PBEWithSHAAnd192BitAESBC()
    469|        {
>>  470|            super("PBEWithSHA1And192BitAES-CBC-BC", null, true, PKCS12, SHA1, 192, 128);
    471|        }
    472|    }
   ---
    480|        public PBEWithSHAAnd256BitAESBC()
    481|        {
>>  482|            super("PBEWithSHA1And256BitAES-CBC-BC", null, true, PKCS12, SHA1, 256, 128);
    483|        }
    484|    }
   ---
    492|        public PBEWithSHA256And128BitAESBC()
    493|        {
>>  494|            super("PBEWithSHA256And128BitAES-CBC-BC", null, true, PKCS12, SHA256, 128, 128);
    495|        }
    496|    }
   ---
    504|        public PBEWithSHA256And192BitAESBC()
    505|        {
>>  506|            super("PBEWithSHA256And192BitAES-CBC-BC", null, true, PKCS12, SHA256, 192, 128);
    507|        }
    508|    }
   ---
    516|        public PBEWithSHA256And256BitAESBC()
    517|        {
>>  518|            super("PBEWithSHA256And256BitAES-CBC-BC", null, true, PKCS12, SHA256, 256, 128);
    519|        }
    520|    }
   ---
    528|        public PBEWithMD5And128BitAESCBCOpenSSL()
    529|        {
>>  530|            super("PBEWithMD5And128BitAES-CBC-OpenSSL", null, true, OPENSSL, MD5, 128, 128);
    531|        }
    532|    }
   ---
    540|        public PBEWithMD5And192BitAESCBCOpenSSL()
    541|        {
>>  542|            super("PBEWithMD5And128BitAES-CBC-OpenSSL", null, true, OPENSSL, MD5, 192, 128);
    543|        }
    544|    }
   ---
    552|        public PBEWithMD5And256BitAESCBCOpenSSL()
    553|        {
>>  554|            super("PBEWithMD5And128BitAES-CBC-OpenSSL", null, true, OPENSSL, MD5, 256, 128);
    555|        }
    556|    }
   ---
```
## R033 | Legrandin/pycryptodome :: lib/Crypto/Cipher/_mode_cbc.py | 295 lines | kw_lines=14 | findings=[]
```
      3| 
      4| """
>>    5| Ciphertext Block Chaining (CBC) mode.
      6| """
      7| 
   ---
     11| 
     12| __all__ = ["CbcMode"]
>>   13| from Crypto.Cipher._state_machine import Method
     14| from Crypto.Random import get_random_bytes
     15| from Crypto.Util._raw_api import (
   ---
     27| 
     28| raw_cbc_lib = load_pycryptodome_raw_lib(
>>   29|     "Crypto.Cipher._raw_cbc",
     30|     """
     31|                 int CBC_start_operation(void *cipher,
   ---
     47| 
     48| class CbcMode:
>>   49|     """*Cipher-Block Chaining (CBC)*.
     50| 
     51|     Each of the ciphertext blocks depends on the current
   ---
     60| 
     61|     def __init__(self, block_cipher: SmartPointer, iv: Buffer) -> None:
>>   62|         """Create a new block cipher, configured in CBC mode.
     63| 
     64|         Args:
   ---
     82|         )
     83|         if result:
>>   84|             raise ValueError("Error %d while instantiating the CBC mode" % result)
     85| 
     86|         # Ensure that object disposal of this Python object will (eventually)
   ---
    173|         if result:
    174|             if result == 3:
>>  175|                 raise ValueError("Data must be padded to %d byte boundary in CBC mode" % self.block_size)
    176|             raise ValueError("Error %d while encrypting in CBC mode" % result)
    177| 
   ---
    178|         if output is None:
   ---
    247|         if result:
    248|             if result == 3:
>>  249|                 raise ValueError("Data must be padded to %d byte boundary in CBC mode" % self.block_size)
    250|             raise ValueError("Error %d while decrypting in CBC mode" % result)
    251| 
   ---
    252|         if output is None:
   ---
    257| 
    258| def _create_cbc_cipher(factory, **kwargs):
>>  259|     """Instantiate a cipher object that performs CBC encryption/decryption.
    260| 
    261|     Args:
   ---
    262|         factory (module):
>>  263|             The underlying block cipher, a module from ``Crypto.Cipher``.
    264| 
    265|     Keyword Args:
   ---
    266|         iv (bytes/bytearray/memoryview):
>>  267|             The IV to use for CBC.
    268| 
    269|         IV (bytes/bytearray/memoryview):
   ---
    291| 
    292|     if kwargs:
>>  293|         raise TypeError("Unknown parameters for CBC: %s" % str(kwargs))
    294| 
    295|     return CbcMode(cipher_state, iv)
   ---
```
## R034 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/frodokem/FrodoKEMCipherSpi.java | 396 lines | kw_lines=6 | findings=[]
```
     11| 
     12| import javax.crypto.BadPaddingException;
>>   13| import javax.crypto.Cipher;
     14| import javax.crypto.CipherSpi;
     15| import javax.crypto.IllegalBlockSizeException;
   ---
    128|         if (paramSpec == null)
    129|         {
>>  130|             kemParameterSpec = new KTSParameterSpec.Builder("AES-KWP", 256).build();
    131|         }
    132|         else
   ---
    142|         }
    143| 
>>  144|         if (opmode == Cipher.WRAP_MODE)
    145|         {
    146|             if (key instanceof BCFrodoKEMPublicKey)
   ---
    154|             }
    155|         }
>>  156|         else if (opmode == Cipher.UNWRAP_MODE)
    157|         {
    158|             if (key instanceof BCFrodoKEMPrivateKey)
   ---
    167|         else
    168|         {
>>  169|             throw new InvalidParameterException("Cipher only valid for wrapping/unwrapping");
    170|         }
    171| 
   ---
    280|     {
    281|         // TODO: add support for other types.
>>  282|         if (wrappedKeyType != Cipher.SECRET_KEY)
    283|         {
    284|             throw new InvalidKeyException("only SECRET_KEY supported");
   ---
```
## R035 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/qruov/QRUOVPrivateKeyParameters.java | 36 lines | kw_lines=1 | findings=[]
```
      5| /**
      6|  * Lightweight private key parameters for QR-UOV. Wraps the raw encoded private
>>    7|  * key bytes produced by {@link QRUOVKeyPairGenerator} for the parameter set
      8|  * carried on the superclass.
      9|  */
   ---
```
## R036 | bcgit/bc-java :: core/src/main/jdk1.4/org/bouncycastle/crypto/threshold/Polynomial.java | 89 lines | kw_lines=1 | findings=[]
```
      2| 
      3| /**
>>    4|  * GF(256) arithmetic for Shamir secret splitting, over the AES (0x11b) or RSA (0x11d) reduction
      5|  * polynomial.
      6|  * <p>
   ---
```
## R037 | bcgit/bc-java :: pkix/src/main/jdk1.3/org/bouncycastle/eac/operator/jcajce/ProviderEACHelper.java | 23 lines | kw_lines=1 | findings=[]
```
     19|         throws NoSuchAlgorithmException, NoSuchProviderException
     20|     {
>>   21|         return Signature.getInstance(type, provider.getName());
     22|     }
     23| }
   ---
```
## R038 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/tsp/TimeStampTokenGenerator.java | 609 lines | kw_lines=4 | findings=[]
```
     59|  * <p>
     60|  * The signing certificate is bound into the token through a signing-certificate signed attribute. If a digest
>>   61|  * calculator based on SHA-1 is passed in the class supports the original {@code id-aa-signingCertificate}
     62|  * attribute (carrying an ESSCertID), otherwise it uses the {@code id-aa-signingCertificateV2} attribute
     63|  * (carrying an ESSCertIDv2) introduced for RFC 3161 by RFC 5816. In the event you need to pass both types,
   ---
    143|      * @param digestCalculator calculator for to use for digest of certificate.
    144|      * @param tsaPolicy tasPolicy to send.
>>  145|      * @throws IllegalArgumentException if calculator is not SHA-1 or there is no associated certificate for the signer,
    146|      * @throws TSPException if the signer certificate cannot be processed.
    147|      */
   ---
    165|      * @param tsaPolicy tasPolicy to send.
    166|      * @param isIssuerSerialIncluded should issuerSerial be included in the ESSCertIDs, true if yes, by default false.
>>  167|      * @throws IllegalArgumentException if calculator is not SHA-1 or there is no associated certificate for the signer,
    168|      * @throws TSPException if the signer certificate cannot be processed.
    169|      */
   ---
    205|             }
    206| 
>>  207|             if (OIWObjectIdentifiers.idSHA1.equals(digestAlgOid))
    208|             {
    209|                 final ESSCertID essCertID = new ESSCertID(certHash, issuerSerial);
   ---
```
## R039 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cms/jcajce/CMSUtils.java | 323 lines | kw_lines=13 | findings=[]
```
     13| import java.util.Map;
     14| 
>>   15| import javax.crypto.Cipher;
     16| import javax.crypto.spec.SecretKeySpec;
     17| 
   ---
     85|        wrapAlgNames.put(CMSAlgorithm.AES192_WRAP, "AESWRAP");
     86|        wrapAlgNames.put(CMSAlgorithm.AES256_WRAP, "AESWRAP");
>>   87|        wrapAlgNames.put(CMSAlgorithm.AES128_WRAP_PAD, "AES-KWP");
     88|        wrapAlgNames.put(CMSAlgorithm.AES192_WRAP_PAD, "AES-KWP");
     89|        wrapAlgNames.put(CMSAlgorithm.AES256_WRAP_PAD, "AES-KWP");
   ---
     90|     }
   ---
     91| 
   ---
     92|     static
     93|     {
>>   94|         asymmetricWrapperAlgNames.put(PKCSObjectIdentifiers.rsaEncryption, "RSA/ECB/PKCS1Padding");
     95|         asymmetricWrapperAlgNames.put(OIWObjectIdentifiers.elGamalAlgorithm, "Elgamal/ECB/PKCS1Padding");
     96|         asymmetricWrapperAlgNames.put(PKCSObjectIdentifiers.id_RSAES_OAEP, "RSA/ECB/OAEPPadding");
   ---
     97|         asymmetricWrapperAlgNames.put(CryptoProObjectIdentifiers.gostR3410_2001, "ECGOST3410");
     98|         asymmetricWrapperAlgNames.put(ISOIECObjectIdentifiers.id_kem_rsa, "RSA-KTS-KEM-KWS");
   ---
     99|     }
    100| 
   ---
    207|      * auth-enveloped content encryption algorithm.
    208|      * <p>
>>  209|      * ChaCha20Poly1305 always uses a 16 octet tag. AES-GCM and AES-CCM both carry their parameters as a
    210|      * SEQUENCE { nonce, ICVlen DEFAULT 12 }, so the tag length is read directly from the sequence rather
    211|      * than via GCMParameters.getInstance - the latter would reject anything below the RFC 5084 GCM minimum
   ---
    251|     }
    252| 
>>  253|     static Cipher createAsymmetricWrapper(JcaJceHelper helper, ASN1ObjectIdentifier algorithm, Map extraAlgNames)
    254|         throws OperatorCreationException
    255|     {
   ---
    272|                 try
    273|                 {
>>  274|                     // this is reversed as the Sun policy files now allow unlimited strength RSA
    275|                     return helper.createCipher(cipherName);
    276|                 }
   ---
    277|                 catch (NoSuchAlgorithmException e)
    278|                 {
>>  279|                     // try alternate for RSA
    280|                     if (cipherName.equals("RSA/ECB/PKCS1Padding"))
    281|                     {
   ---
    282|                         try
   ---
    283|                         {
>>  284|                             return helper.createCipher("RSA/NONE/PKCS1Padding");
    285|                         }
    286|                         catch (NoSuchAlgorithmException ex)
   ---
```
## R040 | Legrandin/pycryptodome :: lib/Crypto/Hash/__init__.py | 233 lines | kw_lines=7 | findings=[]
```
     23| 
     24| if TYPE_CHECKING:
>>   25|     from Crypto.Hash.SHA1 import SHA1Hash
     26|     from Crypto.Hash.SHA3_224 import SHA3_224_Hash
     27|     from Crypto.Hash.SHA3_256 import SHA3_256_Hash
   ---
     37|     "MD2",
     38|     "MD4",
>>   39|     "MD5",
     40|     "RIPEMD160",
     41|     "SHA1",
   ---
     42|     "SHA224",
     43|     "SHA256",
   ---
     70| 
     71| @overload
>>   72| def new(name: Literal["SHA1"]) -> SHA1Hash: ...
     73| 
     74| 
   ---
    186| 
    187|     name = name.upper()
>>  188|     if name in ("1.3.14.3.2.26", "SHA1", "SHA-1"):
    189|         from . import SHA1
    190| 
   ---
    191|         return SHA1.new()
   ---
    192|     if name in ("2.16.840.1.101.3.4.2.4", "SHA224", "SHA-224"):
    193|         from . import SHA224
   ---
```
## R041 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/HashAlgorithm.java | 93 lines | kw_lines=10 | findings=[]
```
      7| {
      8|     public static final short none = 0;
>>    9|     public static final short md5 = 1;
     10|     public static final short sha1 = 2;
     11|     public static final short sha224 = 3;
   ---
     12|     public static final short sha256 = 4;
   ---
     25|         case none:
     26|             return "none";
>>   27|         case md5:
     28|             return "md5";
     29|         case sha1:
   ---
     30|             return "sha1";
   ---
     31|         case sha224:
   ---
     32|             return "sha224";
   ---
     48|         switch (hashAlgorithm)
     49|         {
>>   50|         case md5:
     51|             return 16;
     52|         case sha1:
   ---
     53|             return 20;
     54|         case sha224:
   ---
     79|         switch (hashAlgorithm)
     80|         {
>>   81|         case md5:
     82|         case sha1:
     83|         case sha224:
   ---
     84|         case sha256:
   ---
```
## R042 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cert/RelatedCertificateTool.java | 288 lines | kw_lines=1 | findings=[]
```
    236|         {
    237|             // a verifier's verify() declares no checked exception, so one whose Signature refuses the
>>  238|             // signature bytes - a DSA or ECDSA signature that does not decode, say - reports it unchecked
    239|             throw Exceptions.ioException("unable to verify signature: " + e.getMessage(), e);
    240|         }
   ---
```
## R043 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/xwing/XWingKEMGenerator.java | 97 lines | kw_lines=2 | findings=[]
```
      8| import org.bouncycastle.crypto.agreement.X25519Agreement;
      9| import org.bouncycastle.crypto.digests.SHA3Digest;
>>   10| import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
     11| import org.bouncycastle.crypto.kems.MLKEMGenerator;
     12| import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
   ---
     55| 
     56|         // 2. Generate ephemeral X25519 key pair
>>   57|         X25519KeyPairGenerator xdhGen = new X25519KeyPairGenerator();
     58|         xdhGen.init(new X25519KeyGenerationParameters(random));
     59|         AsymmetricCipherKeyPair ephXdhKp = xdhGen.generateKeyPair();
   ---
```
## R044 | RsaCtfTool/RsaCtfTool :: src/RsaCtfTool/attacks/single_key/short_pad.py | 92 lines | kw_lines=2 | findings=[]
```
     71| 
     72|     def test(self):
>>   73|         from RsaCtfTool.lib.crypto_wrapper import RSA
     74|         p = 1000003
     75|         q = 1000033
   ---
     76|         n = p * q
     77|         e = 3
>>   78|         pub_pem = RSA.construct((n, e)).publickey().exportKey()
     79|         key = PublicKey(pub_pem)
     80|         m1 = 12345
   ---
```
## R045 | apache/ofbiz-framework :: framework/security/src/main/java/org/apache/ofbiz/security/login/MfaServices.java | 1544 lines | kw_lines=4 | findings=[]
```
     20| 
     21| import java.nio.charset.StandardCharsets;
>>   22| import java.security.MessageDigest;
     23| import java.security.NoSuchAlgorithmException;
     24| import java.security.SecureRandom;
   ---
    398|         String account = userLogin.getString("userLoginId");
    399|         String uri = "otpauth://totp/" + urlEncode(issuer + ":" + account) + "?secret=" + secret
>>  400|                 + "&issuer=" + urlEncode(issuer) + "&algorithm=SHA1&digits=6&period=30";
    401|         Map<String, Object> result = ServiceUtil.returnSuccess();
    402|         result.put("factorId", factorId);
   ---
   1371|     private static String sessionHash(String sessionId) {
   1372|         try {
>> 1373|             byte[] digest = MessageDigest.getInstance("SHA-256").digest(sessionId.getBytes(StandardCharsets.UTF_8));
   1374|             return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
   1375|         } catch (NoSuchAlgorithmException e) {
   ---
   1380|     private static boolean constantTimeEquals(String left, String right) {
   1381|         if (left == null || right == null) return false;
>> 1382|         return MessageDigest.isEqual(left.getBytes(StandardCharsets.UTF_8), right.getBytes(StandardCharsets.UTF_8));
   1383|     }
   1384| 
   ---
```
## R046 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/KeyGenMLKEM.java | 36 lines | kw_lines=3 | findings=[]
```
      4| 
      5| import java.security.KeyPair;
>>    6| import java.security.KeyPairGenerator;
      7| 
      8| import com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider;
   ---
     21|     public String provider;
     22|     
>>   23|     private KeyPairGenerator kpg;
     24|     
     25|     @Setup
   ---
     26|     public void setup() throws Exception {
     27|         BenchmarkUtils.setupProvider(provider);
>>   28|         kpg = KeyPairGenerator.getInstance(algorithm, provider);
     29|     }
     30|     
   ---
```
## R047 | bcgit/bc-java :: pkix/src/main/jdk1.1/org/bouncycastle/cms/jcajce/JceCMSContentEncryptorBuilder.java | 166 lines | kw_lines=3 | findings=[]
```
     10| import java.util.Map;
     11| 
>>   12| import javax.crypto.Cipher;
     13| import javax.crypto.KeyGenerator;
     14| import javax.crypto.SecretKey;
   ---
     99|         private SecretKey encKey;
    100|         private AlgorithmIdentifier algorithmIdentifier;
>>  101|         private Cipher              cipher;
    102| 
    103|         CMSOutputEncryptor(ASN1ObjectIdentifier encryptionOID, int keySize, SecureRandom random)
   ---
    126|             try
    127|             {
>>  128|                 cipher.init(Cipher.ENCRYPT_MODE, encKey, params, random);
    129|             }
    130|             catch (InvalidKeyException e)
   ---
```
## R048 | bcgit/bc-java :: pg/src/main/jdk1.2/org/bouncycastle/openpgp/operator/jcajce/JcaPGPKeyConverter.java | 973 lines | kw_lines=6 | findings=[]
```
    302|                 });
    303|             }
>>  304|             case PublicKeyAlgorithmTags.ECDSA:
    305|             {
    306|                 return implGetPrivateKeyEC("EC", (ECDSAPublicBCPGKey)pubPk.getKey(), (ECSecretBCPGKey)privPk);
   ---
    379|                     rsaPub.getPublicExponent(), rsaPriv.getPrivateExponent(), rsaPriv.getPrimeP(), rsaPriv.getPrimeQ(),
    380|                     rsaPriv.getPrimeExponentP(), rsaPriv.getPrimeExponentQ(), rsaPriv.getCrtCoefficient());
>>  381|                 return implGeneratePrivate("RSA", rsaPrivSpec);
    382|             }
    383| 
   ---
    443|                 return implGetPublicKeyX509(publicPk.getKey().getEncoded(), 0, EdECObjectIdentifiers.id_X448, "XDH");
    444|             }
>>  445|             case PublicKeyAlgorithmTags.ECDSA:
    446|             {
    447|                 return implGetPublicKeyEC("EC", (ECDSAPublicBCPGKey) publicPk.getKey());
   ---
    489|                 RSAPublicBCPGKey rsaK = (RSAPublicBCPGKey)publicPk.getKey();
    490|                 RSAPublicKeySpec rsaSpec = new RSAPublicKeySpec(rsaK.getModulus(), rsaK.getPublicExponent());
>>  491|                 return implGeneratePublic("RSA", rsaSpec);
    492|             }
    493| 
   ---
    583|             });
    584|         }
>>  585|         case PublicKeyAlgorithmTags.ECDSA:
    586|         {
    587|             return new ECSecretBCPGKey(((ECPrivateKey)privKey).getD());
   ---
    671| 
    672|             case PublicKeyAlgorithmTags.ECDH:
>>  673|             case PublicKeyAlgorithmTags.ECDSA:
    674|             {
    675|                 SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(pubKey.getEncoded());
   ---
```
## R049 | bcgit/bc-java :: pg/src/main/jdk1.4/org/bouncycastle/openpgp/operator/jcajce/JcePGPDataEncryptorBuilder.java | 353 lines | kw_lines=6 | findings=[]
```
      7| import java.security.SecureRandom;
      8| 
>>    9| import javax.crypto.Cipher;
     10| import javax.crypto.spec.IvParameterSpec;
     11| 
   ---
     84|             && encAlgorithm != SymmetricKeyAlgorithmTags.CAMELLIA_256)
     85|         {
>>   86|             throw new IllegalStateException("AEAD algorithms can only be used with AES and Camellia");
     87|         }
     88| 
   ---
    221|         implements PGPDataEncryptor
    222|     {
>>  223|         private final Cipher c;
    224| 
    225|         MyPGPDataEncryptor(byte[] keyBytes)
   ---
    234|                     byte[] iv = new byte[c.getBlockSize()];
    235| 
>>  236|                     c.init(Cipher.ENCRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(encAlgorithm, keyBytes), new IvParameterSpec(iv));
    237|                 }
    238|                 else
   ---
    239|                 {
>>  240|                     c.init(Cipher.ENCRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(encAlgorithm, keyBytes));
    241|                 }
    242|             }
   ---
    276|     {
    277|         private final boolean isV5StyleAEAD;
>>  278|         private final Cipher c;
    279|         private final byte[] keyBytes;
    280|         private final byte[] iv;
   ---
```
## R050 | martinkasa/capacitor-secure-storage-plugin :: android/src/main/java/com/whitestein/securestorage/PasswordStorageHelper.java | 381 lines | kw_lines=17 | findings=[]
```
     18| import java.security.InvalidKeyException;
     19| import java.security.KeyFactory;
>>   20| import java.security.KeyPairGenerator;
     21| import java.security.KeyStore;
     22| import java.security.KeyStoreException;
   ---
     35| 
     36| import javax.crypto.BadPaddingException;
>>   37| import javax.crypto.Cipher;
     38| import javax.crypto.IllegalBlockSizeException;
     39| import javax.crypto.NoSuchPaddingException;
   ---
    150|     private static class PasswordStorageHelper_SDK18 implements PasswordStorageImpl {
    151| 
>>  152|         private static final String KEY_ALGORITHM_RSA = "RSA";
    153| 
    154|         private static final String KEYSTORE_PROVIDER_ANDROID_KEYSTORE = "AndroidKeyStore";
   ---
>>  155|         private static final String RSA_ECB_PKCS1_PADDING = "RSA/ECB/PKCS1Padding";
    156| 
    157|         private SharedPreferences preferences;
   ---
    192|             end.add(Calendar.YEAR, 10);
    193| 
>>  194|             // Specify the parameters object which will be passed to KeyPairGenerator
    195|             AlgorithmParameterSpec spec;
    196|             if (android.os.Build.VERSION.SDK_INT < 23) {
   ---
>>  197|                 spec = new android.security.KeyPairGeneratorSpec.Builder(context)
    198|                         // Alias - is a key for your KeyPair, to obtain it from Keystore in future.
    199|                         .setAlias(alias)
   ---
    212|             }
    213| 
>>  214|             // Initialize a KeyPair generator using the the intended algorithm (in this example, RSA
    215|             // and the KeyStore. This example uses the AndroidKeyStore.
    216|             KeyPairGenerator kpGenerator;
   ---
    217|             try {
    218|                 kpGenerator = KeyPairGenerator.getInstance(KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER_ANDROID_KEYSTORE);
   ---
    219|                 kpGenerator.initialize(spec);
    220|                 // Generate private/public keys
   ---
    320| 
    321|             if (data.length <= KEY_LENGTH / 8 - 11) {
>>  322|                 Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1_PADDING);
    323|                 cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
    324|                 byte[] encrypted = cipher.doFinal(data);
   ---
    325|                 return Base64.encodeToString(encrypted, Base64.DEFAULT);
   ---
    326|             } else {
>>  327|                 Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1_PADDING);
    328|                 cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
    329|                 int limit = KEY_LENGTH / 8 - 11;
   ---
    330|                 int position = 0;
   ---
    354| 
    355|             if (encryptedBuffer.length <= KEY_LENGTH / 8) {
>>  356|                 Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1_PADDING);
    357|                 cipher.init(Cipher.DECRYPT_MODE, decryptionKey);
    358|                 return cipher.doFinal(encryptedBuffer);
   ---
    359|             } else {
   ---
>>  360|                 Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1_PADDING);
    361|                 cipher.init(Cipher.DECRYPT_MODE, decryptionKey);
    362|                 int limit = KEY_LENGTH / 8;
   ---
    363|                 int position = 0;
   ---
```
## R051 | jdereg/java-util :: src/main/java/com/cedarsoftware/util/CompactMap.java | 4055 lines | kw_lines=6 | findings=[]
```
    200|  * This is an implementation detail that is transparent to users of the class.</p>
    201|  *
>>  202|  * <p>The generated class names use a SHA-1 hash of the configuration settings. The configuration
    203|  * is serialized to a canonical string format, hashed, and the first 16 hex digits are used
    204|  * as the class name suffix. For example:</p>
   ---
    483|     /**
    484|      * The generated class for each builder configuration as the caller wrote it, before validation: a repeated
>>  485|      * build() skips the validation and the class name -- a SHA-1 of the configuration, encoded in hex -- which took
    486|      * three quarters of its time. The key holds names and strings only, so it keeps no class loader alive, and the
    487|      * cache stops growing at MAX_BUILD_CACHE configurations (many written configurations can share one class).
   ---
   3300|      * This class generates optimized CompactMap subclasses at runtime using bytecode template
   3301|      * manipulation. A pre-compiled template class is patched with a unique class name (based on
>> 3302|      * SHA-1 hash of configuration), and configuration values are injected via static fields
   3303|      * after class loading.
   3304|      * <p>
   ---
   3488|         private static Class<?> getOrCreateTemplateClass(Map<String, Object> options) {
   3489|             String configuration = describeConfiguration(options);
>> 3490|             // A class is named by 64 bits of its configuration's SHA-1, so two configurations could share a name: a
   3491|             // class found by name is used only if it was made for the configuration asked for, else the next name
   3492|             for (int salt = 0; salt < MAX_NAMES_PER_CONFIGURATION; salt++) {
   ---
   3603| 
   3604|         /**
>> 3605|          * Generates a class name from the SHA-1 hash of a configuration's description.
   3606|          * <p>
   3607|          * Format: "CompactMap$[16-char-hash]"
   ---
   3615|         private static String generateClassName(String configuration, int salt) {
   3616|             String named = salt == 0 ? configuration : configuration + ";salt:" + salt;
>> 3617|             // Generate SHA-1 hash and take first 16 characters
   3618|             String fullHash = EncryptionUtilities.calculateSHA1Hash(named.getBytes(StandardCharsets.UTF_8));
   3619|             String hash16 = fullHash.substring(0, 16).toLowerCase(Locale.ROOT);
   ---
```
## R052 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/impl/bc/BcTlsSecret.java | 279 lines | kw_lines=14 | findings=[]
```
    207|     protected byte[] prf_SSL(byte[] seed, int length)
    208|     {
>>  209|         Digest md5 = crypto.createDigest(CryptoHashAlgorithm.md5);
    210|         Digest sha1 = crypto.createDigest(CryptoHashAlgorithm.sha1);
    211| 
   ---
    212|         int md5Size = md5.getDigestSize();
   ---
    213|         int sha1Size = sha1.getDigestSize();
    214| 
   ---
    215|         byte[] tmp = new byte[Math.max(md5Size, sha1Size)];
   ---
    219|         while (resultPos < length)
    220|         {
>>  221|             sha1.update(SSL3_CONST, constPos, constLen);
    222|             constPos += constLen++;
    223| 
   ---
>>  224|             sha1.update(data, 0, data.length);
    225|             sha1.update(seed, 0, seed.length);
    226|             sha1.doFinal(tmp, 0);
   ---
    227| 
   ---
    228|             md5.update(data, 0, data.length);
   ---
    229|             md5.update(tmp, 0, sha1Size);
    230| 
   ---
    231|             int remaining = length - resultPos;
   ---
    232|             if (remaining < md5Size)
    233|             {
>>  234|                 md5.doFinal(tmp, 0);
    235|                 System.arraycopy(tmp, 0, result, resultPos, remaining);
    236|                 resultPos += remaining;
   ---
    238|             else
    239|             {
>>  240|                 md5.doFinal(result, resultPos);
    241|                 resultPos += md5Size;
    242|             }
   ---
    251| 
    252|         byte[] b1 = new byte[length];
>>  253|         hmacHash(CryptoHashAlgorithm.md5, data, 0, s_half, labelSeed, b1);
    254| 
    255|         byte[] b2 = new byte[length];
   ---
>>  256|         hmacHash(CryptoHashAlgorithm.sha1, data, data.length - s_half, s_half, labelSeed, b2);
    257| 
    258|         for (int i = 0; i < length; i++)
   ---
```
## R053 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/impl/TlsSuiteHMac.java | 164 lines | kw_lines=1 | findings=[]
```
     50|         {
     51|             /*
>>   52|              * NOTE: For the SSL 3.0 MAC with SHA-1, the secret + input pad is not block-aligned.
     53|              */
     54|             this.digestOverhead = 4;
   ---
```
## R054 | RsaCtfTool/RsaCtfTool :: src/RsaCtfTool/attacks/single_key/williams_pp1.py | 44 lines | kw_lines=2 | findings=[]
```
     35| 
     36|     def test(self):
>>   37|         from RsaCtfTool.lib.crypto_wrapper import RSA
     38|         from RsaCtfTool.lib.keys_wrapper import PublicKey
     39| 
   ---
     40|         # p+1 and q+1 both smooth: the method's designed sweet spot.
     41|         p, q = 601, 401
>>   42|         key_data = RSA.construct((p * q, 65537)).publickey().exportKey()
     43|         result = self.attack(PublicKey(key_data), progress=False)
     44|         return result != (None, None)
   ---
```
## R055 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cms/CMSAuthenticatedData.java | 462 lines | kw_lines=5 | findings=[]
```
    358|         {
    359|             // TODO Full validation; this is syntactic validation on access only; the actual digest is not checked 
>>  360|             ASN1Encodable validMessageDigest = getSingleValuedAuthAttribute(CMSAttributes.messageDigest, "message-digest");
    361|             if (validMessageDigest == null)
    362|             {
   ---
    363|                 if (authenticatedData.getAuthAttrs() != null)
   ---
    368|             else
    369|             {
>>  370|                 if (!(validMessageDigest instanceof ASN1OctetString))
    371|                 {
    372|                     throw new CMSException("message-digest attribute value not of ASN.1 type 'OCTET STRING'");
   ---
    373|                 }
    374| 
>>  375|                 ASN1OctetString authMessageDigest = (ASN1OctetString)validMessageDigest;
    376| 
    377|                 return Arrays.clone(authMessageDigest.getOctets());
   ---
    378|             }            
    379|         }
   ---
```
## R056 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric/XTEA.java | 60 lines | kw_lines=1 | findings=[]
```
     53|         public void configure(ConfigurableProvider provider)
     54|         {
>>   55|             provider.addAlgorithm("Cipher.XTEA", PREFIX + "$ECB");
     56|             provider.addAlgorithm("KeyGenerator.XTEA", PREFIX + "$KeyGen");
     57|             provider.addAlgorithm("AlgorithmParameters.XTEA", PREFIX + "$AlgParams");
   ---
```
## R057 | Legrandin/pycryptodome :: lib/Crypto/Hash/CMAC.py | 310 lines | kw_lines=8 | findings=[]
```
     95|             self._k2 = _shift_bytes(self._k1)
     96| 
>>   97|         # Initialize CBC cipher with zero IV
     98|         self._cbc = ciphermod.new(key, ciphermod.MODE_CBC, zero_block, **self._cipher_params)
     99| 
   ---
    100|         # Cache for outstanding data to authenticate
   ---
    105|         self._last_ct = zero_block
    106| 
>>  107|         # Last block that was encrypted with AES
    108|         self._last_pt: Optional[bytes] = None
    109| 
   ---
    178|         obj = self.__new__(CMAC)
    179|         obj.__dict__ = self.__dict__.copy()
>>  180|         obj._cbc = self._factory.new(self._key, self._factory.MODE_CBC, self._last_ct, **self._cipher_params)
    181|         obj._cache = self._cache[:]
    182|         obj._last_ct = self._last_ct[:]
   ---
    268|             key for the CMAC object.
    269|             The key must be valid for the underlying cipher algorithm.
>>  270|             For instance, it must be 16 bytes long for AES-128.
    271|         ciphermod (module):
    272|             A cipher module from :mod:`Crypto.Cipher`.
   ---
    273|             The cipher's block size has to be 128 bits,
    274|             like :mod:`Crypto.Cipher.AES`, to reduce the probability
   ---
    275|             of collisions.
    276|         msg (byte string/byte array/memoryview):
   ---
    293| 
    294|     if ciphermod is None:
>>  295|         raise TypeError("ciphermod must be specified (try AES)")
    296| 
    297|     cipher_params = {} if cipher_params is None else dict(cipher_params)
   ---
```
## R058 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/engines/DSTU7624Engine.java | 1191 lines | kw_lines=2 | findings=[]
```
     17| * https://github.com/Roman-Oliynikov/Kalyna-reference
     18| *
>>   19| * DSTU7564 is very similar to AES but with some security improvements in key schedule algorithm
     20| * and supports different block and key lengths (128/256/512 bits).
     21| */
   ---
    120|         long[] tempKeys = new long[wordsInBlock];
    121| 
>>  122|         /* KSA in DSTU7624 is strengthened to mitigate known weaknesses in AES KSA (eprint.iacr.org/2012/260.pdf) */
    123|         workingKeyExpandKT(workingKey, tempKeys);
    124|         workingKeyExpandEven(workingKey, tempKeys);
   ---
```
## R059 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/qruov/QRUOVPublicKeyParameters.java | 36 lines | kw_lines=1 | findings=[]
```
      5| /**
      6|  * Lightweight public key parameters for QR-UOV. Wraps the raw encoded public
>>    7|  * key bytes produced by {@link QRUOVKeyPairGenerator} for the parameter set
      8|  * carried on the superclass.
      9|  */
   ---
```
## R060 | bcgit/bc-java :: kmip/src/main/java/org/bouncycastle/kmip/wire/enumeration/KMIPBlockCipherMode.java | 71 lines | kw_lines=9 | findings=[]
```
      8| {
      9| 
>>   10|     CBC(1),        // Cipher Block Chaining
     11|     ECB(2),        // Electronic Codebook
     12|     PCBC(3),       // Propagating Cipher Block Chaining
   ---
     13|     CFB(4),        // Cipher Feedback
     14|     OFB(5),        // Output Feedback
   ---
     15|     CTR(6),        // Counter
   ---
>>   16|     CMAC(7),       // Cipher-based Message Authentication Code
     17|     CCM(8),        // Counter with CBC-MAC
     18|     GCM(9),        // Galois/Counter Mode
   ---
     19|     CBC_MAC(10),    // Cipher Block Chaining - Message Authentication Code
   ---
     20|     XTS(11),        // XEX-based Tweaked Codebook Mode with Ciphertext Stealing
     21|     AESKeyWrapPadding(12), // AES Key Wrap with Padding
   ---
     22|     NISTKeyWrap(13),      // NIST Key Wrap
     23|     X9_102_AESKW(14),     // X9.102 AES Key Wrap
   ---
     24|     X9_102_TDKW(15),      // X9.102 Tweakable Block Cipher Key Wrap
     25|     X9_102_AKW1(16),      // X9.102 AKW1
   ---
     26|     X9_102_AKW2(17),      // X9.102 AKW2
   ---
```
## R061 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric/GOST28147.java | 437 lines | kw_lines=8 | findings=[]
```
     74|     }
     75| 
>>   76|     public static class CBC
     77|         extends BaseBlockCipher
     78|     {
   ---
>>   79|         public CBC()
     80|         {
     81|             super(new CBCBlockCipher(new GOST28147Engine()), 64);
   ---
    412|         public void configure(ConfigurableProvider provider)
    413|         {
>>  414|             provider.addAlgorithm("Cipher.GOST28147", PREFIX + "$ECB");
    415|             provider.addAlgorithm("Alg.Alias.Cipher.GOST", "GOST28147");
    416|             provider.addAlgorithm("Alg.Alias.Cipher.GOST-28147", "GOST28147");
   ---
    417|             provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.gostR28147_gcfb, PREFIX + "$GCFB");
   ---
    418| 
   ---
    419|             provider.addAlgorithm("KeyGenerator.GOST28147", PREFIX + "$KeyGen");
   ---
    428|             provider.addAlgorithm("Alg.Alias.AlgorithmParameterGenerator." + CryptoProObjectIdentifiers.gostR28147_gcfb, "GOST28147");
    429| 
>>  430|             provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap, PREFIX + "$CryptoProWrap");
    431|             provider.addAlgorithm("Cipher." + CryptoProObjectIdentifiers.id_Gost28147_89_None_KeyWrap, PREFIX + "$GostWrap");
    432| 
   ---
    433|             provider.addAlgorithm("Mac.GOST28147MAC", PREFIX + "$Mac");
   ---
```
## R062 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/bcpg/ArmoredOutputStream.java | 791 lines | kw_lines=4 | findings=[]
```
    310|             switch (hashAlgorithm)
    311|             {
>>  312|             case HashAlgorithmTags.MD5:
    313|                 hash = "MD5";
    314|                 break;
   ---
    315|             case HashAlgorithmTags.SHA1:
   ---
    316|                 hash = "SHA1";
    317|                 break;
   ---
    318|             case HashAlgorithmTags.RIPEMD160:
   ---
```
## R063 | RsaCtfTool/RsaCtfTool :: src/RsaCtfTool/attacks/single_key/partial_p.py | 89 lines | kw_lines=2 | findings=[]
```
     61| 
     62|     def test(self):
>>   63|         from RsaCtfTool.lib.crypto_wrapper import RSA
     64| 
     65|         p = int(
   ---
     74|         e = 65537
     75| 
>>   76|         pub_pem = RSA.construct((n, e)).publickey().exportKey()
     77|         key = PublicKey(pub_pem)
     78| 
   ---
```
## R064 | Legrandin/pycryptodome :: lib/Crypto/Signature/DSS.py | 465 lines | kw_lines=7 | findings=[]
```
     69| 
     70|     def sign(self, msg_hash: Hash) -> bytes:
>>   71|         """Compute the DSA/ECDSA signature of a message.
     72| 
     73|         Args:
   ---
    169| 
    170| class DeterministicDsaSigScheme(DssSigScheme):
>>  171|     # Also applicable to ECDSA
    172| 
    173|     def __init__(
   ---
    257|     #: Table 2 of FIPS 800-57 (rev3).
    258|     _fips_186_3_L_N = (
>>  259|         (1024, 160),  # 80 bits  (SHA-1 or stronger)
    260|         (2048, 224),  # 112 bits (SHA-224 or stronger)
    261|         (2048, 256),  # 128 bits (SHA-256 or stronger)
   ---
    279| 
    280|     def _valid_hash(self, msg_hash):
>>  281|         """Verify that SHA-1, SHA-2 or SHA-3 are used"""
    282|         # An object without an OID (for instance, an HMAC) is not an approved hash
    283|         oid = getattr(msg_hash, "oid", "")
   ---
    350|             - (3072, 256)
    351| 
>>  352|             For ECC, only keys over P-192, P-224, P-256, P-384, P-521, and secp256k1
    353|             are accepted. `SP 800-186`_ (Appendix H) only allows secp256k1
    354|             for blockchain-related applications.
   ---
    378|               For DSA, the size in bytes of the signature is ``N/4`` bytes
    379|               (e.g. 64 for ``N=256``).
>>  380|               For ECDSA, the signature is always twice the length of a point
    381|               coordinate (e.g. 64 bytes for P-256).
    382| 
   ---
    383|             - ``'der'``, the signature is a ASN.1 DER SEQUENCE
   ---
```
## R065 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric/CAST6.java | 101 lines | kw_lines=1 | findings=[]
```
     91|         public void configure(ConfigurableProvider provider)
     92|         {
>>   93|             provider.addAlgorithm("Cipher.CAST6", PREFIX + "$ECB");
     94|             provider.addAlgorithm("KeyGenerator.CAST6", PREFIX + "$KeyGen");
     95|             provider.addAlgorithm("AlgorithmParameters.CAST6", PREFIX + "$AlgParams");
   ---
```
## R066 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/generators/HSSKeyPairGenerator.java | 39 lines | kw_lines=3 | findings=[]
```
      2| 
      3| import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
>>    4| import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
      5| import org.bouncycastle.crypto.CryptoServicePurpose;
      6| import org.bouncycastle.crypto.CryptoServicesRegistrar;
   ---
     11| import org.bouncycastle.crypto.params.LMSParameters;
     12| 
>>   13| public class HSSKeyPairGenerator
     14|     implements AsymmetricCipherKeyPairGenerator
     15| {
   ---
     16|     HSSKeyGenerationParameters param;
   ---
```
## R067 | hierynomus/sshj :: src/main/java/com/hierynomus/sshj/transport/cipher/StreamCipher.java | 33 lines | kw_lines=1 | findings=[]
```
     28| 
     29|     @Override
>>   30|     protected void initCipher(javax.crypto.Cipher cipher, Mode mode, byte[] key, byte[] iv) throws InvalidKeyException, InvalidAlgorithmParameterException {
     31|         cipher.init(getMode(mode), getKeySpec(key));
     32|     }
   ---
```
## R068 | bcgit/bc-java :: prov/src/main/jdk1.1/org/bouncycastle/jcajce/provider/asymmetric/x509/SignatureUtil.java | 107 lines | kw_lines=5 | findings=[]
```
     42|                 return getDigestAlgName(rsaParams.getHashAlgorithm().getAlgorithm()) + "withRSAandMGF1";
     43|             }
>>   44|             if (sigAlgId.getAlgorithm().equals(X9ObjectIdentifiers.ecdsa_with_SHA2))
     45|             {
     46|                 ASN1Sequence ecDsaParams = ASN1Sequence.getInstance(params);
   ---
     60|         ASN1ObjectIdentifier digestAlgOID)
     61|     {
>>   62|         if (PKCSObjectIdentifiers.md5.equals(digestAlgOID))
     63|         {
     64|             return "MD5";
   ---
     65|         }
     66|         else if (OIWObjectIdentifiers.idSHA1.equals(digestAlgOID))
   ---
     67|         {
     68|             return "SHA1";
   ---
     69|         }
     70|         else if (NISTObjectIdentifiers.id_sha224.equals(digestAlgOID))
   ---
```
## R069 | pyca/cryptography :: src/cryptography/x509/certificate_transparency.py | 35 lines | kw_lines=2 | findings=[]
```
     28| 
     29|     ANONYMOUS = 0
>>   30|     RSA = 1
     31|     DSA = 2
     32|     ECDSA = 3
   ---
     33| 
     34| 
   ---
```
## R070 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/signers/RSABlindSignatureClient.java | 261 lines | kw_lines=8 | findings=[]
```
     17| 
     18| /**
>>   19|  * Client side of the RSA Blind Signature Scheme with Appendix (RSABSSA) defined
     20|  * in RFC 9474. A single {@link #blind} call performs both {@code Prepare}
     21|  * (sec. 4.1) and {@code Blind} (sec. 4.2); {@link #finalize(Blinded, byte[])}
   ---
     42|  * {@link CryptoServicesRegistrar} default.
     43|  * <p>
>>   44|  * {@code Blind} is expressed on the existing BC RSA blinding toolkit —
     45|  * {@link RSABlindingFactorGenerator}, {@link RSABlindingParameters} and
     46|  * {@link PSSSigner} driven by an {@link RSABlindingEngine} — the same
   ---
>>   47|  * composition {@code PSSBlindTest} uses for Chaum RSA-PSS blind signing.
     48|  * <p>
     49|  * Each request's state is carried by the returned {@link Blinded} (the blinded
   ---
     68|      *
     69|      * @param parameters the RFC 9474 sec. 5 variant.
>>   70|      * @param publicKey  the server's RSA public key.
     71|      */
     72|     public RSABlindSignatureClient(RSABlindSignatureParameters parameters, RSAKeyParameters publicKey)
   ---
     77|     /**
     78|      * @param parameters the RFC 9474 sec. 5 variant.
>>   79|      * @param publicKey  the server's RSA public key.
     80|      * @param random     source of randomness for the prepare prefix (randomised
     81|      *                   variants), the EMSA-PSS salt, and the blinding factor;
   ---
    100|         if (publicKey.isPrivate())
    101|         {
>>  102|             throw new IllegalArgumentException("RSA parameters should be for a public key");
    103|         }
    104| 
   ---
    135|         byte[] preparedMsg = prepare(msg);
    136| 
>>  137|         // Draw the blinding factor through the canonical RSA blinding-factor generator
    138|         // (the same primitive PSSBlindTest and the Chaum RSA-PSS path use); it already
    139|         // enforces gcd(r, n) == 1.
   ---
    140|         RSABlindingFactorGenerator factorGenerator = new RSABlindingFactorGenerator();
   ---
```
## R071 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric/TEA.java | 62 lines | kw_lines=1 | findings=[]
```
     54|         {
     55| 
>>   56|             provider.addAlgorithm("Cipher.TEA", PREFIX + "$ECB");
     57|             provider.addAlgorithm("KeyGenerator.TEA", PREFIX + "$KeyGen");
     58|             provider.addAlgorithm("AlgorithmParameters.TEA", PREFIX + "$AlgParams");
   ---
```
## R072 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/pkix/SubjectPublicKeyInfoChecker.java | 288 lines | kw_lines=2 | findings=[]
```
     84|             catch (IOException e)
     85|             {
>>   86|                 throw new IllegalArgumentException("unable to parse RSA key");
     87|             }
     88| 
   ---
     89|             if (!params.getPublicExponent().testBit(0))
     90|             {
>>   91|                 throw new IllegalArgumentException("RSA publicExponent is even");
     92|             }
     93| 
   ---
```
## R073 | Legrandin/pycryptodome :: lib/Crypto/Protocol/HPKE.py | 578 lines | kw_lines=11 | findings=[]
```
      3| # Python 3.15+ imports these modules on first use (PEP 810); earlier versions ignore this
      4| __lazy_modules__ = [
>>    5|     "Crypto.Cipher",
      6|     "Crypto.Protocol.DH",
      7|     "Crypto.Protocol.KDF",
   ---
     15| from typing import TYPE_CHECKING, Optional, Union
     16| 
>>   17| from Crypto.Cipher import AES, ChaCha20_Poly1305
     18| from Crypto.Hash import SHA256, SHA384, SHA512
     19| from Crypto.PublicKey import ECC, MLKEM, Hybrid
   ---
     29| 
     30| if TYPE_CHECKING:
>>   31|     from Crypto.Cipher._mode_gcm import GcmMode
     32|     from Crypto.Cipher.ChaCha20_Poly1305 import ChaCha20Poly1305Cipher
     33| 
   ---
     34|     # The keys that HPKE can use
   ---
     51| 
     52|     AES128_GCM = 0x0001
>>   53|     """AES-128 in GCM mode"""
     54| 
     55|     AES256_GCM = 0x0002
   ---
>>   56|     """AES-256 in GCM mode"""
     57| 
     58|     CHACHA20_POLY1305 = 0x0003
   ---
     73| # CURVE to (KEM ID, KDF ID, HASH)
     74| _Curve_Config = {
>>   75|     "NIST P-256": (0x0010, 0x0001, SHA256),
     76|     "NIST P-384": (0x0011, 0x0002, SHA384),
     77|     "NIST P-521": (0x0012, 0x0003, SHA512),
   ---
    336|         cipher: Union[GcmMode, ChaCha20Poly1305Cipher]
    337|         if self._aead_id in (AEAD.AES128_GCM, AEAD.AES256_GCM):
>>  338|             cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce, mac_len=self._Nt)
    339|         elif self._aead_id == AEAD.CHACHA20_POLY1305:
    340|             cipher = ChaCha20_Poly1305.new(key=self._key, nonce=nonce)
   ---
    429|             The desired length of the secret, in bytes.
    430|             It must not be larger than 255 times the digest size
>>  431|             of the hash of the KDF (e.g., 8160 bytes for ``NIST P-256``).
    432| 
    433|         Returns:
   ---
    478| 
    479|         * an ECC key (:class:`Crypto.PublicKey.ECC.EccKey`), for DHKEM,
>>  480|           on one of the following curves: ``NIST P-256``,
    481|           ``NIST P-384``, ``NIST P-521``, ``X25519`` or ``X448``;
    482|         * an ML-KEM key (:class:`Crypto.PublicKey.MLKEM.MLKEMKey`),
   ---
    551|     if isinstance(receiver_key, EccKey):
    552|         curve = receiver_key.curve
>>  553|         if curve not in ("NIST P-256", "NIST P-384", "NIST P-521", "Curve25519", "Curve448"):
    554|             raise ValueError(f"Unsupported curve {curve}")
    555|     elif not isinstance(receiver_key, (MLKEMKey, HybridKey)):
   ---
```
## R074 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/operator/DefaultKemEncapsulationLengthProvider.java | 96 lines | kw_lines=1 | findings=[]
```
     56|         kemEncapsulationLengths.put(ISOIECObjectIdentifiers.mceliece8192128pcf, Integers.valueOf(240));
     57| 
>>   58|         // FrodoKEM (ISO/IEC 18033-2 arc); ciphertext sizes are per parameter set, independent of AES/SHAKE
     59|         kemEncapsulationLengths.put(ISOIECObjectIdentifiers.frodokem976_shake, Integers.valueOf(15792));
     60|         kemEncapsulationLengths.put(ISOIECObjectIdentifiers.frodokem976_aes, Integers.valueOf(15792));
   ---
```
## R075 | corretto/amazon-corretto-crypto-provider :: src/com/amazon/corretto/crypto/provider/AesCbcSpi.java | 838 lines | kw_lines=37 | findings=[]
```
     22| import java.util.function.Predicate;
     23| import javax.crypto.BadPaddingException;
>>   24| import javax.crypto.Cipher;
     25| import javax.crypto.CipherSpi;
     26| import javax.crypto.IllegalBlockSizeException;
   ---
     61|             new HashSet<>(
     62|                 Arrays.asList(
>>   63|                     "AES/CBC/NoPadding".toLowerCase(),
     64|                     "AES_128/CBC/NoPadding".toLowerCase(),
     65|                     "AES_192/CBC/NoPadding".toLowerCase(),
   ---
     66|                     "AES_256/CBC/NoPadding".toLowerCase())));
   ---
     67| 
   ---
     68|     // PKCS5Padding with AES/CBC must be treated as PKCS7Padding. PKCS7Padding name is not
   ---
     69|     // recognized by SunJCE, but BouncyCastle supports PKCS7Padding as a valid name for the same
     70|     // padding.
   ---
     73|             new HashSet<>(
     74|                 Arrays.asList(
>>   75|                     "AES/CBC/PKCS7Padding".toLowerCase(),
     76|                     "AES_128/CBC/PKCS7Padding".toLowerCase(),
     77|                     "AES_192/CBC/PKCS7Padding".toLowerCase(),
   ---
     78|                     "AES_256/CBC/PKCS7Padding".toLowerCase(),
   ---
     79|                     "AES/CBC/PKCS5Padding".toLowerCase(),
   ---
     80|                     "AES_128/CBC/PKCS5Padding".toLowerCase(),
   ---
     81|                     "AES_192/CBC/PKCS5Padding".toLowerCase(),
   ---
     82|                     "AES_256/CBC/PKCS5Padding".toLowerCase())));
   ---
     83| 
   ---
     84|     AES_CBC_ISO10126_PADDING_NAMES =
   ---
     86|             new HashSet<>(
     87|                 Arrays.asList(
>>   88|                     "AES/CBC/ISO10126Padding".toLowerCase(),
     89|                     "AES_128/CBC/ISO10126Padding".toLowerCase(),
     90|                     "AES_192/CBC/ISO10126Padding".toLowerCase(),
   ---
     91|                     "AES_256/CBC/ISO10126Padding".toLowerCase())));
   ---
     92|   }
   ---
     93| 
   ---
    109|   private CipherState cipherState;
    110|   private Padding paddingScheme;
>>  111|   // CBC processes data one block at a time. There are two scenarios where not all the input passed
    112|   // to engineUpdate is processed:
    113|   //     1. Input length is not a multiple of the block size,
   ---
    124|   // controlled by a system property.
    125|   private final boolean saveContext;
>>  126|   // This memory is used during decryption for ISO10126Padding. For ISO10126 padding, we use AES-CBC
    127|   // with no padding and take care of padding/unpadding in ACCP. When decrypting with this padding,
    128|   // this memory is used to keep track of the last block of cipher text. This buffer is only read
   ---
    154|   @Override
    155|   protected void engineSetMode(final String mode) throws NoSuchAlgorithmException {
>>  156|     if (!"CBC".equalsIgnoreCase(mode)) {
    157|       throw new NoSuchAlgorithmException("Only CBC mode is supported.");
    158|     }
   ---
    159|   }
   ---
    186|   @Override
    187|   protected int engineGetOutputSize(final int inputLen) {
>>  188|     // There is no need to check if the Cipher is initialized since
    189|     // javax.crypto.Cipher::getOutputSize checks that.
    190| 
   ---
    191|     // This method cannot assume if the next operation is going to be engineUpdate or engineDoFinal.
   ---
    218|   protected AlgorithmParameters engineGetParameters() {
    219|     try {
>>  220|       AlgorithmParameters parameters = AlgorithmParameters.getInstance("AES");
    221|       byte[] ivForParams = iv;
    222|       if (ivForParams == null) {
   ---
    235|   protected void engineInit(final int opmode, final Key key, final SecureRandom random)
    236|       throws InvalidKeyException {
>>  237|     if (opmode != Cipher.ENCRYPT_MODE && opmode != Cipher.WRAP_MODE) {
    238|       throw new InvalidKeyException("IV required for decrypt");
    239|     }
   ---
    298| 
    299|   private static int checkOperation(final int opMode) throws InvalidParameterException {
>>  300|     return ((opMode == Cipher.ENCRYPT_MODE) || (opMode == Cipher.WRAP_MODE)) ? ENC_MODE : DEC_MODE;
    301|   }
    302| 
   ---
    315|     final byte[] iv = ivParameterSpec.getIV();
    316|     if (iv.length != BLOCK_SIZE_IN_BYTES) {
>>  317|       throw new InvalidAlgorithmParameterException("Invalid IV for AES/CBC");
    318|     }
    319| 
   ---
    373|   private void finalOrUpdateStateCheck() {
    374|     if (cipherState == CipherState.NEEDS_INITIALIZATION) {
>>  375|       throw new IllegalStateException("Cipher needs initialization.");
    376|     }
    377|   }
   ---
    462|         cipherState = CipherState.UPDATED;
    463|       } else {
>>  464|         // Cipher is in UPDATED state: this is not the first time update is being invoked.
    465|         result =
    466|             nativeCtx.use(
   ---
    594| 
    595|     // There are four possibilities:
>>  596|     // 1. Save context AND Cipher is in INITIALIZED state => nInitUpdateFinal(saveContext == true)
    597|     // 2. Save context AND Cipher is in UPDATED state => nUpdateFinal(saveContext == true)
    598|     // 3. Don't save context AND Cipher is in INITIALIZED state => nInitUpdateFinal(saveContext ==
   ---
    599|     // false)
   ---
    600|     // 4. Don't save context AND Cipher is in UPDATED state => nUpdateFinal(saveContext == false)
   ---
    601| 
    602|     final long[] ctxContainer = new long[] {0};
   ---
    649|           }
    650|         } else {
>>  651|           // Cipher is in UPDATE state, which means update was called at least once, and it needs to
    652|           // save the context. No need to call registerMess since the first update has already done
    653|           // this.
   ---
    694|                   outputOffset);
    695|         } else {
>>  696|           // Cipher is in UPDATE state and don't need to save the context
    697|           result =
    698|               nUpdateFinal(
   ---
    827|       return Utils.buildUnwrappedKey(unwrappedKey, wrappedKeyAlgorithm, wrappedKeyType);
    828|     } catch (final BadPaddingException | IllegalBlockSizeException | InvalidKeySpecException ex) {
>>  829|       // BadPaddingException and IllegalBlockSizeException can happen for AES/CBC/PKCS7Padding, but
    830|       // the JCA spec only allows throwing InvalidKeyException for engineUnwrap.
    831|       throw new InvalidKeyException("Unwrapping failed", ex);
   ---
```
## R076 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/haetae/HAETAEKeyPairGenerator.java | 32 lines | kw_lines=3 | findings=[]
```
      4| 
      5| import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
>>    6| import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
      7| import org.bouncycastle.crypto.KeyGenerationParameters;
      8| 
   ---
>>    9| public class HAETAEKeyPairGenerator
     10|     implements AsymmetricCipherKeyPairGenerator
     11| {
   ---
     12|     private HAETAEParameters p;
   ---
```
## R077 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/TlsRSAKeyExchange.java | 90 lines | kw_lines=3 | findings=[]
```
     11| 
     12| /**
>>   13|  * (D)TLS RSA key exchange.
     14|  */
     15| public class TlsRSAKeyExchange
   ---
     20|         switch (keyExchange)
     21|         {
>>   22|         case KeyExchangeAlgorithm.RSA:
     23|             return keyExchange;
     24|         default:
   ---
     58|     {
     59|         return new short[]{ ClientCertificateType.rsa_sign, ClientCertificateType.dss_sign,
>>   60|             ClientCertificateType.ecdsa_sign };
     61|     }
     62| 
   ---
```
## R078 | bcgit/bc-java :: pg/src/main/jdk1.1/org/bouncycastle/openpgp/operator/jcajce/JcePublicKeyDataDecryptorFactoryBuilder.java | 465 lines | kw_lines=8 | findings=[]
```
     14| import java.util.Date;
     15| 
>>   16| import javax.crypto.Cipher;
     17| import javax.crypto.interfaces.DHKey;
     18| 
   ---
    349|         PrivateKey privateKey = converter.getPrivateKey(privKey);
    350|         Key key = JcaJcePGPUtil.getSecret(helper, publicKey, RFC6637Utils.getKeyEncryptionOID(symmetricKeyAlgorithm).getId(), agreementName, ukms, privateKey);
>>  351|         Cipher c = helper.createKeyWrapper(symmetricKeyAlgorithm);
    352|         c.init(Cipher.UNWRAP_MODE, key);
    353|         return c.unwrap(keyEnc, "Session", Cipher.SECRET_KEY);
   ---
    354|         }
   ---
    355|         catch (PGPException e)
   ---
    387|     }
    388| 
>>  389|     private void updateWithMPI(Cipher c, int expectedPayloadSize, byte[] encMPI)
    390|     {
    391|         if (expectedPayloadSize > 0)
   ---
    411| 
    412|     /**
>>  413|      * Decrypt RSA / Elgamal encrypted session keys.
    414|      * @param keyAlgorithm public key algorithm
    415|      * @param privKey our private key
   ---
    422|         throws PGPException
    423|     {
>>  424|         Cipher c1 = helper.createPublicKeyCipher(keyAlgorithm);
    425| 
    426|         try
   ---
    427|         {
>>  428|             c1.init(Cipher.DECRYPT_MODE, privKey);
    429|         }
    430|         catch (InvalidKeyException e)
   ---
```
## R079 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/cert/X509AttributeCertificateHolder.java | 402 lines | kw_lines=1 | findings=[]
```
    355|         {
    356|             // a verifier's verify() declares no checked exception, so one whose Signature refuses the
>>  357|             // signature bytes - a DSA or ECDSA signature that does not decode, say - reports it unchecked
    358|             throw new CertException("unable to process signature: " + e.getMessage(), e);
    359|         }
   ---
```
## R080 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/TlsCryptoUtils.java | 259 lines | kw_lines=25 | findings=[]
```
     29|         switch (hashAlgorithm)
     30|         {
>>   31|         case HashAlgorithm.md5:
     32|             return CryptoHashAlgorithm.md5;
     33|         case HashAlgorithm.sha1:
   ---
     34|             return CryptoHashAlgorithm.sha1;
   ---
     35|         case HashAlgorithm.sha224:
   ---
     36|             return CryptoHashAlgorithm.sha224;
   ---
     51|         {
     52|         case MACAlgorithm.hmac_md5:
>>   53|             return CryptoHashAlgorithm.md5;
     54|         case MACAlgorithm.hmac_sha1:
     55|             return CryptoHashAlgorithm.sha1;
   ---
     56|         case MACAlgorithm.hmac_sha256:
   ---
     57|             return CryptoHashAlgorithm.sha256;
   ---
     91|         switch (cryptoHashAlgorithm)
     92|         {
>>   93|         case CryptoHashAlgorithm.md5:
     94|         case CryptoHashAlgorithm.sha1:
     95|         case CryptoHashAlgorithm.sha224:
   ---
     96|         case CryptoHashAlgorithm.sha256:
   ---
    110|         switch (cryptoHashAlgorithm)
    111|         {
>>  112|         case CryptoHashAlgorithm.md5:
    113|             return 16;
    114|         case CryptoHashAlgorithm.sha1:
   ---
    115|             return 20;
    116|         case CryptoHashAlgorithm.sha224:
   ---
    133|         switch (cryptoHashAlgorithm)
    134|         {
>>  135|         case CryptoHashAlgorithm.md5:
    136|             return PKCSObjectIdentifiers.md5;
    137|         case CryptoHashAlgorithm.sha1:
   ---
    138|             return X509ObjectIdentifiers.id_SHA1;
   ---
    139|         case CryptoHashAlgorithm.sha224:
   ---
    140|             return NISTObjectIdentifiers.id_sha224;
   ---
    158|         switch (signatureAlgorithm)
    159|         {
>>  160|         case SignatureAlgorithm.rsa:
    161|             return CryptoSignatureAlgorithm.rsa;
    162|         case SignatureAlgorithm.dsa:
   ---
    163|             return CryptoSignatureAlgorithm.dsa;
   ---
>>  164|         case SignatureAlgorithm.ecdsa:
    165|             return CryptoSignatureAlgorithm.ecdsa;
    166|         case SignatureAlgorithm.rsa_pss_rsae_sha256:
   ---
    167|             return CryptoSignatureAlgorithm.rsa_pss_rsae_sha256;
   ---
    180|         case SignatureAlgorithm.rsa_pss_pss_sha512:
    181|             return CryptoSignatureAlgorithm.rsa_pss_pss_sha512;
>>  182|         case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
    183|             return CryptoSignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256;
    184|         case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
   ---
    185|             return CryptoSignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384;
   ---
    186|         case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
   ---
    187|             return CryptoSignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512;
   ---
    188|         case SignatureAlgorithm.gostr34102012_256:
   ---
    189|             return CryptoSignatureAlgorithm.gostr34102012_256;
   ---
```
## R081 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/jcajce/SHA1PGPDigestCalculator.java | 47 lines | kw_lines=5 | findings=[]
```
      2| 
      3| import java.io.OutputStream;
>>    4| import java.security.MessageDigest;
      5| import java.security.NoSuchAlgorithmException;
      6| 
   ---
     12|     implements PGPDigestCalculator
     13| {
>>   14|     private MessageDigest digest;
     15| 
     16|     SHA1PGPDigestCalculator()
   ---
     18|         try
     19|         {
>>   20|             digest = MessageDigest.getInstance("SHA1");
     21|         }
     22|         catch (NoSuchAlgorithmException e)
   ---
     23|         {
>>   24|             throw Exceptions.illegalStateException("cannot find SHA-1", e);
     25|         }
     26|     }
   ---
     28|     public int getAlgorithm()
     29|     {
>>   30|         return HashAlgorithmTags.SHA1;
     31|     }
     32| 
   ---
```
## R082 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/math/raw/GF256AES.java | 163 lines | kw_lines=6 | findings=[]
```
      2| 
      3| /**
>>    4|  * Constant-time GF(2^8) primitives over the AES reduction polynomial
      5|  * x^8 + x^4 + x^3 + x + 1 (0x11b), with elements in the polynomial basis as
      6|  * integers 0..255.
   ---
      9|  * HQC's Reed-Solomon code runs on secret-derived syndromes and error locators).
     10|  * Nothing here may index a table by a field element, branch on one, or exit
>>   11|  * early: lookup tables leak through cache-line selection, as AES T-tables do.
     12|  * <p>
     13|  * Only the low 8 bits of each argument are used; results are in 0..255.
   ---
     14|  * <p>
>>   15|  * The {@code AES} suffix names that specific irreducible polynomial: GF(2^8) is a
     16|  * single field up to isomorphism but admits many representations, and the AES
     17|  * choice is by far the most common (also used by SM4, GHASH's sibling fields,
   ---
     18|  * etc.). The polynomial alone pins down the arithmetic — e.g. Rainbow's GF(2^8)
   ---
     19|  * uses a tower basis whose products differ, so it deliberately does not share
>>   20|  * this class. Callers relying on the AES element encoding should depend on the
     21|  * name, not just "GF(256)".
     22|  * <p>
   ---
     32| 
     33|     /**
>>   34|      * Constant-time GF(256) scalar multiply over the AES polynomial 0x11b:
     35|      * returns {@code a * b}. There is no table lookup and no data-dependent branch
     36|      *  — safe to feed secret operands. This is the scalar companion of
   ---
```
## R083 | corretto/amazon-corretto-crypto-provider :: src/com/amazon/corretto/crypto/provider/EvpKeyPairGenerator.java | 106 lines | kw_lines=3 | findings=[]
```
      8| import java.security.KeyFactory;
      9| import java.security.KeyPair;
>>   10| import java.security.KeyPairGeneratorSpi;
     11| import java.security.PrivateKey;
     12| import java.security.PublicKey;
   ---
     16| import java.util.logging.Level;
     17| 
>>   18| abstract class EvpKeyPairGenerator extends KeyPairGeneratorSpi {
     19| 
     20|   private final AmazonCorrettoCryptoProvider provider;
   ---
     22|   protected final EvpKeyType evpKeyType;
     23| 
>>   24|   EvpKeyPairGenerator(AmazonCorrettoCryptoProvider provider, EvpKeyType evpKeyType) {
     25|     Loader.checkNativeLibraryAvailability();
     26|     this.provider = provider;
   ---
```
## R084 | bcgit/bc-java :: prov/src/main/jdk1.1/org/bouncycastle/jcajce/provider/asymmetric/rsa/DigestSignatureSpi.java | 417 lines | kw_lines=8 | findings=[]
```
>>    1| package org.bouncycastle.jcajce.provider.asymmetric.rsa;
      2| 
      3| import java.io.IOException;
   ---
    245|         if (algId == null)
    246|         {
>>  247|             // For raw RSA, the DigestInfo must be prepared externally
    248|             return hash;
    249|         }
   ---
    254|     }
    255| 
>>  256|     static public class SHA1
    257|         extends DigestSignatureSpi
    258|     {
   ---
>>  259|         public SHA1()
    260|         {
    261|             super(OIWObjectIdentifiers.idSHA1, new SHA1Digest(), new PKCS1Encoding(new RSABlindedEngine()));
   ---
    262|         }
    263|     }
   ---
    371|     }
    372| 
>>  373|     static public class MD5
    374|         extends DigestSignatureSpi
    375|     {
   ---
>>  376|         public MD5()
    377|         {
    378|             super(PKCSObjectIdentifiers.md5, new MD5Digest(), new PKCS1Encoding(new RSABlindedEngine()));
   ---
    379|         }
    380|     }
   ---
```
## R085 | bcgit/bc-java :: pg/src/main/java/org/bouncycastle/openpgp/operator/jcajce/JcePBESecretKeyDecryptorBuilder.java | 83 lines | kw_lines=2 | findings=[]
```
      3| import java.security.Provider;
      4| 
>>    5| import javax.crypto.Cipher;
      6| import javax.crypto.spec.IvParameterSpec;
      7| 
   ---
     77|                 throws PGPException
     78|             {
>>   79|                 return JceAEADUtil.processAeadKeyData(aeadUtil, Cipher.DECRYPT_MODE, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.length, pubkeyData);
     80|             }
     81|         };
   ---
```
## R086 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/engines/AESWrapEngine.java | 29 lines | kw_lines=1 | findings=[]
```
      2| 
      3| /**
>>    4|  * an implementation of the AES Key Wrapper from the NIST Key Wrap
      5|  * Specification.
      6|  * <p>
   ---
```
## R087 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/pqc/jcajce/provider/aimer/AIMerKeyPairGeneratorSpi.java | 191 lines | kw_lines=12 | findings=[]
```
     13| import org.bouncycastle.jcajce.util.SpecUtil;
     14| import org.bouncycastle.pqc.crypto.aimer.AIMerKeyGenerationParameters;
>>   15| import org.bouncycastle.pqc.crypto.aimer.AIMerKeyPairGenerator;
     16| import org.bouncycastle.pqc.crypto.aimer.AIMerParameters;
     17| import org.bouncycastle.pqc.crypto.aimer.AIMerPrivateKeyParameters;
   ---
     20| import org.bouncycastle.util.Strings;
     21| 
>>   22| public class AIMerKeyPairGeneratorSpi
     23|     extends java.security.KeyPairGenerator
     24| {
   ---
     25|     private static Map parameters = new HashMap();
   ---
     43|     AIMerKeyGenerationParameters param;
     44|     private AIMerParameters aimerParameters;
>>   45|     AIMerKeyPairGenerator engine = new AIMerKeyPairGenerator();
     46| 
     47|     SecureRandom random = CryptoServicesRegistrar.getSecureRandom();
   ---
     48|     boolean initialised = false;
     49| 
>>   50|     public AIMerKeyPairGeneratorSpi()
     51|     {
     52|         super("AIMer");
   ---
     53|     }
     54| 
>>   55|     protected AIMerKeyPairGeneratorSpi(AIMerParameters aimerParameters)
     56|     {
     57|         super(aimerParameters.getName());
   ---
    137| 
    138|     public static class AIMer_128f
>>  139|         extends AIMerKeyPairGeneratorSpi
    140|     {
    141|         public AIMer_128f()
   ---
    146| 
    147|     public static class AIMer_128s
>>  148|         extends AIMerKeyPairGeneratorSpi
    149|     {
    150|         public AIMer_128s()
   ---
    155| 
    156|     public static class AIMer_192f
>>  157|         extends AIMerKeyPairGeneratorSpi
    158|     {
    159|         public AIMer_192f()
   ---
    164| 
    165|     public static class AIMer_192s
>>  166|         extends AIMerKeyPairGeneratorSpi
    167|     {
    168|         public AIMer_192s()
   ---
    173| 
    174|     public static class AIMer_256f
>>  175|         extends AIMerKeyPairGeneratorSpi
    176|     {
    177|         public AIMer_256f()
   ---
    182| 
    183|     public static class AIMer_256s
>>  184|         extends AIMerKeyPairGeneratorSpi
    185|     {
    186|         public AIMer_256s()
   ---
```
## R088 | jvdsn/crypto-attacks :: attacks/rsa/partial_key_exposure.py | 337 lines | kw_lines=3 | findings=[]
```
    235|     """
    236|     Recovers the prime factors of a modulus and the private exponent if part of the private exponent is known.
>>  237|     More information: Boneh D., Durfee G., Frankel Y., "An Attack on RSA Given a Small Fraction of the Private Key Bits"
    238|     More information: Blomer J., May A., "New Partial Key Exposure Attacks on RSA"
    239|     More information: Ernst M. et al., "Partial Key Exposure Attacks on RSA Up to Full Size Exponents"
   ---
    240|     :param N: the modulus
   ---
    241|     :param e: the public exponent
   ---
```
## R089 | tlsfuzzer/python-ecdsa :: src/ecdsa/eddsa.py | 252 lines | kw_lines=2 | findings=[]
```
      1| """Implementation of Edwards Digital Signature Algorithm."""
      2| 
>>    3| import hashlib
      4| from ._sha3 import shake_256
      5| from . import ellipticcurve
   ---
     39| 
     40| def _sha512(data):
>>   41|     return hashlib.new("sha512", compat26_str(data)).digest()
     42| 
     43| 
   ---
```
## R090 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/crypto/impl/jcajce/JcaTlsHash.java | 46 lines | kw_lines=5 | findings=[]
```
      1| package org.bouncycastle.tls.crypto.impl.jcajce;
      2| 
>>    3| import java.security.MessageDigest;
      4| 
      5| import org.bouncycastle.tls.crypto.TlsHash;
   ---
      6| 
      7| /**
>>    8|  * Wrapper class for providing support methods for a TlsHash based on the JCA MessageDigest class.
      9|  */
     10| public class JcaTlsHash
   ---
     11|     implements TlsHash
     12| {
>>   13|     private final MessageDigest digest;
     14| 
     15|     public JcaTlsHash(MessageDigest digest)
   ---
     16|     {
     17|         this.digest = digest;
   ---
     32|         try
     33|         {
>>   34|             return new JcaTlsHash((MessageDigest)digest.clone());
     35|         }
     36|         catch (CloneNotSupportedException e)
   ---
```
## R091 | nats-io/nats.java :: src/main/java/io/nats/client/support/Digester.java | 106 lines | kw_lines=3 | findings=[]
```
     15| import java.nio.charset.Charset;
     16| import java.nio.charset.StandardCharsets;
>>   17| import java.security.MessageDigest;
     18| import java.security.NoSuchAlgorithmException;
     19| import java.util.Base64;
   ---
     28|     private final Charset stringCharset;
     29|     private final Base64.Encoder encoder;
>>   30|     private final MessageDigest digest;
     31|     private String digestValue;
     32| 
   ---
     46|         this.stringCharset = stringCharset == null ? DEFAULT_STRING_ENCODING : stringCharset;
     47|         this.encoder = encoder == null ? Base64.getUrlEncoder() : encoder;
>>   48|         this.digest = MessageDigest.getInstance(
     49|             digestAlgorithm == null ? DEFAULT_DIGEST_ALGORITHM : digestAlgorithm);
     50|     }
   ---
```
## R092 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/qruov/QRUOVEngine.java | 1446 lines | kw_lines=7 | findings=[]
```
    197| 
    198|     // -----------------------------------------------------------------------
>>  199|     //  PRG primitives (AES-CTR and SHAKE)
    200|     // -----------------------------------------------------------------------
    201| 
   ---
    217|         //   MGF in mgf.c can only emit two yields and would have failed on KAT
    218|         //   vectors needing 3+ salt iterations).
>>  219|         // - AES: 128-bit big-endian block counter (matches OpenSSL EVP AES-CTR),
    220|         //   plus a 16-byte buffer holding the unused tail of the last keystream
    221|         //   block. OpenSSL's AES-CTR EVP_EncryptUpdate is byte-aligned (it
   ---
    222|         //   keeps the partial trailing block across calls), so non-multiple-of-16
    223|         //   yields (e.g. the 24-byte salt for cat-3) must not throw the partial
   ---
    286|             else
    287|             {
>>  288|                 // Note: AES yield writes raw keystream directly to dst (no zero-fill needed).
    289|                 aesYieldFromCounter(dst, dstOff, length);
    290|             }
   ---
    293|         /**
    294|          * Rejection sampling driven by this PRG, indexed by {@code index}.
>>  295|          * For AES-CTR this re-keys the IV to {@code save64(index, iv)}; for
    296|          * SHAKE it absorbs a 16-bit little-endian index then squeezes.
    297|          */
   ---
    322| 
    323|         /**
>>  324|          * Byte-aligned AES-CTR keystream yield. Mirrors OpenSSL's
    325|          * {@code EVP_EncryptUpdate} on an AES-CTR context: partial-block bytes
    326|          * are preserved across calls so a 24-byte yield (cat-3 salt) doesn't
   ---
    327|          * waste the tail of the second block.
   ---
```
## R093 | markqvist/Reticulum :: RNS/Cryptography/pure25519/basic.py | 368 lines | kw_lines=3 | findings=[]
```
     21| # SOFTWARE.
     22| 
>>   23| import binascii, hashlib, itertools
     24| 
     25| Q = 2**255 - 19
   ---
    187| 
    188| def password_to_scalar(pw):
>>  189|     oversized = hashlib.sha512(pw).digest()
    190|     return int(binascii.hexlify(oversized), 16) % L
    191| 
   ---
    291| def arbitrary_element(seed): # unknown DL
    292|     # TODO: if we don't need uniformity, maybe use just sha256 here?
>>  293|     hseed = hashlib.sha512(seed).digest()
    294|     y = int(binascii.hexlify(hseed), 16) % Q
    295| 
   ---
```
## R094 | jwtk/jjwt :: impl/src/main/java/io/jsonwebtoken/impl/security/AbstractJwk.java | 290 lines | kw_lines=1 | findings=[]
```
     86|      * JwkThumbprint calculation in two ways:
     87|      * <ol>
>>   88|      *     <li>JwkThumbprints use a MessageDigest calculation, which is unnecessary overhead for a hashcode</li>
     89|      *     <li>The hashCode calculation uses each parameter's idiomatic (Java) object value instead of the
     90|      *     JwkThumbprint-required canonical (String) value.</li>
   ---
```
## R095 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/symmetric/PBEPBKDF2.java | 408 lines | kw_lines=2 | findings=[]
```
    142|         public BasePBKDF2(String name, int scheme)
    143|         {
>>  144|             this(name, scheme, SHA1);
    145|         }
    146| 
   ---
    386|             provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.id_PBKDF2, "PBKDF2");
    387|             provider.addAlgorithm("SecretKeyFactory.PBKDF2", PREFIX + "$PBKDF2withUTF8");
>>  388|             provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITHHMACSHA1", "PBKDF2");
    389|             provider.addAlgorithm("Alg.Alias.SecretKeyFactory.PBKDF2WITHHMACSHA1ANDUTF8", "PBKDF2");
    390|             provider.addAlgorithm("Alg.Alias.SecretKeyFactory." + PKCSObjectIdentifiers.id_PBKDF2, "PBKDF2");
   ---
```
## R096 | google/paranoid_crypto :: paranoid_crypto/lib/ec_single_checks.py | 395 lines | kw_lines=3 | findings=[(168, 'QMIG-R02'), (301, 'QMIG-R02')]
```
    166|   scalar d via debian_openssl_generator.generate_ec_private_key and verifies
    167|   d * G == P on the curve, guaranteeing zero false positives and recovering d.
>>  168|   By default, DefaultStorage provides precomputed tables for secp256r1,   <<QMIG-R02
    169|   secp384r1, and secp521r1.
    170|   """
   ---
    293|   Java java.util.Random, C glibc/BSD/MSVC rand()) or deterministic derivations
    294|   from all-zero, repeated-byte, sequential-byte, small-integer, or common
>>  295|   placeholder seeds via SHA-1/256/384/512, SHAKE-256, HMAC/HKDF-SHA256, or
    296|   BIP-32.
    297| 
   ---
    299|   exact curve verification d * G == P to guarantee zero false positives and
    300|   attach the recovered discrete logarithm. By default, DefaultStorage provides
>>  301|   precomputed tables for secp256r1, secp384r1, and secp521r1.   <<QMIG-R02
    302|   """
    303| 
   ---
```
## R097 | Legrandin/pycryptodome :: lib/Crypto/Cipher/AES.py | 419 lines | kw_lines=40 | findings=[]
```
      1| #
>>    2| #  Cipher/AES.py : AES
      3| #
      4| # ===================================================================
   ---
     25| from typing import TYPE_CHECKING, Any, Literal, Optional, Union, overload
     26| 
>>   27| from Crypto.Cipher import _create_cipher
     28| from Crypto.Random import get_random_bytes
     29| from Crypto.Util import _cpu_features
   ---
     38| 
     39| if TYPE_CHECKING:
>>   40|     from Crypto.Cipher._mode_cbc import CbcMode
     41|     from Crypto.Cipher._mode_ccm import CcmMode
     42|     from Crypto.Cipher._mode_cfb import CfbMode
   ---
     43|     from Crypto.Cipher._mode_ctr import CtrMode
   ---
     44|     from Crypto.Cipher._mode_eax import EaxMode
   ---
     45|     from Crypto.Cipher._mode_ecb import EcbMode
   ---
     46|     from Crypto.Cipher._mode_gcm import GcmMode
   ---
     47|     from Crypto.Cipher._mode_gcm_siv import GcmSivMode
   ---
     48|     from Crypto.Cipher._mode_kw import KWMode
   ---
     49|     from Crypto.Cipher._mode_kwp import KWPMode
   ---
     50|     from Crypto.Cipher._mode_ocb import OcbMode
   ---
     51|     from Crypto.Cipher._mode_ofb import OfbMode
   ---
     52|     from Crypto.Cipher._mode_openpgp import OpenPgpMode
   ---
     53|     from Crypto.Cipher._mode_siv import SivMode
   ---
     54|     from Crypto.Cipher._mode_xts import XtsMode
   ---
     55|     from Crypto.Util.Counter import CounterParams
   ---
     56| 
   ---
     57| 
     58| MODE_ECB: Literal[1] = 1  #: Electronic Code Book (:ref:`ecb_mode`)
>>   59| MODE_CBC: Literal[2] = 2  #: Cipher-Block Chaining (:ref:`cbc_mode`)
     60| MODE_CFB: Literal[3] = 3  #: Cipher Feedback (:ref:`cfb_mode`)
     61| MODE_OFB: Literal[5] = 5  #: Output Feedback (:ref:`ofb_mode`)
   ---
     62| MODE_CTR: Literal[6] = 6  #: Counter mode (:ref:`ctr_mode`)
   ---
     63| MODE_OPENPGP: Literal[7] = 7  #: OpenPGP mode (:ref:`openpgp_mode`)
>>   64| MODE_CCM: Literal[8] = 8  #: Counter with CBC-MAC (:ref:`ccm_mode`)
     65| MODE_EAX: Literal[9] = 9  #: :ref:`eax_mode`
     66| MODE_SIV: Literal[10] = 10  #: Synthetic Initialization Vector (:ref:`siv_mode`)
   ---
     69| MODE_KW: Literal[13] = 13  #: Key Wrap (:ref:`kw_mode`)
     70| MODE_KWP: Literal[14] = 14  #: Key Wrap with Padding (:ref:`kwp_mode`)
>>   71| MODE_GCM_SIV: Literal[15] = 15  #: AES-GCM-SIV (:ref:`gcm_siv_mode`)
     72| MODE_XTS: Literal[16] = 16  #: XEX with ciphertext stealing, for storage (:ref:`xts_mode`)
     73| 
   ---
     90| # of the precompiled declarations (Crypto.Util._raw_api_ffi_build), which reads
     91| # the source, finds all of them, on any CPU
>>   92| _cdecl = "".join(_cproto.replace("AES", prefix) for prefix in ("AES", "AESNI", "AES_ARMV8"))
     93| 
     94| # Load portable AES
   ---
     95| _raw_aes_lib = load_pycryptodome_raw_lib("Crypto.Cipher._raw_aes", _cdecl)
     96| 
   ---
     97| 
   ---
     98| def _load_aes_hw():
>>   99|     """Return the (start, stop) functions of the AES implementation
    100|     with the AES instructions of the CPU (AES-NI on x86,
    101|     the ARMv8 Cryptography Extensions on AArch64),
   ---
    102|     or None if the CPU does not have them."""
   ---
    103| 
    104|     if _cpu_features.have_aes_ni():
>>  105|         name, prefix = "Crypto.Cipher._raw_aesni", "AESNI"
    106|     elif _cpu_features.have_aes_armv8():
    107|         name, prefix = "Crypto.Cipher._raw_aes_armv8", "AES_ARMV8"
   ---
    108|     else:
    109|         return None
   ---
    131| 
    132|     if len(key) not in key_size:
>>  133|         raise ValueError("Incorrect AES key length (%d bytes)" % len(key))
    134| 
    135|     if use_aesni and _raw_aes_hw:
   ---
    143|     result = start_operation(key_ptr, c_size_t(key_len), cipher.address_of())
    144|     if result:
>>  145|         raise ValueError("Error %X while instantiating the AES cipher" % result)
    146|     return SmartPointer(cipher.get(), stop_operation)
    147| 
   ---
    154| 
    155|     if len(key) != 32:
>>  156|         raise ValueError("Poly1305 with AES requires a 32-byte key")
    157| 
    158|     if nonce is None:
   ---
    159|         nonce = get_random_bytes(16)
    160|     elif len(nonce) != 16:
>>  161|         raise ValueError("Poly1305 with AES requires a 16-byte nonce")
    162| 
    163|     s = new(key[:16], MODE_ECB).encrypt(nonce)
   ---
    283| 
    284| def new(key: Buffer, mode: int, *args: Any, **kwargs: Any) -> Any:
>>  285|     """Create a new AES cipher.
    286| 
    287|     Args:
   ---
    289|         The secret key to use in the symmetric cipher.
    290| 
>>  291|         It must be 16 (*AES-128)*, 24 (*AES-192*) or 32 (*AES-256*) bytes long.
    292| 
    293|         For ``MODE_SIV`` only, it doubles to 32, 48, or 64 bytes.
   ---
    295|         For ``MODE_GCM_SIV`` only, it must be 16 or 32 bytes long.
    296| 
>>  297|         For ``MODE_XTS`` only, it must be 32 or 64 bytes long: two AES-128 or
    298|         AES-256 keys (concatenated), which must be different.
    299|       mode (a ``MODE_*`` constant):
   ---
    300|         The chaining mode to use for encryption or decryption.
   ---
    303|     Keyword Args:
    304|       iv (bytes/bytearray/memoryview):
>>  305|         (Only applicable for ``MODE_CBC``, ``MODE_CFB``, ``MODE_OFB``,
    306|         and ``MODE_OPENPGP`` modes).
    307| 
   ---
    308|         The initialization vector to use for encryption or decryption.
    309| 
>>  310|         For ``MODE_CBC``, ``MODE_CFB``, and ``MODE_OFB`` it must be 16 bytes long.
    311| 
    312|         For ``MODE_OPENPGP`` mode only,
   ---
    385| 
    386|       use_aesni: (boolean):
>>  387|         Use the AES instructions of the CPU (default: use if available):
    388|         AES-NI on x86, or the Cryptography Extensions on 64-bit ARM.
    389| 
   ---
    390|       threads (integer):
   ---
```
## R098 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/pqc/crypto/snova/SnovaEngine.java | 1018 lines | kw_lines=5 | findings=[]
```
    406|         byte[] coefficients = new byte[count];
    407|         SHAKEDigest shake = new SHAKEDigest(256);
>>  408|         shake.update(skSeed, skSeedOff, SnovaKeyPairGenerator.privateSeedLength);
    409|         shake.doFinal(prngOutput, 0, prngOutput.length);
    410| 
   ---
    422|     /**
    423|      * Expand P11, P12 and P21 of the m1 public matrices from the public seed (Algorithms 5 and 8),
>>  424|      * with SHAKE128 in counter mode or AES-128-CTR.
    425|      */
    426|     byte[] genPublicMatrices(byte[] pkSeed, int pkSeedOff)
   ---
    438|             for (int offset = 0; offset < prngOutput.length; offset += shake128Rate)
    439|             {
>>  440|                 shake.update(pkSeed, pkSeedOff, SnovaKeyPairGenerator.publicSeedLength);
    441|                 Pack.longToLittleEndian(blockCounter++, counterBytes, 0);
    442|                 shake.update(counterBytes, 0, 8);
   ---
    446|         else
    447|         {
>>  448|             // the AES-128-CTR key stream from a zero IV
    449|             CTRModeCipher ctrCipher = SICBlockCipher.newInstance(AESEngine.newInstance());
    450|             ctrCipher.init(true, new ParametersWithIV(
   ---
>>  451|                 new KeyParameter(pkSeed, pkSeedOff, SnovaKeyPairGenerator.publicSeedLength), new byte[16]));
    452|             ctrCipher.processBytes(prngOutput, 0, prngOutput.length, prngOutput, 0);
    453|         }
   ---
```
## R099 | Legrandin/pycryptodome :: lib/Crypto/Hash/SHA.py | 23 lines | kw_lines=1 | findings=[]
```
     21| # Crypto.Hash.SHA
     22| 
>>   23| from Crypto.Hash.SHA1 import __doc__, block_size, digest_size, new
   ---
```
## R100 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/pkcs/RSAPrivateKeyStructure.java | 192 lines | kw_lines=1 | findings=[]
```
     83|         if (versionValue < 0 || versionValue > 1)
     84|         {
>>   85|             throw new IllegalArgumentException("wrong version for RSA private key");
     86|         }
     87|         version = versionValue;
   ---
```
