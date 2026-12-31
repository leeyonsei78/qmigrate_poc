# Recall review sheet (validation) — seed 20261231, pool 739 files, sample 100

## R001 | apache/camel :: components/camel-ftp/src/main/java/org/apache/camel/component/file/remote/SftpConfiguration.java | 171 lines | kw_lines=2 | findings=[]
```
     53|     @UriParam(label = "security",
     54|               description = "A comma-separated list of the algorithms for the host key of the server that JSch accepts, in"
>>   55|                             + " order of preference, such as ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512. If not set,"
     56|                             + " the default list of JSch is used.")
     57|     private String serverHostKeys;
   ---
    140|     /**
    141|      * A comma-separated list of the algorithms for the host key of the server that JSch accepts, in order of
>>  142|      * preference, such as ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512. If not set, the default list of JSch is used.
    143|      */
    144|     public void setServerHostKeys(String serverHostKeys) {
   ---
```
## R002 | apache/camel :: components/camel-github2/src/main/java/org/apache/camel/component/github2/consumer/CommitConsumer.java | 267 lines | kw_lines=9 | findings=[]
```
     73|                 }
     74|                 if (!commits.isEmpty()) {
>>   75|                     lastSha = commits.get(0).getSHA1();
     76|                 }
     77|                 LOG.info("Starting from last sha: {}", lastSha);
   ---
    122|             for (GHCommit commit : getRepository().queryCommits().from(branchName).list().withPageSize(100)) {
    123|                 commits.add(commit);
>>  124|                 if (lastSha != null && lastSha.equals(commit.getSHA1())) {
    125|                     lastShaFound = true;
    126|                     break;
   ---
    144|                 for (int i = 0; i < commits.size(); i++) {
    145|                     GHCommit commit = commits.get(i);
>>  146|                     if (lastSha.equals(commit.getSHA1())) {
    147|                         pos = i;
    148|                         break;
   ---
    157|             ArrayDeque<GHCommit> newCommits = new ArrayDeque<>();
    158|             for (GHCommit commit : commits) {
>>  159|                 String sha = commit.getSHA1();
    160|                 if (!commitHashes.contains(sha)) {
    161|                     newCommits.push(commit);
   ---
    167|                 // not read the remembered number of commits again to look for the last routed one
    168|                 LOG.info("Last routed commit {} is no longer on branch {}, continuing from the newest commit {}",
>>  169|                         lastSha, branchName, commits.get(0).getSHA1());
    170|                 lastSha = commits.get(0).getSHA1();
    171|             }
   ---
    172| 
   ---
    176|                 Exchange e = createExchange(true);
    177|                 setUserHeaders(e, newCommit);
>>  178|                 e.getMessage().setHeader(GitHub2Constants.GITHUB_COMMIT_SHA, newCommit.getSHA1());
    179|                 e.getMessage().setHeader(GitHub2Constants.GITHUB_COMMIT_URL, newCommit.getHtmlUrl().toString());
    180|                 if (getEndpoint().isCommitMessageAsBody()) {
   ---
    227|             LOG.warn("Cannot look up the author or the committer of commit {} on GitHub, using the names recorded in the"
    228|                      + " commit instead. Caused by: {}",
>>  229|                     commit.getSHA1(), failure.toString());
    230|         }
    231|     }
   ---
    250|             return commit.getCommitShortInfo();
    251|         } catch (IOException e) {
>>  252|             LOG.debug("Cannot load the data of commit {}: {}", commit.getSHA1(), e.toString());
    253|             return null;
    254|         }
   ---
```
## R003 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/crypto/secretkey/PasswordType.java | 182 lines | kw_lines=14 | findings=[(34, 'QMIG-R04'), (35, 'QMIG-R04'), (36, 'QMIG-R04'), (49, 'QMIG-R05'), (49, 'QMIG-R12'), (50, 'QMIG-R05'), (50, 'QMIG-R12'), (51, 'QMIG-R05'), (51, 'QMIG-R12'), (52, 'QMIG-R05'), (53, 'QMIG-R05'), (54, 'QMIG-R05'), (57, 'QMIG-R12'), (58, 'QMIG-R12'), (59, 'QMIG-R12'), (60, 'QMIG-R04'), (61, 'QMIG-R04'), (63, 'QMIG-R04'), (64, 'QMIG-R04'), (65, 'QMIG-R04'), (66, 'QMIG-R04'), (68, 'QMIG-R04'), (70, 'QMIG-R12'), (71, 'QMIG-R12'), (72, 'QMIG-R12')]
```
     32|     PBEWITHHMACGOST3411("PBEWITHHMACGOST3411", "PasswordType.PbeWithHmacGost3411"),
     33|     PBEWITHHMACRIPEMD160("PBEWITHHMACRIPEMD160", "PasswordType.PbeWithHmacRipemd160"),
>>   34|     PBEWITHHMACSHA1("PBEWITHHMACSHA1", "PasswordType.PbeWithHmacSha1"),   <<QMIG-R04
     35|     PBEWithHmacSHA1AndAES_128("PBEWithHmacSHA1AndAES_128", "PasswordType.PbeWithHmacSha1AndAes128"),   <<QMIG-R04
     36|     PBEWithHmacSHA1AndAES_256("PBEWithHmacSHA1AndAES_256", "PasswordType.PbeWithHmacSha1AndAes256"),   <<QMIG-R04
   ---
     47|     PBEWITHMD2ANDDES("PBEWITHMD2ANDDES", "PasswordType.PbeWithMD2AndDes"),
     48|     PBEWITHMD2ANDRC2("PBEWITHMD2ANDRC2", "PasswordType.PbeWithMD2AndRC2"),
>>   49|     PBEWITHMD5AND128BITAES_CBC_OPENSSL("PBEWITHMD5AND128BITAES-CBC-OPENSSL", "PasswordType.PbeWithMD5And128bitAesCbcOpenssl"),   <<QMIG-R05,QMIG-R12
     50|     PBEWITHMD5AND192BITAES_CBC_OPENSSL("PBEWITHMD5AND192BITAES-CBC-OPENSSL", "PasswordType.PbeWithMD5And192bitAesCbcOpenssl"),   <<QMIG-R05,QMIG-R12
     51|     PBEWITHMD5AND256BITAES_CBC_OPENSSL("PBEWITHMD5AND256BITAES-CBC-OPENSSL", "PasswordType.PbeWithMD5And256bitAesCbcOpenssl"),   <<QMIG-R05,QMIG-R12
   ---
     52|     PBEWithMD5AndDES("PBEWithMD5AndDES", "PasswordType.PbeWithMD5AndDes"),   <<QMIG-R05
   ---
     53|     PBEWithMD5AndTripleDES("PBEWithMD5AndTripleDES", "PasswordType.PbeWithMD5AndTripleDes"),   <<QMIG-R05
   ---
     54|     PBEWITHMD5ANDRC2("PBEWITHMD5ANDRC2", "PasswordType.PbeWithMD5AndRC2"),   <<QMIG-R05
>>   55|     PBEWITHSHAAND2_KEYTRIPLEDES_CBC("PBEWITHSHAAND2-KEYTRIPLEDES-CBC", "PasswordType.PbeWithShaAnd2KeyTripleDesCbc"),
     56|     PBEWITHSHAAND3_KEYTRIPLEDES_CBC("PBEWITHSHAAND3-KEYTRIPLEDES-CBC", "PasswordType.PbeWithShaAnd3KeyTripleDesCbc"),
     57|     PBEWITHSHAAND128BITAES_CBC_BC("PBEWITHSHAAND128BITAES-CBC-BC", "PasswordType.PbeWithShaAnd128bitAesCbcBC"),   <<QMIG-R12
   ---
     58|     PBEWITHSHAAND192BITAES_CBC_BC("PBEWITHSHAAND192BITAES-CBC-BC", "PasswordType.PbeWithShaAnd192bitAesCbcBC"),   <<QMIG-R12
   ---
     59|     PBEWITHSHAAND256BITAES_CBC_BC("PBEWITHSHAAND256BITAES-CBC-BC", "PasswordType.PbeWithShaAnd256bitAesCbcBC"),   <<QMIG-R12
   ---
     60|     PBEWITHSHA1ANDDES("PBEWITHSHA1ANDDES", "PasswordType.PbeWithSha1AndDes"),   <<QMIG-R04
   ---
     61|     PBEWithSHA1AndDESede("PBEWithSHA1AndDESede", "PasswordType.PbeWithSha1AndDesede"),   <<QMIG-R04
   ---
>>   62|     PBEWITHSHAANDIDEA_CBC("PBEWITHSHAANDIDEA-CBC", "PasswordType.PbeWithShaAndIdeaCbc"),
     63|     PBEWITHSHA1ANDRC2("PBEWITHSHA1ANDRC2", "PasswordType.PbeWithSha1AndRC2"),   <<QMIG-R04
     64|     PBEWithSHA1AndRC2_128("PBEWithSHA1AndRC2_128", "PasswordType.PbeWithSha1AndRC2128"),   <<QMIG-R04
   ---
     67|     PBEWITHSHAAND128BITRC4("PBEWITHSHAAND128BITRC4", "PasswordType.PbeWithShaAnd128bitRC4"),
     68|     PBEWithSHA1AndRC4_40("PBEWithSHA1AndRC4_40", "PasswordType.PbeWithSha1AndRC440"),   <<QMIG-R04
>>   69|     PBEWITHSHAANDTWOFISH_CBC("PBEWITHSHAANDTWOFISH-CBC", "PasswordType.PbeWithShaAndTwofishCbc"),
     70|     PBEWITHSHA256AND128BITAES_CBC_BC("PBEWITHSHA256AND128BITAES-CBC-BC", "PasswordType.PbeWithSha256And128bitAesCbcBC"),   <<QMIG-R12
     71|     PBEWITHSHA256AND192BITAES_CBC_BC("PBEWITHSHA256AND192BITAES-CBC-BC", "PasswordType.PbeWithSha256And192bitAesCbcBC"),   <<QMIG-R12
   ---
     72|     PBEWITHSHA256AND256BITAES_CBC_BC("PBEWITHSHA256AND256BITAES-CBC-BC", "PasswordType.PbeWithSha256And256bitAesCbcBC");   <<QMIG-R12
   ---
     73| 
   ---
     74|     private static ResourceBundle res = ResourceBundle.getBundle("org/kse/crypto/secretkey/resources");
   ---
```
## R004 | Coldcard/firmware :: shared/hsm.py | 1035 lines | kw_lines=1 | findings=[]
```
     15| from ubinascii import hexlify as b2a_hex
     16| from ubinascii import unhexlify as a2b_hex
>>   17| from uhashlib import sha256
     18| from ucollections import OrderedDict
     19| from files import CardSlot, CardMissingError
   ---
```
## R005 | apache/hadoop :: hadoop-hdfs-project/hadoop-hdfs/src/main/java/org/apache/hadoop/hdfs/server/namenode/NNStorage.java | 1207 lines | kw_lines=3 | findings=[(72, 'QMIG-R05')]
```
    704|   private void setDeprecatedPropertiesForUpgrade(Properties props) {
    705|     deprecatedProperties = new HashMap<>();
>>  706|     String md5 = props.getProperty(DEPRECATED_MESSAGE_DIGEST_PROPERTY);
    707|     if (md5 != null) {
    708|       deprecatedProperties.put(DEPRECATED_MESSAGE_DIGEST_PROPERTY, md5);
   ---
    709|     }
   ---
    710|   }
   ---
```
## R006 | apache/camel :: components/camel-crypto/src/main/java/org/apache/camel/converter/crypto/CryptoDataFormat.java | 473 lines | kw_lines=12 | findings=[(105, 'QMIG-R04')]
```
     27| import java.security.spec.AlgorithmParameterSpec;
     28| 
>>   29| import javax.crypto.Cipher;
     30| import javax.crypto.CipherInputStream;
     31| import javax.crypto.CipherOutputStream;
   ---
     46| import org.slf4j.LoggerFactory;
     47| 
>>   48| import static javax.crypto.Cipher.DECRYPT_MODE;
     49| import static javax.crypto.Cipher.ENCRYPT_MODE;
     50| 
   ---
     51| /**
   ---
    103|     private byte[] initVector;
    104|     private boolean inline;
>>  105|     private String macAlgorithm = "HmacSHA1";   <<QMIG-R04
    106|     private boolean shouldAppendHMAC = true;
    107|     private AlgorithmParameterSpec algorithmParameterSpec;
   ---
    108|     // The cipher block size is fixed by the algorithm, so it is looked up once and cached rather than building a
>>  109|     // Cipher on every marshal purely to read it.
    110|     private volatile int cachedBlockSize;
    111| 
   ---
    128|     }
    129| 
>>  130|     private Cipher initializeCipher(int mode, Key key, byte[] iv) throws Exception {
    131|         Cipher cipher = cryptoProvider == null ? Cipher.getInstance(algorithm) : Cipher.getInstance(algorithm, cryptoProvider);
    132| 
   ---
    133|         if (key == null) {
   ---
    324|         int blockSize = cachedBlockSize;
    325|         if (blockSize == 0) {
>>  326|             Cipher cipher
    327|                     = cryptoProvider == null ? Cipher.getInstance(algorithm) : Cipher.getInstance(algorithm, cryptoProvider);
    328|             blockSize = cipher.getBlockSize();
   ---
    329|             if (blockSize <= 0) {
   ---
    365| 
    366|     /**
>>  367|      * Meant for use with a Symmetric block Cipher and specifies that the initialization vector should be written to the
    368|      * cipher stream ahead of the encrypted ciphertext. When the payload is to be decrypted this initialization vector
    369|      * will need to be read from the stream. Requires that the formatter has been configured with an init vector that is
   ---
    383| 
    384|     /**
>>  385|      * Meant for use with a Symmetric block Cipher and specifies that the initialization vector should be written to the
    386|      * cipher stream ahead of the encrypted ciphertext. When the payload is to be decrypted this initialization vector
    387|      * will need to be read from the stream. Requires that the formatter has been configured with an init vector that is
   ---
    410| 
    411|     /**
>>  412|      * Sets a custom {@link AlgorithmParameterSpec} that should be used to configure the Cipher. Note that if an
    413|      * Initialization vector is provided then the IvParameterSpec will be used and any value set here will be ignored
    414|      */
   ---
```
## R007 | JHUISI/charm :: charm/schemes/protocol_ao00.py | 215 lines | kw_lines=2 | findings=[]
```
     24| from charm.toolbox.enum import Enum
     25| from socket import socket,AF_INET,SOCK_STREAM,SOL_SOCKET,SO_REUSEADDR
>>   26| import hashlib
     27| import sys
     28| 
   ---
     32| 
     33| def SHA2(bytes1):
>>   34|     s1 = hashlib.new('sha256')
     35|     s1.update(bytes1)
     36|     return s1.digest()
   ---
```
## R008 | binref/refinery :: refinery/units/crypto/keyderive/mspdb.py | 27 lines | kw_lines=1 | findings=[(12, 'QMIG-R04')]
```
     10|     According to documentation, it is an extension of PBKDF1.
     11|     """
>>   12|     def __init__(self, size, salt, iter=100, hash='SHA1'):   <<QMIG-R04
     13|         self.superinit(super(), **vars())
     14| 
   ---
```
## R009 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/PQCComponent.java | 628 lines | kw_lines=5 | findings=[]
```
     18| 
     19| import java.security.KeyPair;
>>   20| import java.security.KeyPairGenerator;
     21| import java.security.Signature;
     22| import java.security.spec.AlgorithmParameterSpec;
   ---
    301|             configuration.setKeyPair(
    302|                     resolveKeyPair(signatureAlgorithm, spec, algorithm.getAlgorithm(),
>>  303|                             algorithm.getBcProvider("KeyPairGenerator")));
    304|             if (ObjectHelper.isEmpty(configuration.getSigner())) {
    305|                 configuration.setSigner(Signature.getInstance(algorithm.getAlgorithm(), algorithm.getBcProvider("Signature")));
   ---
    306|             }
    307|         } else if (ObjectHelper.isNotEmpty(kemAlgorithm)) {
   ---
    308|             PQCKeyEncapsulationAlgorithms algorithm = PQCKeyEncapsulationAlgorithms.valueOf(kemAlgorithm);
    309|             configuration.setKeyPair(
>>  310|                     resolveKeyPair(kemAlgorithm, spec, algorithm.getAlgorithm(), algorithm.getBcProvider("KeyPairGenerator")));
    311|             if (ObjectHelper.isEmpty(configuration.getKeyGenerator())) {
    312|                 configuration.setKeyGenerator(
   ---
    331|         if (keyPair == null) {
    332|             AlgorithmParameterSpec spec = PQCParameterSpecResolver.resolve(algorithm, parameterSpec);
>>  333|             KeyPairGenerator generator = KeyPairGenerator.getInstance(jceAlgorithm, provider);
    334|             generator.initialize(spec, SecureRandomHelper.getSecureRandom());
    335|             keyPair = generator.generateKeyPair();
   ---
```
## R010 | Taku-OS/taku-os :: system/memory/src/org/agentos/memory/Delta.java | 71 lines | kw_lines=2 | findings=[(68, 'QMIG-R04')]
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.*;
      6| 
   ---
     66|  static String pair(String prev,String line){return key(prev+"\u0001"+line);}
     67|  static String key(String s){
>>   68|   try{byte[] d=MessageDigest.getInstance("SHA-1").digest(s.getBytes(StandardCharsets.UTF_8));StringBuilder b=new StringBuilder();for(int i=0;i<8;i++)b.append(String.format(Locale.ROOT,"%02x",d[i]));re   <<QMIG-R04
     69|   catch(Exception e){throw new IllegalStateException(e);}
     70|  }
   ---
```
## R011 | OWASP/mastg :: demos/android/MASVS-CRYPTO/MASTG-DEMO-0071/MastgTest_reversed.java | 163 lines | kw_lines=8 | findings=[(40, 'QMIG-R08'), (81, 'QMIG-R08'), (136, 'QMIG-R08'), (147, 'QMIG-R08')]
```
      7| import java.security.Key;
      8| import java.security.KeyPair;
>>    9| import java.security.KeyPairGenerator;
     10| import java.security.KeyStore;
     11| import java.security.PrivateKey;
   ---
     13| import java.security.cert.Certificate;
     14| import java.security.cert.X509Certificate;
>>   15| import javax.crypto.Cipher;
     16| import javax.security.auth.x500.X500Principal;
     17| import kotlin.Metadata;
   ---
     38|         this.ANDROID_KEYSTORE = "AndroidKeyStore";
     39|         this.KEY_ALIAS = "MultiPurposeKey";
>>   40|         this.ALGORITHM = "RSA";   <<QMIG-R08
     41|         this.BLOCK_MODE = "ECB";
     42|         this.PADDING = "PKCS1Padding";
   ---
     79|         GregorianCalendar endDate = new GregorianCalendar();
     80|         endDate.add(1, 1);
>>   81|         KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA", this.ANDROID_KEYSTORE);   <<QMIG-R08
     82|         Intrinsics.checkNotNullExpressionValue(keyPairGenerator, "getInstance(...)");
     83|         KeyGenParameterSpec.Builder $this$generateKey_u24lambda_u242 = new KeyGenParameterSpec.Builder(this.KEY_ALIAS, 15);
   ---
    102|             X509Certificate cert = getCertificate();
    103|             Intrinsics.checkNotNull(cert);
>>  104|             Cipher cipher = Cipher.getInstance(this.TRANSFORMATION);
    105|             cipher.init(1, cert.getPublicKey());
    106|             return cipher.doFinal(data);
   ---
    118|             Intrinsics.checkNotNull(key, "null cannot be cast to non-null type java.security.PrivateKey");
    119|             PrivateKey privateKey = (PrivateKey) key;
>>  120|             Cipher cipher = Cipher.getInstance(this.TRANSFORMATION);
    121|             cipher.init(2, privateKey);
    122|             return cipher.doFinal(data);
   ---
    134|         Intrinsics.checkNotNull(key, "null cannot be cast to non-null type java.security.PrivateKey");
    135|         PrivateKey privateKey = (PrivateKey) key;
>>  136|         Signature sig = Signature.getInstance("SHA256withRSA");   <<QMIG-R08
    137|         sig.initSign(privateKey);
    138|         sig.update(data);
   ---
    145|         Intrinsics.checkNotNullParameter(data, "data");
    146|         Intrinsics.checkNotNullParameter(signature, "signature");
>>  147|         Signature sig = Signature.getInstance("SHA256withRSA");   <<QMIG-R08
    148|         X509Certificate certificate = getCertificate();
    149|         sig.initVerify(certificate != null ? certificate.getPublicKey() : null);
   ---
```
## R012 | M66B/FairEmail :: app/src/main/java/javax/mail/internet/MimePart.java | 224 lines | kw_lines=5 | findings=[]
```
    128| 
    129|     /**
>>  130|      * Get the Content-MD5 digest of this part. Returns null if
    131|      * none present.
    132|      *
   ---
>>  133|      * @return		content-MD5
    134|      * @exception	MessagingException for failures
    135|      */
   ---
    137| 
    138|     /**
>>  139|      * Set the Content-MD5 of this part.
    140|      *
    141|      * @param  md5	the MD5 value
   ---
    142|      * @exception	IllegalWriteException if the underlying
    143|      *			implementation does not support modification
   ---
    145|      *			obtained from a READ_ONLY folder
    146|      */
>>  147|     public void setContentMD5(String md5) throws MessagingException;
    148| 
    149|     /**
   ---
```
## R013 | Coldcard/firmware :: shared/psbt.py | 2809 lines | kw_lines=3 | findings=[(2258, 'QMIG-R09'), (2276, 'QMIG-R09'), (2341, 'QMIG-R09')]
```
      9| from utils import seconds2human_readable, datetime_from_timestamp, datetime_to_str, node_from_privkey
     10| from chains import NLOCK_IS_TIME
>>   11| from uhashlib import sha256
     12| from uio import BytesIO
     13| from sffile import SizerFile
   ---
   2263| 
   2264|     @staticmethod
>> 2265|     def ecdsa_grind_sign(sk, digest, sighash):
   2266|         # Do the ACTUAL signature ... finally!!!
   2267| 
   ---
   2421|                 #print(" digest %s" % b2a_hex(digest).decode('ascii'))
   2422| 
>> 2423|                 der_sig = self.ecdsa_grind_sign(pk, digest, inp.sighash)
   2424| 
   2425|                 # private key no longer required
   ---
```
## R014 | apache/camel :: components/camel-crypto/src/main/java/org/apache/camel/component/crypto/processor/DigitalSignatureProcessor.java | 110 lines | kw_lines=1 | findings=[]
```
    100|         String algorithm = config.getAlgorithm();
    101|         String provider = config.getProvider();
>>  102|         return provider == null ? Signature.getInstance(algorithm) : Signature.getInstance(algorithm, provider);
    103|     }
    104| 
   ---
```
## R015 | apache/camel :: components/camel-xmlsecurity/src/main/java/org/apache/camel/dataformat/xmlsecurity/XMLSecurityDataFormat.java | 975 lines | kw_lines=12 | findings=[(116, 'QMIG-R08'), (117, 'QMIG-R08'), (118, 'QMIG-R08'), (120, 'QMIG-R04'), (124, 'QMIG-R04'), (424, 'QMIG-R08')]
```
     93|     /**
     94|      * Maps the Java constant names exposed in the model (e.g. {@code "AES_256_GCM"}, {@code "RSA_OAEP"},
>>   95|      * {@code "SHA1"}, {@code "MGF1_SHA1"}) to the W3C algorithm URIs expected by {@link XMLCipher#getInstance(String)}.
     96|      * A value that is already a URI (i.e. not present in the map) is passed through unchanged, so existing routes that
     97|      * use URIs directly continue to work.
   ---
    117|                 Map.entry("RSA_OAEP", XMLCipher.RSA_OAEP),   <<QMIG-R08
    118|                 Map.entry("RSA_OAEP_11", XMLCipher.RSA_OAEP_11),   <<QMIG-R08
>>  119|                 // Digest algorithms (used with RSA-OAEP)
    120|                 Map.entry("SHA1", XMLCipher.SHA1),   <<QMIG-R04
    121|                 Map.entry("SHA256", XMLCipher.SHA256),
   ---
    122|                 Map.entry("SHA512", XMLCipher.SHA512),
   ---
>>  123|                 // MGF algorithms (used with RSA-OAEP)
    124|                 Map.entry("MGF1_SHA1", EncryptionConstants.MGF1_SHA1),   <<QMIG-R04
    125|                 Map.entry("MGF1_SHA256", EncryptionConstants.MGF1_SHA256),
   ---
    126|                 Map.entry("MGF1_SHA512", EncryptionConstants.MGF1_SHA512));
   ---
    162| 
    163|     /**
>>  164|      * Digest Algorithm to be used with RSA-OAEP. The default is SHA-1 (which is not written out unless it is explicitly
    165|      * configured).
    166|      */
   ---
    168| 
    169|     /**
>>  170|      * MGF Algorithm to be used with RSA-OAEP. The default is MGF-SHA-1 (which is not written out unless it is
    171|      * explicitly configured).
    172|      */
   ---
    449|             dataEncryptionKey = generateDataEncryptionKey();
    450|         } else {
>>  451|             keyEncryptionKey = generateKeyEncryptionKey("AES");
    452|             dataEncryptionKey = generateDataEncryptionKey();
    453|         }
   ---
    562|             keyEncryptionKey = generateKeyEncryptionKey("DESede");
    563|         } else {
>>  564|             keyEncryptionKey = generateKeyEncryptionKey("AES");
    565|         }
    566| 
   ---
    706|                 secretKey = new SecretKeySpec(passPhrase, "CAMELLIA");
    707|             } else {
>>  708|                 secretKey = new SecretKeySpec(passPhrase, "AES");
    709|             }
    710|         } catch (InvalidKeyException e) {
   ---
    721|         KeyGenerator keyGenerator = null;
    722|         if (resolvedXmlCipherAlgorithm().equalsIgnoreCase(XMLCipher.TRIPLEDES)) {
>>  723|             keyGenerator = KeyGenerator.getInstance("DESede");
    724|         } else {
    725|             keyGenerator = KeyGenerator.getInstance("AES");
   ---
    726| 
    727|             if (resolvedXmlCipherAlgorithm().equalsIgnoreCase(XMLCipher.AES_128)
   ---
```
## R016 | apache/spark :: common/network-common/src/main/java/org/apache/spark/network/util/TransportConf.java | 616 lines | kw_lines=1 | findings=[]
```
    227|    */
    228|   public String cipherTransformation() {
>>  229|     return conf.get("spark.network.crypto.cipher", "AES/CTR/NoPadding");
    230|   }
    231| 
   ---
```
## R017 | apache/shiro :: crypto/hash/src/main/java/org/apache/shiro/crypto/hash/DefaultHashService.java | 127 lines | kw_lines=2 | findings=[]
```
     29|  * You may specify a hash algorithm via the {@link #setDefaultAlgorithmName(String)} property. Any algorithm name
     30|  * understood by the JDK
>>   31|  * {@link java.security.MessageDigest#getInstance(String) MessageDigest.getInstance(String algorithmName)} method
     32|  * will work, or any Hash algorithm implemented by any loadable {@link HashSpi}. The default is {@code argon2}.
     33|  * <p>
   ---
     48| 
     49|     /**
>>   50|      * The MessageDigest name of the hash algorithm to use for computing hashes.
     51|      */
     52|     private String defaultAlgorithmName;
   ---
```
## R018 | binref/refinery :: refinery/units/formats/archive/xtzpaq.py | 1501 lines | kw_lines=17 | findings=[(1348, 'QMIG-R04'), (1420, 'QMIG-R04')]
```
     12| 
     13| if TYPE_CHECKING:
>>   14|     from hashlib import _Hash
     15| 
     16| import hashlib
   ---
     17| import io
     18| import itertools
   ---
     88|     pc: int
     89| 
>>   90|     sha1: _Hash | None
     91| 
     92|     _cpu_defs: dict[int, str]
   ---
     97|         self.r = array(_TCU32)
     98|         self.m = bytearray()
>>   99|         self.sha1 = None
    100|         self.output = None
    101|         self.header = bytearray()
   ---
    409|         if self.output is not None:
    410|             self.output.write_byte(c)
>>  411|         if self.sha1 is not None:
    412|             self.sha1.update(bytes((c,)))
    413| 
   ---
    414|     def init(self, hbits: int, mbits: int):
   ---
    442|             if self.output is not None:
    443|                 self.output.write_byte(c)
>>  444|             if self.sha1 is not None:
    445|                 self.sha1.update(bytes((c,)))
    446| 
   ---
    447|         cpu = dict(self.__dict__)
   ---
   1049| 
   1050|     def set_hasher(self, hasher: _Hash):
>> 1051|         self.z.sha1 = hasher
   1052| 
   1053|     def write(self, c: int | None):
   ---
   1123|         self.pp.set_output(op)
   1124| 
>> 1125|     def set_hasher(self, sha1: _Hash):
   1126|         self.pp.set_hasher(sha1)
   1127| 
   ---
   1128|     def read_block(self) -> bool:
   ---
   1346|                 seg = MemoryFile(maxlen=jsize)
   1347|                 dc.set_output(seg)
>> 1348|                 sha1 = hashlib.sha1()   <<QMIG-R04
   1349|                 dc.set_hasher(sha1)
   1350|                 dc.decompress_data()
   ---
   1351| 
   ---
   1356|                 if checksum is None:
   1357|                     self.log_debug('no checksum')
>> 1358|                 elif checksum != sha1.digest():
   1359|                     raise RuntimeError('SHA1 mismatch')
   1360| 
   ---
   1361|                 # check csize at first non-d block
   ---
   1418|                         fragment = view[start:start + f]
   1419|                         start += f
>> 1420|                         h = hashlib.sha1(fragment).digest()   <<QMIG-R04
   1421|                         frag[frag_id + i] = h + f.to_bytes(4, 'little') + fragment
   1422| 
   ---
   1424|                     assert seg.remaining_bytes == 8
   1425| 
>> 1426|                 # Test and save h block. Format is: bsize (sha1[20] size)...
   1427|                 # where bsize is the compressed size of the d block with the same id,
   1428|                 # and each size corresonds to a fragment in that block. The list
   ---
```
## R019 | apache/camel :: components/camel-as2/camel-as2-api/src/main/java/org/apache/camel/component/as2/api/util/MicUtils.java | 233 lines | kw_lines=9 | findings=[]
```
     19| import java.io.IOException;
     20| import java.nio.charset.StandardCharsets;
>>   21| import java.security.MessageDigest;
     22| import java.security.NoSuchAlgorithmException;
     23| import java.security.NoSuchProviderException;
   ---
     50|     public static class ReceivedContentMic {
     51|         private final String digestAlgorithmId;
>>   52|         private final String encodedMessageDigest;
     53| 
     54|         public ReceivedContentMic(String digestAlgorithmId, byte[] messageDigest) throws Exception {
   ---
     55|             this.digestAlgorithmId = digestAlgorithmId;
     56|             messageDigest = EntityUtils.encode(messageDigest, "base64");
>>   57|             this.encodedMessageDigest = new String(messageDigest, StandardCharsets.US_ASCII);
     58|         }
     59| 
   ---
     60|         // Used when parsing received content MIC from received string
>>   61|         protected ReceivedContentMic(String digestAlgorithmId, String encodedMessageDigest) {
     62|             this.digestAlgorithmId = digestAlgorithmId;
     63|             this.encodedMessageDigest = encodedMessageDigest;
   ---
     64|         }
     65| 
   ---
     68|         }
     69| 
>>   70|         public String getEncodedMessageDigest() {
     71|             return encodedMessageDigest;
     72|         }
   ---
     73| 
   ---
     74|         @Override
     75|         public String toString() {
>>   76|             return encodedMessageDigest + "," + digestAlgorithmId;
     77|         }
     78|     }
   ---
     80|     public static byte[] createMic(byte[] content, String algorithmId) {
     81|         try {
>>   82|             MessageDigest messageDigest = MessageDigest.getInstance(algorithmId, "BC");
     83|             return messageDigest.digest(content);
     84|         } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
   ---
```
## R020 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/crypto/PQCDefaultSNOVAMaterial.java | 68 lines | kw_lines=5 | findings=[]
```
     36|         }
     37|         BouncyCastleSupport.ensureProviders();
>>   38|         KeyPairGenerator generator;
     39|         try {
     40|             generator = prepareKeyPair();
   ---
     41|             keyPair = generator.generateKeyPair();
>>   42|             signer = Signature.getInstance(PQCSignatureAlgorithms.SNOVA.getAlgorithm(),
     43|                     PQCSignatureAlgorithms.SNOVA.getBcProvider("Signature"));
     44|         } catch (Exception e) {
   ---
     48|     }
     49| 
>>   50|     protected static KeyPairGenerator prepareKeyPair()
     51|             throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
     52|         KeyPairGenerator kpGen = KeyPairGenerator.getInstance(PQCSignatureAlgorithms.SNOVA.getAlgorithm(),
   ---
     53|                 PQCSignatureAlgorithms.SNOVA.getBcProvider("KeyPairGenerator"));
     54|         kpGen.initialize(PQCParameterSpecResolver.resolve("SNOVA", "SNOVA_24_5_5_SHAKE_SSK"),
   ---
     55|                 SecureRandomHelper.getSecureRandom());
   ---
```
## R021 | apache/spark :: sql/catalyst/src/main/java/org/apache/spark/sql/connector/expressions/GeneralScalarExpression.java | 484 lines | kw_lines=4 | findings=[]
```
    393|  *   </ul>
    394|  *  </li>
>>  395|  *  <li>Name: <code>SHA1</code>
    396|  *   <ul>
    397|  *    <li>SQL semantic: <code>SHA1(expr)</code></li>
   ---
    398|  *    <li>Since version: 3.4.0</li>
    399|  *   </ul>
   ---
    405|  *   </ul>
    406|  *  </li>
>>  407|  *  <li>Name: <code>MD5</code>
    408|  *   <ul>
    409|  *    <li>SQL semantic: <code>MD5(expr)</code></li>
   ---
    410|  *    <li>Since version: 3.4.0</li>
    411|  *   </ul>
   ---
```
## R022 | M66B/FairEmail :: app/src/main/java/eu/faircode/email/ProtectedContent.java | 465 lines | kw_lines=6 | findings=[]
```
     70| 
     71| import javax.crypto.BadPaddingException;
>>   72| import javax.crypto.Cipher;
     73| import javax.crypto.IllegalBlockSizeException;
     74| import javax.crypto.NoSuchPaddingException;
   ---
     85|     private static final String DECRYPT_DERIVATION = "PBKDF2WithHmacSHA512";
     86|     private static final int DECRYPT_TAGLEN = 128;
>>   87|     private static final String DECRYPT_TRANSFORMATION = "AES/GCM/NoPadding";
     88|     private static final String DECRYPT_URL = "https://fairemail.net/decrypt/";
     89| 
   ---
    110|         GCMParameterSpec parameterSpec = new GCMParameterSpec(DECRYPT_TAGLEN, iv);
    111| 
>>  112|         final Cipher cipher = Cipher.getInstance(DECRYPT_TRANSFORMATION);
    113|         cipher.init(Cipher.ENCRYPT_MODE, key, parameterSpec);
    114| 
   ---
    115|         byte[] cipherText = cipher.doFinal(html.getBytes(StandardCharsets.UTF_8));
   ---
    144|         KeySpec keySpec = new PBEKeySpec(password.toCharArray(), salt, DECRYPT_ITERATIONS, DECRYPT_KEYLEN);
    145|         SecretKey secret = keyFactory.generateSecret(keySpec);
>>  146|         Cipher cipher = Cipher.getInstance(DECRYPT_TRANSFORMATION);
    147|         IvParameterSpec ivSpec = new IvParameterSpec(iv);
    148|         cipher.init(Cipher.DECRYPT_MODE, secret, ivSpec);
   ---
    149|         byte[] decrypted = cipher.doFinal(encrypted);
    150| 
   ---
```
## R023 | binref/refinery :: refinery/lib/asn1/cms.py | 129 lines | kw_lines=4 | findings=[(93, 'QMIG-R04')]
```
      2| Converts a PKCS#7/CMS ContentInfo to data that serializes as JSON: names flattened, times in ISO
      3| 8601 form, attribute values decoded by their types, OBJECT IDENTIFIERs by name, and every
>>    4| certificate that is not damaged annotated with the SHA-1 hash of its encoding.
      5| """
      6| from __future__ import annotations
   ---
      7| 
>>    8| import hashlib
      9| 
     10| from refinery.lib.asn1.defs import Certificate, ContentInfo, SignedContentInfo
   ---
     91|         if schema is Certificate and not damaged(item.node):
     92|             node = item.node
>>   93|             result['fingerprint'] = hashlib.sha1(item.view[node.start:node.end]).hexdigest()   <<QMIG-R04
     94|         return result
     95|     if type(item) is int:
   ---
    115|     """
    116|     Decode a PKCS#7/CMS ContentInfo and return it as data ready for JSON serialization. Damaged
>>  117|     parts are kept as far as their bytes allow. A certificate is annotated with the SHA-1 of its
    118|     bytes as its fingerprint, unless they are not one well-formed element: when it is cut or its
    119|     lengths disagree with its contents, which bytes are the certificate is not known. Negative
   ---
```
## R024 | Taku-OS/taku-os :: system/assistant/broker/org/agentos/lab/NotebookBridge.java | 187 lines | kw_lines=2 | findings=[]
```
      6| import java.io.ByteArrayOutputStream;
      7| import java.io.IOException;
>>    8| import java.security.MessageDigest;
      9| import java.util.HashSet;
     10| import java.util.HexFormat;
   ---
    114|         }
    115|         requireCurrentUser(user);
>>  116|         String checksum = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    117|         if (!checksum.equals(reference.optString("sha256"))) throw new IOException("NOTEBOOK_IMAGE_CHANGED");
    118|         var options = new BitmapFactory.Options();
   ---
```
## R025 | JHUISI/charm :: charm/schemes/pksig/pksig_rsa_hw09.py | 206 lines | kw_lines=9 | findings=[(33, 'QMIG-R04')]
```
      1| '''
>>    2| **Hohenberger-Waters RSA Stateless Signature (HW09-RSA)**
      3| 
      4| *Authors:* S. Hohenberger, B. Waters
   ---
     12| 
     13| * **Type:** signature (public key)
>>   14| * **Setting:** RSA
     15| * **Assumption:** RSA
     16| 
   ---
     17| .. rubric:: Implementation
   ---
     26| from charm.toolbox.conversion import Conversion
     27| from charm.toolbox.specialprimes import BlumWilliamsInteger
>>   28| import hmac, hashlib, math
     29| 
     30| debug = False
   ---
     31| 
>>   32| def SHA1(bytes1):
     33|   s1 = hashlib.new('sha1')  # nosec B324 - SHA1 used for historical compatibility   <<QMIG-R04
     34|   s1.update(bytes1)
   ---
     35|   return s1.digest()
   ---
     61|   def eval(self, k, input1): 
     62|     if type(k) == integer:
>>   63|         h = hmac.new(serialize(k), b'', hashlib.sha1)
     64|     else:
     65|         h = hmac.new(serialize(integer(k)), b'', hashlib.sha1)
   ---
     66|     
     67|     h.update(input1)
   ---
     96|     >>> q = integer(12220150399144091059083151334113293594120344494042436487743750419696868216757186059428173175925369884682105191510729093971051869295857706815002710593321543) #doctest:+SKIP
     97|     >>> (public_key, secret_key) = pksig.keygen(1024, p, q) #doctest:+SKIP
>>   98|     >>> msg = SHA1(b'this is the message I want to sign.') #doctest:+SKIP
     99|     >>> signature = pksig.sign(public_key, secret_key, msg) #doctest:+SKIP
    100|     >>> pksig.verify(public_key, msg, signature) #doctest:+SKIP
   ---
```
## R026 | apache/shiro :: core/src/main/java/org/apache/shiro/mgt/AbstractRememberMeManager.java | 787 lines | kw_lines=5 | findings=[]
```
     57|  * <h2>Default encryption key</h2>
     58|  * This implementation uses an {@link AesCipherService AesCipherService} for strong encryption by default.  It also
>>   59|  * uses a default generated symmetric key to both encrypt and decrypt data.  As AES is a symmetric cipher, the same
     60|  * {@code key} is used to both encrypt and decrypt data, BUT NOTE:
     61|  * <p/>
   ---
    175| 
    176|     /**
>>  177|      * Cipher to use for encrypting/decrypting serialized byte arrays for added security
    178|      */
    179|     private CipherService cipherService = new AesCipherService();
   ---
    180| 
    181|     /**
>>  182|      * Cipher encryption key to use with the Cipher when encrypting data
    183|      */
    184|     private byte[] encryptionCipherKey;
   ---
    185| 
    186|     /**
>>  187|      * Cipher decryption key to use with the Cipher when decrypting data
    188|      */
    189|     private byte[] decryptionCipherKey;
   ---
    289|      * Unless overridden by the {@link #setCipherService} method, the default instance is an {@link AesCipherService}.
    290|      *
>>  291|      * @return the {@code Cipher} to use for encrypting and decrypting serialized identity data to prevent easy
    292|      * inspection of Subject identity data
    293|      */
   ---
```
## R027 | OWASP/mastg :: demos/android/MASVS-CRYPTO/MASTG-DEMO-0075/MastgTest_reversed.java | 108 lines | kw_lines=12 | findings=[(85, 'QMIG-R12')]
```
      7| import java.security.KeyStore;
      8| import java.security.KeyStoreException;
>>    9| import java.security.MessageDigest;
     10| import java.security.NoSuchAlgorithmException;
     11| import java.security.NoSuchProviderException;
   ---
     16| import java.util.Iterator;
     17| import javax.crypto.BadPaddingException;
>>   18| import javax.crypto.Cipher;
     19| import javax.crypto.IllegalBlockSizeException;
     20| import javax.crypto.KeyGenerator;
   ---
     63|         keyStore.load(null);
     64|         results.append("KeyStore provider: " + keyStore.getProvider().getName() + "\n");
>>   65|         KeyGenerator keyGen = KeyGenerator.getInstance("AES");
     66|         results.append("Default KeyGenerator provider: " + keyGen.getProvider().getName() + "\n");
     67|         MessageDigest digest = MessageDigest.getInstance("SHA-256");
   ---
     68|         results.append("Default MessageDigest provider: " + digest.getProvider().getName() + "\n");
     69|         Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
   ---
     70|         results.append("Default Cipher provider: " + cipher.getProvider().getName() + "\n");
   ---
     71|         Cipher cipherBC = Cipher.getInstance("AES/GCM/NoPadding", "BC");
   ---
     72|         results.append("Default Cipher provider: " + cipherBC.getProvider().getName() + "\n");
   ---
     73|         byte[] keyBytes = new byte[16];
   ---
     74|         new SecureRandom().nextBytes(keyBytes);
   ---
>>   75|         SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
     76|         byte[] iv = new byte[12];
     77|         new SecureRandom().nextBytes(iv);
   ---
     83|         Intrinsics.checkNotNull(ciphertext);
     84|         results.append("\n\nCiphertext: " + toHex(ciphertext) + "\n");
>>   85|         Cipher cipherCustom = Cipher.getInstance("AES/CBC/PKCS5Padding", "CustomProvider");   <<QMIG-R12
     86|         cipherCustom.init(1, key, gcmSpec);
     87|         byte[] plaintext2 = "Hello MAS".getBytes(Charsets.UTF_8);
   ---
     93|         for (Iterator it = ArrayIteratorKt.iterator(Security.getProviders()); it.hasNext(); it = it) {
     94|             Provider provider = (Provider) it.next();
>>   95|             Cipher cipherCustom2 = cipherCustom;
     96|             builder.append("provider: " + provider.getName() + " " + provider.getVersion() + " (" + provider.getInfo() + ")\n");
     97|             cipherCustom = cipherCustom2;
   ---
```
## R028 | Taku-OS/taku-os :: system/assistant/broker/org/agentos/lab/SystemAiSettings.java | 161 lines | kw_lines=1 | findings=[]
```
    151|   List<String> keys=new ArrayList<>(AiPolicy.keys(apps));Collections.sort(keys);StringBuilder snapshot=new StringBuilder().append(result.getBoolean("enabled")).append('\0').append("audio=").append(res
    152|   for(String key:keys)snapshot.append('\0').append(key).append('=').append(apps.getBoolean(key));
>>  153|   byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(snapshot.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    154|   return result.put("revision",java.nio.ByteBuffer.wrap(digest).getLong() & Long.MAX_VALUE);
    155|  }
   ---
```
## R029 | binref/refinery :: refinery/lib/fast/scramble.py | 70 lines | kw_lines=3 | findings=[]
```
      1| from __future__ import annotations
      2| 
>>    3| import hashlib
      4| import struct
      5| 
   ---
      9| 
     10|     def __init__(self, key: bytes):
>>   11|         self._seeded = hashlib.sha256(key)
     12|         self._counter = 0
     13|         self._buf = b''
   ---
     61|     result = bytearray(len(data))
     62|     prev = 0
>>   63|     round_seeded = hashlib.sha256(bytes(key) + b'%c' % round_idx)
     64|     for i, byte in enumerate(data):
     65|         h = round_seeded.copy()
   ---
```
## R030 | Coldcard/firmware :: shared/flow.py | 586 lines | kw_lines=1 | findings=[]
```
    347|                    story=("Enable Seed Vault? Adds prompt to store temporary seeds "
    348|                           "into Seed Vault, where they can easily be reused later.\n\n"
>>  349|                           "WARNING: Seed Vault is encrypted (AES-256-CTR) by your seed,"
    350|                           " but not held directly inside secure elements. Backups are required"
    351|                           " after any change to vault! Recommended for experiments or temporary use."),
   ---
```
## R031 | apache/hadoop :: hadoop-common-project/hadoop-common/src/main/java/org/apache/hadoop/crypto/key/KeyShell.java | 556 lines | kw_lines=1 | findings=[]
```
    415|         "by the <keyname> argument within the provider specified by the\n" +
    416|         "-provider argument. You may specify a cipher with the -cipher\n" +
>>  417|         "argument. The default cipher is currently \"AES/CTR/NoPadding\".\n" +
    418|         "The default keysize is 128. You may specify the requested key\n" +
    419|         "length using the -size argument. Arbitrary attribute=value\n" +
   ---
```
## R032 | Taku-OS/taku-os :: system/desktop-widgets/clock/src/org/taku/widgets/MusicShelfStore.java | 738 lines | kw_lines=2 | findings=[]
```
     23| import java.net.URL;
     24| import java.nio.charset.StandardCharsets;
>>   25| import java.security.MessageDigest;
     26| import java.util.ArrayList;
     27| import java.util.Collections;
   ---
    143|     }
    144|     private static String hash(String value) throws Exception {
>>  145|         byte[] bytes = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    146|         StringBuilder out = new StringBuilder();
    147|         for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
   ---
```
## R033 | Taku-OS/taku-os :: tooling/sticker-claw/app/src/Works.java | 298 lines | kw_lines=2 | findings=[]
```
      4| import java.nio.charset.StandardCharsets;
      5| import java.nio.file.*;
>>    6| import java.security.MessageDigest;
      7| import java.util.*;
      8| import org.json.*;
   ---
     23| 
     24|     static String hash(byte[] data) {
>>   25|         try { return hex(MessageDigest.getInstance("SHA-256").digest(data)); } catch (java.security.NoSuchAlgorithmException e) { throw new AssertionError(e); }
     26|     }
     27| 
   ---
```
## R034 | apache/camel :: core/camel-core-model/src/main/java/org/apache/camel/model/dataformat/CryptoDataFormat.java | 296 lines | kw_lines=7 | findings=[(60, 'QMIG-R04'), (62, 'QMIG-R04'), (191, 'QMIG-R04')]
```
     47|     @XmlAttribute
     48|     @Metadata(label = "advanced", javaType = "byte[]",
>>   49|               description = "Refers to a byte array containing the Initialization Vector that will be used to initialize the Cipher.")
     50|     private String initVector;
     51|     @XmlAttribute
   ---
     52|     @Metadata(label = "advanced", javaType = "java.security.spec.AlgorithmParameterSpec",
>>   53|               description = "A JCE AlgorithmParameterSpec used to initialize the Cipher.")
     54|     private String algorithmParameterSpec;
     55|     @XmlAttribute
   ---
     58|     private String bufferSize;
     59|     @XmlAttribute
>>   60|     @Metadata(defaultValue = "HmacSHA1",   <<QMIG-R04
     61|               description = "The JCE algorithm name indicating the Message Authentication algorithm.")
     62|     private String macAlgorithm = "HmacSHA1";   <<QMIG-R04
   ---
     63|     @XmlAttribute
     64|     @Metadata(defaultValue = "true", javaType = "java.lang.Boolean",
   ---
    189|         private String algorithmParameterSpec;
    190|         private String bufferSize;
>>  191|         private String macAlgorithm = "HmacSHA1";   <<QMIG-R04
    192|         private String shouldAppendHMAC;
    193|         private String inline;
   ---
    218| 
    219|         /**
>>  220|          * Refers to a byte array containing the Initialization Vector that will be used to initialize the Cipher.
    221|          */
    222|         public Builder initVector(String initVector) {
   ---
    226| 
    227|         /**
>>  228|          * A JCE AlgorithmParameterSpec used to initialize the Cipher.
    229|          */
    230|         public Builder algorithmParameterSpec(String algorithmParameterSpec) {
   ---
```
## R035 | apache/camel :: components/camel-xmlsecurity/src/main/java/org/apache/camel/component/xmlsecurity/processor/XmlVerifierConfiguration.java | 216 lines | kw_lines=2 | findings=[]
```
     78|               description = "Whether the verifier sets the properties org.apache.jcp.xml.dsig.secureValidation and"
     79|                             + " org.jcp.xml.dsig.secureValidation to true, which makes the XML signature provider reject, for"
>>   80|                             + " example, MD5 algorithms, more than 30 references and more than 5 transforms per reference. If false,"
     81|                             + " the verifier does not set them and the default of the provider applies, which for the Apache"
     82|                             + " Santuario provider is also secure validation.")
   ---
    203|     /**
    204|      * Whether the verifier sets the properties org.apache.jcp.xml.dsig.secureValidation and
>>  205|      * org.jcp.xml.dsig.secureValidation to true, which makes the XML signature provider reject, for example, MD5
    206|      * algorithms, more than 30 references and more than 5 transforms per reference. If false, the verifier does not set
    207|      * them and the default of the provider applies, which for the Apache Santuario provider is also secure validation.
   ---
```
## R036 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/crypto/PQCDefaultMAYOMaterial.java | 67 lines | kw_lines=5 | findings=[]
```
     36|         }
     37|         BouncyCastleSupport.ensureProviders();
>>   38|         KeyPairGenerator generator;
     39|         try {
     40|             generator = prepareKeyPair();
   ---
     41|             keyPair = generator.generateKeyPair();
>>   42|             signer = Signature.getInstance(PQCSignatureAlgorithms.MAYO.getAlgorithm(),
     43|                     PQCSignatureAlgorithms.MAYO.getBcProvider("Signature"));
     44|         } catch (Exception e) {
   ---
     48|     }
     49| 
>>   50|     protected static KeyPairGenerator prepareKeyPair()
     51|             throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
     52|         KeyPairGenerator kpGen = KeyPairGenerator.getInstance(PQCSignatureAlgorithms.MAYO.getAlgorithm(),
   ---
     53|                 PQCSignatureAlgorithms.MAYO.getBcProvider("KeyPairGenerator"));
     54|         kpGen.initialize(PQCParameterSpecResolver.resolve("MAYO", "mayo5"), SecureRandomHelper.getSecureRandom());
   ---
     55|         return kpGen;
   ---
```
## R037 | Coldcard/firmware :: shared/tapsigner.py | 111 lines | kw_lines=1 | findings=[]
```
     16|     try:
     17|         backup_key = a2b_hex(backup_key)
>>   18|         # AES-128-CTR (ARM assembly module only supports AES-256-CTR)
     19|         decrypt = ngu.aes.CTR(backup_key, bytes(16))  # IV 0
     20|         decrypted = decrypt.cipher(data).decode().strip()
   ---
```
## R038 | binref/refinery :: refinery/units/crypto/cipher/rc4.py | 27 lines | kw_lines=1 | findings=[]
```
      1| from __future__ import annotations
      2| 
>>    3| from Cryptodome.Cipher import ARC4
      4| 
      5| from refinery.lib.crypto import PyCryptoFactoryWrapper
   ---
```
## R039 | apache/camel :: components/camel-mina-sftp/src/main/java/org/apache/camel/component/file/remote/mina/MinaSftpConfiguration.java | 308 lines | kw_lines=3 | findings=[]
```
     59|     @UriParam(label = "security", javaType = "java.lang.String",
     60|               description = "Comma-separated list of the server host key algorithms to offer to the server, in order of"
>>   61|                             + " preference, for example ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256. The names are those of"
     62|                             + " Apache MINA SSHD; an unknown or unsupported name fails the connection. If not set, the default"
     63|                             + " list of Apache MINA SSHD is used.")
   ---
    148|     /**
    149|      * Comma-separated list of the server host key algorithms to offer to the server, in order of preference, for
>>  150|      * example ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256. The names are those of Apache MINA SSHD; an unknown or
    151|      * unsupported name fails the connection. If not set, the default list of Apache MINA SSHD is used.
    152|      */
   ---
    157|     /**
    158|      * Comma-separated list of the server host key algorithms to offer to the server, in order of preference, for
>>  159|      * example ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256. The names are those of Apache MINA SSHD; an unknown or
    160|      * unsupported name fails the connection. If not set, the default list of Apache MINA SSHD is used.
    161|      */
   ---
```
## R040 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/DViewCsr.java | 465 lines | kw_lines=2 | findings=[(455, 'QMIG-R08'), (460, 'QMIG-R08')]
```
     30| import java.io.IOException;
     31| import java.security.KeyPair;
>>   32| import java.security.KeyPairGenerator;
     33| import java.security.PublicKey;
     34| import java.text.MessageFormat;
   ---
    453|     public static void main(String[] args) throws Exception {
    454|         DialogViewer.prepare();
>>  455|         KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", KSE.BC);   <<QMIG-R08
    456|         KeyPair keyPair = keyGen.genKeyPair();
    457|         JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(
   ---
```
## R041 | Taku-OS/taku-os :: system/plugins/host/org/taku/plugins/host/PluginManager.java | 528 lines | kw_lines=2 | findings=[]
```
    239|                 int status = connection.getResponseCode();
    240|                 if (status != 200) throw new PluginException("DOWNLOAD_FAILED", "HTTP " + status);
>>  241|                 java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
    242|                 long total = 0;
    243|                 try (InputStream input = connection.getInputStream(); OutputStream output = Files.newOutputStream(download, StandardOpenOption.TRUNCATE_EXISTING)) {
   ---
    277|             java.security.PublicKey key = java.security.KeyFactory.getInstance("Ed25519")
    278|                     .generatePublic(new java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(publicKey)));
>>  279|             java.security.Signature verifier = java.security.Signature.getInstance("Ed25519");
    280|             verifier.initVerify(key);
    281|             try (InputStream input = Files.newInputStream(archive)) {
   ---
```
## R042 | JHUISI/charm :: charm/schemes/pkenc/pkenc_paillier99.py | 118 lines | kw_lines=1 | findings=[]
```
     52|     
     53|     def __add__(self, other):
>>   54|         if type(other) == int: # rhs must be Cipher
     55|            lhs = dict.__getitem__(self, self.key)
     56|            return Ciphertext({self.key:lhs * ((self.pk['g'] ** other) % self.pk['n2']) }, 
   ---
```
## R043 | nucypher/nucypher :: nucypher/policy/conditions/lingo.py | 823 lines | kw_lines=3 | findings=[]
```
      4| import operator as pyoperator
      5| from enum import Enum
>>    6| from hashlib import md5
      7| from typing import Any, List, Optional, Tuple, Type, Union
      8| 
   ---
    223|         )
    224| 
>>  225|         self.id = md5(bytes(self)).hexdigest()[:6]
    226| 
    227|     def __repr__(self):
   ---
    701|         self.check_version_compatibility(version)
    702|         self.version = version
>>  703|         self.id = md5(bytes(self)).hexdigest()[:6]
    704| 
    705|     @classmethod
   ---
```
## R044 | dbeaver/dbeaver :: plugins/org.jkiss.dbeaver.model.security/src/org/jkiss/dbeaver/model/security/linux/LinuxKeyring.java | 290 lines | kw_lines=2 | findings=[]
```
     28| import org.jkiss.dbeaver.model.security.DBKeychainException;
     29| 
>>   30| import java.security.MessageDigest;
     31| import java.security.ProviderException;
     32| import java.util.Arrays;
   ---
    156|         }
    157|         try {
>>  158|             if (!MessageDigest.isEqual(password, storedPassword)) {
    159|                 throw new ProviderException("Linux keyring returned a different password after storing it");
    160|             }
   ---
```
## R045 | apache/camel :: core/camel-api/src/main/java/org/apache/camel/spi/OAuthTokenValidationConfig.java | 583 lines | kw_lines=1 | findings=[]
```
    406|     /**
    407|      * Allowed JWS algorithms for JWT validation. When set, JWTs signed with algorithms not in this set are rejected.
>>  408|      * When null (default), any RSA or EC algorithm supported by the verifier is accepted.
    409|      *
    410|      * @since 4.21
   ---
```
## R046 | apache/camel :: components/camel-ibm/camel-ibm-cos/src/main/java/org/apache/camel/component/ibm/cos/IBMCOSConstants.java | 170 lines | kw_lines=2 | findings=[(70, 'QMIG-R05')]
```
     64|     String CONTENT_LENGTH = "CamelIBMCOSContentLength";
     65|     /**
>>   66|      * The base64 encoded 128-bit MD5 digest of the object. Not used: the component does not set or read this header
     67|      */
     68|     @Metadata(description = "The base64 encoded 128-bit MD5 digest of the object. Not used: the component does not set or read this header",
   ---
     69|               javaType = "String")
     70|     String CONTENT_MD5 = "CamelIBMCOSContentMD5";   <<QMIG-R05
   ---
```
## R047 | apache/camel :: components/camel-jsch/src/main/java/org/apache/camel/component/scp/ScpConfiguration.java | 306 lines | kw_lines=4 | findings=[]
```
     84|     @UriParam(label = "security",
     85|               description = "A comma-separated list of the signature algorithms that are accepted for the CA signature of an"
>>   86|                             + " OpenSSH host certificate, for example ssh-ed25519,rsa-sha2-512. The CA keys are the"
     87|                             + " @cert-authority entries of the known hosts file. If not set, the JSch default list is used,"
     88|                             + " which does not accept the SHA-1 based ssh-rsa.")
   ---
     89|     private String caSignatureAlgorithms;
     90|     @UriParam(label = "security", enums = "no,yes", defaultValue = "no", security = "insecure:ssl",
   ---
    238|     /**
    239|      * A comma-separated list of the signature algorithms that are accepted for the CA signature of an OpenSSH host
>>  240|      * certificate, for example ssh-ed25519,rsa-sha2-512. The CA keys are the &#64;cert-authority entries of the known
    241|      * hosts file. If not set, the JSch default list is used, which does not accept the SHA-1 based ssh-rsa.
    242|      */
   ---
    243|     public void setCaSignatureAlgorithms(String caSignatureAlgorithms) {
   ---
```
## R048 | nucypher/nucypher :: nucypher/blockchain/eth/registry.py | 351 lines | kw_lines=2 | findings=[]
```
>>    1| import hashlib
      2| import json
      3| from abc import ABC, abstractmethod
   ---
    292|         if self._id:
    293|             return self._id
>>  294|         blake = hashlib.blake2b()
    295|         blake.update(json.dumps(self._data).encode())
    296|         self._id = blake.digest().hex()
   ---
```
## R049 | binref/refinery :: refinery/units/crypto/keyderive/scrypt.py | 41 lines | kw_lines=2 | findings=[]
```
      1| from __future__ import annotations
      2| 
>>    3| import hashlib
      4| 
      5| from refinery.lib.types import Param, buf
   ---
     32| 
     33|     def process(self, data):
>>   34|         return hashlib.scrypt(
     35|             bytes(data),
     36|             salt=bytes(self.args.salt),
   ---
```
## R050 | binref/refinery :: refinery/units/crypto/cipher/twofish.py | 17 lines | kw_lines=1 | findings=[]
```
     11| 
     12|     Twofish is a symmetric block cipher with a 128-bit block size, designed by Bruce Schneier, John
>>   13|     Kelsey, Doug Whiting, David Wagner, Chris Hall, and Niels Ferguson. It was one of the five AES
     14|     finalists. The cipher uses key-dependent S-boxes, a 16-round Feistel network, an MDS matrix,
     15|     and a pseudo-Hadamard transform (PHT). It supports key sizes of 128, 192, and 256 bits. Twofish
   ---
```
## R051 | JHUISI/charm :: charm/schemes/pksig/pksig_cl03.py | 150 lines | kw_lines=6 | findings=[]
```
     13| * **Type:** signature (public key)
     14| * **Setting:** integer groups
>>   15| * **Assumption:** Strong RSA
     16| 
     17| .. rubric:: Implementation
   ---
     22| from charm.toolbox.PKSig import PKSig
     23| from charm.core.math.integer import integer,isPrime,random,randomPrime,randomBits
>>   24| import hashlib
     25| 
     26| def SHA1(bytes1):
   ---
     27|     s1 = hashlib.new('sha256')
     28|     s1.update(bytes1)
   ---
     29|     return s1.digest()
   ---
     39|     >>> q = integer(25806791860198780216123533220157510131833627659100364815258741328806284055493647951841418122944864389129382151632630375439181728665686745203837140362092027)
     40|     >>> (public_key, secret_key) = pksig.keygen(1024, p, q)
>>   41|     >>> msg = integer(SHA1(b'This is the message I want to hash.'))
     42|     >>> signature = pksig.sign(public_key, secret_key, msg)
     43|     >>> pksig.verify(public_key, msg, signature)
   ---
     48|     >>> j = 16
     49|     >>> for i in range(1, j + 1): g[str(i)] = randomQR(public_key['N'])
>>   50|     >>> for i in range(1, j + 1): m[str(i)] = integer(SHA1(Conversion.IP2OS(random(public_key['N']))))
     51|     >>> Cx = 1 % public_key['N']
     52|     >>> for i in range(1, len(m) + 1): Cx = Cx*(g[str(i)] ** m[str(i)])
   ---
```
## R052 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/PQCConfiguration.java | 514 lines | kw_lines=17 | findings=[(120, 'QMIG-R08')]
```
     21| import java.security.Signature;
     22| 
>>   23| import javax.crypto.KeyAgreement;
     24| import javax.crypto.KeyGenerator;
     25| 
   ---
     85|     @Metadata(label = "advanced")
     86|     private String parameterSpec;
>>   87|     @UriParam(enums = "AES,ARIA,RC2,RC5,CAMELLIA,CAST5,CAST6,CHACHA7539,DSTU7624,GOST28147,GOST3412_2015,GRAIN128,HC128,HC256,SALSA20,SEED,SM4,DESEDE",
     88|               description = "The symmetric algorithm of the secret key that the key encapsulation operations derive from"
     89|                             + " the shared secret, such as AES. Required by the key encapsulation operations and their"
   ---
     90|                             + " hybrid forms.")
     91|     @Metadata(label = "advanced")
   ---
    121|               description = "The classical signature algorithm of hybridSign and hybridVerify. When classicalSigner is"
    122|                             + " not set, the Signature is created for it: SHA256withECDSA, SHA384withECDSA and"
>>  123|                             + " SHA512withECDSA for the ECDSA values, Ed25519 and Ed448, and SHA256withRSA,"
    124|                             + " SHA384withRSA and SHA512withRSA for the RSA values. The curve or RSA key size is the one"
    125|                             + " of classicalKeyPair; only ECDSA_P256 and ED25519 with signatureAlgorithm MLDSA get a"
   ---
    126|                             + " default key pair.")
   ---
    130|     @UriParam(enums = "ECDH_P256,ECDH_P384,ECDH_P521,X25519,X448",
    131|               description = "The classical key agreement algorithm of the hybrid key encapsulation operations. When"
>>  132|                             + " classicalKeyAgreement is not set, the KeyAgreement is created for it: ECDH for the ECDH"
    133|                             + " values, X25519 or X448. The curve is the one of classicalKeyPair; only X25519 and"
    134|                             + " ECDH_P256 with keyEncapsulationAlgorithm MLKEM get a default key pair.")
   ---
    136|     private String classicalKEMAlgorithm;
    137| 
>>  138|     @UriParam(description = "The classical key pair of the hybrid operations: an EC, EdDSA or RSA key pair for"
    139|                             + " hybridSign and hybridVerify, an EC or XDH key pair for the hybrid key encapsulation"
    140|                             + " operations.")
   ---
    147|     private Signature classicalSigner;
    148| 
>>  149|     @UriParam(description = "The classical javax.crypto.KeyAgreement of the hybrid key encapsulation operations. When"
    150|                             + " not set, the producer creates one for classicalKEMAlgorithm.")
    151|     @Metadata(label = "advanced", autowired = true)
   ---
>>  152|     private KeyAgreement classicalKeyAgreement;
    153| 
    154|     @UriParam(defaultValue = "HKDF-SHA256", enums = "HKDF-SHA256,HKDF-SHA384,HKDF-SHA512",
   ---
    296|     /**
    297|      * The symmetric algorithm of the secret key that the key encapsulation operations derive from the shared secret,
>>  298|      * such as AES. Required by the key encapsulation operations and their hybrid forms.
    299|      */
    300|     public void setSymmetricKeyAlgorithm(String symmetricKeyAlgorithm) {
   ---
    372|     /**
    373|      * The classical signature algorithm of hybridSign and hybridVerify. When classicalSigner is not set, the Signature
>>  374|      * is created for it: SHA256withECDSA, SHA384withECDSA and SHA512withECDSA for the ECDSA values, Ed25519 and Ed448,
    375|      * and SHA256withRSA, SHA384withRSA and SHA512withRSA for the RSA values. The curve or RSA key size is the one of
    376|      * classicalKeyPair; only ECDSA_P256 and ED25519 with signatureAlgorithm MLDSA get a default key pair.
   ---
    377|      */
   ---
    386|     /**
    387|      * The classical key agreement algorithm of the hybrid key encapsulation operations. When classicalKeyAgreement is
>>  388|      * not set, the KeyAgreement is created for it: ECDH for the ECDH values, X25519 or X448. The curve is the one of
    389|      * classicalKeyPair; only X25519 and ECDH_P256 with keyEncapsulationAlgorithm MLKEM get a default key pair.
    390|      */
   ---
    398| 
    399|     /**
>>  400|      * The classical key pair of the hybrid operations: an EC, EdDSA or RSA key pair for hybridSign and hybridVerify, an
    401|      * EC or XDH key pair for the hybrid key encapsulation operations.
    402|      */
   ---
    417|     }
    418| 
>>  419|     public KeyAgreement getClassicalKeyAgreement() {
    420|         return classicalKeyAgreement;
    421|     }
   ---
    422| 
    423|     /**
>>  424|      * The classical javax.crypto.KeyAgreement of the hybrid key encapsulation operations. When not set, the producer
    425|      * creates one for classicalKEMAlgorithm.
    426|      */
   ---
>>  427|     public void setClassicalKeyAgreement(KeyAgreement classicalKeyAgreement) {
    428|         this.classicalKeyAgreement = classicalKeyAgreement;
    429|     }
   ---
```
## R053 | apache/hadoop :: hadoop-tools/hadoop-azure/src/main/java/org/apache/hadoop/fs/azurebfs/constants/HttpHeaderConfigurations.java | 145 lines | kw_lines=4 | findings=[(39, 'QMIG-R05'), (84, 'QMIG-R05'), (108, 'QMIG-R05')]
```
     37|   public static final String CONTENT_ENCODING = "Content-Encoding";
     38|   public static final String CONTENT_LANGUAGE = "Content-Language";
>>   39|   public static final String CONTENT_MD5 = "Content-MD5";   <<QMIG-R05
     40|   public static final String CONTENT_TYPE = "Content-Type";
     41|   public static final String RANGE = "Range";
   ---
     82|   public static final String X_MS_LEASE_BREAK_PERIOD = "x-ms-lease-break-period";
     83|   public static final String EXPECT = "Expect";
>>   84|   public static final String X_MS_RANGE_GET_CONTENT_MD5 = "x-ms-range-get-content-md5";   <<QMIG-R05
     85| 
     86|   /**
   ---
    103| 
    104|   /**
>>  105|    * Http Request Header for denoting MD5 hash of the blob content.
    106|    * {@value}
    107|    */
   ---
>>  108|   public static final String X_MS_BLOB_CONTENT_MD5 = "x-ms-blob-content-md5";   <<QMIG-R05
    109| 
    110|   /**
   ---
```
## R054 | Coldcard/firmware :: shared/seed.py | 1887 lines | kw_lines=1 | findings=[]
```
     17| from utils import deserialize_secret, problem_file_line, wipe_if_deltamode
     18| from utils import to_ascii_printable
>>   19| from uhashlib import sha256
     20| from ux import ux_show_story, the_ux, ux_dramatic_pause, ux_confirm, OK, X
     21| from ux import PressRelease, ux_input_text, show_qr_code, ux_clear_keys
   ---
```
## R055 | KnifeXRage/Godot-Secure :: Godot Secure Scripts/universal/Godot Secure AES-256 Universal v6.py | 860 lines | kw_lines=8 | findings=[(148, 'QMIG-R05')]
```
      2| import sys
      3| import re
>>    4| import hashlib
      5| import random
      6| import string
   ---
    146| def apply_buffer_scramble(filepath, buffer_seed):
    147|     
>>  148|     seed_hash = int(hashlib.md5(buffer_seed.encode()).hexdigest(), 16)   <<QMIG-R05
    149|     random.seed(seed_hash)
    150|     
   ---
    264| backup_path = None
    265| current_dt = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S-%f")
>>  266| logFileName = f"Log-{current_dt}-Godot-Secure-v6-AES.txt"
    267| 
    268| # Backup Properties
   ---
    407|         
    408|         "PS-2F": 'set_title(TTR("Export"));',
>>  409|         "PS-2R": 'set_title(TTR("Export With Godot Secure (AES-256)"));',
    410| 
    411|         # Step 3:
   ---
    449|     if godot_version_int >= 47:
    450|         MODIFICATION_VALUES_DB["PS-2F"] = 'set_title(TTRC("Export"));'
>>  451|         MODIFICATION_VALUES_DB["PS-2R"] = 'set_title(TTRC("Export With Godot Secure (AES-256)"));'
    452| 
    453|     # Modifications to be made in source
   ---
    535|         },
    536| 
>>  537|         # Step 6: Modify AES Decryption + Token Integration
    538| 
    539|         {
   ---
    581|         },
    582| 
>>  583|         # Step 7: Modify AES Encryption + Token Integration
    584| 
    585|         {
   ---
    834|     start_setup()
    835|     
>>  836|     log = save_log("\n=== Applying Enhanced AES Encryption For Godot ===")
    837|     print(f"\n\n{LogColors.HEADER}{log}{LogColors.ENDC}")
    838|     
   ---
```
## R056 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/sign/DSignCrl.java | 379 lines | kw_lines=2 | findings=[]
```
    374| 
    375|     public static void main(String[] args) throws HeadlessException, UnsupportedLookAndFeelException, CryptoException {
>>  376|         KeyPair keyPair = KeyPairUtil.generateKeyPair(KeyPairType.RSA, 1024, KSE.BC);
    377|         DialogViewer.run(new DSignCrl(new JFrame(), null, KeyPairType.RSA, keyPair.getPublic(), null, null));
    378|     }
   ---
    379| }
   ---
```
## R057 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/DViewPem.java | 358 lines | kw_lines=2 | findings=[(348, 'QMIG-R08'), (353, 'QMIG-R08')]
```
     35| import java.nio.file.NoSuchFileException;
     36| import java.security.KeyPair;
>>   37| import java.security.KeyPairGenerator;
     38| import java.security.PrivateKey;
     39| import java.security.PublicKey;
   ---
    346|     // for quick testing
    347|     public static void main(String[] args) throws Exception {
>>  348|         KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", KSE.BC);   <<QMIG-R08
    349|         KeyPair keyPair = keyGen.genKeyPair();
    350|         JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(
   ---
```
## R058 | XTraceAI/cuhepy :: src/cuhepy/hamming/bfv_attested.py | 518 lines | kw_lines=18 | findings=[]
```
      9| from __future__ import annotations
     10| 
>>   11| import hashlib
     12| import hmac
     13| import json
   ---
     79| def _policy_digest(policy: BFVExecutionPolicy) -> bytes:
     80|     """Commit to local arithmetic AND admission limits, independent of map order."""
>>   81|     return hashlib.sha256(
     82|         json.dumps(asdict(policy), sort_keys=True, separators=(",", ":")).encode()
     83|     ).digest()
   ---
     88| ) -> bytes:
     89|     """Bind the circuit, actual setup, epoch, owner and execution policy together."""
>>   90|     return hashlib.sha256(
     91|         b"XTRACE-BFV-NITRO-CONTEXT-v1\0"
     92|         + _CIRCUIT
   ---
    100| def _session_id(context: bytes, nonce: bytes, public_key: bytes) -> bytes:
    101|     """Separate renewals and enclave restarts, even for an unchanged BFV index."""
>>  102|     return hashlib.sha256(b"XTRACE-BFV-NITRO-SESSION-v1\0" + context + nonce + public_key).digest()
    103| 
    104| 
   ---
    136|         self._owner = _verifier(owner_public_key, _OWNER_CONTEXT)
    137|         self._context = _context(
>>  138|             hashlib.sha256(setup).digest(), owner_public_key, index_epoch, self.policy
    139|         )
    140|         self._server = BFVVerifiedServer(
   ---
    176|         if type(setup) is not bytes or len(setup) > policy.max_setup_bytes:
    177|             raise BFVProtocolError("BFV registration exceeds its size limit")
>>  178|         context = _context(hashlib.sha256(setup).digest(), owner, epoch, policy)
    179|         _verifier(owner, _OWNER_CONTEXT).verify(
    180|             _REGISTER + context + hashlib.sha256(_key(auth)).digest(), _bytes(signature, 64)
   ---
    181|         )
    182|         return cls(setup, auth, owner, epoch, attestor, policy=policy, backend=backend)
   ---
    201|             if type(document) is not bytes or not 0 < len(document) <= MAX_NITRO_DOCUMENT_BYTES:
    202|                 raise BFVProtocolError("Nitro evidence exceeds its size limit")
>>  203|             proof = self._enrollment_signer.sign(hello[:-64] + hashlib.sha256(document).digest())
    204|             self._session = _session_id(self._context, nonce, self._public_key)
    205|             self._deadline = time.monotonic() + _SESSION_SECONDS
   ---
    226|                 raise BFVProtocolError("BFV attested request rejected")
    227|             query = request[38:-64]
>>  228|             digest = hashlib.sha256(query).digest()
    229|             self._owner.verify(_QUERY + self._context + self._session + digest, request[-64:])
    230|             response = self._server.search(query)  # Exactly one complete BFV evaluation.
   ---
    236|                 + self._session
    237|                 + digest
>>  238|                 + hashlib.sha256(response).digest()
    239|             )
    240|             return response, message + self._signer.sign(message)
   ---
    333|                 type(setup) is not bytes
    334|                 or len(setup) > self.policy.max_setup_bytes
>>  335|                 or hashlib.sha256(setup).digest() != self.setup_digest
    336|             ):
    337|                 raise BFVProtocolError("Registration is not the owner-prepared setup")
   ---
    338|             auth = self._session._authentication_key
    339|             signature = self._owner.sign(
>>  340|                 _REGISTER + self._context() + hashlib.sha256(auth).digest()
    341|             )
    342|             return _pack([setup, auth, self._owner_public, self.index_epoch, signature])
   ---
    372|                 )
    373|                 _verifier(identity.public_key, _POP_CONTEXT).verify(
>>  374|                     self._hello + hashlib.sha256(document).digest(), _bytes(proof_of_possession, 64)
    375|                 )
    376|                 remaining = min(
   ---
    410|             self._require_session()
    411|             signature = self._owner.sign(
>>  412|                 _QUERY + self._context() + session + hashlib.sha256(inner).digest()
    413|             )
    414|             return _QUERY + session + inner + signature
   ---
    426|                     or receipt[6:38] != self._context()
    427|                     or receipt[38:70] != session
>>  428|                     or receipt[102:134] != hashlib.sha256(response).digest()
    429|                 ):
    430|                     raise BFVProtocolError("BFV receipt binding mismatch")
   ---
    450| 
    451|     def _storage_binding(self) -> bytes:
>>  452|         return hashlib.sha256(
    453|             _STATE_CONTEXT
    454|             + self.setup_digest
   ---
    490|         if type(setup) is not bytes or len(setup) > policy.max_setup_bytes:
    491|             raise BFVProtocolError("BFV setup exceeds its size limit")
>>  492|         binding = hashlib.sha256(
    493|             _STATE_CONTEXT
    494|             + hashlib.sha256(setup).digest()
   ---
    495|             + _epoch(index_epoch)
    496|             + _policy_digest(policy)
   ---
```
## R059 | apache/hadoop :: hadoop-mapreduce-project/hadoop-mapreduce-client/hadoop-mapreduce-client-core/src/main/java/org/apache/hadoop/mapreduce/lib/input/SequenceFileInputFilter.java | 326 lines | kw_lines=6 | findings=[(211, 'QMIG-R05')]
```
     22| import java.nio.ByteBuffer;
     23| import java.security.DigestException;
>>   24| import java.security.MessageDigest;
     25| import java.security.NoSuchAlgorithmException;
     26| import java.util.regex.Pattern;
   ---
    197|   }
    198| 
>>  199|   /** This class returns a set of records by examing the MD5 digest of its
    200|    * key against a filtering frequency <i>f</i>. The filtering criteria is
    201|    * MD5(key) % f == 0.
   ---
    202|    */
    203|   public static class MD5Filter extends FilterBase {
   ---
    204|     private int frequency;
>>  205|     private static final MessageDigest DIGESTER;
    206|     public static final int MD5_LEN = 16;
    207|     private byte [] digest = new byte[MD5_LEN];
   ---
    209|     static {
    210|       try {
>>  211|         DIGESTER = MessageDigest.getInstance("MD5");   <<QMIG-R05
    212|       } catch (NoSuchAlgorithmException e) {
    213|         throw new RuntimeException(e);
   ---
    244| 
    245|     /** Filtering method
>>  246|      * If MD5(key) % frequency==0, return true; otherwise return false
    247|      * @see Filter#accept(Object)
    248|      */
   ---
```
## R060 | apache/camel :: components/camel-ai/camel-a2a/src/main/java/org/apache/camel/component/a2a/auth/BearerTokenExtractor.java | 107 lines | kw_lines=2 | findings=[]
```
     18| 
     19| import java.nio.charset.StandardCharsets;
>>   20| import java.security.MessageDigest;
     21| 
     22| import org.apache.camel.Exchange;
   ---
     98|     private static A2AUserProfile validateViaStaticToken(
     99|             String token, String expectedToken, String schemeName) {
>>  100|         if (!MessageDigest.isEqual(
    101|                 expectedToken.getBytes(StandardCharsets.UTF_8),
    102|                 token.getBytes(StandardCharsets.UTF_8))) {
   ---
```
## R061 | JHUISI/charm :: charm/schemes/latenc/lattice_ibe_abb10.py | 165 lines | kw_lines=1 | findings=[]
```
     31| """
     32| 
>>   33| import hashlib
     34| from charm.toolbox.latticegroup import LatticeGroup, POLY, VEC, MAT
     35| 
   ---
```
## R062 | Coldcard/firmware :: stm32/mk4-bootloader/keylayout.py | 302 lines | kw_lines=2 | findings=[]
```
     60|     long_secret = 8 # 416 bytes protected by main pin (must be #8 - special longer slot) 
     61|     secret = 9      # 72 arbitrary bytes protected by main pin (normal case)
>>   62|     check_secret = 10      # fixed bytes used as MAC against secret AES key to know we got key right
     63|     spare_1 = 11    # 72 bytes protected by main pin, usage TBD
     64|     spare_2 = 12    # 72 bytes protected by main pin, usage TBD
   ---
    108| 
    109|     def disable_KdfIvLoc(self):
>>  110|         # prevent use of weird AES KDF init vector junk
    111|         self.data[72] = 0xf0
    112| 
   ---
```
## R063 | apache/hadoop :: hadoop-mapreduce-project/hadoop-mapreduce-client/hadoop-mapreduce-client-common/src/main/java/org/apache/hadoop/mapred/LocalJobRunner.java | 1055 lines | kw_lines=1 | findings=[(93, 'QMIG-R04')]
```
     91|     "mapreduce.local.reduce.tasks.maximum";
     92| 
>>   93|   public static final String INTERMEDIATE_DATA_ENCRYPTION_ALGO = "HmacSHA1";   <<QMIG-R04
     94| 
     95|   private FileSystem fs;
   ---
```
## R064 | M66B/FairEmail :: app/src/main/java/eu/faircode/email/DebugHelper.java | 2212 lines | kw_lines=1 | findings=[]
```
   2056| 
   2057|                 try {
>> 2058|                     int maxKeySize = javax.crypto.Cipher.getMaxAllowedKeyLength("AES");
   2059|                     size += write(os, context.getString(R.string.title_advanced_aes_key_size,
   2060|                             Helper.humanReadableByteCount(maxKeySize, false)));
   ---
```
## R065 | apache/spark :: sql/catalyst/src/main/java/org/apache/spark/sql/catalyst/expressions/ExpressionImplUtils.java | 619 lines | kw_lines=17 | findings=[(63, 'QMIG-R12'), (258, 'QMIG-R04'), (259, 'QMIG-R05')]
```
     34| import java.util.regex.PatternSyntaxException;
     35| import java.util.zip.CRC32;
>>   36| import javax.crypto.Cipher;
     37| import javax.crypto.Mac;
     38| import javax.crypto.spec.GCMParameterSpec;
   ---
     60| 
     61|   enum CipherMode {
>>   62|     ECB("ECB", 0, 0, "AES/ECB/PKCS5Padding", false, false),
     63|     CBC("CBC", CBC_IV_LEN, 0, "AES/CBC/PKCS5Padding", true, false),   <<QMIG-R12
     64|     GCM("GCM", GCM_IV_LEN, GCM_TAG_LEN, "AES/GCM/NoPadding", true, true);
   ---
     65| 
   ---
     66|     private final String name;
   ---
     91|       if (modeName.equalsIgnoreCase(ECB.name) && (isPkcs || isDefault)) {
     92|         return ECB;
>>   93|       } else if (modeName.equalsIgnoreCase(CBC.name) && (isPkcs || isDefault)) {
     94|         return CBC;
     95|       } else if (modeName.equalsIgnoreCase(GCM.name) && (isNone || isDefault)) {
   ---
     96|         return GCM;
   ---
    188|             mode.toString(),
    189|             padding.toString(),
>>  190|             Cipher.ENCRYPT_MODE,
    191|             iv,
    192|             aad
   ---
    204|             mode.toString(),
    205|             padding.toString(),
>>  206|             Cipher.DECRYPT_MODE,
    207|             null,
    208|             aad
   ---
    232|    * @param message The message to authenticate.
    233|    * @param algorithm The hash algorithm. Supported values (case-insensitive):
>>  234|    *                  SHA-224, SHA-256, SHA-384, SHA-512, SHA-1, MD5.
    235|    * @return The raw HMAC bytes.
    236|    */
   ---
    248|   /**
    249|    * Maps a user-facing hash algorithm name to its JCA {@link Mac} algorithm name. Supported
>>  250|    * algorithms are SHA-224, SHA-256, SHA-384, SHA-512, SHA-1 and MD5 (case-insensitive).
    251|    */
    252|   private static String hmacName(String algorithm) {
   ---
    256|       case "SHA-384", "SHA384" -> "HmacSHA384";
    257|       case "SHA-512", "SHA512" -> "HmacSHA512";
>>  258|       case "SHA-1", "SHA1" -> "HmacSHA1";   <<QMIG-R04
    259|       case "MD5" -> "HmacMD5";   <<QMIG-R05
    260|       default -> throw QueryExecutionErrors.hmacUnsupportedAlgorithmError(algorithm);
   ---
    261|     };
   ---
    275|   private static SecretKeySpec getSecretKeySpec(byte[] key) {
    276|     return switch (key.length) {
>>  277|       case 16, 24, 32 -> new SecretKeySpec(key, 0, key.length, "AES");
    278|       default -> throw QueryExecutionErrors.invalidAesKeyLengthError(key.length);
    279|     };
   ---
    288|   private static AlgorithmParameterSpec getParamSpec(CipherMode mode, byte[] input) {
    289|     return switch (mode) {
>>  290|       case CBC -> new IvParameterSpec(input, 0, mode.ivLength);
    291|       case GCM -> new GCMParameterSpec(mode.tagLength, input, 0, mode.ivLength);
    292|       default -> null;
   ---
    305|       SecretKeySpec secretKey = getSecretKeySpec(key);
    306|       CipherMode cipherMode = CipherMode.fromString(mode, padding);
>>  307|       Cipher cipher = Cipher.getInstance(cipherMode.transformation);
    308|       if (opmode == Cipher.ENCRYPT_MODE) {
    309|         // This may be 0-length for ECB
   ---
    310|         if (iv == null || iv.length == 0) {
   ---
    343|         }
    344|       } else {
>>  345|         assert(opmode == Cipher.DECRYPT_MODE);
    346|         if (cipherMode.usesSpec) {
    347|           AlgorithmParameterSpec algSpec = getParamSpec(cipherMode, input);
   ---
```
## R066 | Taku-OS/taku-os :: system/assistant/broker/org/agentos/lab/ProactiveEventSources.java | 784 lines | kw_lines=2 | findings=[]
```
      5| import java.math.RoundingMode;
      6| import java.nio.charset.StandardCharsets;
>>    7| import java.security.MessageDigest;
      8| import java.util.ArrayList;
      9| import java.util.List;
   ---
    755|     static String digest(String value) {
    756|         try {
>>  757|             byte[] hash = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    758|             StringBuilder hex = new StringBuilder();
    759|             for (int i = 0; i < 16; i++) hex.append(String.format("%02x", hash[i]));
   ---
```
## R067 | apache/hadoop :: hadoop-tools/hadoop-aws/src/main/java/org/apache/hadoop/fs/s3a/impl/AWSHeaders.java | 108 lines | kw_lines=3 | findings=[(35, 'QMIG-R05')]
```
     33|   String CONTENT_LENGTH = "Content-Length";
     34|   String CONTENT_RANGE = "Content-Range";
>>   35|   String CONTENT_MD5 = "Content-MD5";   <<QMIG-R05
     36|   String CONTENT_TYPE = "Content-Type";
     37|   String CONTENT_LANGUAGE = "Content-Language";
   ---
     78| 
     79|   /**
>>   80|    * Key wrapping algorithm such as "AESWrap" and "RSA/ECB/OAEPWithSHA-256AndMGF1Padding".
     81|    */
     82|   String CRYPTO_KEYWRAP_ALGORITHM = "x-amz-wrap-alg";
   ---
     83|   /**
>>   84|    * Content encryption algorithm, such as "AES/GCM/NoPadding".
     85|    */
     86|   String CRYPTO_CEK_ALGORITHM = "x-amz-cek-alg";
   ---
```
## R068 | apache/camel :: components/camel-xmlsecurity/src/main/java/org/apache/camel/component/xmlsecurity/processor/XmlSignerProcessor.java | 1087 lines | kw_lines=3 | findings=[(177, 'QMIG-R04'), (844, 'QMIG-R04')]
```
    175|     private static final String SHA256 = "sha256";
    176|     private static final String SHA224 = "sha224";
>>  177|     private static final String SHA1 = "sha1";   <<QMIG-R04
    178|     private static final String RIPEMD160 = "ripemd160";
    179| 
   ---
    842|             String signatureAlgorithm = getConfiguration().getSignatureAlgorithm();
    843|             if (signatureAlgorithm != null) {
>>  844|                 if (signatureAlgorithm.contains(SHA1)) {   <<QMIG-R04
    845|                     result = DigestMethod.SHA1;
    846|                 } else if (signatureAlgorithm.contains(SHA224)) {
   ---
    847|                     result = HTTP_WWW_W3_ORG_2001_04_XMLDSIG_MORE_SHA224;
   ---
```
## R069 | Coldcard/firmware :: shared/usb.py | 1225 lines | kw_lines=4 | findings=[(825, 'QMIG-R09'), (883, 'QMIG-R09')]
```
      5| import ckcc, pyb, callgate, sys, ux, ngu, stash, aes256ctr
      6| from uasyncio import sleep_ms, core
>>    7| from uhashlib import sha256
      8| from public_constants import (
      9|     AFC_SCRIPT, MAX_BLK_LEN, MAX_MSG_LEN, STXN_FLAGS_MASK,
   ---
     95| 
     96|     return (
>>   97|         okm[0:32],       # host -> device AES-CTR key
     98|         okm[32:64],      # host -> device HMAC key
     99|         okm[64:96],      # device -> host AES-CTR key
   ---
    100|         okm[96:128],     # device -> host HMAC key
    101|     )
   ---
    843|             # and authenticates every encrypted message before decrypting it:
    844|             #
>>  845|             #   wire = AES-CTR(plaintext) || HMAC(direction, seq, len, ciphertext)
    846|             #
    847|             # The sequence number makes replay/reordering detectable within a
   ---
```
## R070 | apache/camel :: components/camel-shiro/src/main/java/org/apache/camel/component/shiro/security/ShiroSecurityPolicy.java | 212 lines | kw_lines=2 | findings=[]
```
     44|     private static final Logger LOG = LoggerFactory.getLogger(ShiroSecurityPolicy.class);
     45|     @Metadata(label = "advanced",
>>   46|               description = "The cipher service that decrypts the ShiroSecurityToken sent with the message. AES by default;"
     47|                             + " Shiro also ships a Blowfish one.")
     48|     private CipherService cipherService;
   ---
     76| 
     77|     public ShiroSecurityPolicy() {
>>   78|         // Set up AES encryption based cipher service, by default
     79|         cipherService = new AesCipherService();
     80|         permissionsList = new ArrayList<>();
   ---
```
## R071 | dbeaver/dbeaver :: plugins/org.jkiss.dbeaver.model/src/org/jkiss/dbeaver/model/impl/app/DefaultValueEncryptor.java | 119 lines | kw_lines=8 | findings=[(43, 'QMIG-R12')]
```
     22| import org.jkiss.utils.IOUtils;
     23| 
>>   24| import javax.crypto.Cipher;
     25| import javax.crypto.CipherInputStream;
     26| import javax.crypto.CipherOutputStream;
   ---
     41| public class DefaultValueEncryptor implements DBSValueEncryptor {
     42| 
>>   43|     public static final String CIPHER_NAME = "AES/CBC/PKCS5Padding";   <<QMIG-R12
     44|     public static final String KEY_ALGORITHM = "AES";
     45| 
   ---
     46|     private final SecretKey secretKey;
   ---
>>   47|     private final Cipher cipher;
     48| 
     49|     public DefaultValueEncryptor(SecretKey secretKey) {
   ---
     50|         this.secretKey = secretKey;
     51|         try {
>>   52|             this.cipher = Cipher.getInstance(CIPHER_NAME);
     53|         } catch (Exception e) {
     54|             throw new IllegalStateException("Internal error during encrypted init", e);
   ---
     72| /*
     73|         try {
>>   74|             return SecretKeyFactory.getInstance("AES").generateSecret(spec);
     75|         } catch (Throwable e) {
     76|             log.error("Error generating secret key for password", e);
   ---
     84|     public byte[] encryptValue(@NotNull byte[] value) throws DBException {
     85|         try {
>>   86|             cipher.init(Cipher.ENCRYPT_MODE, secretKey);
     87|             byte[] iv = cipher.getIV();
     88| 
   ---
    104|             byte[] fileIv = new byte[16];
    105|             byteStream.read(fileIv);
>>  106|             cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(fileIv));
    107| 
    108|             try (CipherInputStream cipherIn = new CipherInputStream(byteStream, cipher)) {
   ---
```
## R072 | Taku-OS/taku-os :: system/assistant/src/org/agentos/assistant/NotificationAccessService.java | 215 lines | kw_lines=3 | findings=[]
```
     13| import android.service.notification.StatusBarNotification;
     14| import java.nio.charset.StandardCharsets;
>>   15| import java.security.MessageDigest;
     16| import java.security.NoSuchAlgorithmException;
     17| import java.util.ArrayList;
   ---
    156|         Bundle extras = n == null || n.extras == null ? Bundle.EMPTY : n.extras;
    157|         try {
>>  158|             MessageDigest md = MessageDigest.getInstance("SHA-256");
    159|             feed(md, sbn.getKey());
    160|             feed(md, Long.toString(sbn.getPostTime()));
   ---
    207|     }
    208| 
>>  209|     private static void feed(MessageDigest md, String value) {
    210|         if (value != null) md.update(value.getBytes(StandardCharsets.UTF_8));
    211|         md.update((byte) 0);
   ---
```
## R073 | binref/refinery :: refinery/units/crypto/cipher/salsa.py | 215 lines | kw_lines=1 | findings=[]
```
      6| from typing import Iterable, Sequence, TypeVar
      7| 
>>    8| from Cryptodome.Cipher import Salsa20
      9| 
     10| from refinery.lib.crypto import PyCryptoFactoryWrapper, rotl32
   ---
```
## R074 | apache/camel :: components/camel-http/src/main/java/org/apache/camel/component/http/HttpProducer.java | 1008 lines | kw_lines=2 | findings=[]
```
    294|                             }
    295|                             // httpclient 5.6+ auto-decompresses but no longer removes the stale
>>  296|                             // Content-Encoding, Content-Length, and Content-MD5 headers.
    297|                             // Strip them here to restore the 5.5.2 invariant for all downstream code.
    298|                             removeStaleCompressionHeaders(httpResponse);
   ---
    586|     /**
    587|      * httpclient 5.6+ auto-decompresses response bodies but no longer strips the stale Content-Encoding, Content-Length
>>  588|      * (compressed byte count), and Content-MD5 headers. Remove them here so every downstream reader sees the same
    589|      * invariant as 5.5.2.
    590|      */
   ---
```
## R075 | kaikramer/keystore-explorer :: kse/src/main/java/org/kse/gui/dialogs/DGenerateKeyPairCert.java | 506 lines | kw_lines=3 | findings=[(498, 'QMIG-R08')]
```
     32| import java.math.BigInteger;
     33| import java.security.KeyPair;
>>   34| import java.security.KeyPairGenerator;
     35| import java.security.PrivateKey;
     36| import java.security.Provider;
   ---
    496|     public static void main(String[] args) throws Exception {
    497|         DialogViewer.prepare();
>>  498|         KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", KSE.BC);   <<QMIG-R08
    499|         keyGen.initialize(1024);
    500|         KeyPair keyPair = keyGen.genKeyPair();
   ---
    501| 
    502|         DGenerateKeyPairCert dialog = new DGenerateKeyPairCert(new JFrame(), null, "test", keyPair,
>>  503|                                                                KeyPairType.RSA, null, null, KSE.BC);
    504|         DialogViewer.run(dialog);
    505|     }
   ---
```
## R076 | binref/refinery :: refinery/units/crypto/cipher/simon.py | 148 lines | kw_lines=1 | findings=[]
```
    135|         self, key, iv=b'', padding=None, mode=None, raw=False,
    136|         block_size: Param[int, Arg.Number('-b',
>>  137|             help='Cipher block size, default is {default}. Valid choices are 4, 6, 8, 12, and 16.')] = 16,
    138|         **more
    139|     ):
   ---
```
## R077 | apache/camel :: components/camel-google/camel-google-storage/src/main/java/org/apache/camel/component/google/storage/GoogleCloudStorageProducer.java | 389 lines | kw_lines=4 | findings=[(130, 'QMIG-R05'), (192, 'QMIG-R05')]
```
    128|                 builder.setContentEncoding(ce);
    129|             }
>>  130|             String md5 = objectMetadata.remove("Content-Md5");   <<QMIG-R05
    131|             if (md5 != null) {
    132|                 builder.setMd5(md5);
   ---
    133|             }
   ---
    134|             String cc = objectMetadata.remove("Cache-Control");
   ---
    190|         String contentMD5 = exchange.getIn().getHeader(GoogleCloudStorageConstants.CONTENT_MD5, String.class);
    191|         if (contentMD5 != null) {
>>  192|             objectMetadata.put("Content-Md5", contentMD5);   <<QMIG-R05
    193|         }
    194| 
   ---
```
## R078 | Taku-OS/taku-os :: system/assistant/src/org/agentos/assistant/DeviceEventSources.java | 108 lines | kw_lines=2 | findings=[]
```
     10| import android.util.Log;
     11| import java.nio.charset.StandardCharsets;
>>   12| import java.security.MessageDigest;
     13| import org.json.JSONObject;
     14| 
   ---
     94|     static String hashed(String value) {
     95|         try {
>>   96|             byte[] hash = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
     97|             StringBuilder hex = new StringBuilder();
     98|             for (int i = 0; i < 8; i++) hex.append(String.format("%02x", hash[i]));
   ---
```
## R079 | dbeaver/dbeaver :: plugins/org.jkiss.dbeaver.registry/src/org/jkiss/dbeaver/registry/storage/H2Migrator.java | 382 lines | kw_lines=2 | findings=[]
```
     45|     private static final String EXPORT_SCRIPT = "SCRIPT TO ?";
     46|     // language=H2
>>   47|     private static final String EXPORT_SCRIPT_USING_PASSWORD = "SCRIPT TO ? COMPRESSION DEFLATE CIPHER AES PASSWORD ? CHARSET 'UTF-8'";
     48|     // no 'language=H2' — due to an annoying error about unresolvable statement 'FROM_1X'
     49|     private static final String IMPORT_SCRIPT = "RUNSCRIPT FROM ? FROM_1X";
   ---
     50|     // no 'language=H2' — due to an annoying error about unresolvable statement 'FROM_1X'
     51|     private static final String IMPORT_SCRIPT_USING_PASSWORD =
>>   52|         "RUNSCRIPT FROM ? COMPRESSION DEFLATE CIPHER AES PASSWORD ? CHARSET 'UTF-8' FROM_1X";
     53| 
     54|     @NotNull
   ---
```
## R080 | apache/spark :: common/utils-java/src/main/java/org/apache/spark/network/util/JavaUtils.java | 831 lines | kw_lines=6 | findings=[(805, 'QMIG-R05'), (813, 'QMIG-R05')]
```
     32| import java.nio.file.StandardCopyOption;
     33| import java.nio.file.attribute.BasicFileAttributes;
>>   34| import java.security.MessageDigest;
     35| import java.security.NoSuchAlgorithmException;
     36| import java.util.*;
   ---
    784|   public static String digestToHexString(String algorithm, byte[] input) {
    785|     try {
>>  786|       return LOWERCASE_HEX.formatHex(MessageDigest.getInstance(algorithm).digest(input));
    787|     } catch (NoSuchAlgorithmException e) {
    788|       throw new RuntimeException(e);
   ---
    799| 
    800|   /**
>>  801|    * Computes the MD5 digest of the input bytes
    802|    * and returns the result as a lowercase hex string.
    803|    */
   ---
    804|   public static String md5Hex(byte[] input) {
>>  805|     return digestToHexString("MD5", input);   <<QMIG-R05
    806|   }
    807| 
   ---
    808|   /**
>>  809|    * Computes the MD5 digest of the input string
    810|    * and returns the result as a lowercase hex string.
    811|    */
   ---
    812|   public static String md5Hex(String input) {
>>  813|     return digestToHexString("MD5", input);   <<QMIG-R05
    814|   }
    815| 
   ---
```
## R081 | apache/camel :: components/camel-ftp/src/main/java/org/apache/camel/component/file/remote/SftpOperations.java | 2091 lines | kw_lines=3 | findings=[]
```
    507| 
    508|         // Auto-configure PubkeyAcceptedAlgorithms for certificate authentication.
>>  509|         // JSch's defaults exclude SHA-1 based algorithms (matching OpenSSH 8.2+ policy),
    510|         // which includes ssh-rsa-cert-v01@openssh.com (or ssh-rsa-cert per newer RFC
    511|         // drafts). If the loaded certificate uses a key type not in the accepted list,
   ---
    512|         // JSch silently skips the certificate identity and auth fails.
   ---
    669|      * format: "key-type base64-data [comment]".
    670|      *
>>  671|      * @return the certificate key type (e.g., "ssh-rsa-cert-v01@openssh.com" or "ssh-rsa-cert") or null
    672|      */
    673|     private static String detectCertKeyType(byte[] certData) {
   ---
```
## R082 | JHUISI/charm :: setup.py | 480 lines | kw_lines=2 | findings=[]
```
    391| cryptobase = Extension(crypto_prefix+'.cryptobase', sources = [cryptobase_path + 'cryptobasemodule.c'])
    392| 
>>  393| aes = Extension(crypto_prefix + '.AES',
    394|                     include_dirs = [cryptobase_path],
    395|                     sources = [crypto_path + 'AES/AES.c'])
   ---
    396| 
    397| des  = Extension(crypto_prefix + '.DES',
   ---
```
## R083 | apache/shiro :: crypto/cipher/src/main/java/org/apache/shiro/crypto/cipher/DefaultBlockCipherService.java | 546 lines | kw_lines=28 | findings=[]
```
     54|  * default will be used based on the cipher algorithm.  Block sizes are usually very algorithm specific, so set this
     55|  * value only if you know you don't want the JCA Provider's default for the desired algorithm.  For example, the
>>   56|  * AES algorithm's Rijndael implementation <em>only</em> supports a 128 bit block size and will not work with any other
     57|  * size.
     58|  * <p/>
   ---
     68|  * <p/>
     69|  * <b>*</b>If no operation mode is specified, Shiro defaults all of its block {@code CipherService} instances to the
>>   70|  * {@link OperationMode#CBC CBC} mode, specifically to support auto-generation of initialization vectors during
     71|  * encryption.  This is different than the JDK's default {@link OperationMode#ECB ECB} mode because {@code ECB} does
     72|  * not support initialization vectors, which are necessary for strong encryption.  See  the
   ---
    118|  * <ul>
    119|  * <li>{@link #setStreamingBlockSize(int) streamingBlockSize} = {@code 8} (bits)</li>
>>  120|  * <li>{@link #setStreamingMode streamingMode} = {@link OperationMode#CBC CBC}</li>
    121|  * <li>{@link #setStreamingPaddingScheme(PaddingScheme) streamingPaddingScheme} = {@link PaddingScheme#PKCS5 PKCS5}</li>
    122|  * </ul>
   ---
    129|  * @see BlowfishCipherService
    130|  * @see AesCipherService
>>  131|  * @see <a href="http://en.wikipedia.org/wiki/Block_cipher_modes_of_operation">Wikipedia: Block Cipher Modes of Operation</a>
    132|  * @since 1.0
    133|  */
   ---
    167|      * class's JavaDoc, this constructor also sets the following defaults:
    168|      * <ul>
>>  169|      * <li>{@code streamingMode} = {@link OperationMode#CBC CBC}</li>
    170|      * <li>{@code streamingPaddingScheme} = {@link PaddingScheme#NONE none}</li>
    171|      * <li>{@code streamingBlockSize} = 8</li>
   ---
    178|         super(algorithmName);
    179| 
>>  180|         this.modeName = OperationMode.CBC.name();
    181|         this.paddingSchemeName = PaddingScheme.PKCS5.getTransformationName();
    182|         //0 = use the JCA provider's default
   ---
    183|         this.blockSize = DEFAULT_BLOCK_SIZE;
    184| 
>>  185|         this.streamingModeName = OperationMode.CBC.name();
    186|         this.streamingPaddingSchemeName = PaddingScheme.PKCS5.getTransformationName();
    187|         this.streamingBlockSize = DEFAULT_STREAMING_BLOCK_SIZE;
   ---
    190|     /**
    191|      * Returns the cipher operation mode name (as a String) to be used when constructing
>>  192|      * {@link javax.crypto.Cipher Cipher} transformation string or {@code null} if the JCA Provider default mode for
    193|      * the specified {@link #getAlgorithmName() algorithm} should be used.
    194|      * <p/>
   ---
    201|      *
    202|      * @return the cipher operation mode name (as a String) to be used when constructing the
>>  203|      * {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider default
    204|      * mode for the specified {@link #getAlgorithmName() algorithm} should be used.
    205|      */
   ---
    210|     /**
    211|      * Sets the cipher operation mode name to be used when constructing the
>>  212|      * {@link javax.crypto.Cipher Cipher} transformation string.  A {@code null} value indicates that the JCA Provider
    213|      * default mode for the specified {@link #getAlgorithmName() algorithm} should be used.
    214|      * <p/>
   ---
    226|      *
    227|      * @param modeName the cipher operation mode name to be used when constructing
>>  228|      *                 {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider
    229|      *                 default mode for the specified {@link #getAlgorithmName() algorithm} should be used.
    230|      * @see #setMode
   ---
    238|     /**
    239|      * Sets the cipher operation mode of operation to be used when constructing the
>>  240|      * {@link javax.crypto.Cipher Cipher} transformation string.  A {@code null} value indicates that the JCA Provider
    241|      * default mode for the specified {@link #getAlgorithmName() algorithm} should be used.
    242|      * <p/>
   ---
    251|      *
    252|      * @param mode the cipher operation mode to be used when constructing
>>  253|      *             {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider
    254|      *             default mode for the specified {@link #getAlgorithmName() algorithm} should be used.
    255|      */
   ---
    260|     /**
    261|      * Returns the cipher algorithm padding scheme name (as a String) to be used when constructing
>>  262|      * {@link javax.crypto.Cipher Cipher} transformation string or {@code null} if the JCA Provider default mode for
    263|      * the specified {@link #getAlgorithmName() algorithm} should be used.
    264|      * <p/>
   ---
    271|      *
    272|      * @return the padding scheme name (as a String) to be used when constructing the
>>  273|      * {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider default
    274|      * padding scheme for the specified {@link #getAlgorithmName() algorithm} should be used.
    275|      */
   ---
    280|     /**
    281|      * Sets the padding scheme name to be used when constructing the
>>  282|      * {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider default mode for
    283|      * the specified {@link #getAlgorithmName() algorithm} should be used.
    284|      * <p/>
   ---
    296|      *
    297|      * @param paddingSchemeName the padding scheme name to be used when constructing
>>  298|      *                          {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA
    299|      *                          Provider default padding scheme for the specified {@link #getAlgorithmName() algorithm}
    300|      *                          should be used.
   ---
    309|     /**
    310|      * Sets the padding scheme to be used when constructing the
>>  311|      * {@link javax.crypto.Cipher Cipher} transformation string. A {@code null} value indicates that the JCA Provider
    312|      * default padding scheme for the specified {@link #getAlgorithmName() algorithm} should be used.
    313|      * <p/>
   ---
    323|      *
    324|      * @param paddingScheme the padding scheme to be used when constructing
>>  325|      *                      {@link javax.crypto.Cipher Cipher} transformation string, or {@code null} if the JCA Provider
    326|      *                      default padding scheme for the specified {@link #getAlgorithmName() algorithm} should be used.
    327|      */
   ---
    332|     /**
    333|      * Returns the block cipher's block size to be used when constructing
>>  334|      * {@link javax.crypto.Cipher Cipher} transformation string or {@code 0} if the JCA Provider default block size
    335|      * for the specified {@link #getAlgorithmName() algorithm} should be used.
    336|      * <p/>
   ---
    343|      *
    344|      * @return the block cipher block size to be used when constructing the
>>  345|      * {@link javax.crypto.Cipher Cipher} transformation string, or {@code 0} if the JCA Provider default
    346|      * block size for the specified {@link #getAlgorithmName() algorithm} should be used.
    347|      */
   ---
    352|     /**
    353|      * Sets the block cipher's block size to be used when constructing
>>  354|      * {@link javax.crypto.Cipher Cipher} transformation string.  {@code 0} indicates that the JCA Provider default
    355|      * block size for the specified {@link #getAlgorithmName() algorithm} should be used.
    356|      * <p/>
   ---
    366|      *
    367|      * @param blockSize the block cipher block size to be used when constructing the
>>  368|      *                  {@link javax.crypto.Cipher Cipher} transformation string, or {@code 0} if the JCA Provider
    369|      *                  default block size for the specified {@link #getAlgorithmName() algorithm} should be used.
    370|      */
   ---
    381|      * <p/>
    382|      * Note that unlike the {@link #getModeName modeName} attribute, the default value of this attribute is not
>>  383|      * {@code null} - it is {@link OperationMode#CBC CBC} for reasons described in the class-level JavaDoc in the
    384|      * {@code Streaming} section.
    385|      *
   ---
    398|     /**
    399|      * Sets the transformation string mode name to be used for streaming operations only.  The default value is
>>  400|      * {@link OperationMode#CBC CBC} for reasons described in the class-level JavaDoc in the {@code Streaming} section.
    401|      *
    402|      * @param streamingModeName transformation string mode name to be used for streaming operations only
   ---
    414|     /**
    415|      * Sets the transformation string mode to be used for streaming operations only.  The default value is
>>  416|      * {@link OperationMode#CBC CBC} for reasons described in the class-level JavaDoc in the {@code Streaming} section.
    417|      *
    418|      * @param mode the transformation string mode to be used for streaming operations only
   ---
    447| 
    448|     /**
>>  449|      * Returns the transformation string to use with the {@link javax.crypto.Cipher#getInstance} call.  If
    450|      * {@code streaming} is {@code true}, a block-cipher transformation string compatible with streaming operations will
    451|      * be constructed and cached for re-use later (see the class-level JavaDoc for more on using block ciphers
   ---
    453|      * be constructed and cached for later re-use.
    454|      *
>>  455|      * @param streaming if the transformation string is going to be used for a Cipher performing stream-based encryption or not.
    456|      * @return the transformation string
    457|      */
   ---
```
## R084 | binref/refinery :: refinery/units/formats/pdfcrypt.py | 65 lines | kw_lines=1 | findings=[]
```
     14|     If the document is encrypted, either the correct user or owner password must be specified
     15|     to decrypt it. When the unit is operated in reverse, the output is encrypted using the
>>   16|     AES-256 mode.
     17|     """
     18| 
   ---
```
## R085 | Taku-OS/taku-os :: system/camera-pipeline/ai-effect/java/org/taku/camera/effect/RecipeDeviceCheck.java | 164 lines | kw_lines=2 | findings=[]
```
      7| import java.io.FileOutputStream;
      8| import java.nio.charset.StandardCharsets;
>>    9| import java.security.MessageDigest;
     10| import java.util.Arrays;
     11| import org.json.JSONArray;
   ---
    158|     private static String sha(byte[] bytes) throws Exception {
    159|         StringBuilder output = new StringBuilder();
>>  160|         for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes))
    161|             output.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
    162|         return output.toString();
   ---
```
## R086 | apache/hadoop :: hadoop-tools/hadoop-aws/src/main/java/org/apache/hadoop/fs/s3a/S3ABlockOutputStream.java | 1594 lines | kw_lines=1 | findings=[]
```
   1093|                   .checksumCRC32(response.checksumCRC32())
   1094|                   .checksumCRC32C(response.checksumCRC32C())
>> 1095|                   .checksumSHA1(response.checksumSHA1())
   1096|                   .checksumSHA256(response.checksumSHA256())
   1097|                   .build();
   ---
```
## R087 | Coldcard/firmware :: misc/obsolete-code/ds28c36b.py | 445 lines | kw_lines=1 | findings=[]
```
    305| 
    306|     def setup_auth(self, ecdh_kn=0):
>>  307|         # do "Authenticate ECDSA Public Key" proving we know the privkey for
    308|         # pubkey held in slot C. Set volatile state: AUTH and maybe W_PUB_KEY and S
    309|         # - must enable ECDH because we want to read using this authority
   ---
```
## R088 | Taku-OS/taku-os :: system/localapp-installer/src/org/agentos/localinstaller/InstallProvider.java | 324 lines | kw_lines=3 | findings=[]
```
     14| import java.nio.file.*;
     15| import java.nio.file.attribute.PosixFilePermissions;
>>   16| import java.security.MessageDigest;
     17| import java.util.*;
     18| import java.util.concurrent.*;
   ---
    222| 
    223|     private static String digest(File file) throws Exception {
>>  224|         MessageDigest hash = MessageDigest.getInstance("SHA-256");
    225|         try (InputStream in = Files.newInputStream(file.toPath())) {
    226|             byte[] bytes = new byte[65536];
   ---
    288|         context.registerReceiver(receiver, new IntentFilter(action), Context.RECEIVER_NOT_EXPORTED);
    289|         try (var session = installer.openSession(id)) {
>>  290|             MessageDigest digest = MessageDigest.getInstance("SHA-256");
    291|             try (InputStream in = new java.security.DigestInputStream(Files.newInputStream(signed.toPath()), digest);
    292|                  OutputStream out = session.openWrite("base.apk", 0, signed.length())) {
   ---
```
## R089 | Coldcard/firmware :: shared/stash.py | 450 lines | kw_lines=1 | findings=[]
```
     12| #
     13| import ngu, uctypes, gc, bip39, utime
>>   14| from uhashlib import sha256
     15| from utils import swab32, call_later_ms, B2A, node_from_privkey
     16| 
   ---
```
## R090 | JHUISI/charm :: charm/schemes/threshold/gg18_sign.py | 719 lines | kw_lines=18 | findings=[]
```
      1| '''
>>    2| GG18 Threshold ECDSA Signing Protocol
      3| 
      4| | From: "Fast Multiparty Threshold ECDSA with Fast Trustless Setup"
   ---
      5| | By:   Rosario Gennaro, Steven Goldfeder
      6| | Published: CCS 2018 / ePrint 2019/114
   ---
     11| * assumption:    DDH, DCR, ROM
     12| 
>>   13| This module implements the GG18 threshold ECDSA signing protocol.
     14| Unlike DKLS23, GG18 uses Paillier-based MtA and requires 4 interactive
     15| rounds for each signature (no presigning).
   ---
     33| from typing import Dict, List, Tuple, Optional, Any, Union
     34| from dataclasses import dataclass
>>   35| import hashlib
     36| 
     37| # Type aliases
   ---
     44| @dataclass
     45| class GG18_Signature:
>>   46|     """GG18 threshold ECDSA signature (r, s)."""
     47|     r: ZRElement
     48|     s: ZRElement
   ---
     76|         Args:
     77|             ec_group: EC group (e.g., ECGroup(secp256k1))
>>   78|             rsa_group: RSA group for Paillier
     79|             paillier_bits: Paillier modulus bit length
     80|         """
   ---
     86|     def _hash_message(self, message: bytes) -> ZRElement:
     87|         """Hash message to curve scalar using SHA-256."""
>>   88|         h = hashlib.sha256(message).digest()
     89|         h_int = int.from_bytes(h, 'big') % self.order
     90|         return self.group.init(ZR, h_int)
   ---
     92|     def _hash_commitment(self, value: GElement) -> bytes:
     93|         """Compute commitment hash for round 1."""
>>   94|         h = hashlib.sha256()
     95|         h.update(b"GG18_COMMIT:")
     96|         h.update(self.group.serialize(value))
   ---
    397| 
    398|         # R = g^{gamma} * delta^{-1} = g^{gamma / (k*gamma)} = g^{1/k}
>>  399|         # This gives us the correct R for ECDSA where R = g^{k^{-1}} (or equivalently k*G in additive notation)
    400|         # Actually wait - in standard ECDSA, R = k*G = g^k, not g^{1/k}
    401|         # So R_raw = g^gamma, and we need R = g^{1/k}
   ---
    402|         # Since delta = k*gamma, delta^{-1} = 1/(k*gamma)
   ---
    403|         # R = R_raw^{delta^{-1}} = g^{gamma * 1/(k*gamma)} = g^{1/k}
>>  404|         # But standard ECDSA uses R = g^k... let me re-read GG18
    405|         #
    406|         # In GG18 Section 4.2: R = g^{delta^{-1}} where delta = k*gamma
   ---
    471|                message: bytes, generator: GElement) -> bool:
    472|         """
>>  473|         Verify ECDSA signature.
    474| 
    475|         Args:
   ---
    503| class GG18(PKSig):
    504|     """
>>  505|     GG18 Threshold ECDSA Signature Scheme.
    506| 
    507|     Implements the full threshold ECDSA protocol from Gennaro & Goldfeder 2019.
   ---
    508|     Extends PKSig base class with keygen(), sign(), verify() interface.
    509| 
   ---
    530|                  threshold: int, num_parties: int, paillier_bits: int = 2048):
    531|         """
>>  532|         Initialize GG18 threshold ECDSA.
    533| 
    534|         Args:
   ---
    535|             ec_group: EC group (e.g., ECGroup(secp256k1))
>>  536|             rsa_group: RSA group for Paillier
    537|             threshold: Minimum parties to sign (t)
    538|             num_parties: Total parties (n)
   ---
    634|             generator = self.group.random(G)
    635| 
>>  636|         session_id = b"GG18_SIGN_" + hashlib.sha256(message).digest()[:16]
    637| 
    638|         # Get key shares for participants
   ---
    699|                generator: Optional[GElement] = None) -> bool:
    700|         """
>>  701|         Verify ECDSA signature.
    702| 
    703|         Args:
   ---
```
## R091 | apache/camel :: components/camel-pqc/src/main/java/org/apache/camel/component/pqc/crypto/kem/PQCDefaultFRODOMaterial.java | 80 lines | kw_lines=5 | findings=[]
```
     30|     private static KeyPair keyPair;
     31|     private static KeyGenerator keyGenerator;
>>   32|     private static KeyPairGenerator generator;
     33| 
     34|     private static boolean initialized;
   ---
     50|     }
     51| 
>>   52|     protected static KeyPairGenerator prepareKeyPair()
     53|             throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
     54|         KeyPairGenerator kpg = KeyPairGenerator.getInstance(PQCKeyEncapsulationAlgorithms.FRODO.getAlgorithm(),
   ---
     55|                 PQCKeyEncapsulationAlgorithms.FRODO.getBcProvider("KeyPairGenerator"));
     56|         kpg.initialize(PQCParameterSpecResolver.resolve("FRODO", "frodokem976aes"), SecureRandomHelper.getSecureRandom());
   ---
     57|         return kpg;
   ---
     74|     }
     75| 
>>   76|     public static KeyPairGenerator getGenerator() throws Exception {
     77|         initialize();
     78|         return generator;
   ---
```
## R092 | pyca/pyopenssl :: src/OpenSSL/crypto.py | 1969 lines | kw_lines=21 | findings=[(56, 'QMIG-R08'), (112, 'QMIG-R08'), (115, 'QMIG-R09'), (372, 'QMIG-R08')]
```
     26|     ed448,
     27|     ed25519,
>>   28|     rsa,
     29| )
     30| 
   ---
     91|     ed25519.Ed25519PrivateKey,
     92|     ed448.Ed448PrivateKey,
>>   93|     rsa.RSAPrivateKey,
     94| ]
     95| _PublicKey = Union[
   ---
     98|     ed25519.Ed25519PublicKey,
     99|     ed448.Ed448PublicKey,
>>  100|     rsa.RSAPublicKey,
    101| ]
    102| _Key = Union[_PrivateKey, _PublicKey]
   ---
    252| class PKey:
    253|     """
>>  254|     A class representing an DSA or RSA public key or key pair.
    255|     """
    256| 
   ---
    270| 
    271|         .. _key interfaces: https://cryptography.io/en/latest/hazmat/\
>>  272|             primitives/asymmetric/rsa/#key-interfaces
    273| 
    274|         .. versionadded:: 16.1.0
   ---
    309|                 ed448.Ed448PrivateKey,
    310|                 ed448.Ed448PublicKey,
>>  311|                 rsa.RSAPrivateKey,
    312|                 rsa.RSAPublicKey,
    313|             ),
   ---
    314|         ):
   ---
    329|                 ed25519.Ed25519PublicKey,
    330|                 ed448.Ed448PublicKey,
>>  331|                 rsa.RSAPublicKey,
    332|             ),
    333|         ):
   ---
    379|             _lib.BN_set_word(exponent, _lib.RSA_F4)
    380| 
>>  381|             rsa = _lib.RSA_new()
    382| 
    383|             result = _lib.RSA_generate_key_ex(rsa, bits, exponent, _ffi.NULL)
   ---
    384|             _openssl_assert(result == 1)
    385| 
   ---
>>  386|             result = _lib.EVP_PKEY_assign_RSA(self._pkey, rsa)
    387|             _openssl_assert(result == 1)
    388| 
   ---
    410|     def check(self) -> bool:
    411|         """
>>  412|         Check the consistency of an RSA private key.
    413| 
    414|         This is the Python equivalent of OpenSSL's ``RSA_check_key``.
   ---
    419| 
    420|         :raise TypeError: if the key is of a type which cannot be checked.
>>  421|             Only RSA keys can currently be checked.
    422|         """
    423|         if self._only_public:
   ---
    425| 
    426|         if _lib.EVP_PKEY_type(self.type()) != _lib.EVP_PKEY_RSA:
>>  427|             raise TypeError("Only RSA keys can currently be checked.")
    428| 
    429|         rsa = _lib.EVP_PKEY_get1_RSA(self._pkey)
   ---
    430|         rsa = _ffi.gc(rsa, _lib.RSA_free)
    431|         result = _lib.RSA_check_key(rsa)
   ---
    432|         if result == 1:
   ---
    433|             return True
   ---
    743|         """
    744|         Return an integer representation of the first four bytes of the
>>  745|         MD5 digest of the DER representation of the name.
    746| 
    747|         This is the Python equivalent of OpenSSL's ``X509_NAME_hash``.
   ---
   1788|     elif type == FILETYPE_TEXT:
   1789|         if _lib.EVP_PKEY_id(pkey._pkey) != _lib.EVP_PKEY_RSA:
>> 1790|             raise TypeError("Only RSA keys are supported for FILETYPE_TEXT")
   1791| 
   1792|         rsa = _ffi.gc(_lib.EVP_PKEY_get1_RSA(pkey._pkey), _lib.RSA_free)
   ---
   1793|         result_code = _lib.RSA_print(bio, rsa, 0)
   1794|     else:
   ---
   1795|         raise ValueError(
   ---
```
## R093 | binref/refinery :: refinery/lib/wallets.py | 490 lines | kw_lines=4 | findings=[]
```
     31| from __future__ import annotations
     32| 
>>   33| import hashlib
     34| 
     35| from typing import Callable
   ---
     79|         return None
     80|     payload, checksum = raw[:-4], raw[-4:]
>>   81|     if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
     82|         return None
     83|     return payload
   ---
    296|         return False
    297|     body, checksum = raw[:-2], raw[-2:]
>>  298|     digest = hashlib.blake2b(B'SS58PRE' + body, digest_size=64).digest()
    299|     return digest[:2] == checksum
    300| 
   ---
    423|     key = (number >> 40).to_bytes(32, 'big')
    424|     checksum = (number & 0xFFFFFFFFFF).to_bytes(5, 'little')
>>  425|     return hashlib.blake2b(key, digest_size=5).digest() == checksum
    426| 
    427| 
   ---
```
## R094 | blacklanternsecurity/badsecrets :: badsecrets/modules/passive/generic_jwt.py | 198 lines | kw_lines=10 | findings=[(18, 'QMIG-R08'), (19, 'QMIG-R08'), (20, 'QMIG-R08'), (24, 'QMIG-R08'), (25, 'QMIG-R08'), (26, 'QMIG-R08')]
```
     16|     "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384": "HS384",
     17|     "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512": "HS512",
>>   18|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "RS256",   <<QMIG-R08
     19|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": "RS384",   <<QMIG-R08
     20|     "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": "RS512",   <<QMIG-R08
   ---
     21|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": "ES256",
   ---
     22|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": "ES384",
   ---
     23|     "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": "ES512",
   ---
     24|     "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": "PS256",   <<QMIG-R08
   ---
     25|     "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": "PS384",   <<QMIG-R08
   ---
     26|     "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": "PS512",   <<QMIG-R08
   ---
     27| }
   ---
     28| 
   ---
     52|     identify_regex = re.compile(r"eyJ(?:[\w-]*\.)(?:[\w-]*\.)[\w-]*")
     53|     yara_carve_pattern = r"eyJ[\w\-]+\.[\w\-]+\.[\w\-]+"
>>   54|     description = {"product": "JSON Web Token (JWT)", "secret": "HMAC/RSA Key", "severity": "HIGH"}
     55| 
     56|     @staticmethod
   ---
```
## R095 | apache/hadoop :: hadoop-tools/hadoop-aws/src/main/java/org/apache/hadoop/fs/s3a/DefaultS3ClientFactory.java | 557 lines | kw_lines=2 | findings=[]
```
    254|     configureEndpointAndRegion(builder, parameters, conf);
    255| 
>>  256|     // add a plugin to add a Content-MD5 header.
    257|     // this is required when performing some operations with third party stores
    258|     // (for example: bulk delete), and is somewhat harmless when working with AWS S3.
   ---
    259|     if (parameters.isMd5HeaderEnabled()) {
>>  260|       LOG.debug("MD5 header enabled");
    261|       builder.addPlugin(LegacyMd5Plugin.create());
    262|     }
   ---
```
## R096 | apache/hadoop :: hadoop-tools/hadoop-fs2img/src/main/java/org/apache/hadoop/hdfs/server/namenode/ImageWriter.java | 630 lines | kw_lines=5 | findings=[(325, 'QMIG-R05')]
```
     29| import java.nio.charset.StandardCharsets;
     30| import java.security.DigestOutputStream;
>>   31| import java.security.MessageDigest;
     32| import java.util.Arrays;
     33| import java.util.Collections;
   ---
     90|   private final File inodesTmp;
     91|   private final OutputStream inodes;
>>   92|   private final MessageDigest digest;
     93|   private final FSImageCompression compress;
     94|   private final long startBlock;
   ---
    321|       return;
    322|     }
>>  323|     MD5Hash md5 = new MD5Hash(digest.digest());
    324|     String digestString = StringUtils.byteToHexString(md5.getDigest());
    325|     Path chk = new Path(outdir, imagename + ".md5");   <<QMIG-R05
   ---
    326|     try (OutputStream out = outfs.create(chk)) {
   ---
    327|       String md5Line = digestString + " *" + imagename + "\n";
   ---
```
## R097 | Taku-OS/taku-os :: tooling/sticker-claw/app/src/ImportActivity.java | 120 lines | kw_lines=2 | findings=[]
```
     16| import java.nio.file.Files;
     17| import java.nio.file.StandardCopyOption;
>>   18| import java.security.MessageDigest;
     19| import java.util.concurrent.ExecutorService;
     20| import java.util.concurrent.Executors;
   ---
     85|             File temp = File.createTempFile("claw-", ".tmp", folder);
     86|             try {
>>   87|                 MessageDigest hash = MessageDigest.getInstance("SHA-256");
     88|                 long end = SystemClock.elapsedRealtime() + 30000;
     89|                 try (FileOutputStream out = new FileOutputStream(temp)) {
   ---
```
## R098 | apache/hadoop :: hadoop-common-project/hadoop-common/src/main/java/org/apache/hadoop/crypto/JceSm4CtrCryptoCodec.java | 65 lines | kw_lines=3 | findings=[]
```
     21| import org.slf4j.Logger;
     22| import org.slf4j.LoggerFactory;
>>   23| import javax.crypto.Cipher;
     24| import java.security.GeneralSecurityException;
     25| 
   ---
     54|   @Override
     55|   public Encryptor createEncryptor() throws GeneralSecurityException {
>>   56|     return new JceCtrCipher(Cipher.ENCRYPT_MODE, getProvider(),
     57|             getCipherSuite(), "SM4");
     58|   }
   ---
     60|   @Override
     61|   public Decryptor createDecryptor() throws GeneralSecurityException {
>>   62|     return new JceCtrCipher(Cipher.DECRYPT_MODE, getProvider(),
     63|             getCipherSuite(), "SM4");
     64|   }
   ---
```
## R099 | JHUISI/charm :: charm/schemes/pksig/pksig_ecdsa.py | 71 lines | kw_lines=6 | findings=[]
```
      1| '''
>>    2| **Elliptic Curve Digital Signature Algorithm (ECDSA)**
      3| 
      4| *Authors:* NIST
   ---
     24| 
     25| debug = False
>>   26| class ECDSA(PKSig):
     27|     """
     28|     >>> from charm.toolbox.eccurve import prime192v2
   ---
     29|     >>> group = ECGroup(prime192v2)
>>   30|     >>> ecdsa = ECDSA(group)
     31|     >>> (public_key, secret_key) = ecdsa.keygen(0)
     32|     >>> msg = "hello world! this is a test message."
   ---
     33|     >>> signature = ecdsa.sign(public_key, secret_key, msg)
   ---
     34|     >>> ecdsa.verify(public_key, signature, msg)
     35|     True
   ---
     36|     """
   ---
```
## R100 | apache/camel :: components/camel-file/src/main/java/org/apache/camel/component/file/GenericFileProducer.java | 750 lines | kw_lines=5 | findings=[]
```
     22| import java.nio.file.Path;
     23| import java.security.DigestInputStream;
>>   24| import java.security.MessageDigest;
     25| import java.util.Map;
     26| import java.util.concurrent.ConcurrentHashMap;
   ---
    173|             }
    174| 
>>  175|             MessageDigest uploadDigest = null;
    176|             if (endpoint.getChecksumFileAlgorithm() != null) {
    177|                 uploadDigest = prepareChecksum(exchange, tempTarget != null ? tempTarget : target,
   ---
    320|      *         upload), or null when there is no checksum to set here
    321|      */
>>  322|     protected MessageDigest prepareChecksum(Exchange exchange, String fileName, String algorithm) throws Exception {
    323|         if (operations instanceof FileOperations) {
    324|             return null;
   ---
    335|             return null;
    336|         }
>>  337|         MessageDigest digest = MessageDigest.getInstance(algorithm);
    338|         String charset = endpoint.getCharset();
    339|         if (!isReadableAgain(body)) {
   ---
    388|     private static final class OnePassDigestInputStream extends DigestInputStream {
    389| 
>>  390|         OnePassDigestInputStream(InputStream stream, MessageDigest digest) {
    391|             super(stream, digest);
    392|         }
   ---
```
