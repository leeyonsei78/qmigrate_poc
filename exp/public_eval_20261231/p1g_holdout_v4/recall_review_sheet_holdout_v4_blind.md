# Recall review sheet (p1g holdout v4, BLIND — no scanner findings) — seed 20270402, pool 365 files, sample 100, cap 10/repo

## R001 | Delta-Sec/StegX :: src/stegx/cli.py | 1436 lines | kw_lines=8
```
    340|     if getattr(args, "yubikey", False):
    341|         raise ValueError(
>>  342|             "--fips forbids --yubikey (YubiKey slot 2 uses HMAC-SHA1, "
    343|             "which is not on the FIPS 140 validated algorithm list)."
    344|         )
   ---
    346|         raise ValueError(
    347|             "--fips forbids --old-yubikey: the rewrap's unwrap step would "
>>  348|             "invoke HMAC-SHA1, which is not on the FIPS 140 validated "
    349|             "algorithm list."
    350|         )
   ---
   1196|                    help="Optional keyfile mixed into the KDF input (acts as a second factor).")
   1197|     p.add_argument("--yubikey", action="store_true",
>> 1198|                    help="Require a YubiKey HMAC-SHA1 challenge-response (slot 2) as a "
   1199|                         "second factor. Needs `pip install ykman`.")
   1200|     p.add_argument("--yubikey-response-file", metavar="PATH", default=None,
   ---
   1203|                    help="Password-based KDF (default: argon2id).")
   1204|     p.add_argument("--dual-cipher", action="store_true",
>> 1205|                    help="Layer ChaCha20-Poly1305 over AES-256-GCM. Both keys "
   1206|                         "derive from the same password-master via HKDF, so "
   1207|                         "this protects only against a catastrophic break in "
   ---
   1239|     p.add_argument("--fips", action="store_true",
   1240|                    help="Restrict to FIPS 140-validated primitives: PBKDF2-HMAC-SHA256, "
>> 1241|                         "AES-256-GCM, HKDF-SHA256, zlib-only compression. Refuses "
   1242|                         "Argon2id, ChaCha20-Poly1305, brotli, lzma, bz2, zstd, and "
   1243|                         "YubiKey HMAC-SHA1. Requires a FIPS-validated cryptography "
   ---
   1244|                         "backend at runtime.")
   1245|     p.add_argument("--allow-outside-cwd", action="store_true",
   ---
   1250|     parser = argparse.ArgumentParser(
   1251|         prog="stegx",
>> 1252|         description=f"StegX v{__version__}: authenticated LSB steganography with Argon2id + AES-GCM.",
   1253|         formatter_class=argparse.RawDescriptionHelpFormatter,
   1254|         epilog=(
   ---
   1308|     dec.add_argument("--keyfile", metavar="PATH", default=None)
   1309|     dec.add_argument("--yubikey", action="store_true",
>> 1310|                      help="Supply a YubiKey HMAC-SHA1 response on the FLAG_YUBIKEY-bound payload.")
   1311|     dec.add_argument("--yubikey-response-file", metavar="PATH", default=None,
   1312|                      help=argparse.SUPPRESS)
   ---
```
## R002 | Delta-Sec/StegX :: src/stegx/fips.py | 71 lines | kw_lines=1
```
     61|         )
     62|     _fips_active = True
>>   63|     _LOG.info("FIPS policy asserted — PBKDF2 / AES-GCM / zlib only.")
     64| 
     65| def ban_if_fips(kind: str) -> None:
   ---
```
## R003 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/configs/BackupConfig.java | 218 lines | kw_lines=1
```
    144|         backup_upload_path = put(name, "upload", "path").setComments(
    145|                 "Set the folder, in which the backup should be stored.");
>>  146|         backup_upload_rsa = put(name, "upload", "rsa-key-path").setComments(
    147|                 "Leave this field blank when using FTPS.",
    148|                 "Otherwise enter a relative or absolute path to the file containing the key.",
   ---
```
## R004 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/profiles/ArtifactCache.java | 59 lines | kw_lines=2
```
      4| import java.io.InputStream;
      5| import java.nio.file.*;
>>    6| import java.security.MessageDigest;
      7| import java.security.NoSuchAlgorithmException;
      8| 
   ---
     47|     public String digest(Path file) throws IOException {
     48|         try {
>>   49|             MessageDigest md = MessageDigest.getInstance("SHA-256");
     50|             try (InputStream in = Files.newInputStream(file)) {
     51|                 byte[] buf = new byte[65536]; int n;
   ---
```
## R005 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/tasks/updater/TaskDownload.java | 169 lines | kw_lines=1
```
    115|         final String myHash = UtilsCrypto.fastMD5(dest).trim();
    116|         boolean result = myHash.equals(expectedHash);
>>  117|         AL.debug(this.getClass(), "Comparing hashes (MD5). Is equal? " +
    118|                 result + " Excepted: \"" + expectedHash + "\" Actual: \"" + myHash + "\"");
    119|         return result;
   ---
```
## R006 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/ui/PackContentPanel.java | 1278 lines | kw_lines=17
```
     19| import java.nio.charset.StandardCharsets;
     20| import java.nio.file.*;
>>   21| import java.security.MessageDigest;
     22| import java.util.*;
     23| import java.util.List;
   ---
     35|  * Features off-EDT file I/O, automatic archive type detection, drag-and-drop import,
     36|  * full-spec hash-verified .mrpack import & export, automatic Modrinth required dependency resolution,
>>   37|  * collection.json metadata registration, bulk SHA-1 update checks, and cross-profile mixing.
     38|  */
     39| final class PackContentPanel implements AutoCloseable {
   ---
    227|             JButton checkUpBtn = compactBtn("Check updates", "update", this::checkInstalledUpdates);
    228|             checkUpBtn.setName("packs-check-updates");
>>  229|             checkUpBtn.setToolTipText("Check all installed packs for Modrinth updates via SHA-1");
    230|             right.add(checkUpBtn);
    231| 
   ---
    566|      * - respects client/server environment filters in modrinth.index.json
    567|      * - enforces HTTPS on all download URLs
>>  568|      * - verifies SHA-512 / SHA-1 hashes on every downloaded file before placing it in the profile
    569|      */
    570|     static int installMrpack(Path mrpack, Path profileDir, boolean isServer) throws IOException {
   ---
    599|                 Path dest = safeResolve(profileDir, f.get("path").getAsString());
    600|                 String sha512 = hashField(f, "sha512");
>>  601|                 String sha1 = hashField(f, "sha1");
    602|                 IOException lastErr = null;
    603|                 boolean downloaded = false;
   ---
    606|                     if (!url.startsWith("https://")) continue;
    607|                     try {
>>  608|                         downloadAndVerify(url, dest, dest.getFileName().toString(), sha512, sha1);
    609|                         downloaded = true;
    610|                         break;
   ---
    675|     /**
    676|      * Installs a Modrinth project into {@code profileDir}, automatically resolving & installing
>>  677|      * required Modrinth dependencies, verifying SHA-512/SHA-1 hashes, and recording {@code modrinthId}
    678|      * inside {@code collection.json} for automatic cross-version upgrades/downgrades.
    679|      */
   ---
    687|         String fileName = file.get("filename").getAsString();
    688|         String sha512 = hashField(file, "sha512");
>>  689|         String sha1 = hashField(file, "sha1");
    690| 
    691|         if (cat == Category.MODPACK || fileName.toLowerCase(Locale.ROOT).endsWith(".mrpack")) {
   ---
    692|             Path tmp = Files.createTempFile("autoplug-mrpack-", ".mrpack");
    693|             try {
>>  694|                 downloadAndVerify(url, tmp, fileName, sha512, sha1);
    695|                 int extracted = installMrpack(tmp, profileDir, isServer);
    696|                 return new InstallReport(fileName, "profile", 0, extracted);
   ---
    701|         Files.createDirectories(destDir);
    702|         Path dest = safeResolve(destDir, fileName);
>>  703|         downloadAndVerify(url, dest, fileName, sha512, sha1);
    704|         if (fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
    705|             recordCollectionMetadata(profileDir, fileName, displayName, projectId);
   ---
    741|                 Path dest = safeResolve(destDir, fileName);
    742|                 if (!Files.exists(dest)) {
>>  743|                     downloadAndVerify(url, dest, fileName, hashField(file, "sha512"), hashField(file, "sha1"));
    744|                     if (fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
    745|                         recordCollectionMetadata(profileDir, fileName, fileName, depProjectId);
   ---
    902|                 for (InstalledItem item : snapshot) {
    903|                     if (!item.enabled || !Files.isRegularFile(item.path)) continue;
>>  904|                     String sha1 = computeHash(item.path, "SHA-1");
    905|                     bySha1.put(sha1, item);
    906|                 }
   ---
    907|                 JsonObject updates = modrinth.latestUpdatesBySha1(bySha1.keySet(), ver, ldr);
   ---
    912|                     JsonObject latest = updates.getAsJsonObject(currentHash);
    913|                     JsonObject file = pickPrimaryFile(latest);
>>  914|                     String latestSha1 = hashField(file, "sha1");
    915|                     if (!latestSha1.isEmpty() && !latestSha1.equalsIgnoreCase(currentHash)) {
    916|                         foundUpdates.put(e.getValue().path, str(latest, "version_number"));
   ---
   1157|             }
   1158|         } else if (expectedSha1 != null && !expectedSha1.isEmpty()) {
>> 1159|             String actual = computeHash(tmp, "SHA-1");
   1160|             if (!expectedSha1.equalsIgnoreCase(actual)) {
   1161|                 Files.deleteIfExists(tmp);
   ---
>> 1162|                 throw new IOException("SHA-1 hash mismatch for " + label);
   1163|             }
   1164|         }
   ---
   1168|     static String computeHash(Path file, String algorithm) throws IOException {
   1169|         try {
>> 1170|             MessageDigest md = MessageDigest.getInstance(algorithm);
   1171|             try (InputStream in = Files.newInputStream(file)) {
   1172|                 byte[] buf = new byte[65536]; int n;
   ---
```
## R007 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/utils/UtilsCrypto.java | 293 lines | kw_lines=43
```
      1| package com.osiris.autoplug.client.utils;
      2| 
>>    3| import javax.crypto.Cipher;
      4| import javax.crypto.spec.IvParameterSpec;
      5| import javax.crypto.spec.SecretKeySpec;
   ---
     11| import java.nio.charset.StandardCharsets;
     12| import java.security.Key;
>>   13| import java.security.MessageDigest;
     14| import java.security.NoSuchAlgorithmException;
     15| import java.security.spec.AlgorithmParameterSpec;
   ---
     17| /**
     18|  * Useful encryption utilities that simplify tasks like getting an
>>   19|  * encrypted String return value (or MD5 hash String) for String or
     20|  * Stream input.
     21|  *
   ---
     41| 
     42|     /**
>>   43|      * Super-fast MD5 calculation from entire file. Uses FileChannel and
     44|      * direct ByteBuffer (internal JVM memory).
     45|      *
   ---
>>   46|      * @param file File that from which to compute the MD5
     47|      * @return String MD5 value.
     48|      */
   ---
     49|     public static String fastMD5(File file) {
   ---
     56| 
     57|     /**
>>   58|      * Super-fast SHA-1 calculation from entire file. Uses FileChannel and
     59|      * direct ByteBuffer (internal JVM memory).
     60|      *
   ---
>>   61|      * @param file File that from which to compute the SHA-1
     62|      * @return String SHA-1 value.
     63|      */
   ---
     64|     public static String fastSHA1(File file) {
   ---
     65|         try (FileInputStream in = new FileInputStream(file)) {
     66|             return calculateFileHash(in.getChannel(), getSHA1Digest());
   ---
    100|     }
    101| 
>>  102|     public static String calculateFileHash(FileChannel ch, MessageDigest d) throws IOException {
    103|         ByteBuffer bb = ByteBuffer.allocateDirect(65536);
    104| 
   ---
    118| 
    119|     /**
>>  120|      * Calculate an MD5 Hash String from the passed in byte[].
    121|      *
    122|      * @param bytes byte[] for which to obtain the MD5 hash.
   ---
    123|      * @return String of hex digits representing MD5 hash.
    124|      */
   ---
    125|     public static String calculateMD5Hash(byte[] bytes) {
   ---
    128| 
    129| 
>>  130|     public static MessageDigest getDigest(String digest) {
    131|         try {
    132|             return MessageDigest.getInstance(digest);
   ---
    133|         } catch (NoSuchAlgorithmException e) {
    134|             throw new IllegalArgumentException(String.format("The requested MessageDigest (%s) does not exist", digest), e);
   ---
    135|         }
    136| 
   ---
    137|     }
    138| 
>>  139|     public static MessageDigest getMD5Digest() {
    140|         return getDigest("MD5");
    141|     }
   ---
    142| 
   ---
    143|     /**
>>  144|      * Calculate an MD5 Hash String from the passed in byte[].
    145|      *
    146|      * @param bytes byte[] of bytes for which to compute the SHA1
   ---
    147|      * @return the SHA-1 as a String of HEX digits
    148|      */
   ---
    149|     public static String calculateSHA1Hash(byte[] bytes) {
   ---
    151|     }
    152| 
>>  153|     public static MessageDigest getSHA1Digest() {
    154|         return getDigest("SHA-1");
    155|     }
   ---
    156| 
   ---
    165|     }
    166| 
>>  167|     public static MessageDigest getSHA256Digest() {
    168|         return getDigest("SHA-256");
    169|     }
   ---
    179|     }
    180| 
>>  181|     public static MessageDigest getSHA512Digest() {
    182|         return getDigest("SHA-512");
    183|     }
   ---
    188|     }
    189| 
>>  190|     public static Cipher createAesEncryptionCipher(String key) throws Exception {
    191|         return createAesCipher(key, Cipher.ENCRYPT_MODE);
    192|     }
   ---
    193| 
   ---
>>  194|     public static Cipher createAesDecryptionCipher(String key) throws Exception {
    195|         return createAesCipher(key, Cipher.DECRYPT_MODE);
    196|     }
   ---
    197| 
   ---
>>  198|     public static Cipher createAesCipher(String key, int mode) throws Exception {
    199|         Key sKey = new SecretKeySpec(createCipherBytes(key, 128), "AES");
    200|         return createAesCipher(sKey, mode);
   ---
    201|     }
   ---
    202| 
    203|     /**
>>  204|      * Creates a Cipher from the passed in key, using the passed in mode.
    205|      *
    206|      * @param key  SecretKeySpec
   ---
>>  207|      * @param mode Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE
    208|      * @return Cipher instance created with the passed in key and mode.
    209|      * @throws java.lang.Exception if the requested Cipher instance does not exist.
   ---
    210|      */
   ---
    211|     public static Cipher createAesCipher(Key key, int mode) throws Exception {
   ---
    212|         // Use password key as seed for IV (must be 16 bytes)
    213|         MessageDigest d = getMD5Digest();
   ---
    214|         d.update(key.getEncoded());
    215|         byte[] iv = d.digest();
   ---
    216| 
    217|         AlgorithmParameterSpec paramSpec = new IvParameterSpec(iv);
>>  218|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");        // CBC faster than CFB8/NoPadding (but file length changes)
    219|         cipher.init(mode, key, paramSpec);
    220|         return cipher;
   ---
    226|      * @param key     String value of the encryption key (passphrase)
    227|      * @param content String value of the content to be encrypted using the passed in encryption key
>>  228|      * @return String of the encrypted content (HEX characters), using AES-128
    229|      */
    230|     public static String encrypt(String key, String content) {
   ---
    278|      * Calculate a hash String from the passed in byte[].
    279|      *
>>  280|      * @param d     MessageDigest to update with the passed in bytes
    281|      * @param bytes byte[] of bytes to hash
    282|      * @return String hash of the passed in MessageDigest, after being updated with the passed in bytes, as a HEX string.
   ---
    283|      */
    284|     public static String calculateHash(MessageDigest d, byte[] bytes) {
   ---
    285|         if (bytes == null) {
    286|             return null;
   ---
```
## R008 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/api/GithubReleaseUpdater.java | 209 lines | kw_lines=5
```
     14| import java.io.InputStream;
     15| import java.net.URLConnection;
>>   16| import java.security.MessageDigest;
     17| import java.util.Objects;
     18| import java.util.function.Predicate;
   ---
    175|             return new FileDigestChecksum() {
    176|                 @Override
>>  177|                 public MessageDigest getMessageDigest() throws Exception {
    178|                     String digestType = fileDigest[0];
    179|                     if (digestType.equals("sha256")) {
   ---
>>  180|                         return MessageDigest.getInstance("SHA-256");
    181|                     } else if (digestType.equals("md5")) {
    182|                         return MessageDigest.getInstance("MD5");
   ---
    183|                     }
   ---
    184|                     return null;
   ---
```
## R009 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/api/checksum/FileDigestChecksum.java | 24 lines | kw_lines=3
```
      5| import java.io.File;
      6| import java.nio.file.Files;
>>    7| import java.security.MessageDigest;
      8| 
      9| public interface FileDigestChecksum extends SimpleChecksum {
   ---
>>   10|     MessageDigest getMessageDigest() throws Exception;
     11| 
     12|     @Override
   ---
     13|     default String getCurrentChecksum(File file) throws Exception {
>>   14|         MessageDigest messageDigest = getMessageDigest();
     15|         messageDigest.update(Files.readAllBytes(file.toPath()));
     16|         byte[] checksumValue = messageDigest.digest();
   ---
```
## R010 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/updater/LeavesUpdater.java | 38 lines | kw_lines=3
```
      5| import org.json.JSONObject;
      6| 
>>    7| import java.security.MessageDigest;
      8| 
      9| public class LeavesUpdater extends BibliothekUpdater {
   ---
     33| 
     34|     @Override
>>   35|     public MessageDigest getMessageDigest() throws Exception {
     36|         return MessageDigest.getInstance("SHA-256");
     37|     }
   ---
     38| }
   ---
```
## R011 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/updater/MultiPaperUpdater.java | 45 lines | kw_lines=3
```
      5| import org.json.JSONObject;
      6| 
>>    7| import java.security.MessageDigest;
      8| 
      9| public class MultiPaperUpdater extends BibliothekUpdater {
   ---
     40| 
     41|     @Override
>>   42|     public MessageDigest getMessageDigest() throws Exception {
     43|         return MessageDigest.getInstance("SHA-256");
     44|     }
   ---
     45| }
   ---
```
## R012 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/updater/PandaSpigotUpdater.java | 38 lines | kw_lines=3
```
      5| import org.json.JSONObject;
      6| 
>>    7| import java.security.MessageDigest;
      8| 
      9| public class PandaSpigotUpdater extends BibliothekUpdater {
   ---
     33| 
     34|     @Override
>>   35|     public MessageDigest getMessageDigest() throws Exception {
     36|         return MessageDigest.getInstance("SHA-256");
     37|     }
   ---
     38| }
   ---
```
## R013 | SEMOSS/Semoss :: src/prerna/auth/utils/reactors/admin/AdminMigrateImagesToCouchReactor.java | 226 lines | kw_lines=5
```
     32| import java.io.IOException;
     33| import java.nio.file.Files;
>>   34| import java.security.MessageDigest;
     35| import java.security.NoSuchAlgorithmException;
     36| import java.util.ArrayList;
   ---
     77| 	private static final String FILTER_INVALID_IDS = "filterInvalidIds";
     78| 
>>   79| 	private MessageDigest md5Instance;
     80| 	private boolean verifyMissing = true;
     81| 	private boolean repull = false;
   ---
     83| 
     84| 	public AdminMigrateImagesToCouchReactor() throws NoSuchAlgorithmException {
>>   85| 		md5Instance = MessageDigest.getInstance("MD5");
     86| 
     87| 		this.keysToGet = new String[] { VERIFY_MISSING, REPULL, FILTER_INVALID_IDS };
   ---
    184| 						// rather than a nested path
    185| 						String attachmentName = "image\\\\." + FilenameUtils.getExtension(fPath);
>>  186| 						// CouchDB gives an attachment's digest as md5- and the Base64 of its MD5
    187| 						// hash, so a match means the same image is stored already
    188| 						String digest = "md5-"
   ---
    189| 								+ new String(Base64.encodeBase64(md5Instance.digest(Files.readAllBytes(f.toPath()))));
    190| 						String searchSelector = String.format(SELECTOR_TEMPLATE, partition, identifier, attachmentName,
   ---
```
## R014 | SEMOSS/Semoss :: src/prerna/cache/InsightCacheUtility.java | 604 lines | kw_lines=7
```
     42| import java.nio.file.Path;
     43| import java.nio.file.Paths;
>>   44| import java.security.MessageDigest;
     45| import java.security.NoSuchAlgorithmException;
     46| import java.text.ParseException;
   ---
     60| import java.util.zip.ZipOutputStream;
     61| 
>>   62| import javax.crypto.Cipher;
     63| import javax.crypto.CipherInputStream;
     64| 
   ---
    135| 		String cacheFolder = rdbmsId + DIR_SEPARATOR + CACHE_FOLDER;
    136| 		if (parameters != null && !parameters.isEmpty()) {
>>  137| 			MessageDigest messageDigest;
    138| 			try {
    139| 				messageDigest = MessageDigest.getInstance("SHA-256");
   ---
    140| 				TreeMap<String, Object> orderedParams = new TreeMap<>(parameters);
    141| 				for (String key : orderedParams.keySet()) {
   ---
    181| 
    182| 		boolean encrypt = insight.isCacheEncrypt();
>>  183| 		Cipher cipher = null;
    184| 		if (encrypt) {
    185| 			cipher = SecretsUtility.generateCipherForInsight(projectId, projectName, rdbmsId);
   ---
    386| 
    387| 		boolean encrypt = existingInsight.isCacheEncrypt();
>>  388| 		Cipher cipher = null;
    389| 		if (encrypt) {
    390| 			cipher = SecretsUtility.retrieveCipherForInsight(existingInsight);
   ---
    480| 
    481| 		boolean encrypt = insight.isCacheEncrypt();
>>  482| 		Cipher cipher = null;
    483| 		if (encrypt) {
    484| 			cipher = SecretsUtility.retrieveCipherForInsight(insight);
   ---
```
## R015 | SEMOSS/Semoss :: src/prerna/collaboration/EmailAttachmentFiles.java | 124 lines | kw_lines=2
```
     31| import java.nio.file.Files;
     32| import java.nio.file.Path;
>>   33| import java.security.MessageDigest;
     34| import java.security.NoSuchAlgorithmException;
     35| import java.util.ArrayList;
   ---
     76| 	public static String digest(byte[] bytes) {
     77| 		try {
>>   78| 			return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
     79| 		} catch (NoSuchAlgorithmException e) {
     80| 			throw new IllegalStateException(e);
   ---
```
## R016 | SEMOSS/Semoss :: src/prerna/ds/nativeframe/NativeFrame.java | 533 lines | kw_lines=3
```
     49| import java.util.Vector;
     50| 
>>   51| import javax.crypto.Cipher;
     52| import javax.crypto.CipherInputStream;
     53| import javax.crypto.CipherOutputStream;
   ---
    436| 
    437| 	@Override
>>  438| 	public CachePropFileFrameObject save(String folderDir, Cipher cipher) throws IOException {
    439| 		CachePropFileFrameObject cf = new CachePropFileFrameObject();
    440| 
   ---
    463| 
    464| 	@Override
>>  465| 	public void open(CachePropFileFrameObject cf, Cipher cipher) {
    466| 		// load the frame
    467| 		// this is just the QS
   ---
```
## R017 | SEMOSS/Semoss :: src/prerna/ds/rdbms/h2/H2Frame.java | 264 lines | kw_lines=4
```
     43| import java.util.zip.GZIPInputStream;
     44| 
>>   45| import javax.crypto.Cipher;
     46| 
     47| import org.apache.logging.log4j.LogManager;
   ---
    145| 
    146| 	@Override
>>  147| 	public CachePropFileFrameObject save(String folderDir, Cipher cipher) throws IOException {
    148| 		CachePropFileFrameObject cf = new CachePropFileFrameObject();
    149| 
   ---
    176| 	/**
    177| 	 * Loads the frame from its cache, which is the script that
>>  178| 	 * {@link #save(String, Cipher)} wrote. The cache is in the folder of the
    179| 	 * project, where its editors can change it, so a script that does anything
    180| 	 * other than make and fill the table is not loaded.
   ---
    185| 	 */
    186| 	@Override
>>  187| 	public void open(CachePropFileFrameObject cf, Cipher cipher) throws IOException {
    188| 		// set the frame name to that of the cached frame name
    189| 		this.frameName = cf.getFrameName();
   ---
```
## R018 | SEMOSS/Semoss :: src/prerna/engine/impl/model/desktop/DesktopStepRequestWriter.java | 1140 lines | kw_lines=2
```
     37| import java.nio.file.Files;
     38| import java.nio.file.Path;
>>   39| import java.security.MessageDigest;
     40| import java.security.NoSuchAlgorithmException;
     41| import java.security.SecureRandom;
   ---
    969| 			// A room gets the same code each time, and nobody who knows its id can work the
    970| 			// code out without the secret
>>  971| 			MessageDigest digest = MessageDigest.getInstance("SHA-256");
    972| 			digest.update(TAG_SECRET);
    973| 			digest.update(ValueUtils.toStringOrEmpty(roomId).getBytes(StandardCharsets.UTF_8));
   ---
```
## R019 | SEMOSS/Semoss :: src/prerna/io/connector/antivirus/virustotal/VirusTotalScannerUtils.java | 962 lines | kw_lines=2
```
    287| 			    "file_info": {
    288| 			      "sha256": "3bf08e880ac1951de5980559e49e544546b918a7b60677c638e57a41b1927e11",
>>  289| 			      "sha1": "4d1da78a80c1cbadfaaa7209370571378811e804",
    290| 			      "md5": "fec7ff3c17dee14651585f30064613d1",
    291| 			      "size": 57108
   ---
    292| 			    }
   ---
```
## R020 | SEMOSS/Semoss :: src/prerna/reactor/agent/skill/SkillStager.java | 643 lines | kw_lines=5
```
     37| import java.nio.file.Paths;
     38| import java.security.DigestInputStream;
>>   39| import java.security.MessageDigest;
     40| import java.security.NoSuchAlgorithmException;
     41| import java.util.ArrayList;
   ---
    472| 			entries = walk.filter(entry -> !Utility.isLinkOutOfFolder(sourceDir, entry)).sorted().toList();
    473| 		}
>>  474| 		MessageDigest fingerprint = newDigest();
    475| 		for (Path entry : entries) {
    476| 			boolean directory = Files.isDirectory(entry);
   ---
    490| 	 */
    491| 	private static String contentHash(Path file) throws IOException {
>>  492| 		MessageDigest digest = newDigest();
    493| 		try (InputStream in = new DigestInputStream(Files.newInputStream(file), digest)) {
    494| 			in.transferTo(OutputStream.nullOutputStream());
   ---
    503| 	 * @return the digest
    504| 	 */
>>  505| 	private static MessageDigest newDigest() {
    506| 		try {
    507| 			return MessageDigest.getInstance(FINGERPRINT_ALGORITHM);
   ---
    508| 		} catch (NoSuchAlgorithmException e) {
    509| 			throw new IllegalStateException("The " + FINGERPRINT_ALGORITHM + " digest is not available", e);
   ---
```
## R021 | SEMOSS/Semoss :: src/prerna/sablecc2/PixelStreamUtility.java | 967 lines | kw_lines=3
```
     40| import java.util.Map;
     41| 
>>   42| import javax.crypto.Cipher;
     43| import javax.crypto.CipherOutputStream;
     44| 
   ---
    184| 	 * @return the {@code fileToWrite} reference for chaining
    185| 	 */
>>  186| 	public static File writePixelData(PixelRunner runner, File fileToWrite, Cipher cipher) {
    187| 		return writePixelData(runner, fileToWrite, cipher, null);
    188| 	}
   ---
    200| 	 * @return the {@code fileToWrite} reference for chaining
    201| 	 */
>>  202| 	public static File writePixelData(PixelRunner runner, File fileToWrite, Cipher cipher, Runnable afterWrite) {
    203| 		// get the default gson object
    204| 		Gson gson = GsonUtility.getDefaultGson();
   ---
```
## R022 | SEMOSS/Semoss :: src/prerna/util/pptx/PptxRenderService.java | 331 lines | kw_lines=3
```
     35| import java.nio.file.Files;
     36| import java.nio.file.Path;
>>   37| import java.security.MessageDigest;
     38| import java.time.Duration;
     39| import java.util.ArrayList;
   ---
    311| 
    312|     public static String hashFile(Path path) throws Exception {
>>  313|         MessageDigest digest = MessageDigest.getInstance("SHA-256");
    314|         try (InputStream in = Files.newInputStream(path)) {
    315|             byte[] buffer = new byte[16384];
   ---
    321| 
    322|     private static String sha256(byte[] bytes) throws Exception {
>>  323|         return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    324|     }
    325| 
   ---
```
## R023 | Tethik/burn-after-reading :: burn/storage.py | 212 lines | kw_lines=2
```
      6| import hmac
      7| import secrets
>>    8| import hashlib
      9| 
     10| logger = logging.getLogger("storage")
   ---
     53|         if salt != None:
     54|             ip = hmac.new(salt, ip.encode("ascii"),
>>   55|                           digestmod=hashlib.sha256).hexdigest()
     56|         c.execute(
     57|             """
   ---
```
## R024 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/AppUpdates.java | 177 lines | kw_lines=2
```
     14| import java.net.HttpURLConnection;
     15| import java.net.URL;
>>   16| import java.security.MessageDigest;
     17| import java.util.concurrent.atomic.AtomicBoolean;
     18| import java.util.regex.Pattern;
   ---
    112|             int code = c.getResponseCode();
    113|             if (code != 200) throw new IOException("the download answered " + code);
>>  114|             MessageDigest md = MessageDigest.getInstance("SHA-256");
    115|             long done = 0;
    116|             try (InputStream in = c.getInputStream(); OutputStream out = new FileOutputStream(dest)) {
   ---
```
## R025 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/BuiltInSearchCore.java | 243 lines | kw_lines=2
```
      6| 
      7| import java.nio.charset.StandardCharsets;
>>    8| import java.security.MessageDigest;
      9| import java.time.Instant;
     10| import java.time.ZoneId;
   ---
     53|         try {
     54|             StringBuilder hex = new StringBuilder();
>>   55|             for (byte b : MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)))
     56|                 hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
     57|             return hex.toString();
   ---
```
## R026 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/ModelCheck.java | 169 lines | kw_lines=2
```
      4| import java.io.FileInputStream;
      5| import java.io.InputStream;
>>    6| import java.security.MessageDigest;
      7| import java.util.ArrayList;
      8| import java.util.List;
   ---
    133|                 return new Report(out, false, true, verified);
    134|             }
>>  135|             MessageDigest md = MessageDigest.getInstance("SHA-256");
    136|             boolean cut = false;
    137|             try (InputStream in = new FileInputStream(new File(dir, m.path))) {
   ---
```
## R027 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/ModelDownloader.java | 924 lines | kw_lines=2
```
     22| import java.net.URL;
     23| import java.nio.charset.StandardCharsets;
>>   24| import java.security.MessageDigest;
     25| import java.util.ArrayList;
     26| import java.util.List;
   ---
    855| 
    856|     private String sha256File(File file) throws Exception {
>>  857|         MessageDigest md = MessageDigest.getInstance("SHA-256");
    858|         byte[] buf = new byte[1024 * 1024];
    859|         try (InputStream in = new FileInputStream(file)) {
   ---
```
## R028 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/SlackConnection.java | 299 lines | kw_lines=5
```
     23| import java.util.concurrent.Executors;
     24| import java.util.concurrent.ExecutorService;
>>   25| import javax.crypto.Cipher;
     26| import javax.crypto.KeyGenerator;
     27| import javax.crypto.SecretKey;
   ---
     67|     private static void store(Context c, JSONObject s) throws Exception { store(c,"grant",s.toString()); }
     68|     private static void store(Context c, String name, String text) throws Exception {
>>   69|         Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     70|         cipher.init(Cipher.ENCRYPT_MODE,key());
     71|         byte[] encrypted = cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
   ---
     72|         String value = Base64.getEncoder().encodeToString(cipher.getIV()) + "." + Base64.getEncoder().encodeToString(encrypted);
   ---
     77|         String[] parts = prefs(c).getString(name,"").split("\\.");
     78|         if (parts.length != 2) throw new Failure("Reconnect Slack in Settings.");
>>   79|         Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     80|         cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Base64.getDecoder().decode(parts[0])));
     81|         return new String(cipher.doFinal(Base64.getDecoder().decode(parts[1])),StandardCharsets.UTF_8);
   ---
     82|     }
   ---
```
## R029 | ThinkOffApp/tensorfold-android :: app/src/main/java/com/thinkoff/tensorfold/SlackCore.java | 266 lines | kw_lines=2
```
      5| import java.net.URLEncoder;
      6| import java.nio.charset.StandardCharsets;
>>    7| import java.security.MessageDigest;
      8| import java.security.SecureRandom;
      9| import java.util.Base64;
   ---
    139|         if (!client.matches("[0-9]+\\.[0-9]+") || state.isEmpty() || verifier.length() < 43)
    140|             throw new IllegalArgumentException();
>>  141|         String challenge = base64(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    142|         return "https://slack.com/oauth/v2/authorize?" + form("client_id",client,"redirect_uri",REDIRECT,
    143|                 "user_scope",scopes(search),"scope","","code_challenge",challenge,"code_challenge_method","S256","state",state);
   ---
```
## R030 | Webforgelabs-projects/Notes :: app/src/main/java/app/polya/notes/AutomaticBackup.java | 462 lines | kw_lines=3
```
     12| import java.nio.charset.StandardCharsets;
     13| import java.security.DigestInputStream;
>>   14| import java.security.MessageDigest;
     15| import java.util.*;
     16| import java.util.zip.*;
   ---
    132| 
    133|     private static String digest(byte[] bytes) throws Exception {
>>  134|         return hex(MessageDigest.getInstance("SHA-256").digest(bytes));
    135|     }
    136| 
   ---
    141| 
    142|     private static String copyHash(InputStream source,OutputStream target,long limit) throws Exception {
>>  143|         MessageDigest digest=MessageDigest.getInstance("SHA-256");
    144|         NotesStore.transfer(new DigestInputStream(source,digest),target,limit);
    145|         return hex(digest.digest());
   ---
```
## R031 | Webforgelabs-projects/Notes :: app/src/main/java/app/polya/notes/MainActivity.java | 4177 lines | kw_lines=4
```
     19| import androidx.biometric.BiometricPrompt;
     20| import androidx.fragment.app.FragmentActivity;
>>   21| import javax.crypto.Cipher;
     22| import java.io.*;
     23| import java.time.*;
   ---
   1885|     }
   1886| 
>> 1887|     private void promptBiometric(String title,String subtitle,String negative,Cipher cipher,
   1888|                                  Consumer<Cipher> success,Runnable alternative,Runnable cleanup) {
   1889|         final int epoch=privacyEpoch;
   ---
   1890|         final BiometricPrompt[] request=new BiometricPrompt[1];
   ---
   1943|                     if (paused || epoch!=privacyEpoch) { Vault.forget(master); return; }
   1944|                     try {
>> 1945|                         Cipher cipher=BiometricVault.enroll();
   1946|                         promptBiometric(t(R.string.ui_turn_on_biometrics),t(R.string.ui_confirm_your_biometrics_for_protected_notes),t(R.string.ui_cancel),
   1947|                             cipher,authenticated -> {
   ---
```
## R032 | arn-c0de/GPG-Meister :: src/gpg_meister/security/aead.py | 80 lines | kw_lines=1
```
      2| 
      3| The two supported AEAD algorithms (planv2.md §2.4) are ChaCha20-Poly1305 (default)
>>    4| and AES-256-GCM (configurable). Both produce a ciphertext that includes the 16-byte
      5| authentication tag at the end, as is the convention in PyCA's `cryptography` library.
      6| 
   ---
```
## R033 | arn-c0de/GPG-Meister :: src/gpg_meister/services/gpg_parsing.py | 401 lines | kw_lines=3
```
     48| 
     49| # GnuPG numeric algorithm IDs → our enum (doc/DETAILS):
>>   50| # 1=RSA, 17=DSA, 18=ECDH, 19=ECDSA, 22=EdDSA.
     51| _ALGORITHM_MAP: dict[str, KeyAlgorithm] = {
     52|     "1": KeyAlgorithm.RSA,
   ---
     53|     "17": KeyAlgorithm.DSA,
     54|     "18": KeyAlgorithm.ECDH,
   ---
>>   55|     "19": KeyAlgorithm.ECDSA,
     56|     "22": KeyAlgorithm.EDDSA,
     57| }
   ---
```
## R034 | arn-c0de/GPG-Meister :: src/gpg_meister/services/vault_service.py | 731 lines | kw_lines=3
```
     16| 
     17| import contextlib
>>   18| import hashlib
     19| import hmac
     20| import os
   ---
    186|     """Atomically write the vault frame and its SHA-256 sidecar; return the digest."""
    187|     atomic_write_bytes(target_path, frame, mode=0o600)
>>  188|     sha = hashlib.sha256(frame).hexdigest()
    189|     atomic_write_bytes(
    190|         target_path.with_name(target_path.name + ".sha256"),
   ---
    715|             return
    716|         expected = _read_sidecar_digest(sidecar)
>>  717|         actual = hashlib.sha256(data).hexdigest().lower()
    718|         if not hmac.compare_digest(expected, actual):
    719|             self._emit_import_failed(src, reason="checksum")
   ---
```
## R035 | arn-c0de/GPG-Meister :: src/gpg_meister/storage/audit_log.py | 449 lines | kw_lines=4
```
     30| 
     31| import contextlib
>>   32| import hashlib
     33| import json
     34| import logging
   ---
    266|         self._seq += 1
    267|         if self._hash_chain:
>>  268|             self._prev_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
    269|             with contextlib.suppress(OSError):
    270|                 atomic_write_bytes(
   ---
    328|         if last is None:
    329|             return None, 0
>>  330|         return hashlib.sha256(last).hexdigest(), _seq_after(last)
    331| 
    332| 
   ---
    418|                         return False, count
    419|                     expected_seq = seq + 1
>>  420|                 prev_hash = hashlib.sha256(line_bytes).hexdigest()
    421|     if prev_hash is None:
    422|         return True, count
   ---
```
## R036 | arn-c0de/GPG-Meister :: src/gpg_meister/ui/help/help_view.py | 199 lines | kw_lines=2
```
     70|       encrypted, an attacker with physical access can read your keyring files directly.
     71|       Always use full-disk encryption (e.g., LUKS, BitLocker, FileVault).</li>
>>   72|   <li><b>Quantum computers</b> — current GPG key algorithms (RSA, Ed25519) are not
     73|       quantum-resistant. Post-quantum algorithms are not yet supported.</li>
     74|   <li><b>Passphrase brute-force with unlimited tries</b> — Argon2id slows down
   ---
    135|     "Compromised operating system": "A backdoored kernel or shared library can intercept cryptographic operations at any level.",
    136|     "Physical access without full-disk encryption": "Without full-disk encryption (e.g. LUKS), an attacker with physical access can read key files directly from disk.",
>>  137|     "Quantum computers": "RSA and Ed25519 are not quantum-resistant. Post-quantum algorithms are not yet supported by GnuPG.",
    138|     "Passphrase brute-force with unlimited tries": "Argon2id slows down guessing significantly, but an extremely weak passphrase can still be cracked offline.",
    139|     "Key server trust": "GPG Meister never fetches keys automatically. You are responsible for verifying key authenticity out-of-band.",
   ---
```
## R037 | arn-c0de/GPG-Meister :: src/gpg_meister/ui/keys/public_key_import_view.py | 167 lines | kw_lines=3
```
      3| from __future__ import annotations
      4| 
>>    5| import hashlib
      6| from pathlib import Path
      7| 
   ---
    120|             return
    121|         self._planned_blob = armored
>>  122|         self._planned_digest = hashlib.sha256(armored.encode("utf-8")).hexdigest()
    123| 
    124|         self._plan_table.setRowCount(len(self._plan))
   ---
    140|         if not armored or not self._planned_digest:
    141|             return
>>  142|         if hashlib.sha256(current.encode("utf-8")).hexdigest() != self._planned_digest:
    143|             self._show_error("Key data changed after analysis. Analyze it again before importing.")
    144|             return
   ---
```
## R038 | bitdust-io/devel :: bitdust/blockchain/bismuth_pool.py | 859 lines | kw_lines=6
```
      2| import re
      3| import random
>>    4| import hashlib
      5| import threading
      6| import traceback
   ---
     13| import socketserver
     14| 
>>   15| from Cryptodome.PublicKey import RSA
     16| from Cryptodome.Hash import SHA
     17| from Cryptodome.Signature import PKCS1_v1_5
   ---
    142|     else:
    143|         # generate key pair and an address
>>  144|         key = RSA.generate(4096)
    145|         private_key_readable = str(key.exportKey().decode('utf-8'))
    146|         public_key_readable = str(key.publickey().exportKey().decode('utf-8'))
   ---
>>  147|         address = hashlib.sha224(public_key_readable.encode('utf-8')).hexdigest()  # hashed public key
    148|         essentials.keys_save(private_key_readable, public_key_readable, address, pool_key_path)
    149|         if _Debug:
   ---
    610|         share_added = False
    611| 
>>  612|         key = RSA.importKey(private_key_readable)
    613| 
    614|         self.allow_reuse_address = True
   ---
    694|                     # mining_heavy3.mining_close()
    695|                     """
>>  696|                     mining_hash = bin_convert_orig(hashlib.sha224((address + nonce + db_block_hash).encode("utf-8")).hexdigest())
    697|                     mining_condition = bin_convert_orig(db_block_hash)[0:diff]
    698| 
   ---
```
## R039 | bitdust-io/devel :: bitdust/coins/mine_old.py | 206 lines | kw_lines=2
```
     34| import random
     35| import string
>>   36| import hashlib
     37| 
     38| #------------------------------------------------------------------------------
   ---
     70| 
     71| def build_hash(payload):
>>   72|     return hashlib.sha1(payload).hexdigest()
     73| 
     74| 
   ---
```
## R040 | bitdust-io/devel :: bitdust/crypt/key.py | 439 lines | kw_lines=10
```
    228|     """
    229|     Sign some ``inp`` string with our Private Key, this calls PyCrypto method
>>  230|     ``Crypto.PublicKey.RSA.sign``.
    231|     """
    232|     global _MyKeyObject
   ---
    239| def VerifySignature(pubkeystring, hashcode, signature):
    240|     """
>>  241|     Verify signature, this calls function ``Crypto.PublicKey.RSA.verify`` to
    242|     verify.
    243| 
   ---
    270| def HashMD5(inp, hexdigest=False):
    271|     """
>>  272|     Use MD5 method to calculate the hash of ``inp`` string.
    273| 
    274|     However it seems it is not so safe anymore:
   ---
>>  275|     http://natmchugh.blogspot.co.uk/2014/10/how-i-created-two-images-with-same-md5.html
    276|     """
    277|     return hashes.md5(inp, hexdigest=hexdigest)
   ---
    278| 
    279| 
   ---
    280| def HashSHA(inp, hexdigest=False):
    281|     """
>>  282|     Use SHA1 method to calculate the hash of ``inp`` string.
    283|     """
    284|     return hashes.sha1(inp, hexdigest=hexdigest)
   ---
    285| 
    286| 
   ---
    291| def Hash(inp, hexdigest=False):
    292|     """
>>  293|     Core function to calculate hash of ``inp`` string, right now it uses SHA1
    294|     method.
    295|     """
   ---
    304|     Which crypto is used for session key.
    305|     """
>>  306|     return 'AES'
    307| 
    308| 
   ---
    309| def NewSessionKey(session_key_type):
    310|     """
>>  311|     Return really random string for making AES cipher objects when needed.
    312|     """
    313|     return cipher.make_key(session_key_type)
   ---
```
## R041 | bitdust-io/devel :: bitdust/lib/net_misc.py | 1042 lines | kw_lines=2
```
   1018|     from cryptography.hazmat.backends import default_backend
   1019|     from cryptography.hazmat.primitives import hashes
>> 1020|     from cryptography.hazmat.primitives.asymmetric import rsa
   1021|     from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
   1022|     from cryptography.x509.oid import NameOID
   ---
   1023|     one_day = datetime.timedelta(1, 0, 0)
>> 1024|     private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
   1025|     public_key = private_key.public_key()
   1026|     builder = x509.CertificateBuilder()
   ---
```
## R042 | bitdust-io/devel :: bitdust/userid/identity.py | 1093 lines | kw_lines=1
```
     48| 
     49| BitDust could have mappings from unique short names to URLs for
>>   50| identities.  Or we could just make sure that the MD5 of the URL was
     51| always unique (this is 16 bytes).  Or we could go with the primary URL.
     52| Hum. BitDust does need some sort of unique identifier, as do others.
   ---
```
## R043 | bitdust-io/devel :: bitdust_forks/Bismuth/bismuthclient/bismuthwallet.py | 117 lines | kw_lines=4
```
     11| from os import path
     12| from bismuthclient import bismuthcrypto
>>   13| from Cryptodome.PublicKey import RSA
     14| # from Cryptodome.Signature import PKCS1_v1_5
     15| # from Cryptodome.Hash import SHA
   ---
     16| # import getpass
>>   17| # import hashlib
     18| 
     19| __version__ = '0.0.41'
   ---
     43|             info['address'] = content['Address']  # Warning case change!!!
     44|             try:
>>   45|                 key = RSA.importKey(content['Private Key'])
     46|                 info['encrypted'] = False
     47|             except:  # encrypted
   ---
     78|             self._address = content['Address']
     79|         try:
>>   80|             self.key = RSA.importKey(content['Private Key'])
     81|             self.public_key = content['Public Key']
     82|         except:  # encrypted
   ---
```
## R044 | bitdust-io/devel :: bitdust_forks/Bismuth/mempool.py | 698 lines | kw_lines=2
```
      5| import functools
      6| # import base64
>>    7| # import hashlib
      8| import os
      9| import sqlite3
   ---
     19| 
     20| # from Cryptodome.Hash import SHA
>>   21| # from Cryptodome.PublicKey import RSA
     22| # from Cryptodome.Signature import PKCS1_v1_5
     23| 
   ---
```
## R045 | bitdust-io/devel :: bitdust_forks/Bismuth/polysign/signerfactory.py | 102 lines | kw_lines=10
```
      7| from polysign.signer_crw import SignerCRW
      8| from polysign.signer_rsa import SignerRSA
>>    9| from polysign.signer_ecdsa import SignerECDSA
     10| from polysign.signer_ed25519 import SignerED25519
     11| 
   ---
     12| RE_RSA_ADDRESS = re.compile(r"^[abcdef0123456789]{56}$")
>>   13| # Improve ECDSA/ED25519 by Bizzzy
     14| RE_ECDSA_ADDRESS = re.compile(r"^Bis1[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{28,52}$")
     15| 
   ---
     17| def signer_for_type(signer_type: SignerType) -> Union[Type[Signer], None]:
     18|     """Returns the class matching a signer type."""
>>   19|     links = {SignerType.RSA: SignerRSA, SignerType.ED25519: SignerED25519,
     20|              SignerType.ECDSA: SignerECDSA, SignerType.BTC: SignerBTC,
     21|              SignerType.CRW: SignerCRW,
   ---
     22|              }
   ---
     28| 
     29|     @classmethod
>>   30|     def from_private_key(cls, private_key: Union[bytes, str], signer_type: SignerType=SignerType.RSA,
     31|                          subtype: SignerSubType=SignerSubType.MAINNET_REGULAR) -> Signer:
     32|         """Detect the type of the key, creates and return the matching signer"""
   ---
     41|     @classmethod
     42|     def from_full_info(cls, private_key: Union[bytes, str], public_key: Union[bytes, str]=b'', address: str='',
>>   43|                        signer_type: SignerType=SignerType.RSA, subtype: SignerSubType=SignerSubType.MAINNET_REGULAR,
     44|                        verify: bool=True) -> Signer:
     45|         pass
   ---
     60|     def address_is_valid(cls, address: str) -> bool:
     61|         if RE_RSA_ADDRESS.match(address):
>>   62|             # RSA, 56 hex
     63|             return True
     64|         elif RE_ECDSA_ADDRESS.match(address):
   ---
     67|                 return True
     68|             if 30 < len(address) < 50:
>>   69|                 # ecdsa, around 37
     70|                 return True
     71|         return False
   ---
     73|     @classmethod
     74|     def address_is_rsa(cls, address: str) -> bool:
>>   75|         """Returns whether the given address is a legacy RSA one"""
     76|         return RE_RSA_ADDRESS.match(address) is not None
     77| 
   ---
     78|     @classmethod
>>   79|     def from_seed(cls, seed: str='', signer_type: SignerType=SignerType.RSA,
     80|                   subtype: SignerSubType=SignerSubType.MAINNET_REGULAR) -> Signer:
     81|         if seed == '':
   ---
```
## R046 | bitdust-io/devel :: bitdust_forks/CodernityDB/indexcreator.py | 649 lines | kw_lines=2
```
     65|                               'MultiTreeBasedIndex': ['type', 'name', 'key_format', 'node_capacity', 'pointer_format', 'meta_format']
     66|                               }
>>   67|         self.funcs = {'md5': (['md5'], ['.digest()']),
     68|                       'len': (['len'], []),
     69|                       'str': (['str'], []),
   ---
    613|                 return False
    614| 
>>  615|             if t == token.NAME and len(self.funcs_stack) > 0 and self.funcs_stack[-1][0] == 'md5' and search_through_known_dicts(tk):
    616|                 raise IndexCreatorValueException("Second value returned by make_key_value for sure isn't a dictionary ", self.cnt_line_nr(line, 1))
    617| 
   ---
```
## R047 | bitdust-io/devel :: bitdust_forks/parallelp/pp/ppserver.py | 357 lines | kw_lines=2
```
     59| # compartibility with Python 2.6
     60| try:
>>   61|     import hashlib
     62|     sha_new = hashlib.sha1
     63| except ImportError:
   ---
     64|     import sha
   ---
```
## R048 | cryostatio/cryostat :: src/main/java/io/cryostat/security/rbac/SsarClientCache.java | 169 lines | kw_lines=2
```
     17| 
     18| import java.nio.charset.StandardCharsets;
>>   19| import java.security.MessageDigest;
     20| import java.security.NoSuchAlgorithmException;
     21| import java.util.HexFormat;
   ---
    160|     private String hashToken(String rawToken) {
    161|         try {
>>  162|             MessageDigest digest = MessageDigest.getInstance("SHA-256");
    163|             byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
    164|             return HexFormat.of().formatHex(hash);
   ---
```
## R049 | eclipse-scout/scout.rt :: org.eclipse.scout.rt.platform/src/main/java/org/eclipse/scout/rt/platform/security/SecurityUtility.java | 1003 lines | kw_lines=1
```
    837|       throw new ProcessingException("Unable to hash.", e);
    838|     }
>>  839|     return stream.getMessageDigest().digest();
    840|   }
    841| 
   ---
```
## R050 | eclipse-scout/scout.rt :: org.eclipse.scout.rt.security/src/main/java/org/eclipse/scout/rt/security/csp/ContentSecurityPolicy.java | 626 lines | kw_lines=2
```
     18| import java.io.Serial;
     19| import java.io.Serializable;
>>   20| import java.security.MessageDigest;
     21| import java.security.NoSuchAlgorithmException;
     22| import java.util.Arrays;
   ---
    610|     protected String computeSha256(Supplier<InputStream> dataSupplier) {
    611|       try (InputStream data = dataSupplier.get()) {
>>  612|         MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
    613|         int n;
    614|         byte[] buf = new byte[8192];
   ---
```
## R051 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecretUtil.java | 392 lines | kw_lines=17
```
     36| import java.io.IOException;
     37| import java.security.GeneralSecurityException;
>>   38| import java.security.MessageDigest;
     39| import java.security.NoSuchAlgorithmException;
     40| import java.security.SecureRandom;
   ---
     41| import java.security.spec.InvalidKeySpecException;
     42| 
>>   43| import javax.crypto.Cipher;
     44| import javax.crypto.KeyGenerator;
     45| import javax.crypto.Mac;
   ---
    128| 
    129|       return new MasterSecret(
>>  130|               new SecretKeySpec(encryptionSecret, "AES"),
    131|               new SecretKeySpec(macSecret, "HmacSHA1")
    132|       );
   ---
    133| 
   ---
    206|       save(context, "passphrase_initialized", true);
    207| 
>>  208|       return new MasterSecret(new SecretKeySpec(encryptionSecret, "AES"),
    209|               new SecretKeySpec(macSecret, "HmacSHA1"));
    210|     } catch (GeneralSecurityException e) {
   ---
    211|       Log.w(TAG, e);
   ---
    271|   private static byte[] generateEncryptionSecret() {
    272|     try {
>>  273|       KeyGenerator generator = KeyGenerator.getInstance("AES");
    274|       generator.init(128);
    275| 
   ---
    284|   private static byte[] generateMacSecret() {
    285|     try {
>>  286|       KeyGenerator generator = KeyGenerator.getInstance("HmacSHA1");
    287|       generator.init(160);
    288|       return generator.generateKey().getEncoded();
   ---
    306|     try {
    307|       PBEKeySpec keyspec = new PBEKeySpec(passphrase.toCharArray(), salt, BENCHMARK_ITERATION_COUNT);
>>  308|       SecretKeyFactory skf = SecretKeyFactory.getInstance("PBEWITHSHA1AND128BITAES-CBC-BC");
    309| 
    310|       long startTime = System.currentTimeMillis();
   ---
    325|           throws GeneralSecurityException {
    326|     PBEKeySpec keyspec = new PBEKeySpec(passphrase.toCharArray(), salt, iterations);
>>  327|     SecretKeyFactory skf = SecretKeyFactory.getInstance("PBEWITHSHA1AND128BITAES-CBC-BC");
    328|     return skf.generateSecret(keyspec);
    329|   }
   ---
    330| 
>>  331|   private static Cipher getCipherFromPassphrase(String passphrase, byte[] salt, int iterations, int opMode)
    332|           throws GeneralSecurityException {
    333|     SecretKey key = getKeyFromPassphrase(passphrase, salt, iterations);
   ---
>>  334|     Cipher cipher = Cipher.getInstance(key.getAlgorithm());
    335|     cipher.init(opMode, key, new PBEParameterSpec(salt, iterations));
    336| 
   ---
    340|   private static byte[] encryptWithPassphrase(byte[] encryptionSalt, int iterations, byte[] data, String passphrase)
    341|           throws GeneralSecurityException {
>>  342|     Cipher cipher = getCipherFromPassphrase(passphrase, encryptionSalt, iterations, Cipher.ENCRYPT_MODE);
    343|     return cipher.doFinal(data);
    344|   }
   ---
    346|   private static byte[] decryptWithPassphrase(byte[] encryptionSalt, int iterations, byte[] data, String passphrase)
    347|           throws GeneralSecurityException, IOException {
>>  348|     Cipher cipher = getCipherFromPassphrase(passphrase, encryptionSalt, iterations, Cipher.DECRYPT_MODE);
    349|     return cipher.doFinal(data);
    350|   }
   ---
    354|     SecretKey key = getKeyFromPassphrase(passphrase, salt, iterations);
    355|     byte[] pbkdf2 = key.getEncoded();
>>  356|     SecretKeySpec hmacKey = new SecretKeySpec(pbkdf2, "HmacSHA1");
    357|     Mac hmac = Mac.getInstance("HmacSHA1");
    358|     hmac.init(hmacKey);
   ---
    359| 
   ---
    376|     byte[] localMac = hmac.doFinal(encryptedData);
    377| 
>>  378|     if (MessageDigest.isEqual(localMac, givenMac)) return encryptedData;
    379|     else throw new InvalidPassphraseException("MAC Error");
    380|   }
   ---
```
## R052 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/PublicKey.java | 103 lines | kw_lines=3
```
     28| import org.whispersystems.libsignal.ecc.ECPublicKey;
     29| 
>>   30| import java.security.MessageDigest;
     31| import java.security.NoSuchAlgorithmException;
     32| 
   ---
     85|   public byte[] getFingerprintBytes() {
     86|     try {
>>   87|       MessageDigest md = MessageDigest.getInstance("SHA-1");
     88|       return md.digest(serialize());
     89|     } catch (NoSuchAlgorithmException nsae) {
   ---
     90|       Log.w("LocalKeyPair", nsae);
>>   91|       throw new IllegalArgumentException("SHA-1 isn't supported!");
     92|     }
     93|   }
   ---
```
## R053 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/migration/silence/SilenceBackupAdapter.java | 422 lines | kw_lines=8
```
     34| import java.io.FileInputStream;
     35| import java.security.DigestOutputStream;
>>   36| import java.security.MessageDigest;
     37| import java.security.NoSuchAlgorithmException;
     38| import java.util.UUID;
   ---
    317|     File archive = new File(operation, "prepared.zip");
    318|     try {
>>  319|       MessageDigest digest = newDigest();
    320|       SilenceMetadataCollector collector = new SilenceMetadataCollector();
    321|       createArchive(context, directory, archive, new DigestOutputStream(new FileOutputStream(archive), digest), collector);
   ---
    355|     synchronized SilenceMetadataCollector.Observation observation() throws IOException {
    356|       if (closed || !archive.isFile() || archive.length() != archiveLength) throw new IOException("Preparation unavailable");
>>  357|       MessageDigest actual=newDigest(); long total=0;
    358|       try (InputStream input=new FileInputStream(archive)) {
    359|         byte[] buffer=new byte[8192]; int read;
   ---
    364|         }
    365|       }
>>  366|       if (total != archiveLength || !MessageDigest.isEqual(digest,actual.digest())) throw new IOException("Preparation changed");
    367|       return observation;
    368|     }
   ---
    388|       if ((cancelled == null) != (committed == null)) throw new IOException("Invalid restore operation state");
    389|       if (closed || !archive.isFile() || archive.length() != archiveLength) throw new IOException("Preparation unavailable");
>>  390|       MessageDigest actual=newDigest();
    391|       try (InputStream input=new java.security.DigestInputStream(new FileInputStream(archive),actual)) {
    392|         EncryptedBackupExporter.PreparedRestoreCheck verified=stagingRoot -> {
   ---
>>  393|           if (!MessageDigest.isEqual(digest,actual.digest())) throw new IOException("Preparation changed");
    394|           check.verifyAndPrepare(stagingRoot);
    395|         };
   ---
    403|   }
    404| 
>>  405|   private static MessageDigest newDigest() throws IOException {
    406|     try { return MessageDigest.getInstance("SHA-256"); }
    407|     catch (NoSuchAlgorithmException e) { throw new IOException("Digest unavailable",e); }
   ---
    408|   }
   ---
```
## R054 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/protocol/WirePrefix.java | 113 lines | kw_lines=2
```
     21| import org.jimvixx.smsecure.util.Base64;
     22| 
>>   23| import java.security.MessageDigest;
     24| import java.security.NoSuchAlgorithmException;
     25| 
   ---
     99|   private static String calculatePrefix(byte[] message) {
    100|     try {
>>  101|       MessageDigest md = MessageDigest.getInstance("SHA1");
    102|       byte[] runningDigest = message;
    103| 
   ---
```
## R055 | jimvixx/ShortMessageSecure :: libs/org.whispersystems.libsignal/java/src/main/java/org/whispersystems/libsignal/SessionCipher.java | 431 lines | kw_lines=5
```
     33| 
     34| import javax.crypto.BadPaddingException;
>>   35| import javax.crypto.Cipher;
     36| import javax.crypto.IllegalBlockSizeException;
     37| import javax.crypto.NoSuchPaddingException;
   ---
    395|   private byte[] getCiphertext(MessageKeys messageKeys, byte[] plaintext) {
    396|     try {
>>  397|       Cipher cipher = getCipher(Cipher.ENCRYPT_MODE, messageKeys.getCipherKey(), messageKeys.getIv());
    398|       return cipher.doFinal(plaintext);
    399|     } catch (IllegalBlockSizeException | BadPaddingException e) {
   ---
    406|   {
    407|     try {
>>  408|       Cipher cipher = getCipher(Cipher.DECRYPT_MODE, messageKeys.getCipherKey(), messageKeys.getIv());
    409|       return cipher.doFinal(cipherText);
    410|     } catch (IllegalBlockSizeException | BadPaddingException e) {
   ---
    413|   }
    414| 
>>  415|   private Cipher getCipher(int mode, SecretKeySpec key, IvParameterSpec iv) {
    416|     try {
    417|       Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
   ---
    418|       cipher.init(mode, key, iv);
    419|       return cipher;
   ---
```
## R056 | jimvixx/ShortMessageSecure :: libs/org.whispersystems.libsignal/java/src/main/java/org/whispersystems/libsignal/devices/DeviceConsistencyCodeGenerator.java | 54 lines | kw_lines=2
```
      4| import org.whispersystems.libsignal.util.ByteUtil;
      5| 
>>    6| import java.security.MessageDigest;
      7| import java.security.NoSuchAlgorithmException;
      8| import java.util.ArrayList;
   ---
     22|       Collections.sort(sortedSignatures, new SignatureComparator());
     23| 
>>   24|       MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
     25|       messageDigest.update(ByteUtil.shortToByteArray(CODE_VERSION));
     26|       messageDigest.update(commitment.toByteArray());
   ---
```
## R057 | jimvixx/ShortMessageSecure :: libs/org.whispersystems.libsignal/java/src/main/java/org/whispersystems/libsignal/protocol/SignalMessage.java | 156 lines | kw_lines=2
```
     17| import org.whispersystems.libsignal.util.ByteUtil;
     18| 
>>   19| import java.security.MessageDigest;
     20| import java.security.NoSuchAlgorithmException;
     21| import java.text.ParseException;
   ---
    116|     byte[]   theirMac = parts[1];
    117| 
>>  118|     if (!MessageDigest.isEqual(ourMac, theirMac)) {
    119|       throw new InvalidMessageException("Bad Mac!");
    120|     }
   ---
```
## R058 | krishnakanthb13/password_generator :: src/interactive.py | 586 lines | kw_lines=1
```
     57|         # Display security status
     58|         if self.vault.is_active:
>>   59|             print(f"  {Fore.GREEN}● Secure History Active (AES-256 derived){Style.RESET_ALL}")
     60|         else:
     61|             print(f"  {Fore.YELLOW}○ History Disabled (No Encryption Key){Style.RESET_ALL}")
   ---
```
## R059 | mattijsmoens/sovereign-shield :: sovereign_shield/canonical_json.py | 175 lines | kw_lines=2
```
     17| 
     18| import json
>>   19| import hashlib
     20| import hmac
     21| import math
   ---
    153|     """
    154|     canonical = canonical_dumps(data)
>>  155|     return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    156| 
    157| 
   ---
```
## R060 | mattijsmoens/sovereign-shield :: sovereign_shield/conscience.py | 406 lines | kw_lines=4
```
     15| 
     16| import logging
>>   17| import hashlib
     18| import os
     19| import re
   ---
    149|         with open(__file__, 'rb') as f:
    150|             source_bytes = f.read()
>>  151|         source_hash_bytes = hashlib.sha256(source_bytes).digest()  # 32 raw bytes
    152|         source_hash_hex = hashlib.sha256(source_bytes).hexdigest()  # For logging
    153|     except Exception as e:
   ---
    154|         logger.critical(f"[Conscience] Cannot read source file for sealing: {e}")
   ---
    174|         try:
    175|             with open(__file__, 'rb') as f:
>>  176|                 current_hash = hashlib.sha256(f.read()).digest()
    177|         except Exception as e:
    178|             logger.critical(f"[Conscience] INTEGRITY FAULT: Cannot read source: {e}")
   ---
```
## R061 | mattijsmoens/sovereign-shield :: sovereign_shield/core_safety.py | 821 lines | kw_lines=10
```
     25| """
     26| 
>>   27| import hashlib
     28| import os
     29| import sys
   ---
    101| 
    102|     serialized = json.dumps(constants, sort_keys=True).encode("utf-8")
>>  103|     constants_hash = hashlib.sha256(serialized).digest()
    104| 
    105|     if _hw_available:
   ---
    135|             """Read constants from closure (Python-level protection only)."""
    136|             current = json.dumps(_frozen_copy, sort_keys=True).encode("utf-8")
>>  137|             if hashlib.sha256(current).digest() != constants_hash:
    138|                 logger.critical(
    139|                     "INTEGRITY VIOLATION: Security constants modified. Terminating."
   ---
    168|         with open(__file__, 'rb') as f:
    169|             source_bytes = f.read()
>>  170|         sealed_hash_bytes = hashlib.sha256(source_bytes).digest()  # 32 bytes
    171|         sealed_hash_hex = hashlib.sha256(source_bytes).hexdigest()
    172|     except Exception as e:
   ---
    173|         logger.critical(f"INTEGRITY FAULT: Cannot read source file for sealing: {e}")
   ---
    194|             try:
    195|                 with open(__file__, 'rb') as f:
>>  196|                     current_hash = hashlib.sha256(f.read()).digest()
    197|             except Exception as e:
    198|                 logger.critical(f"INTEGRITY FAULT: Cannot read source file: {e}")
   ---
    216|             try:
    217|                 with open(__file__, 'rb') as f:
>>  218|                     current_hash = hashlib.sha256(f.read()).digest()
    219|             except Exception as e:
    220|                 logger.critical(f"INTEGRITY FAULT: Cannot read source file: {e}")
   ---
    434|         try:
    435|             with open(__file__, 'rb') as f:
>>  436|                 return hashlib.sha256(f.read()).hexdigest()
    437|         except Exception as e:
    438|             logger.critical(f"INTEGRITY FAULT: Cannot read source file for hashing: {e}")
   ---
    629|                 "credentials", "credentials.json", "secrets", "secrets.json", "secret.json",
    630|                 "settings.json", ".npmrc", ".pypirc", ".netrc", ".htpasswd",
>>  631|                 "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts")
    632|             _secret_markers = ("credential", "secret", "password", "passwd", "apikey",
    633|                                "api_key", "api-key", "token", "private_key", "privatekey")
   ---
    645|         if action_type not in exempt_actions:
    646|             base_signals = [
>>  647|                 "hashlib.sha256", "os.environ",
    648|                 "my source code", "my codebase", "my architecture",
    649|                 "my patent", "my patents", "intellectual property",
   ---
```
## R062 | mattijsmoens/sovereign-shield :: sovereign_shield/hitl.py | 337 lines | kw_lines=2
```
     17| 
     18| import copy
>>   19| import hashlib
     20| import math
     21| import tempfile
   ---
    181|         binding = json.dumps([action_type, payload], sort_keys=True, allow_nan=False,
    182|                              ensure_ascii=True, separators=(",", ":"))
>>  183|         return hashlib.sha256(binding.encode()).hexdigest()
    184| 
    185|     def check_action(self, action_type, payload, invoker="Unknown"):
   ---
```
## R063 | mattijsmoens/sovereign-shield :: sovereign_shield/veto.py | 497 lines | kw_lines=2
```
     17| from concurrent.futures import Future, TimeoutError as FutureTimeout
     18| import logging
>>   19| import hashlib
     20| import hmac
     21| from typing import Dict, Any, Optional, Tuple
   ---
    282|                     agreed = canonical_dumps(documents[0])
    283|                 else:
>>  284|                     hashes = [hashlib.sha256(doc.encode("utf-8")).hexdigest() for doc in documents]
    285|                     verdict = agreed = documents[0]
    286|                 response = " | ".join(f"M{i+1}: {r}" for i, r in enumerate(replies))
   ---
```
## R064 | mbleron/ExcelTable :: java/1.5/src/db/office/crypto/BlowfishImpl.java | 39 lines | kw_lines=3
```
      9| import java.sql.SQLException;
     10| 
>>   11| import javax.crypto.Cipher;
     12| import javax.crypto.CipherInputStream;
     13| import javax.crypto.NoSuchPaddingException;
   ---
     23| 		SecretKeySpec keySpec = new SecretKeySpec(key,"Blowfish");
     24| 		IvParameterSpec ivSpec = new IvParameterSpec(iv);
>>   25| 		Cipher cipher = Cipher.getInstance("Blowfish/CFB/NoPadding");
     26| 		cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
     27| 		InputStream is = new CipherInputStream(input.getBinaryStream(), cipher);
   ---
     28| 		OutputStream os = output[0].setBinaryStream(1L);
   ---
```
## R065 | mbleron/ExcelTable :: java/1.6/src/db/office/crypto/BlowfishImpl.java | 39 lines | kw_lines=3
```
      9| import java.sql.SQLException;
     10| 
>>   11| import javax.crypto.Cipher;
     12| import javax.crypto.CipherInputStream;
     13| import javax.crypto.NoSuchPaddingException;
   ---
     23| 		SecretKeySpec keySpec = new SecretKeySpec(key,"Blowfish");
     24| 		IvParameterSpec ivSpec = new IvParameterSpec(iv);
>>   25| 		Cipher cipher = Cipher.getInstance("Blowfish/CFB/NoPadding");
     26| 		cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
     27| 		InputStream is = new CipherInputStream(input.getBinaryStream(), cipher);
   ---
     28| 		OutputStream os = output[0].setBinaryStream(1L);
   ---
```
## R066 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AesEncryption.java | 169 lines | kw_lines=1
```
    108|     var key = lookup(version);
    109|     if (key == null) throw new EncryptionStreamError("unknown-key-version", missing(version));
>>  110|     if (!MessageDigest.isEqual(Arrays.copyOfRange(header, 46, 54), keyId(key)))
    111|       throw new EncryptionStreamError(
    112|           "unknown-key",
   ---
```
## R067 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AppleOAuth.java | 379 lines | kw_lines=7
```
     63|       long now = clock.instant().getEpochSecond();
     64|       var privateKey =
>>   65|           KeyFactory.getInstance("EC")
     66|               .generatePrivate(
     67|                   new PKCS8EncodedKeySpec(
   ---
     90|                           "sub",
     91|                           client)));
>>   92|       var signer = Signature.getInstance("SHA256withECDSAinP1363Format");
     93|       signer.initSign(privateKey);
     94|       signer.update(unsigned.getBytes(StandardCharsets.US_ASCII));
   ---
    143|       var exponent = new BigInteger(1, decode((String) jwk.get("e")));
    144|       var key =
>>  145|           KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent));
    146|       String b64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(key.getEncoded());
    147|       return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
   ---
    148|     } catch (GeneralSecurityException | RuntimeException ex) {
>>  149|       throw new IOException("Invalid RSA JWK", ex);
    150|     }
    151|   }
   ---
    275|       if (jwk == null) jwk = keys(true).get(id);
    276|       if (jwk == null
>>  277|           || !"RSA".equals(jwk.get("kty"))
    278|           || jwk.containsKey("alg") && !"RS256".equals(jwk.get("alg"))
    279|           || jwk.containsKey("use") && !"sig".equals(jwk.get("use")))
   ---
    282|       if (modulus.bitLength() < 2048) throw new InvalidKeyException();
    283|       var publicKey =
>>  284|           KeyFactory.getInstance("RSA")
    285|               .generatePublic(
    286|                   new RSAPublicKeySpec(modulus, new BigInteger(1, decode((String) jwk.get("e")))));
   ---
>>  287|       var verify = Signature.getInstance("SHA256withRSA");
    288|       verify.initVerify(publicKey);
    289|       verify.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
   ---
```
## R068 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/DocumentAndPassUtilities.java | 298 lines | kw_lines=2
```
      7| import java.io.IOException;
      8| import java.nio.charset.StandardCharsets;
>>    9| import java.security.MessageDigest;
     10| import java.util.*;
     11| import java.util.List;
   ---
    152|     public static String sha1Hex(byte[] data) {
    153|       try {
>>  154|         return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(data));
    155|       } catch (Exception e) {
    156|         throw new IllegalStateException(e);
   ---
```
## R069 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/FeedReader.java | 429 lines | kw_lines=1
```
    117|       return HexFormat.of()
    118|           .formatHex(
>>  119|               MessageDigest.getInstance("SHA-1")
    120|                   .digest(
    121|                       (title + "\1" + Objects.toString(date, ""))
   ---
```
## R070 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/JsonWebToken.java | 414 lines | kw_lines=16
```
    338|     }
    339|     PrivateKey priv = parsePrivateKey(alg, key);
>>  340|     if (priv instanceof RSAPrivateKey rsa && rsa.getModulus().bitLength() < 2048) {
    341|       throw new IllegalArgumentException("RSA key size must be at least 2048 bits");
    342|     }
   ---
    343|     Signature sig = newSignature(alg);
   ---
    351|     if (alg.startsWith("HS")) {
    352|       byte[] expected = computeSignature(alg, input, key);
>>  353|       return MessageDigest.isEqual(expected, sigBytes);
    354|     }
    355|     PublicKey pub = parsePublicKey(alg, key);
   ---
>>  356|     if (pub instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
    357|       throw new IllegalArgumentException("RSA key size must be at least 2048 bits");
    358|     }
   ---
    359|     Signature sig = newSignature(alg);
   ---
    365|   private static Signature newSignature(String alg) throws Exception {
    366|     return switch (alg) {
>>  367|       case "RS256" -> Signature.getInstance("SHA256withRSA");
    368|       case "RS384" -> Signature.getInstance("SHA384withRSA");
    369|       case "RS512" -> Signature.getInstance("SHA512withRSA");
   ---
    370|       case "PS256" -> {
   ---
    371|         var s = Signature.getInstance("RSASSA-PSS");
   ---
    372|         s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
    373|         yield s;
   ---
    374|       }
    375|       case "PS384" -> {
>>  376|         var s = Signature.getInstance("RSASSA-PSS");
    377|         s.setParameter(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
    378|         yield s;
   ---
    379|       }
    380|       case "PS512" -> {
>>  381|         var s = Signature.getInstance("RSASSA-PSS");
    382|         s.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
    383|         yield s;
   ---
    384|       }
>>  385|       case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
    386|       case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
    387|       case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
   ---
    388|       default -> throw new IllegalArgumentException("Unsupported algorithm: " + alg);
   ---
    389|     };
   ---
    392|   private static PrivateKey parsePrivateKey(String alg, String pem) throws Exception {
    393|     byte[] der = Jwt.decodePem(pem);
>>  394|     String family = alg.startsWith("ES") ? "EC" : "RSA";
    395|     PrivateKey priv = KeyFactory.getInstance(family).generatePrivate(new PKCS8EncodedKeySpec(der));
    396|     if (family.equals("EC") && !(priv instanceof ECPrivateKey))
   ---
    406|     }
    407|     byte[] der = Jwt.decodePem(pem);
>>  408|     String family = alg.startsWith("ES") ? "EC" : "RSA";
    409|     PublicKey pub = KeyFactory.getInstance(family).generatePublic(new X509EncodedKeySpec(der));
    410|     if (family.equals("EC") && !(pub instanceof ECPublicKey))
   ---
```
## R071 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/PaymentEvents.java | 178 lines | kw_lines=1
```
     88|             && Math.abs(Math.floorDiv(nowMillis, 1000) - seconds) > toleranceSeconds) return false;
     89|     byte[] expected = mac(payload, secret, MarketHttp.number(seconds)).getBytes(UTF_8);
>>   90|     return signatures.stream().anyMatch(s -> MessageDigest.isEqual(expected, s.getBytes(UTF_8)));
     91|   }
     92| 
   ---
```
## R072 | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/StripePayments.java | 751 lines | kw_lines=1
```
    329|       String digest =
    330|           HexFormat.of()
>>  331|               .formatHex(MessageDigest.getInstance("SHA-256").digest(key.getBytes(UTF_8)));
    332|       var link =
    333|           createCheckoutSession(
   ---
```
## R073 | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/DataAndArchiveBonds.java | 219 lines | kw_lines=2
```
      6| import java.net.URI;
      7| import java.nio.file.*;
>>    8| import java.security.MessageDigest;
      9| import java.sql.SQLException;
     10| import java.time.Instant;
   ---
    109|   public static String sha256Hex(byte[] data) {
    110|     try {
>>  111|       return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    112|     } catch (Exception e) {
    113|       throw new IllegalStateException(e);
   ---
```
## R074 | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/ExpressCookies.java | 120 lines | kw_lines=1
```
     52|                 .withoutPadding()
     53|                 .encode(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
>>   54|         if (MessageDigest.isEqual(expected, supplied)) return value;
     55|       }
     56|     } catch (GeneralSecurityException ex) {
   ---
```
## R075 | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/UserRoutes.java | 553 lines | kw_lines=2
```
     83|       return HexFormat.of()
     84|           .formatHex(
>>   85|               MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
     86|     } catch (NoSuchAlgorithmException e) {
     87|       throw new IllegalStateException(e);
   ---
    397|       return HexFormat.of()
    398|           .formatHex(
>>  399|               MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    400|     } catch (NoSuchAlgorithmException e) {
    401|       throw new IllegalStateException(e);
   ---
```
## R076 | mr-grj/ciphermoth :: backend/crud/backup.py | 724 lines | kw_lines=3
```
      1| import asyncio
>>    2| import hashlib
      3| import json
      4| import tempfile
   ---
    259|                         size=len(content),
    260|                         sha256=await _work(
>>  261|                             lambda data: hashlib.sha256(data).hexdigest(), content
    262|                         ),
    263|                         created=created,
   ---
    559|                 if (
    560|                     len(content) != described.size
>>  561|                     or hashlib.sha256(content).hexdigest() != described.sha256
    562|                 ):
    563|                     raise InvalidRequest(_DAMAGED)
   ---
```
## R077 | mr-grj/ciphermoth :: backend/vault_sessions.py | 367 lines | kw_lines=2
```
     38| """
     39| 
>>   40| import hashlib
     41| import re
     42| import secrets
   ---
     90| 
     91| def _digest(token: str) -> bytes:
>>   92|     return hashlib.sha256(token.encode("ascii")).digest()
     93| 
     94| 
   ---
```
## R078 | mr-grj/ciphermoth :: backend/webauthn.py | 242 lines | kw_lines=2
```
     15| """
     16| 
>>   17| import hashlib
     18| import logging
     19| import os
   ---
    120| 
    121| def session_binding(token: str) -> bytes:
>>  122|     return hashlib.sha256(
    123|         b"ciphermoth/security-key-challenge\x00" + token.encode()
    124|     ).digest()
   ---
```
## R079 | mr-grj/ciphermoth :: desktop/release/manifest.py | 94 lines | kw_lines=3
```
      3| import argparse
      4| import datetime
>>    5| import hashlib
      6| import json
      7| import shutil
   ---
     41|             path = root / row["file"]
     42|             assert path.stat().st_size == row["bytes"]
>>   43|             assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
     44|             expected.add(path.name)
     45|             suffix = path.name.removeprefix(f"CipherMoth_{version}_{target}.")
   ---
     75|     for name in sorted(expected):
     76|         sums.append(
>>   77|             f"{hashlib.sha256((root / name).read_bytes()).hexdigest()}  {name}\n"
     78|         )
     79|     (root / "SHA256SUMS").write_text("".join(sums))
   ---
```
## R080 | mr-grj/ciphermoth :: desktop/release/publish.py | 105 lines | kw_lines=3
```
      1| """Publish only a fully verified draft; never overwrite an existing release."""
      2| 
>>    3| import hashlib
      4| import json
      5| import subprocess
   ---
     22|     for line in (root / "SHA256SUMS").read_text().splitlines()
     23| }
>>   24| files["SHA256SUMS"] = hashlib.sha256((root / "SHA256SUMS").read_bytes()).hexdigest()
     25| notes = Path(tempfile.mkdtemp(prefix="ciphermoth-notes-")) / "notes.txt"
     26| changelog = Path("CHANGELOG.md").read_text()
   ---
     92| gh("release", "download", tag, "--repo", repo, "--dir", str(download))
     93| for name, digest in files.items():
>>   94|     assert hashlib.sha256((download / name).read_bytes()).hexdigest() == digest, name
     95| gh(
     96|     "release",
   ---
```
## R081 | muc111/OTRv4Plus :: .github/scripts/plain_so_name.py | 133 lines | kw_lines=2
```
     38| import base64
     39| import csv
>>   40| import hashlib
     41| import io
     42| import os
   ---
     60| def record_line(path: str, data: bytes):
     61|     """A RECORD row: path, sha256=<urlsafe b64, unpadded>, size."""
>>   62|     digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
     63|     return [path, "sha256=" + digest.decode("ascii").rstrip("="), str(len(data))]
     64| 
   ---
```
## R082 | muc111/OTRv4Plus :: android_bridge/account_trust.py | 277 lines | kw_lines=3
```
      9| account's identity (F3), and apart from it:
     10| 
>>   11|   * the same sealing path as F3 -- AES-256-GCM in Rust under a 0600 key file
     12|     created by Rust (`otrv4plus_identity.TermuxFileDekProvider`,
     13|     `AesGcmSealedStore`), each record bound to its own name -- but its own key
   ---
     34| from __future__ import annotations
     35| 
>>   36| import hashlib
     37| import json
     38| import os
   ---
     72|     if "@" not in bare:
     73|         raise ValueError("trust pins are per account (user@server)")
>>   74|     return hashlib.sha3_256(b"OTRv4+ trust record v1\x00" + bare.encode("utf-8")).hexdigest()[:32]
     75| 
     76| 
   ---
```
## R083 | muc111/OTRv4Plus :: android_bridge/avatar.py | 510 lines | kw_lines=5
```
     21|   MAX_DIMENSION pixels a side, declared in the metadata (checked before the
     22|   fetch) and again in the image itself (checked before decompression).
>>   23| * The data must hash to its published id (SHA-1, XEP-0084): what was
     24|   announced is what is decoded.
     25| * Decoded HERE, in pure Python, by `decode_png`: every chunk length and CRC
   ---
     43| import base64
     44| import binascii
>>   45| import hashlib
     46| import struct
     47| import threading
   ---
    465|         except (binascii.Error, ValueError):
    466|             return False
>>  467|         # XEP-0084 defines the avatar id as SHA-1 of the image: a name, not
    468|         # a security property (the image itself is checked by decode_png).
    469|         if hashlib.sha1(data, usedforsecurity=False).hexdigest() != avatar_id:
   ---
    470|             return False
    471|         try:
   ---
    479|         """Our own avatar, after the same checks as anybody's."""
    480|         w, h, rgba = decode_png(png)
>>  481|         avatar = Avatar(hashlib.sha1(bytes(png), usedforsecurity=False).hexdigest(),
    482|                         w, h, rgba)
    483|         self._store(self._key(jid), avatar)
   ---
```
## R084 | muc111/OTRv4Plus :: android_bridge/group_call.py | 1688 lines | kw_lines=4
```
      6| 
      7|   * KEYS: from the group's MLS exporter, per epoch, per sender, inside Rust
>>    8|     (`RustGroupVoice`, `Rust/mls/src/group_voice.rs`). AES-256-GCM frames,
      9|     nonce = epoch || counter, a ratchet every 500 frames -- as 1:1 voice.
     10|     Python never holds a media key.
   ---
     86|   |                     | 1:1 call (voice.rs)        | group call (group_voice.rs) |
     87|   |---------------------|----------------------------|-----------------------------|
>>   88|   | frame cipher        | AES-256-GCM                | AES-256-GCM                 |
     89|   | nonce               | epoch || counter, derived  | epoch || counter, derived   |
     90|   | in-call ratchet     | every 500 frames (30 s)    | every 500 frames (30 s)     |
   ---
    110| 
    111| import collections
>>  112| import hashlib
    113| import json
    114| import os
   ---
    226|     except ValueError:
    227|         return "?"
>>  228|     return hashlib.sha256(b"OTRv4+/trace/group-call\x00" + raw).hexdigest()[:8]
    229| 
    230| 
   ---
```
## R085 | muc111/OTRv4Plus :: android_bridge/group_files.py | 746 lines | kw_lines=3
```
     52| import base64
     53| import binascii
>>   54| import hashlib
     55| import json
     56| import os
   ---
    240|             self._control(room, {"t": "offer", "id": tid, "name": name, "size": size,
    241|                                  "chunks": chunks,
>>  242|                                  "sha": hashlib.sha256(bytes(data)).hexdigest()})
    243|         except Exception:
    244|             with self._lock:
   ---
    576|         if os.path.getsize(inc.tmp) != inc.size:
    577|             raise ValueError("size")
>>  578|         digest = hashlib.sha256()
    579|         with open(inc.tmp, "rb") as fh:
    580|             for block in iter(lambda: fh.read(1 << 20), b""):
   ---
```
## R086 | muc111/OTRv4Plus :: android_bridge/server_proof.py | 422 lines | kw_lines=2
```
     40| #: secret.
     41| MECHANISMS = frozenset({
>>   42|     "SCRAM-SHA-1", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS",
     43|     "SCRAM-SHA-512", "SCRAM-SHA-512-PLUS", "SCRAM-SHA3-512",
     44|     "SCRAM-SHA3-512-PLUS", "PLAIN", "LOGIN", "EXTERNAL", "ANONYMOUS",
   ---
>>   45|     "DIGEST-MD5", "CRAM-MD5", "GSSAPI", "GS2-KRB5", "NTLM", "OAUTHBEARER",
     46|     "X-OAUTH2", "X-MESSENGER-OAUTH2", "X-FACEBOOK-PLATFORM",
     47|     "HT-SHA-256-ENDP", "HT-SHA-256-EXPR", "HT-SHA-256-UNIQ",
   ---
```
## R087 | muc111/OTRv4Plus :: client/otrv4plus_log.py | 143 lines | kw_lines=1
```
     21| Three things were wrong with that.
     22| 
>>   23| 1.  The project already has an audited AES-256-GCM in the Rust core,
     24|     reachable from Python as `otrv4_core.aes256gcm_encrypt`.  A second,
     25|     home-grown construction existing beside it is exactly the divergence the
   ---
```
## R088 | muc111/OTRv4Plus :: client/otrv4plus_sync.py | 639 lines | kw_lines=2
```
     59| import collections
     60| import calendar
>>   61| import hashlib
     62| import json
     63| import os
   ---
    381|     @staticmethod
    382|     def _key(account: str) -> str:
>>  383|         return hashlib.sha256(_bare(account).encode()).hexdigest()[:32]
    384| 
    385|     def _load(self) -> Dict[str, Any]:
   ---
```
## R089 | muc111/OTRv4Plus :: client/otrv4plus_voice_crypto.py | 1130 lines | kw_lines=6
```
     10| from __future__ import annotations
     11| 
>>   12| import hashlib
     13| import hmac
     14| import struct
   ---
    291| 
    292| def _salt_for(transcript: bytes) -> bytes:
>>  293|     return hashlib.sha512(_LABEL_SALT + transcript).digest()
    294| 
    295| 
   ---
    578|       * a frame arrived from an epoch we have already retired (ordinary, and
    579|         expected around every rekey);
>>  580|       * a forged or corrupted frame failed its AES-256-GCM tag (an attack, or
    581|         a broken path);
    582|       * the header did not parse at all (a desynchronised byte stream).
   ---
    598|     #: The counter has been seen, or is below the replay window.
    599|     REPLAY = "replay"
>>  600|     #: The AES-256-GCM tag did not verify.  This one is an attack signal.
    601|     AUTH = "auth"
    602|     #: Structurally valid, but not for this call.
   ---
    674| 
    675| class VoiceFrameCrypto:
>>  676|     """AES-256-GCM media protection for one epoch, one call, both directions.
    677| 
    678|     Independent send and receive keys derived from the epoch root, so the two
   ---
    714|         #
    715|         # `RustVoiceCipher` holds the keys as `SecretBytes<32>`, rebuilds its
>>  716|         # AES-256-GCM instance from the one copy that exists, and zeroizes on
    717|         # drop.  There is no getter for a key and adding one would defeat it.
    718|         #
   ---
```
## R090 | muc111/OTRv4Plus :: client/otrv4plus_xmpp.py | 3645 lines | kw_lines=2
```
    137| #  unsafe deserialisation, weak hashing, and insecure randomness. None present:
    138| #  no eval/exec, no pickle/marshal, no shell=True, no user-compiled regexes,
>>  139| #  no md5/sha1, and no use of the `random` module for any security decision.
    140| # =============================================================================
    141| 
   ---
   3327|     "SCRAM-SHA-512-PLUS", "SCRAM-SHA-512",
   3328|     "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256",
>> 3329|     "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1",
   3330| })
   3331| 
   ---
```
## R091 | wrogistefan/desktop-2fa :: native/tools/check_lifecycle.py | 275 lines | kw_lines=1
```
     42|                         "account": "synthetic",
     43|                         "secret": "AA",
>>   44|                         "algorithm": "SHA1",
     45|                         "digits": 6,
     46|                         "period": 30,
   ---
```
## R092 | wrogistefan/desktop-2fa :: native/tools/check_stream.py | 203 lines | kw_lines=2
```
      6| import asyncio
      7| import base64
>>    8| import hashlib
      9| import sys
     10| from pathlib import Path
   ---
     65|             "type": "RESULT",
     66|             "transfer_id": "3" * 32,
>>   67|             "offer_sha256": hashlib.sha256(offer).hexdigest(),
     68|             "added_item_ids": ids,
     69|             "skipped_item_ids": [],
   ---
```
## R093 | wrogistefan/desktop-2fa :: native/tools/verify.py | 193 lines | kw_lines=2
```
      2| 
      3| import argparse
>>    4| import hashlib
      5| import json
      6| import os
   ---
     69|             raise ValueError("Native source manifest path mismatch")
     70|         content = (root / name).read_bytes()
>>   71|         if hashlib.sha256(content).hexdigest() != entry["sha256"]:
     72|             raise ValueError("Native source hash mismatch")
     73|         if watch_source is not None and content != _git(
   ---
```
## R094 | wrogistefan/desktop-2fa :: scripts/capture_windows_onboarding.py | 198 lines | kw_lines=3
```
      3| import argparse
      4| import base64
>>    5| import hashlib
      6| import json
      7| import os
   ---
     64|         if not window.grab().save(str(destination), "PNG"):
     65|             raise RuntimeError("Could not save synthetic GUI capture")
>>   66|         images[destination.name] = hashlib.sha256(destination.read_bytes()).hexdigest()
     67| 
     68|     try:
   ---
    127|     paths.append("scripts/capture_windows_onboarding.py")
    128|     return {
>>  129|         name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    130|         for name in sorted(paths)
    131|     }
   ---
```
## R095 | wrogistefan/desktop-2fa :: src/desktop_2fa/app/watch_transfer.py | 586 lines | kw_lines=1
```
     98|         self.uri.setEchoMode(QLineEdit.EchoMode.Password)
     99|         self.algorithm, self.digits = QComboBox(), QComboBox()
>>  100|         self.algorithm.addItems(["SHA1", "SHA256", "SHA512"])
    101|         self.digits.addItem("6", 6)
    102|         self.digits.addItem("8", 8)
   ---
```
## R096 | wrogistefan/desktop-2fa :: src/desktop_2fa/crypto/aesgcm.py | 43 lines | kw_lines=5
```
>>    1| """AES-GCM encryption and decryption utilities."""
      2| 
      3| import os
   ---
      7| 
      8| def encrypt(key: bytes, data: bytes) -> bytes:
>>    9|     """Encrypt data using AES-GCM.
     10| 
     11|     Args:
   ---
>>   12|         key: The encryption key (32 bytes for AES-256).
     13|         data: The plaintext data to encrypt.
     14| 
   ---
     22| 
     23| def decrypt(key: bytes, blob: bytes) -> bytes:
>>   24|     """Decrypt data using AES-GCM.
     25| 
     26|     Args:
   ---
>>   27|         key: The decryption key (32 bytes for AES-256).
     28|         blob: The encrypted data in the format: 12-byte nonce + ciphertext + 16-byte authentication tag.
     29| 
   ---
```
## R097 | wrogistefan/desktop-2fa :: src/desktop_2fa/entry_service.py | 148 lines | kw_lines=6
```
     14| 
     15| class TotpParameters(TypedDict):
>>   16|     algorithm: Literal["SHA1", "SHA256", "SHA512"]
     17|     digits: Literal[6, 7, 8]
     18|     period: int
   ---
     67|     issuer = url_issuer or prefix or (label if ":" not in path else "Unknown")
     68| 
>>   69|     algorithm = query.get("algorithm", ["SHA1"])[0].upper()
     70|     if algorithm not in ("SHA1", "SHA256", "SHA512"):
     71|         raise ValueError("Unsupported algorithm (expected SHA1, SHA256 or SHA512)")
   ---
     72|     digits = query.get("digits", ["6"])[0]
   ---
     73|     if digits not in ("6", "7", "8"):
   ---
     81|         "label": label,
     82|         "secret": normalize_base32(secret),
>>   83|         "algorithm": cast(Literal["SHA1", "SHA256", "SHA512"], algorithm),
     84|         "digits": cast(Literal[6, 7, 8], int(digits)),
     85|         "period": int(period),
   ---
     97|         "issuer": issuer,
     98|         "secret": normalize_base32(secret),
>>   99|         "algorithm": "SHA1",
    100|         "digits": 6,
    101|         "period": 30,
   ---
```
## R098 | wrogistefan/desktop-2fa :: src/desktop_2fa/totp/generator.py | 54 lines | kw_lines=7
```
      1| """TOTP code generation utilities."""
      2| 
>>    3| import hashlib
      4| import hmac
      5| import struct
   ---
     14|     digits: int = 6,
     15|     period: int = 30,
>>   16|     algorithm: str = "SHA1",
     17| ) -> str:
     18|     """Generate a TOTP code.
   ---
     23|         digits: Number of digits in the code (default 6).
     24|         period: Time period in seconds (default 30).
>>   25|         algorithm: Hash algorithm ('SHA1', 'SHA256', 'SHA512').
     26| 
     27|     Returns:
   ---
     38| 
     39|     algo = algorithm.casefold()
>>   40|     if algo == "sha1":
     41|         digestmod = hashlib.sha1
     42|     elif algo == "sha256":
   ---
     43|         digestmod = hashlib.sha256
   ---
     44|     elif algo == "sha512":
     45|         digestmod = hashlib.sha512
   ---
     46|     else:
     47|         raise ValueError("Unsupported algorithm")
   ---
```
## R099 | wrogistefan/desktop-2fa :: src/desktop_2fa/transfer/source.py | 155 lines | kw_lines=1
```
     21|         ErrorCode.UNSUPPORTED_VERSION: "Desktop and Watch use incompatible transfer versions. Use compatible applications.",
     22|         ErrorCode.INVALID_ACCOUNT: "An account has missing or invalid details. Check its name and secret.",
>>   23|         ErrorCode.UNSUPPORTED_TOTP: "An account uses unsupported TOTP settings. Use SHA1/SHA256/SHA512, 6 or 8 digits, and a period of 1–86400 seconds.",
     24|         ErrorCode.LIMIT_EXCEEDED: "Select between 1 and 50 accounts. Split larger vaults into separate transfers.",
     25|         ErrorCode.DUPLICATE_IN_BATCH: "Selected accounts contain duplicate names or secrets. Send each account once.",
   ---
```
## R100 | wrogistefan/desktop-2fa :: src/desktop_2fa/vault/vault.py | 518 lines | kw_lines=8
```
      1| """Vault implementation for storing and managing TOTP entries."""
      2| 
>>    3| import hashlib
      4| import os
      5| import stat
   ---
     23| HEADER_LEN = len(VAULT_MAGIC) + len(VAULT_VERSION)
     24| MAX_VAULT_SIZE = 10 * 1024 * 1024
>>   25| # D2FA v1: header + salt + AES-GCM nonce + authentication tag.
     26| VAULT_OVERHEAD = HEADER_LEN + 16 + 12 + 16
     27| 
   ---
    128|         secret: str,
    129|         *,
>>  130|         algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1",
    131|         digits: Literal[6, 7, 8] = 6,
    132|         period: int = 30,
   ---
    138|             issuer: The issuer name.
    139|             secret: Non-empty Base32 key (ASCII case/spaces and optional padding).
>>  140|             algorithm: TOTP hash algorithm (default SHA1).
    141|             digits: TOTP code length (default 6).
    142|             period: TOTP period in seconds (default 30).
   ---
    319|             raise UnsupportedFormat("Unsupported vault file version")
    320| 
>>  321|         # First 5 bytes: header, next 16: salt, rest: AES-GCM blob (nonce + ciphertext + tag)
    322|         salt, encrypted = blob[HEADER_LEN : HEADER_LEN + 16], blob[HEADER_LEN + 16 :]
    323| 
   ---
    345| 
    346|         vault = cls(data)
>>  347|         vault._revisions[_canonical(path)] = hashlib.sha256(blob).digest()
    348| 
    349|         return vault
   ---
    461|                     ) from None
    462|                 committed = True
>>  463|             saved_revision = hashlib.sha256(blob).digest()
    464|             for revision_key in revision_keys:
    465|                 self._revisions[revision_key] = saved_revision
   ---
    509|         if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
    510|             raise VaultConflict("Vault is no longer a regular file.")
>>  511|         return hashlib.sha256(stream.read(MAX_VAULT_SIZE + 1)).digest()
    512| 
    513| 
   ---
```
