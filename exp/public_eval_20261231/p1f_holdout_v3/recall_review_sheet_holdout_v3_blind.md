# Recall review sheet (p1f holdout v3, BLIND — no scanner findings) — seed 20270302, pool 84 files, sample 84, cap 17/repo

## R001 | Anish-M-code/pqcrypt :: pqcrypt.py | 1080 lines | kw_lines=21
```
     26| import os
     27| import sqlite3
>>   28| import hashlib
     29| import getpass
     30| import argon2
   ---
    220|         cursor = connect.cursor()
    221|         content = cursor.execute("select key from map").fetchall()
>>  222|         x = hashlib.sha512(content[0][0]).hexdigest()
    223|         print("\n --- Fingerprint --- \n")
    224|         print(" ", x[: len(x) // 2], "\n ", x[len(x) // 2 :])
   ---
    255|         with oqs.KeyEncapsulation(kemalg) as client:
    256|             public_key = client.generate_keypair()
>>  257|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".pub")
    258|             cursor = connect.cursor()
    259|             cursor.execute("""create table map (
   ---
    277|             ciphertext = aesgcm.encrypt(iv, secret_key, salt + bytes(kemalg, "utf-8"))
    278| 
>>  279|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".sec")
    280|             cursor = connect.cursor()
    281|             cursor.execute("""create table map (
   ---
    296|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    297|             if choice.lower() == "y":
>>  298|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
    299|                 os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    300|             complete()
   ---
    301| 
   ---
    567| 
    568|         if secretkey.endswith(".sec"):
>>  569|             check(hashlib.md5(public_key).hexdigest() + ".pub")
    570|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".pub")
    571|             count = 1
   ---
    572|         elif secretkey.endswith(".ssec"):
   ---
>>  573|             check(hashlib.md5(public_key).hexdigest() + ".spub")
    574|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".spub")
    575|             count = 2
   ---
    576|         cursor = connect.cursor()
   ---
    591|     if choice.lower() == "y":
    592|         if count == 1:
>>  593|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".pub")
    594|             os.remove(hashlib.md5(public_key).hexdigest() + ".pub")
    595|         elif count == 2:
   ---
    596|             binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
   ---
    597|             os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    598|     complete()
   ---
    599| 
   ---
    613|         with oqs.Signature(sigalg) as client:
    614|             public_key = client.generate_keypair()
>>  615|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".spub")
    616|             cursor = connect.cursor()
    617|             cursor.execute("""create table map (
   ---
    635|             ciphertext = aesgcm.encrypt(iv, secret_key, salt + bytes(sigalg, "utf-8"))
    636| 
>>  637|             connect = sqlite3.connect(hashlib.md5(public_key).hexdigest() + ".ssec")
    638|             cursor = connect.cursor()
    639|             cursor.execute("""create table map (
   ---
    654|             choice = input("Do you need ASCII armoured public key?(Y/N):")
    655|             if choice.lower() == "y":
>>  656|                 binary2ascii_publickey(hashlib.md5(public_key).hexdigest() + ".spub")
    657|                 os.remove(hashlib.md5(public_key).hexdigest() + ".spub")
    658|             complete()
   ---
    659| 
   ---
    688| 
    689|         limit = 1024
>>  690|         v = hashlib.sha512()
    691|         with open(file, "rb+") as f:
    692|             buff = f.read(limit)
   ---
    807|             # create Signature.
    808|             limit = 1024
>>  809|             v = hashlib.sha512()
    810|             with open(file, "rb+") as f:
    811|                 buff = f.read(limit)
   ---
    814|                     buff = f.read(limit)
    815|                     v.update(buff)
>>  816|             d = str(hashlib.sha512(public_key).hexdigest()) + "%"
    817|             d += str(v.hexdigest()) + "%"
    818|             d += str(datetime.datetime.today())
   ---
```
## R002 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/exception/EvitaError.java | 65 lines | kw_lines=1
```
     37| 	/**
     38| 	 * Returns unique error code in the form of `a7bc7497b48ee475:a7ff9c271bf702a6:16` that identifies the place where
>>   39| 	 * the error originated. The code consist of MD5 hash of class name, method name and
     40| 	 * finally line of code where the exception was thrown.
     41| 	 *
   ---
```
## R003 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/exception/EvitaInternalError.java | 116 lines | kw_lines=1
```
     42| 	/**
     43| 	 * Lazily resolved {@link #getErrorCode()}. Non-final and computed on first read rather than in the constructor:
>>   44| 	 * resolving it walks a stack trace and MD5-hashes two strings, and the overwhelming majority of exceptions are
     45| 	 * thrown, handled and discarded without anybody ever asking for their code.
     46| 	 *
   ---
```
## R004 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/exception/EvitaInvalidUsageException.java | 121 lines | kw_lines=1
```
     44| 	 * Lazily resolved {@link #getErrorCode()} - see the identical field on {@link EvitaInternalError} for why it is
     45| 	 * computed on first read and why the data race on it is benign. Client-side exceptions are constructed on
>>   46| 	 * ordinary rejection paths, so keeping the stack walk and two MD5 hashes off construction matters most here.
     47| 	 *
     48| 	 * Non-null from construction only when the code was supplied explicitly, which happens when an exception is
   ---
```
## R005 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/utils/CertificateUtils.java | 115 lines | kw_lines=2
```
     25| 
     26| import javax.annotation.Nonnull;
>>   27| import java.security.MessageDigest;
     28| import java.security.NoSuchAlgorithmException;
     29| import java.security.cert.Certificate;
   ---
    105| 	public static String getCertificateFingerprint(@Nonnull Certificate certificate) throws NoSuchAlgorithmException, CertificateEncodingException {
    106| 		final StringBuilder sb = new StringBuilder(128);
>>  107| 		final MessageDigest md = MessageDigest.getInstance("SHA-256");
    108| 		final byte[] messageDigest = md.digest(certificate.getEncoded());
    109| 		for (byte b : messageDigest) {
   ---
```
## R006 | FgForrest/evitaDB :: evita_common/src/main/java/io/evitadb/utils/StringUtils.java | 930 lines | kw_lines=5
```
     33| import java.math.RoundingMode;
     34| import java.nio.charset.StandardCharsets;
>>   35| import java.security.MessageDigest;
     36| import java.security.NoSuchAlgorithmException;
     37| import java.text.Normalizer;
   ---
    396| 
    397| 	/**
>>  398| 	 * Returns MD5 hash of the passed string.
    399| 	 */
    400| 	@Nonnull
   ---
    401| 	public static String hashChars(@Nonnull String string) {
    402| 		try {
>>  403| 			final MessageDigest md5 = MessageDigest.getInstance("MD5");
    404| 			md5.update(string.getBytes(StandardCharsets.UTF_8));
    405| 			return HexFormat.of().formatHex(md5.digest());
   ---
    406| 		} catch (NoSuchAlgorithmException e) {
   ---
    407| 			throw new RuntimeException(e);
   ---
```
## R007 | FgForrest/evitaDB :: evita_external_api/evita_external_api_core/src/main/java/io/evitadb/externalApi/certificate/CertificatesLoader.java | 170 lines | kw_lines=1
```
     92| 		try (PemReader privateKeyReader = new PemReader(new FileReader(certificatePrivateKey))) {
     93| 			final PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyReader.readPemObject().getContent());
>>   94| 			final KeyFactory keyFactory = KeyFactory.getInstance("RSA");
     95| 			privateKey = keyFactory.generatePrivate(keySpec);
     96| 		} catch (IOException | NoSuchAlgorithmException | InvalidKeySpecException e) {
   ---
```
## R008 | FgForrest/evitaDB :: evita_query/src/main/java/io/evitadb/api/query/SourceHash.java | 52 lines | kw_lines=2
```
     31| 
     32| /**
>>   33|  * Stores the MD5 hash of the source constraint JavaDoc and factory method signature that was used to generate
     34|  * the summarized JavaDoc on this method. Used by {@code JavaDocSummarizer} to detect
     35|  * when regeneration is needed.
   ---
     45| 
     46| 	/**
>>   47| 	 * The MD5 hash of the source constraint JavaDoc concatenated with the factory method signature.
     48| 	 */
     49| 	@Nonnull
   ---
```
## R009 | FgForrest/evitaDB :: tools/fixtures/GenerateReleaseFixtures.java | 723 lines | kw_lines=3
```
     36| import java.nio.file.Files;
     37| import java.nio.file.Path;
>>   38| import java.security.MessageDigest;
     39| import java.security.NoSuchAlgorithmException;
     40| import java.util.ArrayList;
   ---
    282| 	 */
    283| 	private static String hashInputs(Path projectRoot) throws IOException {
>>  284| 		final MessageDigest digest;
    285| 		try {
    286| 			digest = MessageDigest.getInstance("SHA-256");
   ---
    287| 		} catch (NoSuchAlgorithmException ex) {
    288| 			throw new GenerationFailure("The JDK provides no SHA-256 digest.");
   ---
```
## R010 | FgForrest/evitaDB :: tools/storage-verify/EntityFetchVerifier.java | 430 lines | kw_lines=4
```
     50| import java.nio.charset.StandardCharsets;
     51| import java.nio.file.Path;
>>   52| import java.security.MessageDigest;
     53| import java.util.ArrayList;
     54| import java.util.Arrays;
   ---
    211| 		@Nonnull EvitaSessionContract session
    212| 	) {
>>  213| 		final MessageDigest digest = sha256();
    214| 		final List<String> failureSamples = new ArrayList<>(5);
    215| 		final EntityFetch fetchEverything = fetchEverything(session, entityType, scope);
   ---
    406| 
    407| 	@Nonnull
>>  408| 	private static MessageDigest sha256() {
    409| 		try {
    410| 			return MessageDigest.getInstance("SHA-256");
   ---
    411| 		} catch (java.security.NoSuchAlgorithmException ex) {
    412| 			throw new IllegalStateException("SHA-256 is mandatory in every JDK", ex);
   ---
```
## R011 | Omophagos/International-Dollar :: ind/auto_update.py | 769 lines | kw_lines=2
```
      1| import contextlib
>>    2| import hashlib
      3| import json
      4| import os
   ---
    496|     if not target.name:
    497|         target = Path(temp_dir) / "update-artifact"
>>  498|     digest = hashlib.sha3_256()
    499|     size = 0
    500|     request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
   ---
```
## R012 | Omophagos/International-Dollar :: ind/binary_v3.py | 242 lines | kw_lines=1
```
      2| 
      3| from dataclasses import dataclass
>>    4| from hashlib import sha3_256
      5| 
      6| from .crypto_ed25519 import SIGNATURE_ALGORITHM_ID as SIGNATURE_ALGORITHM_ID
   ---
```
## R013 | Omophagos/International-Dollar :: ind/genesis_manifest_v3.py | 450 lines | kw_lines=1
```
      3| import copy
      4| import time
>>    5| from hashlib import sha3_256
      6| 
      7| from . import binary_v3, keys_v3
   ---
```
## R014 | Omophagos/International-Dollar :: ind/keys_v3.py | 171 lines | kw_lines=1
```
      2| 
      3| import base64
>>    4| from hashlib import sha3_256
      5| 
      6| import base58
   ---
```
## R015 | Omophagos/International-Dollar :: ind/protocol.py | 952 lines | kw_lines=1
```
      9| import zlib
     10| from dataclasses import dataclass
>>   11| from hashlib import sha3_256
     12| 
     13| import base58
   ---
```
## R016 | Omophagos/International-Dollar :: ind/transparency_client.py | 5188 lines | kw_lines=1
```
     13| import urllib.request
     14| import warnings
>>   15| from hashlib import sha3_256
     16| from pathlib import Path
     17| 
   ---
```
## R017 | Omophagos/International-Dollar :: ind/transport.py | 349 lines | kw_lines=2
```
      1| import base64
      2| import contextlib
>>    3| import hashlib
      4| import json
      5| import socket
   ---
    190| ):
    191|     transcript = b"|".join((b"INDN1", client_eph_pub, server_static_pub, server_eph_pub))
>>  192|     salt = hashlib.sha256(transcript).digest()
    193|     material = shared_static + shared_ephemeral
    194|     key_material = HKDF(
   ---
```
## R018 | Omophagos/International-Dollar :: ind/wallet_crypto.py | 311 lines | kw_lines=2
```
     92|     ciphertext = AESGCM(bytes(key)).encrypt(nonce, bytes(plaintext), aad)
     93|     return {
>>   94|         "cipher": "AES-256-GCM",
     95|         "nonce": _b64e(nonce),
     96|         "ciphertext": _b64e(ciphertext),
   ---
     99| 
    100| def _decrypt_aesgcm(key, box, aad):
>>  101|     if box.get("cipher") != "AES-256-GCM":
    102|         raise WalletCryptoError("unsupported wallet cipher")
    103|     return AESGCM(bytes(key)).decrypt(_b64d(box["nonce"]), _b64d(box["ciphertext"]), aad)
   ---
```
## R019 | Omophagos/International-Dollar :: tools/finalize_mainnet_treasury_bundle.py | 728 lines | kw_lines=1
```
     13| import sys
     14| import time
>>   15| from hashlib import sha3_256
     16| from pathlib import Path
     17| 
   ---
```
## R020 | Omophagos/International-Dollar :: tools/offline_genesis_bundle/genesis_manifest_v3_offline.py | 848 lines | kw_lines=1
```
     11| import secrets
     12| import sys
>>   13| from hashlib import sha3_256, sha512
     14| from pathlib import Path
     15| 
   ---
```
## R021 | Omophagos/International-Dollar :: tools/operator_admission.py | 741 lines | kw_lines=1
```
     19| import urllib.parse
     20| import urllib.request
>>   21| from hashlib import sha3_256
     22| from pathlib import Path
     23| 
   ---
```
## R022 | Omophagos/International-Dollar :: tools/testnet_backup.py | 476 lines | kw_lines=6
```
      6| import contextlib
      7| import datetime as dt
>>    8| import hashlib
      9| import io
     10| import json
   ---
    117|             "type": "ind.testnet_offsite_backup_key.v3",
    118|             "version": 1,
>>  119|             "algorithm": "AES-256-GCM",
    120|             "created_at": int(dt.datetime.now(dt.UTC).timestamp()),
    121|             "key_b64": b64encode(key),
   ---
    229|     if payload["type"] != "ind.testnet_offsite_backup.v3" or int(payload["version"]) != 1:
    230|         raise BackupError("unsupported encrypted backup version")
>>  231|     if payload["algorithm"] != "AES-256-GCM" or payload["tar_format"] != "tar.gz":
    232|         raise BackupError("unsupported encrypted backup format")
    233|     return {
   ---
    247|     except Exception as exc:
    248|         raise BackupError("encrypted backup authentication failed") from exc
>>  249|     if hashlib.sha3_256(tar_bytes).hexdigest() != str(metadata["tar_sha3_256"]).lower():
    250|         raise BackupError("decrypted backup tar hash mismatch")
    251|     if len(tar_bytes) != int(metadata["tar_size_bytes"]):
   ---
    389|         "source_host": args.vps_host,
    390|         "source_user": args.vps_user,
>>  391|         "algorithm": "AES-256-GCM",
    392|         "tar_format": "tar.gz",
    393|         "tar_sha3_256": hashlib.sha3_256(tar_bytes).hexdigest(),
   ---
    394|         "tar_size_bytes": len(tar_bytes),
    395|         "included_paths": included_paths,
   ---
```
## R023 | Omophagos/International-Dollar :: tools/v3_operator_fanout_probe.py | 324 lines | kw_lines=1
```
      8| import time
      9| import traceback
>>   10| from hashlib import sha3_256
     11| from pathlib import Path
     12| 
   ---
```
## R024 | Omophagos/International-Dollar :: tools/v3_public_wallet_e2e.py | 942 lines | kw_lines=1
```
     10| import time
     11| import traceback
>>   12| from hashlib import sha3_256
     13| from pathlib import Path
     14| 
   ---
```
## R025 | Omophagos/International-Dollar :: tools/v3_vps_public_wallet_e2e.py | 1145 lines | kw_lines=2
```
     10| import time
     11| import traceback
>>   12| from hashlib import sha3_256
     13| from pathlib import Path
     14| 
   ---
     69| import sys
     70| import time
>>   71| from hashlib import sha3_256
     72| 
     73| sys.path.insert(0, "/opt/international-dollar")
   ---
```
## R026 | dispel/jak :: jak/aes_cipher.py | 137 lines | kw_lines=5
```
      7| import binascii
      8| from Crypto import Random
>>    9| from Crypto.Cipher import AES
     10| from Crypto.Hash import SHA512
     11| from .padding import pad, unpad
   ---
     14| 
     15| class AES256Cipher:
>>   16|     """AES256 using CBC mode and a 16bit block size."""
     17| 
     18|     def __init__(self, key, mode=AES.MODE_CBC):
   ---
     19|         """You can override the mode if you want, But you had better know
     20|         what you are doing."""
   ---
     21| 
>>   22|         self.cipher = AES
     23|         self.mode = mode
     24|         self.BLOCK_SIZE = AES.block_size
   ---
     25|         self.SIG_SIZE = SHA512.digest_size
     26|         self.VERSION = 'JAK-000'
   ---
```
## R027 | dora4/dora :: dora-mvvm/src/main/java/dora/security/SignUtils.java | 96 lines | kw_lines=2
```
      8| import android.os.Process;
      9| 
>>   10| import java.security.MessageDigest;
     11| 
     12| public class SignUtils {
   ---
     77| 
     78|     private static String getSha256(Signature[] signatures) throws Exception {
>>   79|         MessageDigest md = MessageDigest.getInstance("SHA-256");
     80|         StringBuilder sb = new StringBuilder();
     81|         for (Signature signature : signatures) {
   ---
```
## R028 | dora4/dora :: dora-mvvm/src/main/java/dora/util/CryptoUtils.java | 961 lines | kw_lines=98
```
     36| import java.security.KeyFactory;
     37| import java.security.KeyPair;
>>   38| import java.security.KeyPairGenerator;
     39| import java.security.MessageDigest;
     40| import java.security.NoSuchAlgorithmException;
   ---
     41| import java.security.cert.Certificate;
   ---
     55| import java.util.Map;
     56| 
>>   57| import javax.crypto.Cipher;
     58| import javax.crypto.CipherInputStream;
     59| import javax.crypto.CipherOutputStream;
   ---
     66| 
     67| /**
>>   68|  * Cryptography-related tools. AES encryption is more secure than DES encryption, but it is slower
     69|  * than DES. RSA is used for the highest level of data encryption security.
     70|  * ECB (Electronic Code Book) Mode: Electronic Code Book mode.
   ---
     71|  * CBC (Cipher Block Chaining) Mode: Cipher Block Chaining mode.
   ---
     72|  * CFB (Cipher Feedback Mode) Mode: Cipher Feedback mode.
     73|  * OFB (Output Feedback) Mode: Output Feedback mode.
   ---
     74|  * CTR (Counter) Mode: Counter mode (less common).
   ---
>>   75|  * Among them, ECB, CBC, and CTR are block cipher modes, while CFB and OFB are stream cipher modes.
     76|  * 简体中文：密码学相关工具。AES加密方式比DES加密更安全，但是速度比不上DES。RSA用于最高安全级别的数据加密。
     77|  * ECB(Electronic Code Book) 电子密码本模式
   ---
>>   78|  * CBC(Cipher Block Chaining) 加密块链模式
     79|  * CFB(Cipher FeedBack Mode) 加密反馈模式
     80|  * OFB(Output FeedBack) 输出反馈模式
   ---
     81|  * CTR(Counter) 计数器模式（不常见）
   ---
>>   82|  * 其中，ECB、CBC、CTR 为块加密模式，CFB、OFB 为流加密模式。
     83|  */
     84| public final class CryptoUtils {
   ---
     85| 
>>   86|     public static final String AES = "AES";
     87|     public static final String DES = "DES";
     88|     public static final String RSA_ECB_PKCS1 = "RSA/ECB/PKCS1Padding";
   ---
     89|     public static final String RSA = "RSA";
     90|     public static final String PRIVATE_KEY = "privateKey";
   ---
     91|     public static final String PUBLIC_KEY = "publicKey";
   ---
>>   92|     public static final String AES_ECB_PKCS5 = "AES/ECB/PKCS5Padding";
     93|     public static final String AES_CBC_PKCS5 = "AES/CBC/PKCS5Padding";
     94|     public static final String AES_CTR = "AES/CTR/NoPadding";
   ---
     95|     public static final String AES_GCM = "AES/GCM/NoPadding";
   ---
     96|     public static final String AES_CFB_PKCS5 = "AES/CFB/PKCS5Padding";
   ---
     97|     public static final String AES_OFB_PKCS5 = "AES/OFB/PKCS5Padding";
   ---
     98|     public static final String AES_XTS = "AES/XTS/NoPadding";
   ---
     99|     public static final String DES_ECB_PKCS5 = "DES/ECB/PKCS5Padding";
   ---
    100|     public static final String DES_CBC_PKCS5 = "DES/CBC/PKCS5Padding";
   ---
    101|     public static final String DES_CTR = "DES/CTR/NoPadding";
    102|     public static final String DES_GCM = "DES/GCM/NoPadding";
   ---
    113|      *
    114|      * @param secretKey Key string
>>  115|      * @param algorithm "AES" or "DES"
    116|      */
    117|     public static SecretKeySpec getSecretKey(String secretKey, String algorithm) {
   ---
    134| 
    135|     /**
>>  136|      * If the AES key is shorter than the length of {@code length}, padding will be applied to the
    137|      * key to ensure key security.
    138|      * 简体中文：如果AES的密钥小于 {@code length} 的长度，就对秘钥进行补位，保证秘钥安全。
   ---
    180|     // </editor-folder>
    181| 
>>  182|     // <editor-folder desc="AES encryption and decryption">
    183| 
    184|     /**
   ---
>>  185|      * AES encryption.
    186|      * 简体中文：AES加密。
    187|      *
   ---
    192|     public static String encryptAES(String secretKey, IvParameterSpec iv, String data) {
    193|         try {
>>  194|             Cipher cipher = Cipher.getInstance(AES_CBC_PKCS5);
    195|             cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, AES), iv);
    196|             byte[] encryptByte = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
   ---
    197|             return base64Encode(encryptByte);
   ---
    203| 
    204|     /**
>>  205|      * Encrypting with AES, using the default mode.
    206|      * 简体中文：AES加密，使用默认的方式。
    207|      *
   ---
    211|     public static String encryptAES(String secretKey, String data) {
    212|         try {
>>  213|             Cipher cipher = Cipher.getInstance(AES_ECB_PKCS5);
    214|             cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, AES));
    215|             byte[] encryptByte = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
   ---
    216|             return base64Encode(encryptByte);
   ---
    222| 
    223|     /**
>>  224|      * Decrypting with AES.
    225|      * 简体中文：AES解密。
    226|      *
   ---
    232|         try {
    233|             byte[] data = base64Decode(base64Data);
>>  234|             Cipher cipher = Cipher.getInstance(AES_CBC_PKCS5);
    235|             cipher.init(Cipher.DECRYPT_MODE, getSecretKey(secretKey, AES), iv);
    236|             byte[] result = cipher.doFinal(data);
   ---
    237|             return new String(result, StandardCharsets.UTF_8);
   ---
    243| 
    244|     /**
>>  245|      * Decrypting using AES, using the default mode.
    246|      * 简体中文：AES解密，使用默认的方式。
    247|      *
   ---
    252|         try {
    253|             byte[] data = base64Decode(base64Data);
>>  254|             Cipher cipher = Cipher.getInstance(AES_ECB_PKCS5);
    255|             cipher.init(Cipher.DECRYPT_MODE, getSecretKey(secretKey, AES));
    256|             byte[] result = cipher.doFinal(data);
   ---
    257|             return new String(result, StandardCharsets.UTF_8);
   ---
    263| 
    264|     /**
>>  265|      * Encrypting a file using AES.
    266|      * 简体中文：对文件进行AES加密。
    267|      *
   ---
    283| 
    284|     /**
>>  285|      * Encrypting a file using AES.
    286|      * 简体中文：对文件进行AES加密。
    287|      *
   ---
    298|             File encryptFile = new File(dir, dstName);
    299|             FileOutputStream outputStream = new FileOutputStream(encryptFile);
>>  300|             Cipher cipher = initFileAESCipher(secretKey, transformation, Cipher.ENCRYPT_MODE);
    301|             CipherInputStream cipherInputStream = new CipherInputStream(
    302|                     fis, cipher);
   ---
    317| 
    318|     /**
>>  319|      * Encrypting a file using AES, with the default mode.
    320|      * 简体中文：AES加密文件，默认方式。
    321|      *
   ---
    330| 
    331|     /**
>>  332|      * Encrypting a file using AES, with the default mode.
    333|      * 简体中文：AES加密文件，默认方式。
    334|      *
   ---
    343| 
    344|     /**
>>  345|      * Encrypting a file using AES.
    346|      * 简体中文：AES解密文件。
    347|      *
   ---
    362| 
    363|     /**
>>  364|      * Encrypting a file using AES.
    365|      * 简体中文：AES解密文件。
    366|      *
   ---
    375|         try {
    376|             File decryptFile = new File(dir, dstName);
>>  377|             Cipher cipher = initFileAESCipher(secretKey, transformation, Cipher.DECRYPT_MODE);
    378|             CipherOutputStream cipherOutputStream = new CipherOutputStream(
    379|                     new FileOutputStream(decryptFile), cipher);
   ---
    393| 
    394|     /**
>>  395|      * Decrypting a file using AES, with the default mode.
    396|      * 简体中文：AES解密文件，默认方式。
    397|      *
   ---
    406| 
    407|     /**
>>  408|      * Decrypting a file using AES, with the default mode.
    409|      * 简体中文：AES解密文件，默认方式。
    410|      *
   ---
    419| 
    420|     /**
>>  421|      * Initialize AES Cipher.
    422|      * 简体中文：初始化AES Cipher。
    423|      *
   ---
    424|      * @param secretKey  Key
   ---
    428|      * @return Cryptographic Algorithm
    429|      */
>>  430|     private static Cipher initFileAESCipher(String secretKey, String transformation, int cipherMode) {
    431|         try {
    432|             SecretKeySpec secretKeySpec = getSecretKey(secretKey, AES);
   ---
    433|             Cipher cipher = Cipher.getInstance(transformation);
    434|             cipher.init(cipherMode, secretKeySpec, new IvParameterSpec(new byte[cipher.getBlockSize()]));
   ---
    435|             return cipher;
   ---
    454|     public static String encryptDES(String secretKey, IvParameterSpec iv, String data) {
    455|         try {
>>  456|             Cipher cipher = Cipher.getInstance(DES_CBC_PKCS5);
    457|             cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, DES), iv);
    458|             byte[] encryptByte = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
   ---
    459|             return base64Encode(encryptByte);
   ---
    473|     public static String encryptDES(String secretKey, String data) {
    474|         try {
>>  475|             Cipher cipher = Cipher.getInstance(DES_ECB_PKCS5);
    476|             cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, DES));
    477|             byte[] encryptByte = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
   ---
    478|             return base64Encode(encryptByte);
   ---
    494|         try {
    495|             byte[] data = base64Decode(base64Data);
>>  496|             Cipher cipher = Cipher.getInstance(DES_CBC_PKCS5);
    497|             cipher.init(Cipher.DECRYPT_MODE, getSecretKey(secretKey, DES), iv);
    498|             byte[] result = cipher.doFinal(data);
   ---
    499|             return new String(result, StandardCharsets.UTF_8);
   ---
    514|         try {
    515|             byte[] data = base64Decode(base64Data);
>>  516|             Cipher cipher = Cipher.getInstance(DES_ECB_PKCS5);
    517|             cipher.init(Cipher.DECRYPT_MODE, getSecretKey(secretKey, DES));
    518|             byte[] result = cipher.doFinal(data);
   ---
    519|             return new String(result, StandardCharsets.UTF_8);
   ---
    540|             File encryptFile = new File(dir, dstName);
    541|             FileOutputStream outputStream = new FileOutputStream(encryptFile);
>>  542|             Cipher cipher = initFileDESCipher(secretKey, transformation, Cipher.ENCRYPT_MODE);
    543|             CipherInputStream cipherInputStream = new CipherInputStream(
    544|                     new FileInputStream(srcFile), cipher);
   ---
    585|         try {
    586|             File decryptFile = new File(dir, dstName);
>>  587|             Cipher cipher = initFileDESCipher(secretKey, transformation, Cipher.DECRYPT_MODE);
    588|             FileInputStream inputStream = new FileInputStream(srcFile);
    589|             CipherOutputStream cipherOutputStream = new CipherOutputStream(
   ---
    617| 
    618|     /**
>>  619|      * Initialize DES Cipher.
    620|      * 简体中文：初始化DES Cipher。
    621|      *
   ---
    622|      * @param secretKey  Key
   ---
    626|      * @return Cryptographic Algorithm
    627|      */
>>  628|     private static Cipher initFileDESCipher(String secretKey, String transformation, int cipherMode) {
    629|         try {
    630|             SecretKeySpec secretKeySpec = getSecretKey(secretKey, DES);
   ---
>>  631|             Cipher cipher = Cipher.getInstance(transformation);
    632|             cipher.init(cipherMode, secretKeySpec, new IvParameterSpec(new byte[cipher.getBlockSize()]));
    633|             return cipher;
   ---
    640|     // </editor-folder>
    641| 
>>  642|     // <editor-folder desc="RSA encryption and decryption">
    643| 
    644|     /**
   ---
>>  645|      * Generate a pair of RSA public and private keys.
    646|      * 简体中文：生成一对RSA公钥和私钥。
    647|      *
   ---
    649|      */
    650|     public static Map<String, String> generateRSAKeyPair(int keySize) {
>>  651|         // Create a KeyPairGenerator object for the RSA algorithm.
    652|         // 简体中文：为RSA算法创建一个KeyPairGenerator对象
    653|         KeyPairGenerator kpg;
   ---
    654|         try {
   ---
    655|             kpg = KeyPairGenerator.getInstance(RSA);
   ---
    656|         } catch (NoSuchAlgorithmException e) {
    657|             throw new IllegalArgumentException("No such algorithm-->[RSA]");
   ---
    658|         }
    659|         // Initialize the KeyPairGenerator object with the key length.
   ---
    660|         // 简体中文：初始化KeyPairGenerator对象,密钥长度
    661|         kpg.initialize(keySize);
   ---
    662|         // Translation: Generate a key pair.
   ---
    681|      * 简体中文：使用公钥加密。
    682|      *
>>  683|      * @param rsaPublic RSA public key string
    684|      * @param content The content to be encrypted
    685|      */
   ---
    687|         try {
    688|             RSAPublicKey publicKey = getPublicKey(rsaPublic);
>>  689|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    690|             cipher.init(Cipher.ENCRYPT_MODE, publicKey);
    691|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8),
   ---
    692|                     publicKey.getModulus().bitLength()));
   ---
    693|         } catch (Exception e) {
   ---
    700|      * 简体中文：使用公钥加密。
    701|      *
>>  702|      * @param rsaPrivate RSA private key string
    703|      * @param content The content to be decrypted
    704|      */
   ---
    706|         try {
    707|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
>>  708|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    709|             cipher.init(Cipher.DECRYPT_MODE, privateKey);
    710|             return new String(rsaSplitCodec(cipher, Cipher.DECRYPT_MODE, base64Decode(content), privateKey.getModulus().bitLength()),
   ---
    711|                     StandardCharsets.UTF_8);
   ---
    712|         } catch (Exception e) {
   ---
    720|      * 简体中文：使用私钥加密。
    721|      *
>>  722|      * @param rsaPrivate RSA private key string
    723|      * @param content The content to be decrypted
    724|      */
   ---
    726|         try {
    727|             RSAPrivateKey privateKey = getPrivateKey(rsaPrivate);
>>  728|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    729|             cipher.init(Cipher.ENCRYPT_MODE, privateKey);
    730|             return base64Encode(rsaSplitCodec(cipher, Cipher.ENCRYPT_MODE, content.getBytes(StandardCharsets.UTF_8), privateKey.getModulus().bitLength()));
   ---
    731|         } catch (Exception e) {
   ---
    732|             e.printStackTrace();
   ---
    739|      * 简体中文：使用公钥解密。
    740|      *
>>  741|      * @param rsaPublic RSA public key string
    742|      * @param content The content to be encrypted
    743|      */
   ---
    745|         try {
    746|             RSAPublicKey publicKey = getPublicKey(rsaPublic);
>>  747|             Cipher cipher = Cipher.getInstance(RSA_ECB_PKCS1);
    748|             cipher.init(Cipher.DECRYPT_MODE, publicKey);
    749|             return new String(rsaSplitCodec(cipher, Cipher.DECRYPT_MODE, base64Decode(content),
   ---
    750|                     publicKey.getModulus().bitLength()), StandardCharsets.UTF_8);
   ---
    751|         } catch (Exception e) {
   ---
    755| 
    756|     /**
>>  757|      * Obtain the RSA public key from the public key string.
    758|      * 简体中文：通过公钥字符串获取RSA公钥。
    759|      */
   ---
    761|         // Obtain the public key object from the Key instruction encoded in X509 format.
    762|         // 简体中文：通过X509编码的Key指令获得公钥对象
>>  763|         KeyFactory keyFactory = KeyFactory.getInstance(RSA);
    764|         X509EncodedKeySpec x509KeySpec = new X509EncodedKeySpec(base64Decode(publicKey));
    765|         return (RSAPublicKey) keyFactory.generatePublic(x509KeySpec);
   ---
    767| 
    768|     /**
>>  769|      * Obtain the RSA private key from the private key string.
    770|      * 简体中文：通过私钥字符串获取RSA私钥。
    771|      */
   ---
    774|         // is not currently considered in Android.
    775|         // 简体中文：通过PKCS#8编码的Key指令获得私钥对象，安卓中暂不考虑PKCS#1
>>  776|         KeyFactory keyFactory = KeyFactory.getInstance(RSA);
    777|         PKCS8EncodedKeySpec pkcs8KeySpec = new PKCS8EncodedKeySpec(base64Decode(privateKey));
    778|         return (RSAPrivateKey) keyFactory.generatePrivate(pkcs8KeySpec);
   ---
    783|      * 简体中文：用于拆分大的数据块。
    784|      */
>>  785|     private static byte[] rsaSplitCodec(Cipher cipher, int opmode, byte[] datas, int keySize) {
    786|         int maxBlock;
    787|         if (opmode == Cipher.DECRYPT_MODE) {
   ---
    788|             maxBlock = keySize / 8;
    789|         } else {
   ---
    936|     public static String encryptMD5(String text) {
    937|         try {
>>  938|             MessageDigest md = MessageDigest.getInstance("MD5");
    939|             byte[] messageDigest = md.digest(text.getBytes());
    940|             // 将MD5加密结果转换为十六进制字符串
   ---
```
## R029 | dora4/dora :: dora-mvvm/src/main/java/dora/util/IoUtils.java | 997 lines | kw_lines=4
```
     50| import java.net.URL;
     51| import java.nio.channels.FileChannel;
>>   52| import java.security.MessageDigest;
     53| import java.util.ArrayList;
     54| import java.util.Arrays;
   ---
    791| 
    792|     /**
>>  793|      * Read the MD5 value of a file, used to compare whether two files are the same.
    794|      * 简体中文：读取文件的MD5值，用于比对两个文件是否是同一个文件。
    795|      *
   ---
    796|      * @param file The file object to be read.简体中文：要读取的文件对象
>>  797|      * @return MD5 value of the file.简体中文：文件的MD5值
    798|      */
    799|     public static String getMD5(File file) {
   ---
    800|         FileInputStream fis = null;
    801|         try {
>>  802|             MessageDigest md = MessageDigest.getInstance("MD5");
    803|             fis = new FileInputStream(file);
    804|             byte[] buffer = new byte[2048];
   ---
```
## R030 | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/CryptoAlgorithm.java | 80 lines | kw_lines=6
```
     38|     private final String jcaName;
     39|     private final Type type;
>>   40|     private final boolean ecdsa;
     41| 
     42|     CryptoAlgorithm(String jcaName, Type type, boolean ecdsa) {
   ---
     43|         this.jcaName = jcaName;
     44|         this.type = type;
   ---
>>   45|         this.ecdsa = ecdsa;
     46|     }
     47| 
   ---
     55|     }
     56| 
>>   57|     /** Returns {@code true} if this is an ECDSA algorithm requiring DER↔P1363 conversion. */
     58|     public boolean isEcdsa() {
     59|         return ecdsa;
   ---
     60|     }
     61| 
   ---
     64|      * or {@code null} if the JCA name alone is sufficient.
     65|      *
>>   66|      * <p>RSA-PSS variants require a {@link PSSParameterSpec} to select the
     67|      * correct hash and MGF1 configuration.
     68|      */
   ---
```
## R031 | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/EcdsaUtils.java | 157 lines | kw_lines=3
```
      2| 
      3| /**
>>    4|  * Converts ECDSA signatures between DER encoding (used by JCA) and
      5|  * IEEE P1363 / raw R||S format (used by JWS RFC 7518 §3.4 and other protocols).
      6|  *
   ---
     24| 
     25|     /**
>>   26|      * Converts a DER-encoded ECDSA signature to raw R||S (IEEE P1363) format.
     27|      *
     28|      * <p>Each component (R, S) is zero-padded to {@code (keyBits+7)/8} bytes.
   ---
    102| 
    103|     /**
>>  104|      * Converts a raw R||S (IEEE P1363) ECDSA signature to DER encoding.
    105|      *
    106|      * @param p1363 the raw R||S signature (must have even length)
   ---
```
## R032 | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/JcaSigner.java | 85 lines | kw_lines=3
```
     13|  *
     14|  * <p>Supports HMAC (symmetric) and digital signature (asymmetric) algorithms.
>>   15|  * For ECDSA, the JCA-produced DER-encoded signature is converted to the raw
     16|  * R||S (IEEE P1363) format commonly used by protocols such as JWS and HTTP
     17|  * Message Signatures.
   ---
     65| 
     66|     private byte[] signAsymmetric(byte[] input) throws GeneralSecurityException {
>>   67|         Signature sig = Signature.getInstance(algorithm.jcaName());
     68|         AlgorithmParameterSpec paramSpec = algorithm.parameterSpec();
     69|         if (paramSpec != null) {
   ---
     78|             raw = EcdsaUtils.derToP1363(raw, keyBits);
     79|             if (raw == null) {
>>   80|                 throw new SignatureException("Failed to convert ECDSA DER to P1363");
     81|             }
     82|         }
   ---
```
## R033 | enkan/enkan :: enkan-core/src/main/java/enkan/security/crypto/JcaVerifier.java | 79 lines | kw_lines=4
```
     12|  *
     13|  * <p>Supports HMAC (symmetric) and digital signature (asymmetric) algorithms.
>>   14|  * For ECDSA, the raw R||S (IEEE P1363) signature is converted to DER encoding
     15|  * before passing to the JCA verifier. HMAC verification uses
     16|  * {@link MessageDigest#isEqual(byte[], byte[])} for constant-time comparison.
   ---
     17|  *
     18|  * @author kawasima
   ---
     58|         mac.init((SecretKey) key);
     59|         byte[] expected = mac.doFinal(input);
>>   60|         return MessageDigest.isEqual(expected, signature);
     61|     }
     62| 
   ---
     68|         }
     69| 
>>   70|         Signature sig = Signature.getInstance(algorithm.jcaName());
     71|         AlgorithmParameterSpec paramSpec = algorithm.parameterSpec();
     72|         if (paramSpec != null) {
   ---
```
## R034 | enkan/enkan :: enkan-repl-server/src/main/java/enkan/system/repl/websocket/WebSocketServer.java | 240 lines | kw_lines=4
```
      6| import java.net.SocketException;
      7| import java.nio.charset.StandardCharsets;
>>    8| import java.security.MessageDigest;
      9| import java.security.NoSuchAlgorithmException;
     10| import java.util.Base64;
   ---
    181|     private static String computeAcceptKey(String wsKey) {
    182|         try {
>>  183|             MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
    184|             byte[] hash = sha1.digest((wsKey + WS_MAGIC_STRING).getBytes(StandardCharsets.UTF_8));
    185|             return Base64.getEncoder().encodeToString(hash);
   ---
    186|         } catch (NoSuchAlgorithmException e) {
   ---
>>  187|             throw new RuntimeException("SHA-1 not available", e);
    188|         }
    189|     }
   ---
```
## R035 | enkan/enkan :: enkan-system/src/main/java/enkan/component/builtin/HmacEncoder.java | 92 lines | kw_lines=2
```
     39|             return new String(macChars);
     40|         } catch (NoSuchAlgorithmException ex) {
>>   41|             throw new MisconfigurationException("core.NO_SUCH_ALGORITHM", algorithm, "`HmacMD5`, `HmacSHA1`, and `HmacSHA256`",ex);
     42|         } catch (InvalidKeyException ex) {
     43|             throw new MisconfigurationException("core.INVALID_KEY", secretKeySpec, ex);
   ---
     68|         } catch (NoSuchAlgorithmException e) {
     69|             throw new MisconfigurationException("core.NO_SUCH_ALGORITHM", algorithm,
>>   70|                     "`HmacMD5`, `HmacSHA1`, and `HmacSHA256`", e);
     71|         }
     72|         secretKeySpec = new SecretKeySpec(secret.getBytes(), algorithm);
   ---
```
## R036 | enkan/enkan :: enkan-web/src/main/java/enkan/web/collection/Headers.java | 190 lines | kw_lines=1
```
     19|  */
     20| public class Headers extends Parameters {
>>   21|     private static final Map<String, String> KEYWORDS = Stream.of("CSP", "ATT", "WAP", "IP", "HTTP", "CPU", "DNT", "SSL", "UA", "TE", "WWW", "XSS", "MD5")
     22|             .collect(Collectors.toMap(k -> k, k -> k));
     23| 
   ---
```
## R037 | enkan/enkan :: enkan-web/src/main/java/enkan/web/http/fields/digest/DigestFields.java | 106 lines | kw_lines=3
```
      3| import enkan.web.http.fields.sf.*;
      4| 
>>    5| import java.security.MessageDigest;
      6| import java.security.NoSuchAlgorithmException;
      7| import java.util.Comparator;
   ---
     43|             throw new IllegalArgumentException("Unsupported digest algorithm: " + algorithm);
     44|         }
>>   45|         MessageDigest digest;
     46|         try {
     47|             digest = MessageDigest.getInstance(toJcaAlgorithm(algorithm));
   ---
     48|         } catch (NoSuchAlgorithmException e) {
     49|             throw new AssertionError(algorithm + " not available", e);
   ---
```
## R038 | enkan/enkan :: enkan-web/src/main/java/enkan/web/middleware/AntiForgeryMiddleware.java | 99 lines | kw_lines=2
```
     13| 
     14| import java.nio.charset.StandardCharsets;
>>   15| import java.security.MessageDigest;
     16| import java.util.Map;
     17| import java.util.Objects;
   ---
     71|         Optional<String> storedToken = sessionToken(request);
     72|         if (readToken.isEmpty() || storedToken.isEmpty()) return false;
>>   73|         return MessageDigest.isEqual(
     74|                 readToken.get().getBytes(StandardCharsets.UTF_8),
     75|                 storedToken.get().getBytes(StandardCharsets.UTF_8));
   ---
```
## R039 | enkan/enkan :: enkan-web/src/main/java/enkan/web/middleware/DigestValidationMiddleware.java | 141 lines | kw_lines=1
```
    132|     private static byte[] computeRaw(byte[] data, String algorithm) {
    133|         try {
>>  134|             var digest = java.security.MessageDigest.getInstance(
    135|                     DigestFields.toJcaAlgorithm(algorithm));
    136|             return digest.digest(data);
   ---
```
## R040 | enkan/enkan :: enkan-web/src/main/java/enkan/web/signature/SignatureAlgorithm.java | 62 lines | kw_lines=9
```
     17|     ED25519("ed25519", CryptoAlgorithm.ED25519),
     18| 
>>   19|     ECDSA_P256_SHA256("ecdsa-p256-sha256", CryptoAlgorithm.ECDSA_P256_SHA256),
     20|     ECDSA_P384_SHA384("ecdsa-p384-sha384", CryptoAlgorithm.ECDSA_P384_SHA384),
     21|     ECDSA_P521_SHA512("ecdsa-p521-sha512", CryptoAlgorithm.ECDSA_P521_SHA512),
   ---
     22| 
   ---
     23|     RSA_PSS_SHA256("rsa-pss-sha256", CryptoAlgorithm.RSA_PSS_SHA256),
   ---
     24|     RSA_PSS_SHA384("rsa-pss-sha384", CryptoAlgorithm.RSA_PSS_SHA384),
     25|     RSA_PSS_SHA512("rsa-pss-sha512", CryptoAlgorithm.RSA_PSS_SHA512),
   ---
     26| 
   ---
     27|     RSA_V1_5_SHA256("rsa-v1_5-sha256", CryptoAlgorithm.RSA_V1_5_SHA256),
   ---
     28|     RSA_V1_5_SHA384("rsa-v1_5-sha384", CryptoAlgorithm.RSA_V1_5_SHA384),
     29|     RSA_V1_5_SHA512("rsa-v1_5-sha512", CryptoAlgorithm.RSA_V1_5_SHA512);
   ---
     30| 
   ---
     31|     private final String sfName;
   ---
```
## R041 | enkan/enkan :: enkan-web/src/main/java/enkan/web/util/ETagUtils.java | 144 lines | kw_lines=4
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.security.NoSuchAlgorithmException;
      6| import java.util.HexFormat;
   ---
     26|      * for differently encoded representations (RFC 9110 §8.8.3.3).
     27|      *
>>   28|      * <p>A new {@link MessageDigest} instance is created per call. SHA-256
     29|      * instantiation is cheap, and this avoids {@code ThreadLocal} state which
     30|      * is problematic under virtual threads.
   ---
     44|         }
     45| 
>>   46|         MessageDigest digest;
     47|         try {
     48|             digest = MessageDigest.getInstance("SHA-256");
   ---
     49|         } catch (NoSuchAlgorithmException e) {
     50|             throw new AssertionError("SHA-256 not available", e);
   ---
```
## R042 | frispete/keyrings.cryptfile :: keyrings/cryptfile/convert.py | 146 lines | kw_lines=1
```
     32|                         epilog = NOTE,
     33|                         formatter_class=argparse.RawDescriptionHelpFormatter)
>>   34|         self.parser.add_argument('aesmode', help = 'new AES mode [one of: %s]' %
     35|                                                    ', '.join(self.aesmodes))
     36|         self.parser.add_argument('infile',
   ---
```
## R043 | frispete/keyrings.cryptfile :: keyrings/cryptfile/cryptfile.py | 178 lines | kw_lines=14
```
     20| class ArgonAESEncryption(object):
     21|     """
>>   22|     AEAD AES encryption (default: GCM) with Argon2 based KDF support
     23|     """
     24|     aesmode = DEFAULT_AES_MODE
   ---
     41|         """
     42|         from argon2.low_level import hash_secret_raw, Type
>>   43|         from Crypto.Cipher import AES
     44| 
     45|         aesmode = self._get_mode(self.aesmode)
   ---
     46|         if aesmode is None:     # pragma: no cover
>>   47|             raise ValueError('invalid AES mode: %s' % self.aesmode)
     48| 
     49|         key = hash_secret_raw(
   ---
     56|             type = Type.ID)
     57| 
>>   58|         return AES.new(key, aesmode, nonce)
     59| 
     60|     @staticmethod
   ---
     61|     def _get_mode(mode = None):
     62|         """
>>   63|         Return the AES mode, or a list of valid AES modes, if mode == None
     64|         """
     65|         from Crypto.Cipher import AES
   ---
     66| 
     67|         AESModeMap = {
   ---
>>   68|             'CCM': AES.MODE_CCM,
     69|             'EAX': AES.MODE_EAX,
     70|             'GCM': AES.MODE_GCM,
   ---
     71|             'OCB': AES.MODE_OCB,
   ---
     72|         }
   ---
     73| 
   ---
     80| class CryptFileKeyring(ArgonAESEncryption, EncryptedKeyring):
     81|     """
>>   82|     Encrypted File Keyring Backend, based on AEAD AES encryption with Argon2 KDF
     83|     """
     84|     # specify keyring file
   ---
     98|             raise RuntimeError("argon2_cffi package required")
     99|         try:
>>  100|             __import__('Crypto.Cipher.AES')
    101|         except ImportError:     # pragma: no cover
    102|             raise RuntimeError("PyCryptodome package required")
   ---
    145|             raise AttributeError("Encryption scheme missing")
    146| 
>>  147|         # extract AES mode
    148|         aesmode = scheme[-3:]
    149|         if aesmode not in self._get_mode():
   ---
    150|             raise ValueError("Encryption scheme invalid: %s" % (aesmode))
    151| 
>>  152|         # setup AES mode
    153|         self.aesmode = aesmode
    154| 
   ---
```
## R044 | frispete/keyrings.cryptfile :: keyrings/cryptfile/file.py | 251 lines | kw_lines=5
```
     50|         """
     51|         from Crypto.Protocol.KDF import PBKDF2
>>   52|         from Crypto.Cipher import AES
     53| 
     54|         pw = PBKDF2(password, salt, dkLen=self.block_size)
   ---
>>   55|         return AES.new(pw[: self.block_size], AES.MODE_CFB, IV)
     56| 
     57|     def _get_new_password(self):
   ---
     80|         "Applicable for all platforms, but not recommended."
     81|         try:
>>   82|             __import__('Crypto.Cipher.AES')
     83|             __import__('Crypto.Protocol.KDF')
     84|             __import__('Crypto.Random')
   ---
    223| 
    224|         salt = get_random_bytes(self.block_size)
>>  225|         from Crypto.Cipher import AES
    226| 
    227|         IV = get_random_bytes(AES.block_size)
   ---
    228|         cipher = self._create_cipher(self.keyring_key, salt, IV)
    229|         password_encrypted = cipher.encrypt(self.pw_prefix + password)
   ---
```
## R045 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/AirPlayAuth.java | 254 lines | kw_lines=16
```
     14| import net.i2p.crypto.eddsa.EdDSAEngine;
     15| import net.i2p.crypto.eddsa.EdDSAPrivateKey;
>>   16| import net.i2p.crypto.eddsa.KeyPairGenerator;
     17| 
     18| import java.io.IOException;
   ---
     22| import java.security.InvalidAlgorithmParameterException;
     23| import java.security.InvalidKeyException;
>>   24| import java.security.MessageDigest;
     25| import java.security.NoSuchAlgorithmException;
     26| import java.security.SignatureException;
   ---
     31| import java.util.Random;
     32| 
>>   33| import javax.crypto.Cipher;
     34| import javax.crypto.NoSuchPaddingException;
     35| import javax.crypto.spec.GCMParameterSpec;
   ---
     79|         String clientId = AuthUtils.randomString(16);
     80| 
>>   81|         return clientId + "@" + net.i2p.crypto.eddsa.Utils.bytesToHex(new KeyPairGenerator().generateKeyPair().getPrivate().getEncoded());
     82|     }
     83| 
   ---
    118|         final SRP6ClientSession srp6ClientSession = new AppleSRP6ClientSessionImpl();
    119|         srp6ClientSession.step1(clientId, pin);
>>  120|         srp6ClientSession.step2(SRP6CryptoParams.getInstance(2048, "SHA-1"), BigIntegerUtils.bigIntegerFromBytes(pairSetupPin1Response.SALT), BigIntegerUtils.bigIntegerFromBytes(pairSetupPin1Response.
    121| 
    122|         PairSetupPin2Response pairSetupPin2Response = doPairSetupPin2(socket, BigIntegerUtils.bigIntegerToBytes(srp6ClientSession.getPublicClientValue()), BigIntegerUtils.bigIntegerToBytes(srp6ClientS
   ---
    186|     private PairSetupPin3Response doPairSetupPin3(Socket socket, final byte[] sessionKeyHashK) throws Exception {
    187| 
>>  188|         MessageDigest sha512Digest = MessageDigest.getInstance("SHA-512");
    189|         sha512Digest.update("Pair-Setup-AES-Key".getBytes(StandardCharsets.UTF_8));
    190|         sha512Digest.update(sessionKeyHashK);
   ---
    191|         byte[] aesKey = Arrays.copyOfRange(sha512Digest.digest(), 0, 16);
   ---
    192| 
>>  193|         sha512Digest.update("Pair-Setup-AES-IV".getBytes(StandardCharsets.UTF_8));
    194|         sha512Digest.update(sessionKeyHashK);
    195|         byte[] aesIV = Arrays.copyOfRange(sha512Digest.digest(), 0, 16);
   ---
    199|         for (; lengthB >= 0 && 256 == ++aesIV[lengthA]; lengthA = lengthB += -1) ;
    200| 
>>  201|         Cipher aesGcm128Encrypt = Cipher.getInstance("AES/GCM/NoPadding");
    202|         SecretKeySpec secretKey = new SecretKeySpec(aesKey, "AES");
    203|         aesGcm128Encrypt.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(128, aesIV));
   ---
    204|         final byte[] aesGcm128ClientLTPK = aesGcm128Encrypt.doFinal(authKey.getAbyte());
   ---
    205| 
   ---
    231|         Curve25519.curve(sharedSecret, randomPrivateKey, atvPublicKey);
    232| 
>>  233|         MessageDigest sha512Digest = MessageDigest.getInstance("SHA-512");
    234|         sha512Digest.update("Pair-Verify-AES-Key".getBytes(StandardCharsets.UTF_8));
    235|         sha512Digest.update(sharedSecret);
   ---
    236|         byte[] sharedSecretSha512AesKey = Arrays.copyOfRange(sha512Digest.digest(), 0, 16);
   ---
    237| 
>>  238|         sha512Digest.update("Pair-Verify-AES-IV".getBytes(StandardCharsets.UTF_8));
    239|         sha512Digest.update(sharedSecret);
    240|         byte[] sharedSecretSha512AesIV = Arrays.copyOfRange(sha512Digest.digest(), 0, 16);
   ---
    241| 
>>  242|         Cipher aesCtr128Encrypt = Cipher.getInstance("AES/CTR/NoPadding");
    243|         aesCtr128Encrypt.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sharedSecretSha512AesKey, "AES"), new IvParameterSpec(sharedSecretSha512AesIV));
    244| 
   ---
    245|         aesCtr128Encrypt.update(Arrays.copyOfRange(pairVerify1Response, 32, pairVerify1Response.length));
   ---
```
## R046 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/crypt/srp6/AppleSRP6ClientSessionImpl.java | 59 lines | kw_lines=2
```
      7| import java.io.ByteArrayOutputStream;
      8| import java.io.IOException;
>>    9| import java.security.MessageDigest;
     10| 
     11| /**
   ---
     35|             return null;
     36| 
>>   37|         MessageDigest digest = config.getMessageDigestInstance();
     38| 
     39|         if (digest == null)
   ---
```
## R047 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/crypt/srp6/ClientEvidenceRoutineImpl.java | 62 lines | kw_lines=3
```
      5| import java.math.BigInteger;
      6| import java.nio.charset.StandardCharsets;
>>    7| import java.security.MessageDigest;
      8| import java.security.NoSuchAlgorithmException;
      9| 
   ---
     24|                                             SRP6ClientEvidenceContext ctx) {
     25| 
>>   26|         MessageDigest digest;
     27|         try {
     28|             digest = MessageDigest.getInstance(cryptoParams.H);
   ---
     29|         } catch (NoSuchAlgorithmException e) {
     30|             throw new RuntimeException("Could not locate requested algorithm", e);
   ---
```
## R048 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/crypt/srp6/HashedKeysRoutineImpl.java | 29 lines | kw_lines=3
```
      7| 
      8| import java.math.BigInteger;
>>    9| import java.security.MessageDigest;
     10| import java.security.NoSuchAlgorithmException;
     11| 
   ---
     16|     @Override
     17|     public BigInteger computeU(SRP6CryptoParams cryptoParams, URoutineContext ctx) {
>>   18|         MessageDigest digest;
     19|         try {
     20|             digest = MessageDigest.getInstance(cryptoParams.H);
   ---
     21|         } catch (NoSuchAlgorithmException e) {
     22|             throw new RuntimeException("Could not locate requested algorithm", e);
   ---
```
## R049 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/airplay/auth/crypt/srp6/ServerEvidenceRoutineImpl.java | 34 lines | kw_lines=3
```
      4| 
      5| import java.math.BigInteger;
>>    6| import java.security.MessageDigest;
      7| import java.security.NoSuchAlgorithmException;
      8| 
   ---
     19|     @Override
     20|     public BigInteger computeServerEvidence(SRP6CryptoParams cryptoParams, SRP6ServerEvidenceContext ctx) {
>>   21|         MessageDigest digest;
     22|         try {
     23|             digest = MessageDigest.getInstance(cryptoParams.H);
   ---
     24|         } catch (NoSuchAlgorithmException e) {
     25|             throw new RuntimeException("Could not locate requested algorithm", e);
   ---
```
## R050 | harimoradiya/androidtvremote :: ConnectSDK/src/main/java/com/connectsdk/service/webos/lgcast/common/utils/AppUtil.java | 377 lines | kw_lines=1
```
    133| 
    134|             for (Signature signature : signatures) {
>>  135|                 java.security.MessageDigest md = java.security.MessageDigest.getInstance((algorithm == null) ? "SHA-1" : algorithm);
    136|                 md.update(signature.toByteArray());
    137|                 return md.digest();
   ---
```
## R051 | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/pairing/PairingChallengeResponse.java | 175 lines | kw_lines=4
```
      6| import com.hari.androidtvremote.androidLib.util.Utils;
      7| 
>>    8| import java.security.MessageDigest;
      9| import java.security.NoSuchAlgorithmException;
     10| import java.security.PublicKey;
   ---
     47|         if (!(clientPubKey instanceof RSAPublicKey) ||
     48|                 !(serverPubKey instanceof RSAPublicKey)) {
>>   49|             throw new PairingException("Only supports RSA public keys");
     50|         }
     51| 
   ---
     53|         RSAPublicKey serverPubRsa = (RSAPublicKey) serverPubKey;
     54| 
>>   55|         MessageDigest digest;
     56|         try {
     57|             digest = MessageDigest.getInstance(HASH_ALGORITHM);
   ---
     58|         } catch (NoSuchAlgorithmException e) {
     59|             throw new PairingException("Could not get digest algorithm", e);
   ---
```
## R052 | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/ssl/KeyStoreManager.java | 316 lines | kw_lines=2
```
     10| import java.security.GeneralSecurityException;
     11| import java.security.KeyPair;
>>   12| import java.security.KeyPairGenerator;
     13| import java.security.KeyStore;
     14| import java.security.KeyStoreException;
   ---
    122| 
    123|     private void createIdentity(KeyStore keyStore, String str, String str2) throws GeneralSecurityException {
>>  124|         KeyPair generateKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
    125|         try {
    126|             keyStore.setKeyEntry(str, generateKeyPair.getPrivate(), null, new Certificate[]{SslUtil.generateX509V3Certificate(generateKeyPair, getCertificateName(str2))});
   ---
```
## R053 | harimoradiya/androidtvremote :: app/src/main/java/com/hari/androidtvremote/androidLib/ssl/SslUtil.java | 377 lines | kw_lines=4
```
     37| import java.security.GeneralSecurityException;
     38| import java.security.KeyPair;
>>   39| import java.security.KeyPairGenerator;
     40| import java.security.KeyStore;
     41| import java.security.NoSuchAlgorithmException;
   ---
     58| 
     59| 	/**
>>   60| 	 * Generates a new RSA key pair.
     61| 	 * 
     62| 	 * @return the new object
   ---
     63| 	 * @throws NoSuchAlgorithmException
>>   64| 	 *             if the RSA generator could not be loaded
     65| 	 */
     66| 	public static KeyPair generateRsaKeyPair() throws NoSuchAlgorithmException {
   ---
>>   67| 		KeyPairGenerator kg = KeyPairGenerator.getInstance("RSA");
     68| 		KeyPair kp = kg.generateKeyPair();
     69| 		return kp;
   ---
```
## R054 | karan51ngh/RedditRefresh :: RedditRefresh.py | 163 lines | kw_lines=4
```
     91|                     encrypted_text = "RR_AES_ENCRYPTED" + aesEncrypt(postBody).decode('utf-8')
     92|                     print(f"POST title:\n {submission.title}\n")
>>   93|                     print(f"POST body, AES Encrypted:\n {encrypted_text}\n\n")
     94|                     submission.edit(str(encrypted_text))
     95|                     self.redditRefreshSleep()
   ---
    101|                         decrypted_text = aesDecrypt(postBody.encode('utf-8', errors='replace'))
    102|                         print(f"ENCRYPTED COMMENT:\n {submission.selftext}\n")
>>  103|                         print(f"COMMENT body, AES Decrypted:\n {decrypted_text}\n\n")
    104|                         submission.edit(decrypted_text)
    105|                         self.redditRefreshSleep()
   ---
    137|                     encrypted_text = "RR_AES_ENCRYPTED" + aesEncrypt(commentBody).decode('utf-8')
    138|                     print(f"COMMENT:\n {comment.body}\n")
>>  139|                     print(f"COMMENT body, AES Encrypted:\n {encrypted_text}\n\n")
    140|                     comment.edit(str(encrypted_text))
    141|                     self.redditRefreshSleep()
   ---
    147|                         decrypted_text = aesDecrypt(commentBody.encode('utf-8', errors='replace'))
    148|                         print(f"ENCRYPTED COMMENT:\n {comment.body}\n")
>>  149|                         print(f"COMMENT body, AES Decrypted:\n {decrypted_text}\n\n")
    150|                         comment.edit(decrypted_text)
    151|                         self.redditRefreshSleep()
   ---
```
## R055 | karan51ngh/RedditRefresh :: aesEncryptDecrypt.py | 23 lines | kw_lines=5
```
      1| import base64
>>    2| import hashlib
      3| import os
      4| from Crypto.Cipher import AES
   ---
      5| from authentication import PASSWORD
      6| 
   ---
>>    7| __key__ = hashlib.sha256(PASSWORD.encode()).digest()
      8| 
      9| def aesEncrypt(raw):
   ---
     12|     raw = base64.b64encode(pad(raw).encode('utf8'))
     13|     iv = os.urandom(BS)
>>   14|     cipher = AES.new(key= __key__, mode= AES.MODE_CFB,iv= iv)
     15|     return base64.b64encode(iv + cipher.encrypt(raw))
     16| 
   ---
     20|     enc = base64.b64decode(enc)
     21|     iv = enc[:BS]
>>   22|     cipher = AES.new(__key__, AES.MODE_CFB, iv)
     23|     return unpad(base64.b64decode(cipher.decrypt(enc[BS:])).decode('utf8'))
   ---
```
## R056 | karan51ngh/RedditRefresh :: manageText.py | 22 lines | kw_lines=3
```
>>    1| import hashlib
      2| 
      3| def hashPost(filee, postTitle, postContent):
   ---
      4|     hash_v = postTitle.encode()
>>    5|     hash_v = hashlib.sha256(hash_v).hexdigest()
      6|     text_body = "- **POST TITLE**: \n\n" + postTitle + "\n\n"
      7|     filee.write(text_body)
   ---
     15| def hashComment(filee, commentBody):
     16|     hash_v = commentBody.encode()
>>   17|     hash_v = hashlib.sha256(hash_v).hexdigest()
     18|     text_body = "- **COMMENT**: \n\n" + commentBody + "\n\n"
     19|     filee.write(text_body)
   ---
```
## R057 | marcocorvi/topodroid :: src/com/topodroid/util/TDKey.java | 73 lines | kw_lines=6
```
     15| import javax.crypto.SecretKey;
     16| import javax.crypto.KeyGenerator;
>>   17| import javax.crypto.Cipher;
     18| import javax.crypto.spec.IvParameterSpec;
     19| 
   ---
     33|     KeyGenerator kg = KeyGenerator.getInstance( KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEY_STORE );
     34|     kg.init( new KeyGenParameterSpec.Builder( GEMINI_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT )
>>   35|               .setBlockModes( KeyProperties.BLOCK_MODE_CBC )
     36|               .setEncryptionPaddings( KeyProperties.ENCRYPTION_PADDING_PKCS7 )
     37|               .build() );
   ---
     47| 
     48|     // TDLog.v("Encrypting <" + plain + ">" );
>>   49|     Cipher cipher = Cipher.getInstance( "AES/CBC/PKCS7Padding" );
     50|     cipher.init( Cipher.ENCRYPT_MODE, sk );
     51|     byte[] iv = cipher.getIV();
   ---
     52|     byte[] enc = cipher.doFinal( plain.getBytes("UTF-8") );
   ---
     66|     SecretKey sk = (SecretKey)key_store.getKey( GEMINI_KEY_ALIAS, null );
     67| 
>>   68|     Cipher cipher = Cipher.getInstance( "AES/CBC/PKCS7Padding" );
     69|     IvParameterSpec spec = new IvParameterSpec( iv );
     70|     cipher.init( Cipher.DECRYPT_MODE, sk, spec );
   ---
     71|     return new String( cipher.doFinal( enc ), "UTF-8" );
     72|   }
   ---
```
## R058 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/crypto.py | 710 lines | kw_lines=19
```
      4| import base64
      5| import datetime
>>    6| import hashlib
      7| import json
      8| import warnings
   ---
     19| from cryptography import x509
     20| from cryptography.hazmat.primitives import hashes
>>   21| from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
     22| from cryptography.hazmat.primitives.asymmetric.ec import (
     23|     EllipticCurve,
   ---
     30|     Ed25519PublicKey,
     31| )
>>   32| from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
     33| from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
     34| from cryptography.hazmat.primitives.serialization import (
   ---
     92| 
     93| def ec_curve_from_name(name: str) -> EllipticCurve:
>>   94|     if name == "P-256":
     95|         return ec.SECP256R1()
     96|     elif name == "P-384":
   ---
     97|         return ec.SECP384R1()
   ---
    101| 
    102| def cose_curve_from_ec(curve: EllipticCurve) -> CoseCurveType:
>>  103|     if isinstance(curve, ec.SECP256R1):
    104|         return ("P-256", P256)
    105|     elif isinstance(curve, ec.SECP384R1):
   ---
    106|         return ("P-384", P384)
   ---
    110| 
    111| def generate_rsa_keypair() -> Tuple[Pem, Pem]:
>>  112|     priv = rsa.generate_private_key(
    113|         public_exponent=RECOMMENDED_RSA_PUBLIC_EXPONENT,
    114|         key_size=2048,
   ---
    155|     ec_curve: Optional[str] = None,
    156| ) -> Tuple[str, str]:
>>  157|     if kty == "rsa":
    158|         return generate_rsa_keypair()
    159|     elif kty == "ec":
   ---
>>  160|         return generate_ec_keypair(ec_curve or "P-256")
    161|     elif kty == "ed25519":
    162|         return generate_ed25519_keypair()
   ---
    271|     key = load_pem_private_key(priv_pem.encode("ascii"), None)
    272|     if isinstance(key, RSAPrivateKey):
>>  273|         return "rsa"
    274|     elif isinstance(key, EllipticCurvePrivateKey):
    275|         return "ec"
   ---
    282|     key = load_pem_public_key(pub_pem.encode("ascii"))
    283|     if isinstance(key, RSAPublicKey):
>>  284|         return "rsa"
    285|     elif isinstance(key, EllipticCurvePublicKey):
    286|         return "ec"
   ---
    321|     pub_key = load_pem_public_key(pem.encode("ascii"))
    322|     der = pub_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
>>  323|     return hashlib.sha256(der).hexdigest()
    324| 
    325| 
   ---
    368| def create_jwks(cert_pem: str, kid: str):
    369|     der_b64 = base64.b64encode(cert_pem_to_der(cert_pem)).decode("ascii")
>>  370|     return {"keys": [{"kty": "RSA", "kid": kid, "x5c": [der_b64]}]}
    371| 
    372| 
   ---
    381| 
    382|     elif isinstance(key, (EllipticCurvePublicKey, EllipticCurvePrivateKey)):
>>  383|         if isinstance(key.curve, ec.SECP256R1):
    384|             return "ES256"
    385|         elif isinstance(key.curve, ec.SECP384R1):
   ---
    453| def sha256_file(path: Path) -> str:
    454|     content = open(path, "rb").read()
>>  455|     sha256 = hashlib.sha256(content).hexdigest()
    456|     return sha256
    457| 
   ---
    516| 
    517|         jwk = {
>>  518|             "kty": "RSA",
    519|             "n": encode_pub_num_jwk(pub_nums.n),
    520|             "e": encode_pub_num_jwk(pub_nums.e),
   ---
    651| def decode_p1363_signature(signature: bytes) -> Tuple[int, int]:
    652|     """
>>  653|     Decode an ECDSA signature from its IEEE P1363 encoding into its r and s
    654|     components. The two integers are padded to the curve size and concatenated.
    655| 
   ---
    667| def convert_p1363_signature_to_dss(signature: bytes) -> bytes:
    668|     """
>>  669|     Convert an ECDSA signature from its IEEE P1363 encoding to an ASN1/DER
    670|     encoding.
    671| 
   ---
```
## R059 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/receipt.py | 511 lines | kw_lines=4
```
      4| import base64
      5| import datetime
>>    6| import hashlib
      7| import re
      8| from abc import ABC, abstractmethod
   ---
    375| 
    376|     def digest(self, claims_digest: bytes) -> bytes:
>>  377|         internal_data_digest = hashlib.sha256(self.internal_data).digest()
    378|         return hashlib.sha256(
    379|             self.internal_hash + internal_data_digest + claims_digest
   ---
    380|         ).digest()
   ---
    428|             raise ValueError("signatureAlgorithm must be ES256")
    429| 
>>  430|         claims_digest = hashlib.sha256(tbs).digest()
    431| 
    432|         service_cert = load_der_x509_certificate(service.certificate)
   ---
```
## R060 | microsoft/scitt-ccf-ledger :: pyscitt/pyscitt/verify.py | 472 lines | kw_lines=3
```
      7| import ssl
      8| from abc import ABC, abstractmethod
>>    9| from hashlib import sha256
     10| from pathlib import Path
     11| from typing import Dict, List, Optional
   ---
    138|         """Convert a pycose CoseKey to a cryptography public key."""
    139|         from cryptography.hazmat.primitives.asymmetric.ec import (
>>  140|             SECP256R1,
    141|             SECP384R1,
    142|             SECP521R1,
   ---
    147|         # Map COSE curve to cryptography curve
    148|         curve_map = {
>>  149|             P256: SECP256R1(),
    150|             P384: SECP384R1(),
    151|             P521: SECP521R1(),
   ---
```
## R061 | philterd/philter :: src/main/java/ai/philterd/philter/api/controllers/SigningApiController.java | 180 lines | kw_lines=1
```
     66|     @Operation(
     67|             summary = "Get the public signing key.",
>>   68|             description = "Returns the operator's ES256 (ECDSA P-256) public signing key in PEM, JWK, and "
     69|                     + "fingerprint form. Use the public key to verify the `" + SigningService.SIGNATURE_HEADER
     70|                     + "` JWT header returned on successful `POST /api/filter` and `POST /api/explain` responses "
   ---
```
## R062 | philterd/philter :: src/main/java/ai/philterd/philter/config/ApiDocumentationConfig.java | 345 lines | kw_lines=2
```
     95|                     content("application/json", object("from", new IntegerSchema(), "to", new IntegerSchema(),
     96|                             "changes", new ArraySchema().items(change))));
>>   97|             // A JSON Web Key (RFC 7517) for the P-256 key Philter signs with.
     98|             final Schema<?> jwk = object("kid", new StringSchema(), "kty", new StringSchema().example("EC"),
     99|                     "crv", new StringSchema().example("P-256"), "x", new StringSchema(), "y", new StringSchema());
   ---
    100|             response(op(api, "/api/signing-key", "get"), "200", "Active public signing key.",
    101|                     content("application/json", object("keyId", new StringSchema(), "pem", new StringSchema(),
   ---
```
## R063 | philterd/philter :: src/main/java/ai/philterd/philter/data/entities/LedgerEntity.java | 313 lines | kw_lines=2
```
     18| import java.io.ByteArrayOutputStream;
     19| import java.nio.charset.StandardCharsets;
>>   20| import java.security.MessageDigest;
     21| import java.security.NoSuchAlgorithmException;
     22| import java.time.ZoneOffset;
   ---
    169|         }
    170| 
>>  171|         final MessageDigest digest = MessageDigest.getInstance("SHA-256");
    172| 
    173|         final byte[] bytes = digest.digest(canonical.toByteArray());
   ---
```
## R064 | philterd/philter :: src/main/java/ai/philterd/philter/data/mongodb/MongoImport.java | 754 lines | kw_lines=3
```
    572|             final String keyId = key.getString("key_id");
    573|             try {
>>  574|                 KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
    575|                         SigningKeyDocuments.publicPartFromDocument(key).getPublicKeyEncoded()));
    576|             } catch (final Exception ex) {
   ---
    590|         try {
    591|             final SigningKeyEntity entity = SigningKeyDocuments.fromDocument(key, encryptionService);
>>  592|             KeyFactory.getInstance("EC").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(entity.getPrivateKeyEncoded()));
    593|         } catch (final Exception ex) {
    594|             problems.add("The active signing key " + activeKeyId + " cannot be decrypted: " + ex.getMessage());
   ---
    702|             }
    703|             try {
>>  704|                 return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
    705|                         SigningKeyDocuments.publicPartFromDocument(key).getPublicKeyEncoded()));
    706|             } catch (final Exception ex) {
   ---
```
## R065 | philterd/philter :: src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java | 339 lines | kw_lines=15
```
     31| import java.security.KeyFactory;
     32| import java.security.KeyPair;
>>   33| import java.security.KeyPairGenerator;
     34| import java.security.MessageDigest;
     35| import java.security.PrivateKey;
   ---
     36| import java.security.PublicKey;
   ---
     37| import java.security.interfaces.ECPrivateKey;
     38| import java.security.interfaces.ECPublicKey;
>>   39| import java.security.spec.ECGenParameterSpec;
     40| import java.security.spec.ECPoint;
     41| import java.security.spec.ECPublicKeySpec;
   ---
    175|     public static String keyIdFor(final PublicKey publicKey) {
    176|         try {
>>  177|             final byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
    178|             return HexFormat.of().formatHex(Arrays.copyOfRange(digest, 0, 8));
    179|         } catch (final Exception e) {
   ---
    209|         }
    210|         try {
>>  211|             return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    212|         } catch (final Exception e) {
    213|             LOGGER.warn("Stored signing key {} could not be read.", keyId, e);
   ---
    218|     private ActiveKey generateAndPersist() {
    219|         try {
>>  220|             final KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    221|             kpg.initialize(new ECGenParameterSpec("secp256r1"));
    222|             final KeyPair kp = kpg.generateKeyPair();
   ---
    223| 
   ---
    239|     private static KeyPair fromEntity(final SigningKeyEntity entity) {
    240|         try {
>>  241|             final KeyFactory kf = KeyFactory.getInstance("EC");
    242|             final PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(entity.getPrivateKeyEncoded()));
    243|             final PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(entity.getPublicKeyEncoded()));
   ---
    250|     /**
    251|      * Loads a PKCS8 PEM private key (BEGIN PRIVATE KEY) from the given file path and derives
>>  252|      * the public key using BouncyCastle's secp256r1 curve parameters. The PEM file should be
    253|      * generated with: {@code openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256r1}
    254|      */
   ---
    255|     public static KeyPair loadFromPemFile(final String path) throws Exception {
   ---
    260|         final byte[] der = Base64.getDecoder().decode(pem);
    261| 
>>  262|         final KeyFactory kf = KeyFactory.getInstance("EC");
    263|         final PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    264| 
   ---
>>  265|         // Derive Q = s * G using BouncyCastle's secp256r1 parameters (bcprov-jdk18on is already a dependency).
    266|         final ECPrivateKey ecPriv = (ECPrivateKey) privateKey;
    267|         final BigInteger s = ecPriv.getS();
   ---
>>  268|         final X9ECParameters x9 = CustomNamedCurves.getByName("secp256r1");
    269|         final org.bouncycastle.math.ec.ECPoint Q = x9.getG().multiply(s).normalize();
    270|         final BigInteger qx = Q.getAffineXCoord().toBigInteger();
   ---
    311|         final String xEnc = Base64.getUrlEncoder().withoutPadding().encodeToString(x);
    312|         final String yEnc = Base64.getUrlEncoder().withoutPadding().encodeToString(y);
>>  313|         return "{\"kid\":\"" + snapshot.keyId() + "\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + xEnc + "\",\"y\":\"" + yEnc + "\"}";
    314|     }
    315| 
   ---
    316|     private static String fingerprint(final ActiveKey snapshot) {
    317|         try {
>>  318|             final MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
    319|             final byte[] digest = sha256.digest(snapshot.keyPair().getPublic().getEncoded());
    320|             return HexFormat.ofDelimiter(":").formatHex(digest);
   ---
```
## R066 | philterd/philter :: src/main/java/ai/philterd/philter/services/cache/SealedCacheBackend.java | 235 lines | kw_lines=8
```
     20| import org.slf4j.LoggerFactory;
     21| 
>>   22| import javax.crypto.Cipher;
     23| import javax.crypto.Mac;
     24| import javax.crypto.spec.GCMParameterSpec;
   ---
     38|  * context names and replacements.
     39|  *
>>   40|  * <p>Each value is sealed with AES-256-GCM, bound to the key and field it is stored under, so a value
     41|  * cannot be moved to another key. A value stored with a time to live carries its expiry, so a copy written
     42|  * back after it expired is refused. Key and field names are replaced by keyed hashes. Both keys are derived
   ---
     57|     private static final String NAME_PREFIX = "philter:";
     58|     private static final String VERSION = "s1.";
>>   59|     private static final String CIPHER = "AES/GCM/NoPadding";
     60|     private static final int NONCE_BYTES = 12;
     61|     private static final int TAG_BITS = 128;
   ---
     77|         this.delegate = delegate;
     78|         this.nameKey = hmac(masterKey, NAME_LABEL.getBytes(StandardCharsets.UTF_8));
>>   79|         this.valueKey = new SecretKeySpec(hmac(masterKey, VALUE_LABEL.getBytes(StandardCharsets.UTF_8)), "AES");
     80|         this.clock = clock;
     81|     }
   ---
    170|             final byte[] nonce = new byte[NONCE_BYTES];
    171|             SECURE_RANDOM.nextBytes(nonce);
>>  172|             final Cipher cipher = Cipher.getInstance(CIPHER);
    173|             cipher.init(Cipher.ENCRYPT_MODE, valueKey, new GCMParameterSpec(TAG_BITS, nonce));
    174|             cipher.updateAAD(associatedData(name, field));
   ---
    175|             final byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);
   ---
    195|             }
    196|             final byte[] raw = Base64.getDecoder().decode(stored.substring(VERSION.length()));
>>  197|             final Cipher cipher = Cipher.getInstance(CIPHER);
    198|             cipher.init(Cipher.DECRYPT_MODE, valueKey, new GCMParameterSpec(TAG_BITS, raw, 0, NONCE_BYTES));
    199|             cipher.updateAAD(associatedData(name, field));
   ---
    200|             plaintext = cipher.doFinal(raw, NONCE_BYTES, raw.length - NONCE_BYTES);
   ---
```
## R067 | philterd/philter :: src/main/java/ai/philterd/philter/services/encryption/EncryptedBytes.java | 26 lines | kw_lines=1
```
     20|  * {@link EncryptResult}, which carries base64 text, so binary payloads are never base64-encoded.
     21|  *
>>   22|  * @param ciphertext the IV followed by the AES-GCM ciphertext and tag
     23|  * @param encryptionKey the per-record data key, wrapped under the master key
     24|  */
   ---
```
## R068 | philterd/philter :: src/main/java/ai/philterd/philter/services/encryption/EncryptionService.java | 93 lines | kw_lines=3
```
     43| 
     44|     protected final int KEY_LENGTH_BITS = 256;
>>   45|     protected final String ALGORITHM = "AES/GCM/NoPadding";
     46|     protected final KeyProvider keyProvider;
     47| 
   ---
     55|     /**
     56|      * Generates a key for FF3 format-preserving encryption (used by the {@code FPE_ENCRYPT_REPLACE}
>>   57|      * strategy): 32 random bytes (AES-256) encoded as 64 lowercase hex characters. FF3 requires a
     58|      * hex-encoded 128/192/256-bit key, so a hex string of this length is mandatory — note this is a
     59|      * different encoding from {@link #generateEncryptionKey()}, which returns a Base64 AES key.
   ---
     60|      */
     61|     public static String generateFpeKey() {
   ---
```
## R069 | philterd/philter :: src/main/java/ai/philterd/philter/services/encryption/LocalEncryptionService.java | 227 lines | kw_lines=21
```
     19| import org.slf4j.LoggerFactory;
     20| 
>>   21| import javax.crypto.Cipher;
     22| import javax.crypto.KeyGenerator;
     23| import javax.crypto.SecretKey;
   ---
     55|         try {
     56| 
>>   57|             final KeyGenerator keyGen = KeyGenerator.getInstance("AES");
     58|             keyGen.init(256);
     59| 
   ---
     76|         final byte[] encryptionKey = EncryptionService.base64Decode(keyResponse.getPlainKey());
     77| 
>>   78|         // Validate the key length. For AES-256, the key must be 32 bytes.
     79|         if(encryptionKey.length != KEY_LENGTH_BITS / 8) {
     80|             throw new IllegalArgumentException("Invalid key length. Must be 32 bytes for AES-256.");
   ---
     81|         }
     82| 
   ---
     83|         try {
     84| 
>>   85|             final SecretKeySpec secretKey = new SecretKeySpec(encryptionKey, "AES");
     86|             final IvParameterSpec iv = generateIv();
     87|             final Cipher cipher = Cipher.getInstance(ALGORITHM, "BC");
   ---
     88|             cipher.init(Cipher.ENCRYPT_MODE, secretKey, iv);
     89| 
   ---
     90|             final byte[] encryptedBytes = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
   ---
    112| 
    113|         if (encryptionKey.length != KEY_LENGTH_BITS / 8) {
>>  114|             throw new IllegalArgumentException("Invalid key length. Must be 32 bytes for AES-256.");
    115|         }
    116| 
   ---
    117|         try {
    118| 
>>  119|             final SecretKeySpec secretKey = new SecretKeySpec(encryptionKey, "AES");
    120|             final IvParameterSpec iv = generateIv();
    121|             final Cipher cipher = Cipher.getInstance(ALGORITHM, "BC");
   ---
    122|             cipher.init(Cipher.ENCRYPT_MODE, secretKey, iv);
    123| 
   ---
    124|             final byte[] encryptedBytes = cipher.doFinal(data);
   ---
    144| 
    145|         if (key.length != KEY_LENGTH_BITS / 8) {
>>  146|             throw new IllegalArgumentException("Invalid key length. Must be 32 bytes for AES-256.");
    147|         }
    148| 
   ---
>>  149|         final SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
    150| 
    151|         // Without this, too-short input fails inside arraycopy with an index message that says
   ---
    162| 
    163|         try {
>>  164|             final Cipher cipher = Cipher.getInstance(ALGORITHM, "BC");
    165|             cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(ivBytes));
    166|             return cipher.doFinal(cipherBytes);
   ---
    167|         } catch (final Exception ex) {
   ---
    177|         final byte[] key = EncryptionService.base64Decode(keyProvider.decryptKey(encryptionKey));
    178| 
>>  179|         // Validate the key length. For AES-256, the key must be 32 bytes.
    180|         if(key.length != KEY_LENGTH_BITS / 8) {
    181|             //if (decryptionKey.getBytes(StandardCharsets.UTF_8).length != KEY_LENGTH_BITS / 8) {
   ---
>>  182|             throw new IllegalArgumentException("Invalid key length. Must be 32 bytes for AES-256.");
    183|         }
    184| 
   ---
>>  185|         final SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
    186|         final byte[] combined = Base64.getDecoder().decode(encryptedText);
    187| 
   ---
    199|         try {
    200| 
>>  201|             final Cipher cipher = Cipher.getInstance(ALGORITHM, "BC");
    202| 
    203|             cipher.init(Cipher.DECRYPT_MODE, secretKey, iv);
   ---
    204| 
    205|             final byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
   ---
    216|     /**
    217|      * Generates a new, cryptographically secure Initialization Vector (IV).
>>  218|      * The IV is 16 bytes for AES.
    219|      * @return a new IvParameterSpec instance.
    220|      */
   ---
```
## R070 | philterd/philter :: src/main/java/ai/philterd/philter/services/encryption/LocalKeyProvider.java | 155 lines | kw_lines=10
```
     17| 
     18| 
>>   19| import javax.crypto.Cipher;
     20| import javax.crypto.spec.GCMParameterSpec;
     21| import javax.crypto.spec.SecretKeySpec;
   ---
     26| 
     27|     /**
>>   28|      * Name of the environment variable holding the base64-encoded 32-byte (AES-256)
     29|      * encryption key used to encrypt sensitive data at rest.
     30|      */
   ---
     36|     private static final String WRAPPED_PREFIX = "v2:";
     37| 
>>   38|     private static final String WRAP_ALGORITHM = "AES/GCM/NoPadding";
     39|     private static final int GCM_NONCE_LENGTH_BYTES = 12;
     40|     private static final int GCM_TAG_LENGTH_BITS = 128;
   ---
     59|             decoded = Base64.getDecoder().decode(configuredKey.trim());
     60|         } catch (final IllegalArgumentException ex) {
>>   61|             throw new IllegalStateException(ENCRYPTION_KEY_ENV + " must be a base64-encoded 32-byte (AES-256) key.", ex);
     62|         }
     63| 
   ---
     64|         if (decoded.length != AES_256_KEY_LENGTH_BYTES) {
>>   65|             throw new IllegalStateException(ENCRYPTION_KEY_ENV + " must be a base64-encoded 32-byte (AES-256) key, "
     66|                     + "but the configured value decodes to " + decoded.length + " bytes.");
     67|         }
   ---
    107|             SECURE_RANDOM.nextBytes(nonce);
    108| 
>>  109|             final Cipher cipher = Cipher.getInstance(WRAP_ALGORITHM);
    110|             cipher.init(Cipher.ENCRYPT_MODE, masterKey(), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
    111| 
   ---
    112|             final byte[] wrapped = cipher.doFinal(dataKey);
   ---
    136|             System.arraycopy(combined, nonce.length, wrapped, 0, wrapped.length);
    137| 
>>  138|             final Cipher cipher = Cipher.getInstance(WRAP_ALGORITHM);
    139|             cipher.init(Cipher.DECRYPT_MODE, masterKey(), new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
    140| 
   ---
    141|             return cipher.doFinal(wrapped);
   ---
    150| 
    151|     private SecretKeySpec masterKey() {
>>  152|         return new SecretKeySpec(Base64.getDecoder().decode(key), "AES");
    153|     }
    154| 
   ---
```
## R071 | philterd/philter :: src/main/java/ai/philterd/philter/services/mfa/TotpService.java | 145 lines | kw_lines=2
```
     38| 
     39|     private static final String ISSUER = "Philter";
>>   40|     private static final String HMAC_ALGORITHM = "HmacSHA1";
     41|     private static final long TIME_STEP_SECONDS = 30L;
     42|     private static final int DIGITS = 6;
   ---
     62|                 + "?secret=" + secret
     63|                 + "&issuer=" + encode(ISSUER)
>>   64|                 + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + TIME_STEP_SECONDS;
     65|     }
     66| 
   ---
```
## R072 | philterd/philter :: src/main/java/ai/philterd/philter/services/models/PhEyeModels.java | 256 lines | kw_lines=3
```
     33| import java.nio.file.attribute.BasicFileAttributes;
     34| import java.security.DigestInputStream;
>>   35| import java.security.MessageDigest;
     36| import java.security.NoSuchAlgorithmException;
     37| import java.util.ArrayList;
   ---
    127| 
    128|     private static String digest(final Path file) throws IOException {
>>  129|         final MessageDigest sha256;
    130|         try {
    131|             sha256 = MessageDigest.getInstance("SHA-256");
   ---
    132|         } catch (final NoSuchAlgorithmException e) {
    133|             throw new IllegalStateException(e);
   ---
```
## R073 | philterd/philter :: src/main/java/ai/philterd/philter/services/signing/SigningService.java | 209 lines | kw_lines=7
```
     21| 
     22| import java.nio.charset.StandardCharsets;
>>   23| import java.security.MessageDigest;
     24| import java.security.PublicKey;
     25| import org.slf4j.Logger;
   ---
     31| 
     32| /**
>>   33|  * Signs redaction API responses with an ES256 (ECDSA P-256 / SHA-256) JWT.
     34|  *
     35|  * <p>Signing is opt-in and disabled by default. When enabled, a compact JWT is produced and
   ---
     93|         final String signingInput = header + "." + payload;
     94| 
>>   95|         final Signature signer = Signature.getInstance("SHA256withECDSA");
     96|         signer.initSign(key.privateKey());
     97|         signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
   ---
    116|         final SigningKeyDataService.SigningKey key = signingKeyDataService.currentSigningKey();
    117| 
>>  118|         final Signature signer = Signature.getInstance("SHA256withECDSA");
    119|         signer.initSign(key.privateKey());
    120|         signer.update(entryHash.getBytes(StandardCharsets.UTF_8));
   ---
    147|         }
    148|         try {
>>  149|             final Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
    150|             verifier.initVerify(publicKey);
    151|             verifier.update(entryHash.getBytes(StandardCharsets.UTF_8));
   ---
    167| 
    168|     private static String sha256Hex(final byte[] bytes) throws Exception {
>>  169|         final MessageDigest md = MessageDigest.getInstance("SHA-256");
    170|         return HexFormat.of().formatHex(md.digest(bytes));
    171|     }
   ---
    176| 
    177|     /**
>>  178|      * Converts a DER-encoded ECDSA signature to IEEE P1363 (fixed-length) format required by JWT ES256.
    179|      *
    180|      * <p>DER: {@code 30 [total-len] 02 [r-len] R 02 [s-len] S} where R and S may have a leading
   ---
```
## R074 | seqra/opentaint :: core/opentaint-java-querylang/samples/src/main/java/issues/i76/BenchmarkTest00005_min.java | 11 lines | kw_lines=2
```
      4| 
      5|     public void doPost() throws Exception  {
>>    6|         javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");
      7| 
      8|         // Prepare the cipher to encrypt
   ---
>>    9|         javax.crypto.SecretKey key = javax.crypto.KeyGenerator.getInstance("DES").generateKey();
     10|     }
     11| }
   ---
```
## R075 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/reminders/ReminderStore.java | 737 lines | kw_lines=2
```
      8| 
      9| import java.nio.charset.StandardCharsets;
>>   10| import java.security.MessageDigest;
     11| import java.security.NoSuchAlgorithmException;
     12| import java.util.ArrayList;
   ---
    563|     static String firedId(String key) {
    564|         try {
>>  565|             byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
    566|             return Encoding.hex(digest).substring(0, 32);
    567|         } catch (NoSuchAlgorithmException e) {
   ---
```
## R076 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/CertificateBlocklist.java | 215 lines | kw_lines=2
```
      4| import java.security.GeneralSecurityException;
      5| import java.security.KeyStore;
>>    6| import java.security.MessageDigest;
      7| import java.security.NoSuchAlgorithmException;
      8| import java.security.cert.CertificateException;
   ---
    125|     static String spkiSha256(X509Certificate certificate) {
    126|         try {
>>  127|             byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getPublicKey().getEncoded());
    128|             StringBuilder hex = new StringBuilder(digest.length * 2);
    129|             for (byte b : digest) hex.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
   ---
```
## R077 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/ClassicalRetry.java | 258 lines | kw_lines=2
```
     52|  * handshake that offered the hybrid group fails that way, before anything of
     53|  * the request was sent, the request goes once more with the classical
>>   54|  * groups (X25519, P-256, P-384, what the platform offered before), and the
     55|  * host keeps them until the app restarts. If that fails too, the host is
     56|  * forgotten (the hybrid group was not the problem) and the error is the
   ---
     72| final class ClassicalRetry implements Interceptor, EventListener.Factory {
     73|     /** The groups of the retry: the hybrid one left out, the classical ones in the same order. */
>>   74|     static final String[] CLASSICAL_GROUPS = { "X25519", "P-256", "P-384" };
     75| 
     76|     /** At most this many hosts are remembered; the oldest goes first. */
   ---
```
## R078 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/DavAuth.java | 825 lines | kw_lines=7
```
      3| import java.io.IOException;
      4| import java.nio.charset.StandardCharsets;
>>    5| import java.security.MessageDigest;
      6| import java.security.NoSuchAlgorithmException;
      7| import java.security.SecureRandom;
   ---
     27|  * <ul>
     28|  * <li>Of several challenges the strongest one is taken: Digest with
>>   29|  * SHA-512-256 (where the system has it), SHA-256, MD5 (qop=auth, then the
     30|  * form without qop), then Basic.</li>
     31|  * <li>Nothing known: Basic at once over https, as before; over plain http the
   ---
    262|         public final String nonce;
    263|         public final String opaque;
>>  264|         /** "MD5", "SHA-256" or "SHA-512-256". */
    265|         public final String algorithm;
    266|         public final boolean sess;
   ---
    300|             if (realm.indexOf('\uFFFD') >= 0 || nonce.indexOf('\uFFFD') >= 0 || (opaque != null && opaque.indexOf('\uFFFD') >= 0)) return null;
    301|             String name = p.get("algorithm");
>>  302|             String algorithm = (name == null ? "md5" : name).toLowerCase(Locale.ROOT);
    303|             boolean sess = algorithm.endsWith("-sess");
    304|             if (sess) algorithm = algorithm.substring(0, algorithm.length() - 5);
   ---
    305|             switch (algorithm) {
>>  306|                 case "md5": algorithm = "MD5"; break;
    307|                 case "sha-256": algorithm = "SHA-256"; break;
    308|                 case "sha-512-256": algorithm = "SHA-512-256"; break;
   ---
    400|         if (MISSING.contains(algorithm)) return false;
    401|         try {
>>  402|             MessageDigest.getInstance(javaName(algorithm));
    403|             return true;
    404|         } catch (NoSuchAlgorithmException e) {
   ---
    422|     private static String h(String algorithm, String... parts) {
    423|         try {
>>  424|             MessageDigest md = MessageDigest.getInstance(javaName(algorithm));
    425|             for (int i = 0; i < parts.length; i++) {
    426|                 if (i > 0) md.update((byte) ':');
   ---
```
## R079 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/util/TlsProvider.java | 129 lines | kw_lines=3
```
     23|  * today can be read once a large quantum computer exists. The bundled library
     24|  * offers the hybrid X25519MLKEM768 (ML-KEM-768 with X25519) first, on every
>>   25|  * Android version the app runs on, and plain X25519, P-256 and P-384 after it,
     26|  * so a server without ML-KEM (most self-hosted CalDAV servers today) still
     27|  * connects; both key shares go out in the first message, so that costs no
   ---
     35|  * calls it with its socket, so the platform's check knows the host and its
     36|  * rules apply as before. Nothing is installed as a security provider:
>>   37|  * the Keystore, AES-GCM and every other JCA lookup of the app and its libraries
     38|  * get the same providers as before, and the WebView keeps its own TLS.
     39|  *
   ---
     59|      * {@code jdk.tls.namedGroups} property cannot change what goes out.
     60|      */
>>   61|     static final String[] NAMED_GROUPS = { "X25519MLKEM768", "X25519", "P-256", "P-384" };
     62| 
     63|     /** The socket factory chosen, and why. */
   ---
```
## R080 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/vault/KeystoreKeys.java | 158 lines | kw_lines=1
```
     16| 
     17| /**
>>   18|  * The vault key in the Android Keystore: AES-256 for GCM only, generated on
     19|  * the device and never exportable.
     20|  *
   ---
```
## R081 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/vault/SecretVault.java | 210 lines | kw_lines=7
```
      9| 
     10| import javax.crypto.AEADBadTagException;
>>   11| import javax.crypto.Cipher;
     12| import javax.crypto.SecretKey;
     13| import javax.crypto.spec.GCMParameterSpec;
   ---
     19|  * with its passwords, and the reminder texts.
     20|  *
>>   21|  * Every value is sealed with AES-256-GCM under one key that lives in the
     22|  * Android Keystore and cannot be exported. The key is not tied to a screen
     23|  * unlock or a fingerprint, because reminders and the background refresh have
   ---
     43| 
     44|     private static final String PREFS = "calendar_vault";
>>   45|     private static final String TRANSFORMATION = "AES/GCM/NoPadding";
     46|     private static final byte FORMAT = 1;
     47|     private static final int TAG_BITS = 128;
   ---
    112| 
    113|     private byte[] seal(SecretKey key, String name, byte[] plain) throws GeneralSecurityException {
>>  114|         Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    115|         // No IV is passed in: the provider draws a fresh one for every value.
    116|         cipher.init(Cipher.ENCRYPT_MODE, key);
   ---
    117|         cipher.updateAAD(aad(name));
    118|         byte[] body = cipher.doFinal(plain);
   ---
    183|                 byte[] plain;
    184|                 try {
>>  185|                     Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    186|                     cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, sealed, 2, ivLength));
    187|                     cipher.updateAAD(aad(name));
   ---
    188|                     plain = cipher.doFinal(sealed, 2 + ivLength, sealed.length - 2 - ivLength);
   ---
```
## R082 | sysoppl/Calendar-CE :: android/app/src/main/java/pl/patrykpro/calendar/widgets/SnapshotStore.java | 78 lines | kw_lines=1
```
     10|  *
     11|  * Titles, places and calendar names are private, so the snapshot is kept in
>>   12|  * the app's vault ({@link SecretVault}, AES-GCM under the Keystore key the
     13|  * reminders use), in a folder of its own ({@link FileValues}) so that the
     14|  * reminders' preferences file does not carry it. Decrypting and parsing it
   ---
```
## R083 | techlinn/WhatThePy :: whatthepy/crypto.py | 96 lines | kw_lines=5
```
      1| from __future__ import annotations
      2| 
>>    3| import hashlib
      4| import hmac
      5| import zlib
   ---
     28|     if not salt:
     29|         salt = bytes(hash_len)
>>   30|     prk = hmac.new(salt, ikm, hashlib.sha256).digest()
     31|     okm = bytearray()
     32|     previous = b''
   ---
     36|             prk,
     37|             previous + info + bytes([counter]),
>>   38|             hashlib.sha256,
     39|         ).digest()
     40|         okm.extend(previous)
   ---
     53|     if length == 0:
     54|         return b''
>>   55|     keystream = hashlib.shake_256(key + STREAM_DOMAIN).digest(length)
     56|     return bytes(
     57|         data[index] ^ keystream[index]
   ---
     65| def hmac_tag(key: bytes, data: bytes) -> bytes:
     66|     check_key_bytes(key, 'mac key')
>>   67|     return hmac.new(key, data, hashlib.sha256).digest()
     68| 
     69| def encrypt_with_salt(data: bytes, master_key: bytes) -> bytes:
   ---
```
## R084 | techlinn/WhatThePy :: whatthepy/shapes.py | 161 lines | kw_lines=18
```
      1| from __future__ import annotations
      2| 
>>    3| import hashlib
      4| 
      5| from .emit_helpers import opaque_int, unique_xor_keys, xor_decode_line, xor_decode_bytes_line
   ---
     25| 
     26|     param_key, param_data = obfuscated_name(), obfuscated_name()
>>   27|     v_hashlib = obfuscated_name()
     28|     v_shake_name = obfuscated_name()
     29|     v_shake = obfuscated_name()
   ---
     32|     v_keystream = obfuscated_name()
     33|     idx = obfuscated_name()
>>   34|     xk_hashlib, xk_shake, xk_domain = unique_xor_keys(3)
     35|     return '\n'.join([
     36|         f'def {fn_name}({param_key},{param_data}):',
   ---
>>   37|         f' {xor_decode_line(v_hashlib, "hashlib", xk_hashlib)}',
     38|         f' {xor_decode_line(v_shake_name, "shake_256", xk_shake)}',
     39|         f' {xor_decode_bytes_line(v_domain, STREAM_DOMAIN, xk_domain)}',
   ---
>>   40|         f' {v_shake}=getattr(__import__({v_hashlib}),{v_shake_name})',
     41|         f' {v_len}=len({param_data})',
     42|         f" if not {v_len}:return b''",
   ---
     53| 
     54|     param_salt, param_master = obfuscated_name(), obfuscated_name()
>>   55|     v_hashlib = obfuscated_name()
     56|     v_hmac_name = obfuscated_name()
     57|     v_algo = obfuscated_name()
   ---
     63|     v_counter = obfuscated_name()
     64|     v_out_len = opaque_int(32)
>>   65|     xk_hashlib, xk_hmac, xk_algo, xk_info = unique_xor_keys(4)
     66|     return '\n'.join([
     67|         f'def {fn_name}({param_salt},{param_master}):',
   ---
>>   68|         f' {xor_decode_line(v_hashlib, "_hashlib", xk_hashlib)}',
     69|         f' {xor_decode_line(v_hmac_name, "hmac_new", xk_hmac)}',
     70|         f' {xor_decode_line(v_algo, "sha256", xk_algo)}',
   ---
     71|         f' {xor_decode_bytes_line(v_info, HKDF_INFO_BLOCK_KEY, xk_info)}',
>>   72|         f' {v_hmac_new}=getattr(__import__({v_hashlib}),{v_hmac_name})',
     73|         f' {v_prk}={v_hmac_new}({param_salt},{param_master},{v_algo}).digest()',
     74|         f' {v_okm}=bytearray()',
   ---
     90| 
     91|     param_key, param_data, param_tag = obfuscated_name(), obfuscated_name(), obfuscated_name()
>>   92|     v_hashlib = obfuscated_name()
     93|     v_compare_name = obfuscated_name()
     94|     v_hmac_name = obfuscated_name()
   ---
     96|     v_compare = obfuscated_name()
     97|     v_hmac_new = obfuscated_name()
>>   98|     xk_hashlib, xk_compare, xk_hmac, xk_algo = unique_xor_keys(4)
     99|     return '\n'.join([
    100|         f'def {fn_name}({param_key},{param_data},{param_tag}):',
   ---
>>  101|         f' {xor_decode_line(v_hashlib, "_hashlib", xk_hashlib)}',
    102|         f' {xor_decode_line(v_compare_name, "compare_digest", xk_compare)}',
    103|         f' {xor_decode_line(v_hmac_name, "hmac_new", xk_hmac)}',
   ---
    104|         f' {xor_decode_line(v_algo, "sha256", xk_algo)}',
>>  105|         f' {v_compare}=getattr(__import__({v_hashlib}),{v_compare_name})',
    106|         f' {v_hmac_new}=getattr(__import__({v_hashlib}),{v_hmac_name})',
    107|         (
   ---
    108|             f' return {v_compare}({v_hmac_new}({param_key},{param_data},{v_algo}).digest(),'
   ---
    116|     master_key_var: str,
    117| ) -> list[str]:
>>  118|     v_hashlib = obfuscated_name()
    119|     v_sha_name = obfuscated_name()
    120|     v_code_attr = obfuscated_name()
   ---
    130|     n = opaque_int(SELFHASH_FRAGMENT_BYTES)
    131|     return [
>>  132|         xor_decode_line(v_hashlib, '_hashlib', xk_h),
    133|         xor_decode_line(v_sha_name, 'openssl_sha256', xk_sha),
    134|         xor_decode_line(v_code_attr, '__code__', xk_code),
   ---
    135|         xor_decode_line(v_co_code, 'co_code', xk_cocode),
>>  136|         f'{v_hfn}=getattr(__import__({v_hashlib}),{v_sha_name})',
    137|         (
    138|             f'{v_hash_in}=b"".join(getattr(getattr({v_fn},{v_code_attr}),{v_co_code})'
   ---
    154| 
    155| def compute_build_selfhash(fn_sources: tuple[str, ...] | list[str]) -> bytes:
>>  156|     h = hashlib.sha256()
    157|     for src in fn_sources:
    158|         module_code = compile(src, '<selfhash>', 'exec')
   ---
```
