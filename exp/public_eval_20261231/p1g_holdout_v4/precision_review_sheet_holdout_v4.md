# Precision review sheet (p1g holdout v4) — seed 20270401, population 331, sample 100, cap 10/repo

## S001 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/tasks/updater/mods/ModrinthAPI.java:266
```
    263|         JsonObject hashes = file.getAsJsonObject("hashes");
    264|         if (hashes != null) {
    265|             result.sha512 = hashes.has("sha512") ? hashes.get("sha512").getAsString() : null;
>>  266|             result.sha1 = hashes.has("sha1") ? hashes.get("sha1").getAsString() : null;
    267|         }
    268|         result.type = SearchResult.Type.UPDATE_AVAILABLE;
    269|         String expected = result.sha512 != null ? result.sha512 : result.sha1;
```
## S002 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/tasks/updater/mods/ModrinthAPI.java:349
```
    346|             if (releaseDownload.has("hashes") && releaseDownload.get("hashes").isJsonObject()) {
    347|                 JsonObject hashes = releaseDownload.getAsJsonObject("hashes");
    348|                 if (hashes.has("sha512") && !hashes.get("sha512").isJsonNull()) sha512 = hashes.get("sha512").getAsString();
>>  349|                 if (hashes.has("sha1") && !hashes.get("sha1").isJsonNull()) sha1 = hashes.get("sha1").getAsString();
    350|             }
    351|             try {
    352|                 String fileName = releaseDownload.get("filename").getAsString();
```
## S003 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/ui/DiscoverPanel.java:664
```
    661|                 JsonObject hashes = primary.has("hashes") && primary.get("hashes").isJsonObject() ? primary.getAsJsonObject("hashes") : null;
    662|                 PackContentPanel.downloadAndVerify(primary.get("url").getAsString(), tmp, primary.get("filename").getAsString(),
    663|                         hashes != null && hashes.has("sha512") ? hashes.get("sha512").getAsString() : "",
>>  664|                         hashes != null && hashes.has("sha1") ? hashes.get("sha1").getAsString() : "");
    665|                 PackContentPanel.MrpackManifest manifest = PackContentPanel.readMrpackManifest(tmp);
    666|                 ProfileInfo created = profileCreator.create(item.title, manifest.gameVersion, manifest.loader, "MODS");
    667|                 int count = PackContentPanel.installMrpack(tmp, Paths.get(created.directory), false);
```
## S004 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/ui/PackContentPanel.java:689
```
    686|         String url = file.get("url").getAsString();
    687|         String fileName = file.get("filename").getAsString();
    688|         String sha512 = hashField(file, "sha512");
>>  689|         String sha1 = hashField(file, "sha1");
    690| 
    691|         if (cat == Category.MODPACK || fileName.toLowerCase(Locale.ROOT).endsWith(".mrpack")) {
    692|             Path tmp = Files.createTempFile("autoplug-mrpack-", ".mrpack");
```
## S005 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/ui/PackContentPanel.java:904
```
    901|                 Map<String, InstalledItem> bySha1 = new LinkedHashMap<>();
    902|                 for (InstalledItem item : snapshot) {
    903|                     if (!item.enabled || !Files.isRegularFile(item.path)) continue;
>>  904|                     String sha1 = computeHash(item.path, "SHA-1");
    905|                     bySha1.put(sha1, item);
    906|                 }
    907|                 JsonObject updates = modrinth.latestUpdatesBySha1(bySha1.keySet(), ver, ldr);
```
## S006 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/ui/PackContentPanel.java:914
```
    911|                     if (!updates.has(currentHash) || !updates.get(currentHash).isJsonObject()) continue;
    912|                     JsonObject latest = updates.getAsJsonObject(currentHash);
    913|                     JsonObject file = pickPrimaryFile(latest);
>>  914|                     String latestSha1 = hashField(file, "sha1");
    915|                     if (!latestSha1.isEmpty() && !latestSha1.equalsIgnoreCase(currentHash)) {
    916|                         foundUpdates.put(e.getValue().path, str(latest, "version_number"));
    917|                     }
```
## S007 | QMIG-R05 MD5 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/utils/UtilsCrypto.java:51
```
     48|      */
     49|     public static String fastMD5(File file) {
     50|         try (FileInputStream in = new FileInputStream(file)) {
>>   51|             return calculateFileHash(in.getChannel(), getMD5Digest());
     52|         } catch (IOException e) {
     53|             return null;
     54|         }
```
## S008 | QMIG-R05 MD5 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/utils/UtilsCrypto.java:186
```
    183|     }
    184| 
    185|     public static byte[] createCipherBytes(String key, int bitsNeeded) {
>>  186|         String word = calculateMD5Hash(key.getBytes(StandardCharsets.UTF_8));
    187|         return word.substring(0, bitsNeeded / 8).getBytes(StandardCharsets.UTF_8);
    188|     }
    189| 
```
## S009 | QMIG-R04 SHA-1 | Osiris-Team/AutoPlug-Client :: src/main/java/com/osiris/autoplug/client/worlds/MinecraftServerInstaller.java:131
```
    128|             if (!details.getAsJsonObject("downloads").has("server")) throw new IOException("This version has no dedicated server download");
    129|             JsonObject server = details.getAsJsonObject("downloads").getAsJsonObject("server");
    130|             download(server.get("url").getAsString(), output);
>>  131|             String expected = server.get("sha1").getAsString();
    132|             if (!expected.equalsIgnoreCase(sha1(output))) { Files.deleteIfExists(output); throw new IOException("Server download checksum mismatch"); }
    133|         } else if (software.equals("fabric") && profile.getLoaderVersion() != null && !profile.getLoaderVersion().isEmpty()) {
    134|             JsonArray installers = json("https://meta.fabricmc.net/v2/versions/installer").getAsJsonArray();
```
## S010 | QMIG-R05 MD5 | Osiris-Team/AutoPlug-Client :: src/main/java/io/github/projectunified/mcserverupdater/updater/SpongeUpdater.java:125
```
    122|             if (jarInfo == null) {
    123|                 return null;
    124|             }
>>  125|             return jarInfo.getString("md5");
    126|         } catch (Exception e) {
    127|             debug("Failed to get checksum for Sponge download", e);
    128|             return null;
```
## S011 | QMIG-R05 MD5 | SEMOSS/Semoss :: src/prerna/io/connector/couch/CouchUtil.java:212
```
    209| 
    210| 		String eTag = null;
    211| 		try {
>>  212| 			eTag = new String(Base64.encodeBase64(MessageDigest.getInstance("MD5").digest(attachmentBytes)));
    213| 		} catch (NoSuchAlgorithmException e) {
    214| 			classLogger.error("Error building byte digest", e);
    215| 		}
```
## S012 | QMIG-R08 RSA (legacy API) | SEMOSS/Semoss :: src/prerna/io/connector/github/GitHubAppClient.java:642
```
    639| 		String payload = b64.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
    640| 		String signingInput = header + "." + payload;
    641| 
>>  642| 		Signature signer = Signature.getInstance("SHA256withRSA");
    643| 		signer.initSign(loadPrivateKey(privateKeyPem));
    644| 		signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
    645| 		String signature = b64.encodeToString(signer.sign());
```
## S013 | QMIG-R12 AES-CBC | SEMOSS/Semoss :: src/prerna/io/connector/secrets/SecretsUtility.java:139
```
    136| 			SecretKeySpec secretKey = new SecretKeySpec(tmp.getEncoded(), "AES");
    137| 
    138| 			cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
>>  139| 			cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivspec);
    140| 		} catch (NoSuchAlgorithmException | InvalidKeyException | InvalidAlgorithmParameterException
    141| 				| NoSuchPaddingException | InvalidKeySpecException e1) {
    142| 			classLogger.error("Unable to build the encryption cipher for insight {} in project {}.", insightId,
```
## S014 | QMIG-R12 AES-CBC | SEMOSS/Semoss :: src/prerna/io/connector/secrets/SecretsUtility.java:181
```
    178| 			SecretKey tmp = factory.generateSecret(spec);
    179| 			SecretKeySpec secretKey = new SecretKeySpec(tmp.getEncoded(), "AES");
    180| 
>>  181| 			cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
    182| 			cipher.init(Cipher.DECRYPT_MODE, secretKey, ivspec);
    183| 		} catch (NoSuchAlgorithmException | InvalidKeyException | InvalidAlgorithmParameterException
    184| 				| NoSuchPaddingException | InvalidKeySpecException e1) {
```
## S015 | QMIG-R12 AES-CBC | SEMOSS/Semoss :: src/prerna/io/connector/secrets/SecretsUtility.java:182
```
    179| 			SecretKeySpec secretKey = new SecretKeySpec(tmp.getEncoded(), "AES");
    180| 
    181| 			cipher = Cipher.getInstance("AES/CBC/PKCS5PADDING");
>>  182| 			cipher.init(Cipher.DECRYPT_MODE, secretKey, ivspec);
    183| 		} catch (NoSuchAlgorithmException | InvalidKeyException | InvalidAlgorithmParameterException
    184| 				| NoSuchPaddingException | InvalidKeySpecException e1) {
    185| 			classLogger.error("Unable to build the decryption cipher for insight {} in project {}.", insightId,
```
## S016 | QMIG-R10 ECDSA (legacy API) | SEMOSS/Semoss :: src/prerna/project/impl/PrivateKeyJwtTokenProvider.java:164
```
    161| 			JWSSigner signer;
    162| 			if (key instanceof ECPrivateKey ec && Curve.P_256.equals(Curve.forECParameterSpec(ec.getParams()))) {
    163| 				algorithm = JWSAlgorithm.ES256;
>>  164| 				signer = new ECDSASigner(ec);
    165| 			} else if (key instanceof RSAPrivateKey rsa && rsa.getModulus().bitLength() >= 2048) {
    166| 				algorithm = JWSAlgorithm.RS256;
    167| 				signer = new RSASSASigner(rsa);
```
## S017 | QMIG-R08 RSA (legacy API) | SEMOSS/Semoss :: src/prerna/util/k8s/PemKeys.java:75
```
     72| 
     73| 	private static final Pattern BLOCK = Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \\1-----",
     74| 			Pattern.DOTALL);
>>   75| 	private static final List<String> KEY_ALGORITHMS = List.of("EC", "RSA", "Ed25519");
     76| 
     77| 	private PemKeys() {
     78| 	}
```
## S018 | QMIG-R09 EC (legacy API) | SEMOSS/Semoss :: src/prerna/util/sandbox/NonoProxyCa.java:112
```
    109| 			return new Material(cert, key);
    110| 		}
    111| 		try {
>>  112| 			KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    113| 			kpg.initialize(new ECGenParameterSpec("secp256r1"));
    114| 			KeyPair kp = kpg.generateKeyPair();
    115| 			byte[] certDer = selfSignedCa(kp, now.minus(Duration.ofHours(1)),
```
## S019 | QMIG-R02 ECDSA-P256 | SEMOSS/Semoss :: src/prerna/util/sandbox/NonoProxyCa.java:113
```
    110| 		}
    111| 		try {
    112| 			KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
>>  113| 			kpg.initialize(new ECGenParameterSpec("secp256r1"));
    114| 			KeyPair kp = kpg.generateKeyPair();
    115| 			byte[] certDer = selfSignedCa(kp, now.minus(Duration.ofHours(1)),
    116| 					now.plus(Duration.ofDays(VALIDITY_DAYS)));
```
## S020 | QMIG-R10 ECDSA (legacy API) | SEMOSS/Semoss :: src/prerna/util/sandbox/NonoProxyCa.java:155
```
    152| 						seq(oid("2.5.29.14"), der(0x04, der(0x04, ski)))));
    153| 		byte[] tbs = seq(der(0xA0, der(0x02, new byte[] { 0x02 })), serial, sigAlg, name, validity, name, spki,
    154| 				extensions);
>>  155| 		Signature sig = Signature.getInstance("SHA256withECDSA");
    156| 		sig.initSign(kp.getPrivate());
    157| 		sig.update(tbs);
    158| 		byte[] signature = sig.sign();
```
## S021 | QMIG-R08 RSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/models/key_info.py:29
```
     26| 
     27| 
     28| class KeyAlgorithm(StrEnum):
>>   29|     RSA = "RSA"
     30|     DSA = "DSA"
     31|     ECDSA = "ECDSA"
     32|     EDDSA = "EDDSA"
```
## S022 | QMIG-R10 ECDSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/models/key_info.py:31
```
     28| class KeyAlgorithm(StrEnum):
     29|     RSA = "RSA"
     30|     DSA = "DSA"
>>   31|     ECDSA = "ECDSA"
     32|     EDDSA = "EDDSA"
     33|     ECDH = "ECDH"
     34|     UNKNOWN = "UNKNOWN"
```
## S023 | QMIG-R08 RSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/gpg_parsing.py:52
```
     49| # GnuPG numeric algorithm IDs → our enum (doc/DETAILS):
     50| # 1=RSA, 17=DSA, 18=ECDH, 19=ECDSA, 22=EdDSA.
     51| _ALGORITHM_MAP: dict[str, KeyAlgorithm] = {
>>   52|     "1": KeyAlgorithm.RSA,
     53|     "17": KeyAlgorithm.DSA,
     54|     "18": KeyAlgorithm.ECDH,
     55|     "19": KeyAlgorithm.ECDSA,
```
## S024 | QMIG-R10 ECDSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/gpg_parsing.py:55
```
     52|     "1": KeyAlgorithm.RSA,
     53|     "17": KeyAlgorithm.DSA,
     54|     "18": KeyAlgorithm.ECDH,
>>   55|     "19": KeyAlgorithm.ECDSA,
     56|     "22": KeyAlgorithm.EDDSA,
     57| }
     58| 
```
## S025 | QMIG-R08 RSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/gpg_service.py:464
```
    461| 
    462|         if algorithm is KeyAlgorithm.EDDSA:
    463|             quick_args = ["--quick-generate-key", f"{name} <{email}>", "future-default", "default", expiry]
>>  464|         elif algorithm is KeyAlgorithm.RSA:
    465|             quick_args = ["--quick-generate-key", f"{name} <{email}>", f"rsa{length}", "default", expiry]
    466|         else:
    467|             raise GPGValidationError(f"key generation not supported for {algorithm}")
```
## S026 | QMIG-R08 RSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/message_service.py:200
```
    197|             raise ValueError("cannot encrypt to an expired recipient key")
    198|         if key.algorithm in (KeyAlgorithm.DSA, KeyAlgorithm.UNKNOWN):
    199|             raise ValueError("cannot encrypt to an unsupported recipient key algorithm")
>>  200|         if key.algorithm is KeyAlgorithm.RSA and key.length < 2048:
    201|             raise ValueError("cannot encrypt to an RSA key below 2048 bits")
    202|         if key.trust in (TrustLevel.UNKNOWN, TrustLevel.NEVER) and not trust_confirmed:
    203|             raise ValueError("recipient trust must be confirmed before encryption")
```
## S027 | QMIG-R08 RSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/validation.py:35
```
     32| 
     33| # Allowed key lengths per algorithm.
     34| _ALLOWED_KEY_LENGTHS: Final[dict[KeyAlgorithm, frozenset[int]]] = {
>>   35|     KeyAlgorithm.RSA: frozenset({2048, 3072, 4096}),
     36|     KeyAlgorithm.ECDSA: frozenset({256, 384, 521}),
     37|     KeyAlgorithm.EDDSA: frozenset({255}),
     38|     KeyAlgorithm.ECDH: frozenset({255}),
```
## S028 | QMIG-R10 ECDSA (legacy API) | arn-c0de/GPG-Meister :: src/gpg_meister/services/validation.py:36
```
     33| # Allowed key lengths per algorithm.
     34| _ALLOWED_KEY_LENGTHS: Final[dict[KeyAlgorithm, frozenset[int]]] = {
     35|     KeyAlgorithm.RSA: frozenset({2048, 3072, 4096}),
>>   36|     KeyAlgorithm.ECDSA: frozenset({256, 384, 521}),
     37|     KeyAlgorithm.EDDSA: frozenset({255}),
     38|     KeyAlgorithm.ECDH: frozenset({255}),
     39| }
```
## S029 | QMIG-R05 MD5 | bitdust-io/devel :: bitdust/access/groups.py:162
```
    159|     else:
    160|         while True:
    161|             random_sample = os.urandom(24)
>>  162|             group_alias = 'group_%s' % strng.to_text(key.HashMD5(random_sample, hexdigest=True))
    163|             group_key_id = my_keys.make_key_id(alias=group_alias, creator_glob_id=creator_id)
    164|             if my_keys.is_key_registered(group_key_id):
    165|                 continue
```
## S030 | QMIG-R08 RSA (legacy API) | bitdust-io/devel :: bitdust/crypt/rsa_key.py:98
```
     95|     def generate(self, bits):
     96|         if self.keyObject:
     97|             raise ValueError('key object already exist')
>>   98|         self.keyObject = RSA.generate(bits)
     99|         return True
    100| 
    101|     def isPublic(self):
```
## S031 | QMIG-R04 SHA-1 | bitdust-io/devel :: bitdust/interface/encrypted_web_socket.py:453
```
    450|         confirmation_code = cipher.generate_secret_text(32)
    451|         server_public_key = self.device_key_object.toPublicString()
    452|         server_public_key_base = strng.to_bin(server_public_key + '-' + confirmation_code)
>>  453|         hashed_server_public_key_base = hashes.sha1(server_public_key_base)
    454|         if _Debug:
    455|             lg.args(_DebugLevel, confirmation_code=confirmation_code)
    456|         # TODO: consider encrypting server public key and confirmation code with client public key
```
## S032 | QMIG-R05 MD5 | bitdust-io/devel :: bitdust/lib/txws.py:170
```
    167| 
    168|     nonce = pack('>II8s', first, second, six.b(challenge))
    169| 
>>  170|     return md5(nonce).digest()
    171| 
    172| 
    173| def make_accept(key):
```
## S033 | QMIG-R08 RSA (legacy API) | bitdust-io/devel :: bitdust_forks/Bismuth/bismuthclient/bismuthmultiwallet.py:84
```
     81|                 info['address'] = content['Address']  # Warning case change!!!
     82|                 try:
     83|                     # This is a validity check, will break if not a proper rsa key
>>   84|                     key = RSA.importKey(content['Private Key'])
     85|                     info['encrypted'] = False
     86|                 except:  # encrypted
     87|                     info['encrypted'] = True
```
## S034 | QMIG-R08 RSA (legacy API) | bitdust-io/devel :: bitdust_forks/Bismuth/genesis.py:45
```
     42|         f.write('{}\n'.format(address))
     43| 
     44| # import keys
>>   45| key = RSA.importKey(open('privkey.der').read())
     46| public_key = key.publickey()
     47| private_key_readable = str(key.exportKey().decode('utf-8'))
     48| public_key_readable = str(key.publickey().exportKey().decode('utf-8'))
```
## S035 | QMIG-R08 RSA (legacy API) | bitdust-io/devel :: bitdust_forks/Bismuth/optipoolware.py:471
```
    468| class MyTCPHandler(socketserver.BaseRequestHandler):
    469|     def handle(self):
    470|         global new_diff
>>  471|         key = RSA.importKey(private_key_readable)
    472| 
    473|         self.allow_reuse_address = True
    474| 
```
## S036 | QMIG-R05 MD5 | bitdust-io/devel :: bitdust_forks/CodernityDB3/hash_index.py:237
```
    234|             key = str(key)
    235|         if isinstance(key, six.text_type):
    236|             key = key.encode()
>>  237|         pos = abs(int(hashlib.md5(key).hexdigest(), 16) & self.hash_lim) * self.bucket_line_size + self._start_ind
    238|         # pos = abs(hash(key) & self.hash_lim) * self.bucket_line_size + self._start_ind
    239|         # print('IU_HashIndex._calculate_position hash_lim=%r bucket_line_size=%r _start_ind=%r  %r -> %r' % (
    240|         #     self.hash_lim, self.bucket_line_size, self._start_ind, key, pos))
```
## S037 | QMIG-R05 MD5 | bitdust-io/devel :: bitdust_forks/parallelp/pp/pptransport.py:95
```
     92|     rcache = {}
     93| 
     94|     def hash(self, msg):
>>   95|         return md5_new(msg).hexdigest()
     96| 
     97|     def csend(self, msg):
     98|         hash1 = self.hash(msg)
```
## S038 | QMIG-R04 SHA-1 | bitdust-io/devel :: regress/lib/hashes.py:82
```
     79|     #     _CryptoLog = os.environ.get('CRYPTO_LOG') == '1'
     80|     if not strng.is_bin(inp):
     81|         raise ValueError('input must by byte string')
>>   82|     h = SHA1.new(inp)
     83|     if _Debug:
     84|         if _CryptoLog:
     85|             print('sha1 hexdigest:', h.hexdigest())
```
## S039 | QMIG-R12 AES-CBC | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/MainActivity.java:279
```
    276|   private void initializeCipherinitVector() {
    277|     /* Initialize the Cipher */
    278|     try {
>>  279|         cipher = Cipher.getInstance("AES/CBC/NoPadding");
    280|     } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
    281|         e.printStackTrace();
    282|     }
```
## S040 | QMIG-R12 AES-CBC | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/MainActivity.java:612
```
    609|   }
    610| 
    611|   public String decrypt(byte[] encryptedData) throws Exception {
>>  612|     Cipher decryptionCipher = Cipher.getInstance("AES/CBC/NoPadding");    
    613|     byte[] ivSpec = new byte[16];
    614|     Arrays.fill(ivSpec, (byte) 0x00);
    615|     IvParameterSpec spec = new IvParameterSpec(ivSpec);
```
## S041 | QMIG-R04 SHA-1 | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:233
```
    230|             keystore.setKeyEntry(alias, privateKey, mSalt.toCharArray(), certificateArr);
    231|             keystore.store(new FileOutputStream(keystoreFile), mSalt.toCharArray());
    232| 
>>  233|             Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA1AndMGF1Padding",
    234|                     getKeystoreProviderName());
    235|             rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey);
    236|             byte[] encryptedBytes = rsaCipher.doFinal(key);
```
## S042 | QMIG-R08 RSA (legacy API) | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:268
```
    265|                         privateKey = (PrivateKey) ks.getKey(alias, mSalt.toCharArray());
    266| 
    267|                         if (privateKey != null) {
>>  268|                             Cipher rsaCipher = Cipher.getInstance(
    269|                                     "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
    270|                                     getKeystoreProviderName());
    271|                             rsaCipher.init(Cipher.DECRYPT_MODE, privateKey);
```
## S043 | QMIG-R04 SHA-1 | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:269
```
    266| 
    267|                         if (privateKey != null) {
    268|                             Cipher rsaCipher = Cipher.getInstance(
>>  269|                                     "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
    270|                                     getKeystoreProviderName());
    271|                             rsaCipher.init(Cipher.DECRYPT_MODE, privateKey);
    272|                             return rsaCipher.doFinal(cipherBytes);
```
## S044 | QMIG-R08 RSA (legacy API) | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:269
```
    266| 
    267|                         if (privateKey != null) {
    268|                             Cipher rsaCipher = Cipher.getInstance(
>>  269|                                     "RSA/ECB/OAEPWithSHA1AndMGF1Padding",
    270|                                     getKeystoreProviderName());
    271|                             rsaCipher.init(Cipher.DECRYPT_MODE, privateKey);
    272|                             return rsaCipher.doFinal(cipherBytes);
```
## S045 | QMIG-R08 RSA (legacy API) | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:292
```
    289|     private KeyPair generateKeyPair() {
    290|         try {
    291|             SecureRandom random = new SecureRandom();
>>  292|             RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(1024,
    293|                     RSAKeyGenParameterSpec.F4);
    294|             KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA",
    295|                     getKeystoreProviderName());
```
## S046 | QMIG-R08 RSA (legacy API) | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:293
```
    290|         try {
    291|             SecureRandom random = new SecureRandom();
    292|             RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(1024,
>>  293|                     RSAKeyGenParameterSpec.F4);
    294|             KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA",
    295|                     getKeystoreProviderName());
    296|             generator.initialize(spec, random);
```
## S047 | QMIG-R08 RSA (legacy API) | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:294
```
    291|             SecureRandom random = new SecureRandom();
    292|             RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(1024,
    293|                     RSAKeyGenParameterSpec.F4);
>>  294|             KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA",
    295|                     getKeystoreProviderName());
    296|             generator.initialize(spec, random);
    297|             return generator.generateKeyPair();
```
## S048 | QMIG-R05 MD5 | boltcard/bolt-nfc-android-app :: android/app/src/main/java/com/lightningnfcapp/SpongyCastleKeystoreHelper.java:408
```
    405| 
    406|         MessageDigest m = null;
    407|         try {
>>  408|             m = MessageDigest.getInstance("MD5");
    409|         } catch (NoSuchAlgorithmException e) {
    410|             e.printStackTrace();
    411|         }
```
## S049 | QMIG-R10 ECDSA (legacy API) | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:310
```
    307|     sslContextFactory.setEndpointIdentificationAlgorithm("https");
    308|     sslContextFactory.setIncludeCipherSuites(
    309|         // TLS 1.2 (subset)
>>  310|         "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    311|         "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    312|         "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    313|         "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
```
## S050 | QMIG-R10 ECDSA (legacy API) | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:311
```
    308|     sslContextFactory.setIncludeCipherSuites(
    309|         // TLS 1.2 (subset)
    310|         "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
>>  311|         "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    312|         "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    313|         "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    314|         "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
```
## S051 | QMIG-R12 AES-CBC | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:313
```
    310|         "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    311|         "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    312|         "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
>>  313|         "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    314|         "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    315|         "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    316|         "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
```
## S052 | QMIG-R12 AES-CBC | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:317
```
    314|         "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    315|         "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    316|         "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
>>  317|         "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    318|         "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    319|         "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    320|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
```
## S053 | QMIG-R12 AES-CBC | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:321
```
    318|         "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    319|         "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    320|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
>>  321|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    322|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    323|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    324|         // TLS 1.3 (subset)
```
## S054 | QMIG-R12 AES-CBC | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:322
```
    319|         "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    320|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    321|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
>>  322|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    323|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    324|         // TLS 1.3 (subset)
    325|         "TLS_AES_256_GCM_SHA384",
```
## S055 | QMIG-R12 AES-CBC | eclipse-scout/scout.rt :: org.eclipse.scout.rt.app/src/main/java/org/eclipse/scout/rt/app/Application.java:323
```
    320|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    321|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    322|         "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
>>  323|         "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    324|         // TLS 1.3 (subset)
    325|         "TLS_AES_256_GCM_SHA384",
    326|         "TLS_AES_128_GCM_SHA256");
```
## S056 | QMIG-R10 ECDSA (legacy API) | eclipse-scout/scout.rt :: org.eclipse.scout.rt.platform/src/main/java/org/eclipse/scout/rt/platform/security/SunSecurityProvider.java:781
```
    778|     // EdDSA with Curve25519 may be used in Java >= 15
    779|     // Also consider XMSS in future releases if available by JDK
    780|     // The Elliptic Curve Digital Signature Algorithm as defined in ANSI X9.62.
>>  781|     return "SHA512withECDSA";
    782|   }
    783| 
    784|   /**
```
## S057 | QMIG-R02 ECDSA-P256 | eclipse-scout/scout.rt :: org.eclipse.scout.rt.platform/src/main/java/org/eclipse/scout/rt/platform/security/SunSecurityProvider.java:810
```
    807|     // Verified with pentest specialist 2023/05: This curve is still ok since the open source version
    808|     // of scout is running with java 11.
    809|     // Once java 15 is the baseline then the Curve25519 and Ed448-Goldilocks will be incorporated.
>>  810|     return "secp256r1"; // aka 'prime256v1', aka 'NIST P-256'
    811|   }
    812| 
    813|   /**
```
## S058 | QMIG-R05 MD5 | eclipse-scout/scout.rt :: org.eclipse.scout.rt.server.commons/src/main/java/org/eclipse/scout/rt/server/commons/servlet/logging/HttpSessionIdLogHelper.java:122
```
    119| 
    120|   protected String getHash(String sessionId) throws NoSuchAlgorithmException {
    121|     MessageDigest messageDigest = null;
>>  122|     messageDigest = MessageDigest.getInstance("MD5");
    123|     return HexUtility.encode(messageDigest.digest(sessionId.getBytes(StandardCharsets.UTF_8)));
    124|   }
    125| 
```
## S059 | QMIG-R12 AES-CBC | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/AttachmentCipherInputStream.java:81
```
     78|       byte[] iv = new byte[BLOCK_SIZE];
     79|       readFully(iv);
     80| 
>>   81|       this.cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
     82|       this.cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(parts[0], "AES"), new IvParameterSpec(iv));
     83| 
     84|       this.done = false;
```
## S060 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/DecryptingPartInputStream.java:192
```
    189|   }
    190| 
    191|   private Mac initializeMac(SecretKeySpec key) throws NoSuchAlgorithmException, InvalidKeyException {
>>  192|     Mac hmac = Mac.getInstance("HmacSHA1");
    193|     hmac.init(key);
    194| 
    195|     return hmac;
```
## S061 | QMIG-R12 AES-CBC | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/DecryptingPartInputStream.java:203
```
    200|           NoSuchAlgorithmException, NoSuchPaddingException, IOException {
    201|     Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    202|     IvParameterSpec iv = readIv(cipher.getBlockSize());
>>  203|     cipher.init(Cipher.DECRYPT_MODE, key, iv);
    204| 
    205|     return cipher;
    206|   }
```
## S062 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecret.java:73
```
     70|     in.readByteArray(macKeyBytes);
     71| 
     72|     this.encryptionKey = new SecretKeySpec(encryptionKeyBytes, "AES");
>>   73|     this.macKey = new SecretKeySpec(macKeyBytes, "HmacSHA1");
     74| 
     75|     // SecretKeySpec does an internal copy in its constructor.
     76|     Arrays.fill(encryptionKeyBytes, (byte) 0x00);
```
## S063 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecretUtil.java:209
```
    206|       save(context, "passphrase_initialized", true);
    207| 
    208|       return new MasterSecret(new SecretKeySpec(encryptionSecret, "AES"),
>>  209|               new SecretKeySpec(macSecret, "HmacSHA1"));
    210|     } catch (GeneralSecurityException e) {
    211|       Log.w(TAG, e);
    212|       return null;
```
## S064 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecretUtil.java:286
```
    283| 
    284|   private static byte[] generateMacSecret() {
    285|     try {
>>  286|       KeyGenerator generator = KeyGenerator.getInstance("HmacSHA1");
    287|       generator.init(160);
    288|       return generator.generateKey().getEncoded();
    289|     } catch (NoSuchAlgorithmException e) {
```
## S065 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecretUtil.java:327
```
    324|   private static SecretKey getKeyFromPassphrase(String passphrase, byte[] salt, int iterations)
    325|           throws GeneralSecurityException {
    326|     PBEKeySpec keyspec = new PBEKeySpec(passphrase.toCharArray(), salt, iterations);
>>  327|     SecretKeyFactory skf = SecretKeyFactory.getInstance("PBEWITHSHA1AND128BITAES-CBC-BC");
    328|     return skf.generateSecret(keyspec);
    329|   }
    330| 
```
## S066 | QMIG-R12 AES-CBC | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/MasterSecretUtil.java:327
```
    324|   private static SecretKey getKeyFromPassphrase(String passphrase, byte[] salt, int iterations)
    325|           throws GeneralSecurityException {
    326|     PBEKeySpec keyspec = new PBEKeySpec(passphrase.toCharArray(), salt, iterations);
>>  327|     SecretKeyFactory skf = SecretKeyFactory.getInstance("PBEWITHSHA1AND128BITAES-CBC-BC");
    328|     return skf.generateSecret(keyspec);
    329|   }
    330| 
```
## S067 | QMIG-R04 SHA-1 | jimvixx/ShortMessageSecure :: app/src/main/java/org/jimvixx/smsecure/crypto/PublicKey.java:87
```
     84| 
     85|   public byte[] getFingerprintBytes() {
     86|     try {
>>   87|       MessageDigest md = MessageDigest.getInstance("SHA-1");
     88|       return md.digest(serialize());
     89|     } catch (NoSuchAlgorithmException nsae) {
     90|       Log.w("LocalKeyPair", nsae);
```
## S068 | QMIG-R12 AES-CBC | jimvixx/ShortMessageSecure :: libs/org.whispersystems.libsignal/java/src/main/java/org/whispersystems/libsignal/SessionCipher.java:417
```
    414| 
    415|   private Cipher getCipher(int mode, SecretKeySpec key, IvParameterSpec iv) {
    416|     try {
>>  417|       Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    418|       cipher.init(mode, key, iv);
    419|       return cipher;
    420|     } catch (NoSuchAlgorithmException | NoSuchPaddingException | java.security.InvalidKeyException |
```
## S069 | QMIG-R04 SHA-1 | krishnakanthb13/password_generator :: src/generators/otp.py:48
```
     45|         
     46|         # Select hash algorithm
     47|         hash_map = {
>>   48|             "SHA1": hashlib.sha1,
     49|             "SHA256": hashlib.sha256,
     50|             "SHA512": hashlib.sha512
     51|         }
```
## S070 | QMIG-R04 SHA-1 | krishnakanthb13/password_generator :: src/generators/otp.py:52
```
     49|             "SHA256": hashlib.sha256,
     50|             "SHA512": hashlib.sha512
     51|         }
>>   52|         hash_func = hash_map.get(algorithm, hashlib.sha1)
     53|         
     54|         # Calculate HMAC
     55|         hmac_hash = hmac.new(secret_bytes, msg, hash_func).digest()
```
## S071 | QMIG-R04 SHA-1 | krishnakanthb13/password_generator :: src/generators/otp.py:73
```
     70|         self,
     71|         digits: int = 6,
     72|         period: int = 30,
>>   73|         algorithm: str = "SHA1"
     74|     ) -> GeneratorResult:
     75|         """
     76|         Generate an OTP secret and current code.
```
## S072 | QMIG-R04 SHA-1 | krishnakanthb13/password_generator :: src/generators/otp.py:90
```
     87|             raise ValueError("Digits must be 6 or 8")
     88|         if period < 15 or period > 120:
     89|             raise ValueError("Period must be between 15 and 120 seconds")
>>   90|         if algorithm not in ["SHA1", "SHA256", "SHA512"]:
     91|             raise ValueError("Algorithm must be SHA1, SHA256, or SHA512")
     92|         
     93|         # Generate raw bytes
```
## S073 | QMIG-R04 SHA-1 | krishnakanthb13/password_generator :: src/generators/otp.py:94
```
     91|             raise ValueError("Algorithm must be SHA1, SHA256, or SHA512")
     92|         
     93|         # Generate raw bytes
>>   94|         byte_lengths = {"SHA1": 20, "SHA256": 32, "SHA512": 64}
     95|         byte_length = byte_lengths[algorithm]
     96|         secret_bytes = secrets.token_bytes(byte_length)
     97|         
```
## S074 | QMIG-R09 EC (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AppleOAuth.java:65
```
     62|     try {
     63|       long now = clock.instant().getEpochSecond();
     64|       var privateKey =
>>   65|           KeyFactory.getInstance("EC")
     66|               .generatePrivate(
     67|                   new PKCS8EncodedKeySpec(
     68|                       Base64.getDecoder()
```
## S075 | QMIG-R10 ECDSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AppleOAuth.java:92
```
     89|                           ISSUER,
     90|                           "sub",
     91|                           client)));
>>   92|       var signer = Signature.getInstance("SHA256withECDSAinP1363Format");
     93|       signer.initSign(privateKey);
     94|       signer.update(unsigned.getBytes(StandardCharsets.US_ASCII));
     95|       return unsigned + "." + base64(signer.sign());
```
## S076 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AppleOAuth.java:284
```
    281|       var modulus = new BigInteger(1, decode((String) jwk.get("n")));
    282|       if (modulus.bitLength() < 2048) throw new InvalidKeyException();
    283|       var publicKey =
>>  284|           KeyFactory.getInstance("RSA")
    285|               .generatePublic(
    286|                   new RSAPublicKeySpec(modulus, new BigInteger(1, decode((String) jwk.get("e")))));
    287|       var verify = Signature.getInstance("SHA256withRSA");
```
## S077 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/AppleOAuth.java:287
```
    284|           KeyFactory.getInstance("RSA")
    285|               .generatePublic(
    286|                   new RSAPublicKeySpec(modulus, new BigInteger(1, decode((String) jwk.get("e")))));
>>  287|       var verify = Signature.getInstance("SHA256withRSA");
    288|       verify.initVerify(publicKey);
    289|       verify.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
    290|       if (!verify.verify(decode(parts[2]))) throw new SignatureException();
```
## S078 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/JsonWebToken.java:371
```
    368|       case "RS384" -> Signature.getInstance("SHA384withRSA");
    369|       case "RS512" -> Signature.getInstance("SHA512withRSA");
    370|       case "PS256" -> {
>>  371|         var s = Signature.getInstance("RSASSA-PSS");
    372|         s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
    373|         yield s;
    374|       }
```
## S079 | QMIG-R10 ECDSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/JsonWebToken.java:385
```
    382|         s.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
    383|         yield s;
    384|       }
>>  385|       case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
    386|       case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
    387|       case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
    388|       default -> throw new IllegalArgumentException("Unsupported algorithm: " + alg);
```
## S080 | QMIG-R10 ECDSA (legacy API) | molecule-dev/molecule :: java/core/src/main/java/dev/molecule/JsonWebToken.java:387
```
    384|       }
    385|       case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
    386|       case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
>>  387|       case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
    388|       default -> throw new IllegalArgumentException("Unsupported algorithm: " + alg);
    389|     };
    390|   }
```
## S081 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/RsaSessionTokens.java:65
```
     62|     }
     63|     if (privatePem == null) privatePem = Files.readString(dir.resolve("jwt_private_key.pem"));
     64|     if (publicPem == null) publicPem = Files.readString(dir.resolve("jwt_public_key.pem"));
>>   65|     var factory = KeyFactory.getInstance("RSA");
     66|     return new RsaSessionTokens(
     67|         new KeyPair(
     68|             factory.generatePublic(new X509EncodedKeySpec(pem(publicPem, "PUBLIC"))),
```
## S082 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/RsaSessionTokens.java:92
```
     89|     try {
     90|       var header = JSON.createObjectNode().put("alg", "RS256").put("typ", "JWT");
     91|       String data = encode(header) + "." + encode(claims);
>>   92|       var signature = Signature.getInstance("SHA256withRSA");
     93|       signature.initSign(signing);
     94|       signature.update(data.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
     95|       return data + "." + ENCODE.encodeToString(signature.sign());
```
## S083 | QMIG-R08 RSA (legacy API) | molecule-dev/molecule :: java/spring-boot/src/main/java/dev/molecule/SesInbound.java:143
```
    140|     var algorithm =
    141|         switch (n.get("SignatureVersion").asText()) {
    142|           case "2" -> "SHA256withRSA";
>>  143|           case "1" -> "SHA1withRSA";
    144|           default -> null;
    145|         };
    146|     if (algorithm == null) return false;
```
## S084 | QMIG-R04 SHA-1 | mr-grj/ciphermoth :: backend/helpers.py:840
```
    837|     """
    838|     key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    839|     counter = int(time.time() if now is None else now) // period
>>  840|     digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    841|     offset = digest[-1] & 0x0F
    842|     code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    843|     return str(code % (10**digits)).zfill(digits)
```
## S085 | QMIG-R01 RSA-2048 | mr-grj/ciphermoth :: desktop/harness/update.py:36
```
     33| 
     34| 
     35| def certificate(root):
>>   36|     key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
     37|     name = x509.Name(
     38|         [x509.NameAttribute(NameOID.COMMON_NAME, "CipherMoth disposable updater test")]
     39|     )
```
## S086 | QMIG-R04 SHA-1 | muc111/OTRv4Plus :: android_bridge/avatar.py:481
```
    478|     def set_own(self, jid: str, png: bytes) -> Avatar:
    479|         """Our own avatar, after the same checks as anybody's."""
    480|         w, h, rgba = decode_png(png)
>>  481|         avatar = Avatar(hashlib.sha1(bytes(png), usedforsecurity=False).hexdigest(),
    482|                         w, h, rgba)
    483|         self._store(self._key(jid), avatar)
    484|         return avatar
```
## S087 | QMIG-R04 SHA-1 | muc111/OTRv4Plus :: android_bridge/server_proof.py:42
```
     39| #: a server to write its own text into a report, or for a caller to leave a
     40| #: secret.
     41| MECHANISMS = frozenset({
>>   42|     "SCRAM-SHA-1", "SCRAM-SHA-1-PLUS", "SCRAM-SHA-256", "SCRAM-SHA-256-PLUS",
     43|     "SCRAM-SHA-512", "SCRAM-SHA-512-PLUS", "SCRAM-SHA3-512",
     44|     "SCRAM-SHA3-512-PLUS", "PLAIN", "LOGIN", "EXTERNAL", "ANONYMOUS",
     45|     "DIGEST-MD5", "CRAM-MD5", "GSSAPI", "GS2-KRB5", "NTLM", "OAUTHBEARER",
```
## S088 | QMIG-R04 SHA-1 | muc111/OTRv4Plus :: android_bridge/transport.py:342
```
    339| SCRAM_ONLY = frozenset({
    340|     "SCRAM-SHA-512-PLUS", "SCRAM-SHA-512",
    341|     "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256",
>>  342|     "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1",
    343| })
    344| 
    345| 
```
## S089 | QMIG-R04 SHA-1 | muc111/OTRv4Plus :: android_bridge/transport_avatar.py:173
```
    170|         import hashlib
    171|         plugin = self._client.plugin["xep_0084"]
    172|         # XEP-0084: the id IS the SHA-1 of the image -- a name, not security.
>>  173|         avatar_id = hashlib.sha1(png, usedforsecurity=False).hexdigest()
    174|         try:
    175|             await plugin.publish_avatar(png, timeout=AVATAR_TIMEOUT)
    176|             await plugin.publish_avatar_metadata(
```
## S090 | QMIG-R04 SHA-1 | muc111/OTRv4Plus :: client/otrv4plus_xmpp.py:3329
```
   3326| SCRAM_ONLY = frozenset({
   3327|     "SCRAM-SHA-512-PLUS", "SCRAM-SHA-512",
   3328|     "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256",
>> 3329|     "SCRAM-SHA-1-PLUS", "SCRAM-SHA-1",
   3330| })
   3331| 
   3332| 
```
## S091 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: native/tools/check_lifecycle.py:44
```
     41|                         "issuer": "Synthetic",
     42|                         "account": "synthetic",
     43|                         "secret": "AA",
>>   44|                         "algorithm": "SHA1",
     45|                         "digits": 6,
     46|                         "period": 30,
     47|                     }
```
## S092 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/app/add_account.py:26
```
     23| ) -> ParsedOtpauth:
     24|     if not issuer.strip() or not name.strip():
     25|         raise ValueError("Enter a service and account name.")
>>   26|     if algorithm not in ("SHA1", "SHA256", "SHA512") or digits not in (6, 7, 8):
     27|         raise ValueError("Choose supported TOTP parameters.")
     28|     if not period.isascii() or not period.isdecimal():
     29|         raise ValueError("Enter a positive period in seconds.")
```
## S093 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/entry_service.py:69
```
     66|         raise ValueError("Issuer parameter conflicts with the label prefix")
     67|     issuer = url_issuer or prefix or (label if ":" not in path else "Unknown")
     68| 
>>   69|     algorithm = query.get("algorithm", ["SHA1"])[0].upper()
     70|     if algorithm not in ("SHA1", "SHA256", "SHA512"):
     71|         raise ValueError("Unsupported algorithm (expected SHA1, SHA256 or SHA512)")
     72|     digits = query.get("digits", ["6"])[0]
```
## S094 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/totp/generator.py:16
```
     13|     timestamp: int | None = None,
     14|     digits: int = 6,
     15|     period: int = 30,
>>   16|     algorithm: str = "SHA1",
     17| ) -> str:
     18|     """Generate a TOTP code.
     19| 
```
## S095 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/totp/generator.py:40
```
     37|     key = decode_base32(secret)
     38| 
     39|     algo = algorithm.casefold()
>>   40|     if algo == "sha1":
     41|         digestmod = hashlib.sha1
     42|     elif algo == "sha256":
     43|         digestmod = hashlib.sha256
```
## S096 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/totp/generator.py:41
```
     38| 
     39|     algo = algorithm.casefold()
     40|     if algo == "sha1":
>>   41|         digestmod = hashlib.sha1
     42|     elif algo == "sha256":
     43|         digestmod = hashlib.sha256
     44|     elif algo == "sha512":
```
## S097 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/transfer/protocol/codec.py:267
```
    264|         if type(digits) is not int or type(period) is not int:
    265|             reject(ErrorCode.INVALID_ACCOUNT)
    266|         if (
>>  267|             algorithm not in {"SHA1", "SHA256", "SHA512"}
    268|             or digits not in {6, 8}
    269|             or not 1 <= period <= 86400
    270|         ):
```
## S098 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/ui_textual/transfer_screen.py:86
```
     83|                     id="transfer-uri",
     84|                 )
     85|                 yield Select(
>>   86|                     [("SHA1", "SHA1"), ("SHA256", "SHA256"), ("SHA512", "SHA512")],
     87|                     value="SHA1",
     88|                     allow_blank=False,
     89|                     id="transfer-algorithm",
```
## S099 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/ui_textual/transfer_screen.py:87
```
     84|                 )
     85|                 yield Select(
     86|                     [("SHA1", "SHA1"), ("SHA256", "SHA256"), ("SHA512", "SHA512")],
>>   87|                     value="SHA1",
     88|                     allow_blank=False,
     89|                     id="transfer-algorithm",
     90|                 )
```
## S100 | QMIG-R04 SHA-1 | wrogistefan/desktop-2fa :: src/desktop_2fa/vault/models.py:29
```
     26|     secret: str = Field(...)
     27|     digits: Literal[6, 7, 8] = 6
     28|     period: int = 30
>>   29|     algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
     30| 
     31|     @field_validator("secret")
     32|     @classmethod
```
