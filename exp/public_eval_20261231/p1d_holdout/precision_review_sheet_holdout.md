# Precision review sheet (p1d holdout) — seed 20270101, population 474, sample 100

## S001 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkRequest.java:334
```
    331|         headers.put("X-Ladon", Base64.getEncoder().encodeToString(SdkWire.be32(nextLadon)));
    332|         headers.put("X-Gorgon", SdkSigner.gorgon(query, body, seconds, randoms.gorgonNonce, Arrays.copyOf(message.prefix, 2)));
    333|         headers.put("X-Helios", PlayerSigner.ladon(seconds, SdkSigner.LICENSE, 8662L, randoms.helios)); headers.put("X-Medusa", medusa);
>>  334|         headers.put("X-SS-STUB", DanmakuSigner.hex(DanmakuSigner.md5(body)).toUpperCase(Locale.ROOT)); headers.put("X-VC-Bdturing-SDK-Version", "4.0.3.cn");
    335|         headers.put("X-TT-Trace-ID", "00-" + DanmakuSigner.hex(randoms.traceA) + "-" + DanmakuSigner.hex(randoms.traceB) + "-01");
    336|         headers.put("User-Agent", "com.phoenix.read/74332 (Linux; U; Android " + params.get("os_version") + "; zh_CN; " + params.get("device_type")
    337|             + "; Cronet/TTNetVersion:8d40f833_2026-03-03)");
```
## S002 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkSigner.java:80
```
     77|     /** V5 Gorgon over the exact encoded query and body; `flags` are the first two bytes of the context prefix. */
     78|     static String gorgon(byte[] query, byte[] body, int seconds, int nonce, byte[] flags) {
     79|         if (flags == null || flags.length != 2 || nonce < 0 || nonce >= 1 << 16) throw new IllegalArgumentException("SDK Gorgon 参数无效");
>>   80|         byte[] payload = SdkWire.join(Arrays.copyOf(md5(query), 4), body.length > 0 ? Arrays.copyOf(md5(body), 4) : new byte[4],
     81|             new byte[4], DanmakuSigner.unhex("00030a04"), SdkWire.be32(seconds));
     82|         byte[] key = {(byte) 0x4a, flags[0], (byte) 0x16, (byte) (nonce >> 8), (byte) 0x47, (byte) 0x6c, flags[1], (byte) nonce};
     83|         SdkWire.rc4(key, payload);
```
## S003 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/OfficialAccountVault.java:107
```
    104|         byte[] macKey = Arrays.copyOfRange(material, 32, 64);
    105|         byte[] expected = computeMac(macKey, aad, iv, ct);
    106|         if (!MessageDigest.isEqual(expected, tag)) throw new BadPaddingException("官方账号凭据校验失败");
>>  107|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    108|         cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
    109|         return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
    110|     }
```
## S004 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/PlaybackSignerV5.java:107
```
    104|     private static byte[] le64(long value) { return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array(); }
    105|     private static byte[] be32(long value) { return ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt((int) value).array(); }
    106|     private static byte[] md5(byte[] value) {
>>  107|         try { return MessageDigest.getInstance("MD5").digest(value); } catch (Exception impossible) { throw new IllegalStateException(impossible); }
    108|     }
    109|     private static byte[] sha256(byte[] value) {
    110|         try { return MessageDigest.getInstance("SHA-256").digest(value); } catch (Exception impossible) { throw new IllegalStateException(impossible); }
```
## S005 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/ldap/listener/SelfSignedCertificateGenerator.java:231
```
    228|     argList.add(yesterdayTimeStamp);
    229| 
    230|     argList.add("--key-algorithm");
>>  231|     argList.add("RSA");
    232| 
    233|     argList.add("--key-size-bits");
    234|     argList.add("2048");
```
## S006 | QMIG-R05 MD5 | dhondta/python-codext :: src/codext/hashing/cryptvariants.py:64
```
     61| 
     62| def _raw_sun_md5(secret, rounds, config):
     63|     """ Compute the Sun MD5 crypt digest of the secret, salted with the config string, over 4096 + rounds rounds. """
>>   64|     result = hashlib.md5(secret + config).digest()
     65|     xr0, xr1, yr0, yr1 = _XY_ROUNDS
     66|     for rnd in range(4096 + max(rounds, 0)):
     67|         rval = result.__getitem__
```
## S007 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/ManageCertificates.java:6747
```
   6744|     }
   6745| 
   6746|     if ((keyAlgorithmIdentifier != null) &&
>> 6747|         (keyAlgorithmIdentifier != PublicKeyAlgorithmIdentifier.RSA) &&
   6748|         (keySizeBits == null))
   6749|     {
   6750|       wrapErr(0, WRAP_COLUMN,
```
## S008 | QMIG-R05 MD5 | mathiasertl/django-ca :: devscripts/recreate_fixtures_helpers.py:208
```
    205|         "csr_filename": False,
    206|         "serial": cert.serial,
    207|         "subject": [{"oid": attr.oid.dotted_string, "value": attr.value} for attr in cert.subject],
>>  208|         "md5": cert.get_fingerprint(hashes.MD5()),
    209|         "sha1": cert.get_fingerprint(hashes.SHA1()),
    210|         "sha256": cert.get_fingerprint(hashes.SHA256()),
    211|         "sha512": cert.get_fingerprint(hashes.SHA512()),
```
## S009 | QMIG-R09 EC (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/NamedCurve.java:128
```
    125|   /**
    126|    * The secP256k1 curve.
    127|    */
>>  128|   SECP256K1("1.3.132.0.10", "secP256k1"),
    129| 
    130| 
    131| 
```
## S010 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/AccountSigner.java:193
```
    190|         System.arraycopy(randomLe, 0, data, 0, 4);
    191|         data[4] = '8'; data[5] = '6'; data[6] = '6'; data[7] = '2';
    192|         byte[] digest = null;
>>  193|         try { digest = md5(data); } catch (Exception impossible) { }
    194|         // Upstream reads the HEX TEXT of the digest as ASCII bytes, not the raw digest.
    195|         byte[] ascii = DanmakuSigner.hex(digest).getBytes(StandardCharsets.US_ASCII);
    196|         long[] words = new long[4];
```
## S011 | QMIG-R05 MD5 | GianisTsol/python-p2p :: pythonp2p/file_transfer.py:21
```
     18|         return str(hasher.hexdigest())
     19| 
     20|     def hashFile(self, filepath):
>>   21|         hasher = hashlib.md5()
     22|         try:
     23|             with open(filepath, "rb") as afile:
     24|                 buf = afile.read()
```
## S012 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/PlaybackSignerV5.java:462
```
    459|     }
    460|     static byte[] medusaPlaintext(String url, byte[] body, long ts, Map<String, String> who, int field21, boolean realDevice, String flagsMode) {
    461|         String query = url.substring(url.indexOf('?') + 1);
>>  462|         byte[] bodyMd5 = body != null ? md5(body) : new byte[16];
    463|         byte[] querySm3 = DanmakuSigner.sm3(query.getBytes(StandardCharsets.UTF_8));
    464|         byte[] f13 = hashF13(querySm3, bodyMd5, ts);
    465|         byte[] flags = flagsFor(flagsMode);
```
## S013 | QMIG-R04 SHA-1 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/util/RsaCryptoUtil.java:115
```
    112|   public static String decryptOAEP(String ciphertext, PrivateKey privateKey)
    113|     throws BadPaddingException {
    114|     try {
>>  115|       Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
    116|       cipher.init(Cipher.DECRYPT_MODE, privateKey);
    117| 
    118|       byte[] data = Base64.getDecoder().decode(ciphertext);
```
## S014 | QMIG-R08 RSA (legacy API) | m32/endesive :: endesive/signer.py:439
```
    436|         elif self.pss:
    437|             signer["signature_algorithm"] = algos.SignedDigestAlgorithm(
    438|                 {
>>  439|                     "algorithm": "rsassa_pss",
    440|                     "parameters": algos.RSASSAPSSParams(
    441|                         {
    442|                             "hash_algorithm": algos.DigestAlgorithm(
```
## S015 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkSigner.java:70
```
     67| 
     68|     /** The 20-byte body proof a signed request carries: the core's 16 bytes and their checksum. */
     69|     static byte[] proof(byte[] query, byte[] body, int seconds, Core core) throws Exception {
>>   70|         byte[] queryHash = DanmakuSigner.sm3(query), bodyHash = body.length > 0 ? DanmakuSigner.md5(body) : new byte[16];
     71|         int mode = selector(queryHash, bodyHash, seconds) & 15;
     72|         byte[] prefix = core.digest(SdkWire.join(queryHash, bodyHash, SdkWire.le32(seconds)), mode, seconds);
     73|         if (prefix == null || prefix.length != 16) throw new IOException("SDK 摘要结果无效");
```
## S016 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/util/SASLUtils.java:736
```
    733|     else if (mech.equalsIgnoreCase(
    734|                   DIGESTMD5BindRequest.DIGESTMD5_MECHANISM_NAME))
    735|     {
>>  736|       return createDIGESTMD5BindRequest(password, promptForPassword, tool,
    737|            optionsMap, controls);
    738|     }
    739|     else if (mech.equalsIgnoreCase(EXTERNALBindRequest.EXTERNAL_MECHANISM_NAME))
```
## S017 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/api/impl/WxCpMeetingServiceImpl.java:1672
```
   1669|     JsonObject body = meetingRequest(meetingId);
   1670|     checkLayoutItems(images, 7, defaultOrder);
   1671|     for (WxCpMeetingBackgroundImage image : images) {
>> 1672|       if (image == null || StringUtils.isBlank(image.getImageUrl()) || image.getImageMd5() == null
   1673|         || !image.getImageMd5().matches("[a-fA-F0-9]{32}")) {
   1674|         throw new IllegalArgumentException("请提供图片地址及32位十六进制MD5");
   1675|       }
```
## S018 | QMIG-R05 MD5 | dhondta/python-codext :: src/codext/hashing/ldap.py:31
```
     28| 
     29| add("ldap-md5", ldap_hash("{MD5}", "md5", False), pattern=r"^ldap[-_]md5$", guess=None)
     30| add("ldap-sha1", ldap_hash("{SHA}", "sha1", False), pattern=r"^ldap[-_]sha1$", guess=None)
>>   31| add("ldap-salted-md5", ldap_hash("{SMD5}", "md5", True), pattern=r"^ldap[-_](?:salted[-_]md5|smd5)$", guess=None)
     32| add("ldap-salted-sha1", ldap_hash("{SSHA}", "sha1", True), pattern=r"^ldap[-_](?:salted[-_]sha1|ssha)$", guess=None)
```
## S019 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: devscripts/recreate_fixtures_helpers.py:235
```
    232| 
    233|         public_key = parsed.public_key()
    234|         if isinstance(public_key, rsa.RSAPublicKey):
>>  235|             data[name]["key_type"] = "RSA"
    236|         elif isinstance(public_key, ec.EllipticCurvePublicKey):
    237|             data[name]["key_type"] = "EC"
    238|         else:
```
## S020 | QMIG-R02 ECDSA-P256 | mathiasertl/django-ca :: devscripts/recreate_fixtures_helpers.py:101
```
     98|     elif key_type == "DSA":
     99|         key = dsa.generate_private_key(2048)
    100|     elif key_type == "EC":
>>  101|         key = ec.generate_private_key(ec.SECP256R1())
    102|     elif key_type == "Ed25519":
    103|         key = ed25519.Ed25519PrivateKey.generate()
    104|     elif key_type == "Ed448":
```
## S021 | QMIG-R08 RSA (legacy API) | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/util/RsaCryptoUtil.java:115
```
    112|   public static String decryptOAEP(String ciphertext, PrivateKey privateKey)
    113|     throws BadPaddingException {
    114|     try {
>>  115|       Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
    116|       cipher.init(Cipher.DECRYPT_MODE, privateKey);
    117| 
    118|       byte[] data = Base64.getDecoder().decode(ciphertext);
```
## S022 | QMIG-R02 ECDSA-P256 | mathiasertl/django-ca :: ca/django_ca/typehints.py:237
```
    234|     "sect163k1",
    235|     "secp521r1",
    236|     "secp384r1",
>>  237|     "secp256r1",
    238|     "secp256k1",
    239|     "secp224r1",
    240|     "secp192r1",
```
## S023 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/AccountSigner.java:169
```
    166|         int[] input = new int[20];
    167|         byte[] queryMd5 = md5(query.getBytes(StandardCharsets.UTF_8));
    168|         for (int at = 0; at < 4; at++) input[at] = queryMd5[at] & 255;
>>  169|         if (body != null) { byte[] bodyMd5 = md5(body); for (int at = 0; at < 4; at++) input[4 + at] = bodyMd5[at] & 255; }
    170|         int sdk = 67503104;
    171|         input[12] = sdk & 255; input[13] = (sdk >> 8) & 255; input[14] = (sdk >> 16) & 255; input[15] = (sdk >> 24) & 255;
    172|         byte[] be = be32(timestamp);
```
## S024 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/unboundidds/tools/SplitLDIFTranslator.java:167
```
    164|    *                                    should never happen.
    165|    */
    166|   @NotNull()
>>  167|   MessageDigest getMD5()
    168|                 throws NoSuchAlgorithmException
    169|   {
    170|     MessageDigest md5 = messageDigests.get();
```
## S025 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: ca/django_ca/utils.py:472
```
    469| @typing.overload
    470| def generate_private_key(
    471|     key_size: int | None,
>>  472|     key_type: typing.Literal["RSA"],
    473|     elliptic_curve: ec.EllipticCurve | None,
    474| ) -> rsa.RSAPrivateKey: ...
    475| 
```
## S026 | QMIG-R05 MD5 | dhondta/python-codext :: src/codext/hashing/cryptvariants.py:79
```
     76|             v = rval((a >> (b % 5)) & 15) >> ((b >> (a & 7)) & 1)
     77|             y |= ((rval((v >> 3) & 15) >> (v & 7)) & 1) << i
     78|         coin = ((rval(x >> 3) >> (x & 7)) ^ (rval(y >> 3) >> (y & 7))) & 1
>>   79|         h = hashlib.md5(result)
     80|         if coin:
     81|             h.update(MAGIC_HAMLET)
     82|         h.update(str(rnd).encode("ascii"))
```
## S027 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/impl/BaseWxPayServiceImpl.java:1750
```
   1747|   @Override
   1748|   public WxPayFaceAuthInfoResult getWxPayFaceAuthInfo(WxPayFaceAuthInfoRequest request) throws WxPayException {
   1749|     if (StringUtils.isEmpty(request.getSignType())) {
>> 1750|       request.setSignType(SignType.MD5);
   1751|     }
   1752| 
   1753|     request.checkAndSign(this.getConfig());
```
## S028 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/notify/WxPayRefundNotifyResult.java:55
```
     52| 
     53|     String reqInfoString = result.getReqInfoString();
     54|     try {
>>   55|       final String keyMd5String = DigestUtils.md5Hex(mchKey).toLowerCase();
     56|       SecretKeySpec key = new SecretKeySpec(keyMd5String.getBytes(StandardCharsets.UTF_8), "AES");
     57| 
     58|       Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
```
## S029 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/oa/wedrive/WxCpFileList.java:110
```
    107|     @SerializedName("url")
    108|     private String url;
    109| 
>>  110|     @SerializedName("md5")
    111|     private String md5;
    112| 
    113|     /**
```
## S030 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkRequest.java:106
```
    103|         headers.put("Content-Type", "application/octet-stream;tt-data=a"); headers.put("Content-Encoding", "gzip"); headers.put("Accept-Encoding", "gzip");
    104|         headers.put("User-Agent", REGISTER_AGENT);
    105|         headers.put("Accept", "application/json; charset=utf-8,application/x-protobuf");
>>  106|         headers.put("X-SS-STUB", DanmakuSigner.hex(DanmakuSigner.md5(body)).toUpperCase(Locale.ROOT)); headers.put("X-SS-DP", "8662");
    107|         headers.put("X-SS-REQ-TICKET", Long.toString(milliseconds)); headers.put("X-Khronos", Long.toString(milliseconds / 1000));
    108|         headers.put("X-Argus", Base64.getEncoder().encodeToString(SdkWire.le32(milliseconds / 1000))); headers.put("X-TT-Request-Tag", "t=0;n=1");
    109|         headers.put("Log-Encode-Type", "gzip"); headers.put("Passport-SDK-Version", "60755"); headers.put("Passport-SDK-Settings", "device_transfer_s_0,device_transfer_ab_1");
```
## S031 | QMIG-R09 EC (legacy API) | huahua132/skynet_fly :: 3rd/openssl/wycheproof/java/com/google/security/wycheproof/EcUtil.java:44
```
     41|    */
     42|   public static ECParameterSpec getCurveSpec(String name)
     43|       throws NoSuchAlgorithmException, InvalidParameterSpecException {
>>   44|     AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
     45|     parameters.init(new ECGenParameterSpec(name));
     46|     return parameters.getParameterSpec(ECParameterSpec.class);
     47|   }
```
## S032 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/ldap/listener/InMemoryDirectoryServerTool.java:1367
```
   1364|     addSaltedEncoder("SMD5", "MD5", passwordEncoders);
   1365|     addSaltedEncoder("SSHA", "SHA-1", passwordEncoders);
   1366|     addSaltedEncoder("SSHA1", "SHA-1", passwordEncoders);
>> 1367|     addSaltedEncoder("SSHA-1", "SHA-1", passwordEncoders);
   1368|     addSaltedEncoder("SSHA256", "SHA-256", passwordEncoders);
   1369|     addSaltedEncoder("SSHA-256", "SHA-256", passwordEncoders);
   1370|     addSaltedEncoder("SSHA384", "SHA-384", passwordEncoders);
```
## S033 | QMIG-R05 MD5 | HoloInsight/holoinsight :: server/home/home-service/src/main/java/io/holoinsight/server/home/biz/service/impl/GaeaCollectConfigServiceImpl.java:116
```
    113|       return false;
    114|     }
    115| 
>>  116|     if (!MD5Hash.getMD5(source.executorSelector)
    117|         .equalsIgnoreCase(MD5Hash.getMD5(db.executorSelector))) {
    118|       return false;
    119|     }
```
## S034 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxPanVault.java:124
```
    121|         byte[] macKey = Arrays.copyOfRange(material, 32, 64);
    122|         byte[] iv = new byte[16];
    123|         RNG.nextBytes(iv);
>>  124|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    125|         cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
    126|         byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
    127|         byte[] aadBytes = (scope == null ? "" : scope).getBytes(StandardCharsets.UTF_8);
```
## S035 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: ca/django_ca/utils.py:358
```
    355| 
    356| @typing.overload
    357| def validate_private_key_parameters(
>>  358|     key_type: typing.Literal["DSA", "RSA"],
    359|     key_size: int | None,
    360|     elliptic_curve: ec.EllipticCurve | None,
    361| ) -> tuple[int, None]: ...
```
## S036 | QMIG-R10 ECDSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:173
```
    170|    * ECDSA signature algorithm.  This identifier is defined in RFC 5758 section
    171|    * 3.2.
    172|    */
>>  173|   SHA_384_WITH_ECDSA("1.2.840.10045.4.3.3", "SHA384withECDSA",
    174|        "SHA-384 with ECDSA"),
    175| 
    176| 
```
## S037 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/impl/WxEntrustPapServiceImpl.java:155
```
    152|     if (StringUtils.isBlank(result.getSign())) {
    153|       throw new WxPayException("伪造的通知！");
    154|     }
>>  155|     result.checkResult(payService, WxPayConstants.SignType.MD5, true);
    156|     return result;
    157|   }
    158| 
```
## S038 | QMIG-R02 ECDSA-P256 | mathiasertl/django-ca :: ca/django_ca/constants.py:108
```
    105|     {
    106|         "secp521r1": ec.SECP521R1,
    107|         "secp384r1": ec.SECP384R1,
>>  108|         "secp256r1": ec.SECP256R1,
    109|         "secp256k1": ec.SECP256K1,
    110|         "secp224r1": ec.SECP224R1,
    111|         "secp192r1": ec.SECP192R1,
```
## S039 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: devscripts/standalone/create-testdata.py:160
```
    157|     rsa_child = CertificateAuthority.objects.init(
    158|         "child.rsa.example.com",
    159|         key_backend,
>>  160|         StoragesCreatePrivateKeyOptions(key_type="RSA", password=None, path="ca/shared/"),
    161|         subject=cn("child.rsa.example.com"),
    162|         not_after=not_after,
    163|         parent=rsa_root,
```
## S040 | QMIG-R09 EC (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/NamedCurve.java:142
```
    139|   /**
    140|    * The secP384r1 curve (also known as nistP384).
    141|    */
>>  142|   SECP384R1("1.3.132.0.34", "secP384r1"),
    143| 
    144| 
    145| 
```
## S041 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkMaterials.java:30
```
     27|         byte[] application = "8662".getBytes(StandardCharsets.US_ASCII), nonce = SdkWire.copy(raw, 0, 4);
     28|         Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
     29|         aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(
>>   30|             MessageDigest.getInstance("MD5").digest(SdkWire.join(application, nonce, application)), "AES"));
     31|         byte[] plain = aes.doFinal(raw, 4, raw.length - 4);
     32|         int padding = plain[plain.length - 1] & 255;
     33|         if (padding < 1 || padding > 16) throw new IOException("SDK 配置填充无效");
```
## S042 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/SourceModuleRuntime.java:380
```
    377|         hostFunction(host, scope, "hexDecode", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.unhex(param(i,0))));
    378|         hostFunction(host, scope, "base64Encode", (c,s,i) -> SourceRuntimeSupport.base64(bytes(i,0)));
    379|         hostFunction(host, scope, "base64Decode", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.unbase64(param(i,0))));
>>  380|         hostFunction(host, scope, "md5", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.digest("MD5",bytes(i,0))));
    381|         hostFunction(host, scope, "sha256", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.digest("SHA-256",bytes(i,0))));
    382|         hostFunction(host, scope, "gzip", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gzip(bytes(i,0))));
    383|         hostFunction(host, scope, "gunzip", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gunzip(bytes(i,0))));
```
## S043 | QMIG-R05 MD5 | HoloInsight/holoinsight :: server/home/home-service/src/main/java/io/holoinsight/server/home/biz/service/impl/GaeaCollectConfigServiceImpl.java:112
```
    109|       return false;
    110|     }
    111| 
>>  112|     if (!MD5Hash.getMD5(source.collectRange).equalsIgnoreCase(MD5Hash.getMD5(db.collectRange))) {
    113|       return false;
    114|     }
    115| 
```
## S044 | QMIG-R05 MD5 | GianisTsol/python-p2p :: pythonp2p/file_transfer.py:16
```
     13|         self.download_path = ""
     14| 
     15|     def hash_data(self, data):
>>   16|         hasher = hashlib.md5()
     17|         hasher.update(data)
     18|         return str(hasher.hexdigest())
     19| 
```
## S045 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/SCRAMSHA1BindRequest.java:246
```
    243|     }
    244| 
    245|     ToCodeHelper.generateMethodCall(lineList, indentSpaces,
>>  246|          "SCRAMSHA1BindRequest", requestID + "Request",
    247|          "new SCRAMSHA1BindRequest", constructorArgs);
    248| 
    249| 
```
## S046 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/CRAMMD5BindRequest.java:230
```
    227|    *                           be {@code null}.
    228|    * @param  controls          The set of controls to include in the request.
    229|    */
>>  230|   public CRAMMD5BindRequest(@NotNull final String authenticationID,
    231|                             @NotNull final byte[] password,
    232|                             @Nullable final Control... controls)
    233|   {
```
## S047 | QMIG-R09 EC (legacy API) | huahua132/skynet_fly :: 3rd/openssl/wycheproof/java/com/google/security/wycheproof/EcUtil.java:492
```
    489|   public static ECPublicKeySpec getWeakPublicKey(ECParameterSpec ecParams)
    490|       throws GeneralSecurityException {
    491|     EllipticCurve curve = ecParams.getCurve();
>>  492|     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
    493|     keyGen.initialize(ecParams);
    494|     BigInteger p = getModulus(curve);
    495|     BigInteger three = new BigInteger("3");
```
## S048 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:74
```
     71|    * The algorithm identifier for the SHA-1 message digest with RSA encryption.
     72|    * This identifier is defined in RFC 3279 section 2.2.1.
     73|    */
>>   74|   SHA_1_WITH_RSA("1.2.840.113549.1.1.5", "SHA1withRSA", "SHA-1 with RSA"),
     75| 
     76| 
     77| 
```
## S049 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/util/SignUtils.java:55
```
     52|    */
     53|   @Deprecated
     54|   public static String createSign(Map<String, String> params, String signKey) {
>>   55|     return createSign(params, SignType.MD5, signKey, new String[0]);
     56|   }
     57| 
     58|   /**
```
## S050 | QMIG-R04 SHA-1 | binarywang/WxJava :: scripts/ai-docs/evaluation/TradeBillAcceptance.java:169
```
    166|     when(pay.getConfig().getMchId()).thenReturn("second");
    167|     url = "https://example.org/next";
    168|     bill.setDownloadUrl(url);
>>  169|     bill.setHashType("sha1");
    170|     bill.setHashValue(hash(data).toLowerCase(java.util.Locale.ROOT));
    171|     assertTrue(load());
    172|     date = date.plusDays(1);
```
## S051 | QMIG-R05 MD5 | priyansh-anand/steganographer :: src/steganographer/crypto.py:49
```
     46| 
     47| 
     48| def legacy_key(password: str) -> bytes:
>>   49|     return base64.urlsafe_b64encode(hashlib.md5(password.encode()).hexdigest().encode())
     50| 
     51| 
     52| def encrypt(data: bytes, password: str) -> bytes:
```
## S052 | QMIG-R04 SHA-1 | mathiasertl/django-ca :: devscripts/recreate_fixtures_helpers.py:530
```
    527|     ocsp_builder = ocsp_builder.add_certificate(
    528|         data["child-cert"]["parsed_cert"].pub.loaded,
    529|         CertificateAuthority.objects.get(name=data["child-cert"]["ca"]).pub.loaded,
>>  530|         hashes.SHA1(),
    531|     )
    532| 
    533|     no_nonce_req = ocsp_builder.build().public_bytes(Encoding.DER)
```
## S053 | QMIG-R12 AES-CBC | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/PKCS5AlgorithmIdentifier.java:177
```
    174|    * transformation.  This identifier is described in RFC 8018 appendix C.
    175|    */
    176|   AES_256_CBC_PAD("2.16.840.1.101.3.4.1.42", "AES-256-CBC-PAD",
>>  177|        StaticUtils.setOf("AES256-CBC", "AES256",  "AES256/CBC/PKCS5Padding"),
    178|        INFO_PKCS5_ALG_ID_DESC_AES_256_CBC_PAD.get());
    179| 
    180| 
```
## S054 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/ManageCertificates.java:13762
```
  13759|            "--validity-start-time", "20170101000000",
  13760|            "--key-algorithm", "RSA",
  13761|            "--key-size-bits", "4096",
>>13762|            "--signature-algorithm", "SHA256withRSA",
  13763|            "--basic-constraints-is-ca", "true",
  13764|            "--key-usage", "key-cert-sign",
  13765|            "--key-usage", "crl-sign",
```
## S055 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/ManageCertificates.java:4407
```
   4404|               INFO_MANAGE_CERTS_SC_CHECK_USABILITY_IGNORE_SHA1_WARNING_DESC.
   4405|                    get());
   4406|     checkUsabilityIgnoreSHA1Signature.addLongIdentifier(
>> 4407|          "allow-sha1-signature-for-issuer-certificates", true);
   4408|     checkUsabilityIgnoreSHA1Signature.addLongIdentifier(
   4409|          "allowSHA1SignatureForIssuerCertificates", true);
   4410|     checkUsabilityParser.addArgument(checkUsabilityIgnoreSHA1Signature);
```
## S056 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxJsEngine.java:975
```
    972|         }
    973|     }
    974| 
>>  975|     private static String md5Hex(String s) {
    976|         return digestHex("MD5", s);
    977|     }
    978| 
```
## S057 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: ca/django_ca/utils.py:402
```
    399|     if key_type not in constants.PARSABLE_KEY_TYPES:
    400|         raise ValueError(f"{key_type}: Unknown key type")
    401| 
>>  402|     if key_type in ("RSA", "DSA"):
    403|         if key_size is None:
    404|             key_size = model_settings.CA_DEFAULT_KEY_SIZE
    405|         if not isinstance(key_size, int):
```
## S058 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/SourceModuleRuntime.java:385
```
    382|         hostFunction(host, scope, "gzip", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gzip(bytes(i,0))));
    383|         hostFunction(host, scope, "gunzip", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gunzip(bytes(i,0))));
    384|         hostFunction(host, scope, "randomBytes", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.random(SourceRuntimeSupport.intValue(first(i,0),1024))));
>>  385|         hostFunction(host, scope, "aesCbcEncrypt", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.cbc(true,bytes(i,0),bytes(i,1),bytes(i,2))));
    386|         hostFunction(host, scope, "aesCbcDecrypt", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.cbc(false,bytes(i,0),bytes(i,1),bytes(i,2))));
    387|         hostFunction(host, scope, "aesGcmSeal", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gcm(true,bytes(i,0),bytes(i,1),bytes(i,2),bytes(i,3))));
    388|         hostFunction(host, scope, "aesGcmOpen", (c,s,i) -> SourceRuntimeSupport.typed(c,s,SourceRuntimeSupport.gcm(false,bytes(i,0),bytes(i,1),bytes(i,2),bytes(i,3))));
```
## S059 | QMIG-R12 AES-CBC | binarywang/WxJava :: weixin-java-miniapp/src/main/java/cn/binarywang/wx/miniapp/util/crypt/WxMaCryptUtils.java:80
```
     77|     }
     78|     byte[] dataBytes = Base64.decodeBase64(encryptedData);
     79|     try {
>>   80|       Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
     81|       cipher.init(Cipher.DECRYPT_MODE,
     82|         new SecretKeySpec(keyBytes, "AES"),
     83|         new IvParameterSpec(ivBytes));
```
## S060 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CryptoBridge.java:26
```
     23|             } else if ("decrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
     24|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
     25|                 if (key.length != 16 || iv.length != 16) throw new Exception();
>>   26|                 Cipher cipher = Cipher.getInstance(input.optBoolean("autoPadding", true) ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
     27|                 cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
     28|                 result = cipher.doFinal(data);
     29|             } else if ("encrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
```
## S061 | QMIG-R08 RSA (legacy API) | mathiasertl/django-ca :: ca/django_ca/models.py:1038
```
   1035|         not_after = now + timedelta(days=self.ocsp_responder_key_validity)
   1036|         elliptic_curve = None
   1037|         key_size = None
>> 1038|         if key_type in ("DSA", "RSA"):
   1039|             key_size = self.ocsp_key_backend.get_default_key_size(self)
   1040|         if key_type == "EC":
   1041|             elliptic_curve = self.ocsp_key_backend.get_default_elliptic_curve(self)
```
## S062 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-aispeech/src/main/java/me/chanjar/weixin/aispeech/util/WxAispeechSignUtil.java:19
```
     16| 
     17|   public static String calcDialogSign(String token, long timestamp, String nonce, String body) {
     18|     String bodyMd5 = DigestUtils.md5Hex(defaultString(body));
>>   19|     return DigestUtils.md5Hex(defaultString(token) + timestamp + defaultString(nonce) + bodyMd5);
     20|   }
     21| 
     22|   public static String calcKnowledgeSignature(String secretKey, long timestamp, String nonce, String requestId,
```
## S063 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/util/SASLUtils.java:730
```
    727|     }
    728|     else if (mech.equalsIgnoreCase(CRAMMD5BindRequest.CRAMMD5_MECHANISM_NAME))
    729|     {
>>  730|       return createCRAMMD5BindRequest(password, promptForPassword, tool,
    731|            optionsMap, controls);
    732|     }
    733|     else if (mech.equalsIgnoreCase(
```
## S064 | QMIG-R10 ECDSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:163
```
    160|    * ECDSA signature algorithm.  This identifier is defined in RFC 5758 section
    161|    * 3.2.
    162|    */
>>  163|   SHA_256_WITH_ECDSA("1.2.840.10045.4.3.2", "SHA256withECDSA",
    164|        "SHA-256 with ECDSA"),
    165| 
    166| 
```
## S065 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/SourceRuntimeState.java:133
```
    130|             byte[] material=legacyKeyMaterial();
    131|             byte[] iv=new byte[16];
    132|             RNG.nextBytes(iv);
>>  133|             Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");
    134|             cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(Arrays.copyOfRange(material,0,32),"AES"),new IvParameterSpec(iv));
    135|             byte[] ct=cipher.doFinal(plain);
    136|             byte[] tag=computeMac(Arrays.copyOfRange(material,32,64),id.getBytes(StandardCharsets.US_ASCII),iv,ct);
```
## S066 | QMIG-R08 RSA (legacy API) | m32/endesive :: endesive/email/decrypt.py:91
```
     88|                 label=keyparam["p_source_algorithm"]["parameters"],
     89|             )
     90|             udata = key.decrypt(pkey, pad)  # pyright: ignore[reportAttributeAccessIssue]
>>   91|         elif keyalgo["algorithm"] == "rsaes_pkcs1v15":
     92|             udata = key.decrypt(pkey, padding.PKCS1v15())  # pyright: ignore[reportAttributeAccessIssue]
     93|         else:
     94|             raise DecryptionError(f"Unknown key algorithm: {keyalgo['algorithm']}")
```
## S067 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkSigner.java:263
```
    260|         wrapped[0] = (byte) (encrypted[0] ^ 3);
    261|         System.arraycopy(encrypted, 0, wrapped, 1, encrypted.length);
    262|         System.arraycopy(nonce, 0, wrapped, wrapped.length - 4, 4);
>>  263|         Cipher aes = Cipher.getInstance("AES/CBC/PKCS5Padding");
    264|         aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(SdkWire.copy(common, 0, 16), "AES"), new IvParameterSpec(SdkWire.copy(common, 16, 32)));
    265|         return aes.doFinal(wrapped);
    266|     }
```
## S068 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:144
```
    141|    * The algorithm identifier for the SHA-1 message digest with the ECDSA
    142|    * signature algorithm.  This identifier is defined in RFC 3279 section 2.2.3.
    143|    */
>>  144|   SHA_1_WITH_ECDSA("1.2.840.10045.4.1", "SHA1withECDSA", "SHA-1 with ECDSA"),
    145| 
    146| 
    147| 
```
## S069 | QMIG-R12 AES-CBC | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/internal/pki/PemFormats.java:397
```
    394|     private enum DecryptSchema {
    395|         DES_CBC(8, "DES", "DES/CBC/PKCS5Padding"),
    396|         DES_EDE3_CBC(24, "DESede", "DESede/CBC/PKCS5Padding"),
>>  397|         AES_128_CBC(16, "AES", "AES/CBC/PKCS5Padding"),
    398|         AES_192_CBC(24, "AES", "AES/CBC/PKCS5Padding"),
    399|         AES_256_CBC(32, "AES", "AES/CBC/PKCS5Padding");
    400| 
```
## S070 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:66
```
     63|    * The algorithm identifier for the MD5 message digest with RSA encryption.
     64|    * This identifier is defined in RFC 3279 section 2.2.1.
     65|    */
>>   66|   MD5_WITH_RSA("1.2.840.113549.1.1.4", "MD5withRSA", "MD5 with RSA"),
     67| 
     68| 
     69| 
```
## S071 | QMIG-R04 SHA-1 | dhondta/python-codext :: src/codext/others/asn1.py:72
```
     69| # names of common object identifiers, given as comments in the dumps
     70| OIDS = {
     71|     '1.2.840.113549.1.1.1': "rsaEncryption", '1.2.840.113549.1.1.4': "md5WithRSAEncryption",
>>   72|     '1.2.840.113549.1.1.5': "sha1WithRSAEncryption", '1.2.840.113549.1.1.10': "rsassa-pss",
     73|     '1.2.840.113549.1.1.11': "sha256WithRSAEncryption", '1.2.840.113549.1.1.12': "sha384WithRSAEncryption",
     74|     '1.2.840.113549.1.1.13': "sha512WithRSAEncryption", '1.2.840.113549.1.7.1': "data",
     75|     '1.2.840.113549.1.7.2': "signedData", '1.2.840.113549.1.7.3': "envelopedData", '1.2.840.113549.1.9.1':
```
## S072 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/PKCS5AlgorithmIdentifier.java:190
```
    187|    */
    188|   @NotNull private static final Map<PKCS5AlgorithmIdentifier,String>
    189|        PSEUDORANDOM_FUNCTIONS = StaticUtils.mapOf(
>>  190|             HMAC_SHA_1, "PBKDF2WithHmacSHA1",
    191|             HMAC_SHA_224, "PBKDF2WithHmacSHA224",
    192|             HMAC_SHA_256, "PBKDF2WithHmacSHA256",
    193|             HMAC_SHA_384, "PBKDF2WithHmacSHA384",
```
## S073 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/PassportSigner.java:14
```
     11|     static final class Branch {final int iv;final byte[] queryHash,bodyHash;Branch(int iv,byte[]q,byte[]m){this.iv=iv;queryHash=q;bodyHash=m;}}
     12|     static final class Signed {final String query;final Map<String,String> headers;Signed(String q,Map<String,String>h){query=q;headers=h;}}
     13|     static int iv(byte[] data,int value){for(int i=0;i<data.length;i++)value=(i&1)==0?(value>>>4)^value^(value<<6)^u(data[i]):~((value>>>7)^value^(u(data[i])|(value<<12)));return value;}
>>   14|     static Branch branch(String query,byte[]body,int ts)throws Exception{byte[]q=DanmakuSigner.sm3(bytes(query)),m=body.length==0?new byte[16]:DanmakuSigner.md5(body);return new Branch(iv(le(ts),iv(m,iv(q,0x20230928))),q
     15|     static Signed sign(Map<String,String>input,byte[]body,long stamp,String device,int[]random)throws Exception{
     16|         if(random==null||random.length!=4)throw new IllegalArgumentException("账号签名参数无效");TreeMap<String,String>q=new TreeMap<>(input);String raw=null;Branch selected=null;int ts=(int)(stamp/1000);
     17|         for(int i=0;i<256;i++){check();q.put("_rticket",Long.toString(stamp+i));String candidate=encode(q);Branch b=branch(candidate,body,ts);if((b.iv&15)%3==2){raw=candidate;selected=b;break;}}
```
## S074 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/constant/WxPayConstants.java:185
```
    182|     /**
    183|      * The constant MD5.
    184|      */
>>  185|     public static final String MD5 = "MD5";
    186|     /**
    187|      * The constant ALL_SIGN_TYPES.
    188|      */
```
## S075 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/DIGESTMD5BindRequestProperties.java:137
```
    134|    *                           may be {@code null} if anonymous authentication
    135|    *                           is to be performed.
    136|    */
>>  137|   public DIGESTMD5BindRequestProperties(@NotNull final String authenticationID,
    138|               @Nullable final ASN1OctetString password)
    139|   {
    140|     Validator.ensureNotNull(authenticationID);
```
## S076 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxJsEngine.java:396
```
    393|         });
    394|         global.setProperty("md5X", (JSCallFunction) args -> digestHex("MD5", args.length > 0 && args[0] != null ? String.valueOf(args[0]) : ""));
    395|         global.setProperty("__digestB64", (JSCallFunction) args -> {
>>  396|             String alg = args.length > 0 && args[0] != null ? String.valueOf(args[0]) : "MD5";
    397|             String b64 = args.length > 1 && args[1] != null ? String.valueOf(args[1]) : "";
    398|             return digestBase64(alg, b64);
    399|         });
```
## S077 | QMIG-R12 AES-CBC | binarywang/WxJava :: weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java:331
```
    328|     byte[] original;
    329|     try {
    330|       // 设置解密模式为AES的CBC模式
>>  331|       Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
    332|       SecretKeySpec keySpec = new SecretKeySpec(this.aesKey, "AES");
    333|       IvParameterSpec iv = new IvParameterSpec(Arrays.copyOfRange(this.aesKey, 0, 16));
    334|       cipher.init(Cipher.DECRYPT_MODE, keySpec, iv);
```
## S078 | QMIG-R04 SHA-1 | dhondta/python-codext :: src/codext/hashing/ldap.py:32
```
     29| add("ldap-md5", ldap_hash("{MD5}", "md5", False), pattern=r"^ldap[-_]md5$", guess=None)
     30| add("ldap-sha1", ldap_hash("{SHA}", "sha1", False), pattern=r"^ldap[-_]sha1$", guess=None)
     31| add("ldap-salted-md5", ldap_hash("{SMD5}", "md5", True), pattern=r"^ldap[-_](?:salted[-_]md5|smd5)$", guess=None)
>>   32| add("ldap-salted-sha1", ldap_hash("{SSHA}", "sha1", True), pattern=r"^ldap[-_](?:salted[-_]sha1|ssha)$", guess=None)
```
## S079 | QMIG-R10 ECDSA (legacy API) | mathiasertl/django-ca :: ca/django_ca/pydantic/certificate.py:55
```
     52| 
     53| def ecdsa_validator(value: object) -> object:
     54|     """Validator for ECDSA model type."""
>>   55|     if isinstance(value, ec.ECDSA):
     56|         return ECDSAModel.model_validate(value)
     57|     return value
     58| 
```
## S080 | QMIG-R05 MD5 | m32/endesive :: endesive/pdf/cms.py:817
```
    814|         if newID is None:
    815|             id1_entry = secrets.token_bytes(16)
    816|         else:
>>  817|             id1_entry = hashlib.md5(newID.encode()).digest()
    818|         self._ID = po.ArrayObject(
    819|             [
    820|                 po.ByteStringObject(ID),
```
## S081 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/unboundidds/OneTimePassword.java:108
```
    105|    * The name of the MAC algorithm that will be used to perform HMAC-SHA-1
    106|    * processing.
    107|    */
>>  108|   @NotNull private static final String HMAC_ALGORITHM_SHA_1 = "HmacSHA1";
    109| 
    110| 
    111| 
```
## S082 | QMIG-R09 EC (legacy API) | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/internal/pki/PemFormats.java:74
```
     71|             // All exists as part of openJDK
     72|             RSA_KEY_FACTORY = KeyFactory.getInstance("RSA");
     73|             DSA_KEY_FACTORY = KeyFactory.getInstance("DSA");
>>   74|             EC_KEY_FACTORY = KeyFactory.getInstance("EC");
     75|             ALL_KEY_FACTORIES = keySpec -> {
     76|                 try {
     77|                     return RSA_KEY_FACTORY.generatePrivate(keySpec);
```
## S083 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/SignatureAlgorithmIdentifier.java:100
```
     97|    * The algorithm identifier for the 384-bit SHA-2 message digest with RSA
     98|    * encryption.  This identifier is defined in RFC 4055 section 5.
     99|    */
>>  100|   SHA_384_WITH_RSA("1.2.840.113549.1.1.12", "SHA384withRSA",
    101|        "SHA-384 with RSA"),
    102| 
    103| 
```
## S084 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CryptoBridge.java:32
```
     29|             } else if ("encrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
     30|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
     31|                 if (key.length != 16 || iv.length != 16 || data.length == 0 || data.length % 16 != 0) throw new Exception();
>>   32|                 Cipher cipher = Cipher.getInstance(input.optBoolean("autoPadding", true) ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
     33|                 cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
     34|                 result = cipher.doFinal(data);
     35|             } else throw new Exception();
```
## S085 | QMIG-R05 MD5 | dhondta/python-codext :: src/codext/hashing/cryptvariants.py:62
```
     59| _CHK_OFFSETS = (12, 6, 0, 13, 7, 1, 14, 8, 2, 15, 9, 3, 5, 10, 4, 11)
     60| 
     61| 
>>   62| def _raw_sun_md5(secret, rounds, config):
     63|     """ Compute the Sun MD5 crypt digest of the secret, salted with the config string, over 4096 + rounds rounds. """
     64|     result = hashlib.md5(secret + config).digest()
     65|     xr0, xr1, yr0, yr1 = _XY_ROUNDS
```
## S086 | QMIG-R04 SHA-1 | pingidentity/ldapsdk :: src/com/unboundid/ldap/listener/InMemoryDirectoryServerTool.java:1366
```
   1363|     addUnsaltedEncoder("SHA-512", "SHA-512", passwordEncoders);
   1364|     addSaltedEncoder("SMD5", "MD5", passwordEncoders);
   1365|     addSaltedEncoder("SSHA", "SHA-1", passwordEncoders);
>> 1366|     addSaltedEncoder("SSHA1", "SHA-1", passwordEncoders);
   1367|     addSaltedEncoder("SSHA-1", "SHA-1", passwordEncoders);
   1368|     addSaltedEncoder("SSHA256", "SHA-256", passwordEncoders);
   1369|     addSaltedEncoder("SSHA-256", "SHA-256", passwordEncoders);
```
## S087 | QMIG-R05 MD5 | HoloInsight/holoinsight :: server/home/home-task/src/main/java/io/holoinsight/server/home/task/crawler/TenantMetricCrawlerTaskJob.java:125
```
    122|   private String genMd5(MetricInfo metricInfo) {
    123|     String stringBuffer = metricInfo.metric + metricInfo.metricTable + metricInfo.description
    124|         + metricInfo.unit + metricInfo.period + metricInfo.tags;
>>  125|     return MD5Hash.getMD5(stringBuffer);
    126|   }
    127| 
    128|   private Map<String, Pair<Long, MetricInfo>> getFromDb(String tenant, String workspace,
```
## S088 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/DanmakuSigner.java:58
```
     55|         for(int i=4;i<72;i++){long mixed=Long.rotateRight(rounds[i-1],3)^rounds[i-3];mixed^=Long.rotateRight(mixed,1);rounds[i]=~rounds[i-4]^mixed^((0x3dc94c3a046d678bL>>>((i-4)%62))&1)^3;}
     56|         for(int offset=0;offset<data.length;offset+=16){long a=le(data,offset),b=le(data,offset+8);for(long round:rounds){long next=a^(Long.rotateLeft(b,1)&Long.rotateLeft(b,8))^Long.rotateLeft(b,2)^round;a=b;b=next;}put
     57|         byte[] xor={(byte)0xd0,0x4f,(byte)0xfd,(byte)0xff,(byte)0xd0,0x4f,(byte)0xfd,(byte)0xff};for(int i=0;i<data.length;i++)data[i]^=xor[i%8];byte[] reverse=join(xor,data);for(int i=0;i<reverse.length/2;i++){byte tmp=
>>   58|         byte[] container=pad(join(new byte[]{(byte)0xa6,(byte)0xe7,(byte)0x83,(byte)0xee,0x70,1,0x10,9,0x18},reverse,new byte[]{0x56,0x7b}));Cipher cipher=Cipher.getInstance("AES/CBC/NoPadding");cipher.init(Cipher.ENCRYP
     59|     }
     60|     static byte[] sm3(byte[] source){
     61|         byte[] data=Arrays.copyOf(source,((source.length+9+63)/64)*64);data[source.length]=(byte)0x80;ByteBuffer.wrap(data).putLong(data.length-8,(long)source.length*8);
```
## S089 | QMIG-R05 MD5 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CryptoBridge.java:21
```
     18|             byte[] result;
     19|             if ("digest".equals(input.optString("operation"))) {
     20|                 String algorithm = input.getString("algorithm");
>>   21|                 if (!algorithm.equals("MD5") && !algorithm.equals("SHA-512")) throw new Exception();
     22|                 result = MessageDigest.getInstance(algorithm).digest(data);
     23|             } else if ("decrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
     24|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
```
## S090 | QMIG-R04 SHA-1 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/auth/WxPayValidator.java:85
```
     82|    * @throws IOException 读取应答失败
     83|    */
     84|   public final String validateStatement(CloseableHttpResponse response) throws IOException {
>>   85|     Header[] headers = response.getHeaders("Wechatpay-Statement-Sha1");
     86|     if (headers.length != 1 || headers[0].getValue() == null || !headers[0].getValue().matches("[a-fA-F0-9]{40}")) {
     87|       return null;
     88|     }
```
## S091 | QMIG-R04 SHA-1 | m32/endesive :: endesive/pdf/verify.py:17
```
     14| 
     15| 
     16| _SIG_HASH_ALGOS = {
>>   17|     "sha1": hashes.SHA1,
     18|     "sha224": hashes.SHA224,
     19|     "sha256": hashes.SHA256,
     20|     "sha384": hashes.SHA384,
```
## S092 | QMIG-R08 RSA (legacy API) | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/TLSCipherSuiteSelector.java:667
```
    664|           {
    665|             nonRecommendedReasons.add(
    666|                  ERR_TLS_CIPHER_SUITE_SELECTOR_NON_RECOMMENDED_KNOWN_KE_ALG.get(
>>  667|                       "RSA"));
    668|           }
    669|         }
    670|         else if (name.startsWith("TLS_ECDH_"))
```
## S093 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/impl/WxEntrustPapServiceImpl.java:172
```
    169|     WxWithholdNotifyResult result = WxWithholdNotifyResult.fromXML(xmlData);
    170|     String resolvedSignType = StringUtils.isNotBlank(signType)
    171|       ? signType
>>  172|       : StringUtils.defaultIfBlank(payService.getConfig().getSignType(), WxPayConstants.SignType.MD5);
    173|     result.checkResult(payService, resolvedSignType, false);
    174|     return result;
    175|   }
```
## S094 | QMIG-R12 AES-CBC | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CryptoBridge.java:23
```
     20|                 String algorithm = input.getString("algorithm");
     21|                 if (!algorithm.equals("MD5") && !algorithm.equals("SHA-512")) throw new Exception();
     22|                 result = MessageDigest.getInstance(algorithm).digest(data);
>>   23|             } else if ("decrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
     24|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
     25|                 if (key.length != 16 || iv.length != 16) throw new Exception();
     26|                 Cipher cipher = Cipher.getInstance(input.optBoolean("autoPadding", true) ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
```
## S095 | QMIG-R05 MD5 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/CRAMMD5BindRequest.java:172
```
    169|    * @param  password          The password for this bind request.  It must not
    170|    *                           be {@code null}.
    171|    */
>>  172|   public CRAMMD5BindRequest(@NotNull final String authenticationID,
    173|                             @NotNull final byte[] password)
    174|   {
    175|     this(authenticationID, new ASN1OctetString(password), NO_CONTROLS);
```
## S096 | QMIG-R04 SHA-1 | dhondta/python-codext :: src/codext/hashing/ldap.py:30
```
     27| 
     28| 
     29| add("ldap-md5", ldap_hash("{MD5}", "md5", False), pattern=r"^ldap[-_]md5$", guess=None)
>>   30| add("ldap-sha1", ldap_hash("{SHA}", "sha1", False), pattern=r"^ldap[-_]sha1$", guess=None)
     31| add("ldap-salted-md5", ldap_hash("{SMD5}", "md5", True), pattern=r"^ldap[-_](?:salted[-_]md5|smd5)$", guess=None)
     32| add("ldap-salted-sha1", ldap_hash("{SSHA}", "sha1", True), pattern=r"^ldap[-_](?:salted[-_]sha1|ssha)$", guess=None)
```
## S097 | QMIG-R05 MD5 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/util/SignUtils.java:109
```
    106|     if (SignType.HMAC_SHA256.equals(signType)) {
    107|       return me.chanjar.weixin.common.util.SignUtils.createHmacSha256Sign(toSign.toString(), signKey);
    108|     } else {
>>  109|       return DigestUtils.md5Hex(toSign.toString()).toUpperCase();
    110|     }
    111|   }
    112| 
```
## S098 | QMIG-R08 RSA (legacy API) | m32/endesive :: endesive/verifier.py:493
```
    490|             raise SignatureVerificationError(
    491|                 f"Unsupported public key type: {type(public_key).__name__}"
    492|             )
>>  493|         elif sigalgo.signature_algo == "rsassa_pss":
    494|             params = sigalgo["parameters"]
    495|             mgf_hash_cls = self._resolve_hash_cls(
    496|                 params["mask_gen_algorithm"]["parameters"]["algorithm"].native
```
## S099 | QMIG-R08 RSA (legacy API) | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/internal/pki/PemFormats.java:72
```
     69|     static {
     70|         try {
     71|             // All exists as part of openJDK
>>   72|             RSA_KEY_FACTORY = KeyFactory.getInstance("RSA");
     73|             DSA_KEY_FACTORY = KeyFactory.getInstance("DSA");
     74|             EC_KEY_FACTORY = KeyFactory.getInstance("EC");
     75|             ALL_KEY_FACTORIES = keySpec -> {
```
## S100 | QMIG-R09 EC (legacy API) | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/internal/pki/PemFormats.java:364
```
    361|             try {
    362|                 var s = new BigInteger(1, readDerOctetString(buffer));
    363|                 var parameters = getDerContext(buffer, (byte) 0);
>>  364|                 var ecParams = AlgorithmParameters.getInstance("EC");
    365|                 ecParams.init(parameters);
    366|                 var parameterSpec = ecParams.getParameterSpec(ECParameterSpec.class);
    367|                 return EC_KEY_FACTORY.generatePrivate(new ECPrivateKeySpec(s, parameterSpec));
```
