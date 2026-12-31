# Precision review sheet (p1e holdout v2) — seed 20270201, population 195, sample 100

## S001 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:295
```
    292|         IsFunctionHead[TINV] = true;
    293|         IsFunctionHead[REGEX] = true;
    294|         IsFunctionHead[ISREGEX] = true;
>>  295|         IsFunctionHead[HMACMD5] = true;
    296|         IsFunctionHead[HMACSHA1] = true;
    297|         IsFunctionHead[HMACSHA256] = true;
    298|         IsFunctionHead[HMACSHA512] = true;
```
## S002 | QMIG-R10 ECDSA (legacy API) | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/Sign.java:266
```
    263|             throw new SignatureException("Header byte out of range: " + header);
    264|         }
    265| 
>>  266|         ECDSASignature sig = new ECDSASignature(
    267|                 new BigInteger(1, signatureData.getR()),
    268|                 new BigInteger(1, signatureData.getS()));
    269| 
```
## S003 | QMIG-R05 MD5 | HathorNetwork/hathor-core :: hathor_cli/events_simulator/external_scenario.py:40
```
     37|     def _load_module(self, file_path: Path) -> ModuleType:
     38|         if not file_path.is_file():
     39|             raise ValueError(f'External scenario file not found: {file_path}')
>>   40|         module_name = '_hathor_external_' + hashlib.md5(str(file_path).encode()).hexdigest()[:8]
     41|         spec = importlib.util.spec_from_file_location(module_name, file_path)
     42|         if spec is None:
     43|             raise ValueError(f'Could not load module spec from: {file_path}')
```
## S004 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/__init__.py:64
```
     61|     'TxOutputScript',
     62|     'VertexId',
     63|     'sha3',
>>   64|     'verify_ecdsa',
     65|     'json_dumps',
     66|     '__version__',
     67| ]
```
## S005 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1825
```
   1822| 		public TerminalNode REGEX() { return getToken(mathParser.REGEX, 0); }
   1823| 		public TerminalNode REGEXREPLACE() { return getToken(mathParser.REGEXREPLACE, 0); }
   1824| 		public TerminalNode ISREGEX() { return getToken(mathParser.ISREGEX, 0); }
>> 1825| 		public TerminalNode MD5() { return getToken(mathParser.MD5, 0); }
   1826| 		public TerminalNode SHA1() { return getToken(mathParser.SHA1, 0); }
   1827| 		public TerminalNode SHA256() { return getToken(mathParser.SHA256, 0); }
   1828| 		public TerminalNode SHA512() { return getToken(mathParser.SHA512, 0); }
```
## S006 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:95
```
     92| 			"FACTDOUBLE", "FDIST", "FIND", "FINV", "FISHER", "FISHERINV", "FIXED", 
     93| 			"FLOOR", "FORECAST", "FV", "GAMMADIST", "GAMMAINV", "GAMMALN", "GCD", 
     94| 			"GEOMEAN", "GESTEP", "HARMEAN", "HAS", "HASVALUE", "HEX2BIN", "HEX2DEC", 
>>   95| 			"HEX2OCT", "HMACMD5", "HMACSHA1", "HMACSHA256", "HMACSHA512", "HOUR", 
     96| 			"HTMLDECODE", "HTMLENCODE", "HYPGEOMDIST", "IF", "IFERROR", "IFS", "INDEXOF", 
     97| 			"INT", "INTERCEPT", "IPMT", "IRR", "ISERROR", "ISEVEN", "ISLOGICAL", 
     98| 			"ISNONTEXT", "ISNULL", "ISNULLOREMPTY", "ISNULLORERROR", "ISNULLORWHITESPACE", 
```
## S007 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/client.py:235
```
    232| class SshKeyExchangeInitX509CertificateChainRSA(SshKeyExchangeInitX509CertificateBase):
    233|     def __init__(self):
    234|         super().__init__(
>>  235|             SshX509CertificateChain, Authentication.RSA
    236|         )
    237| 
    238| 
```
## S008 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:50
```
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacMD5");
>>   50| 			Mac hmacMd5 = Mac.getInstance("HmacMD5");
     51| 			hmacMd5.init(keySpec);
     52| 			byte[] hashMessage = hmacMd5.doFinal(buffer);
     53| 			return bytesToHex(hashMessage);
```
## S009 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/client.py:172
```
    169| class SshKeyExchangeInitHostCertificateV01RSA(SshKeyExchangeInitHostKeyBase):
    170|     def __init__(self):
    171|         super().__init__(
>>  172|             SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA
    173|         )
    174| 
    175| 
```
## S010 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28
```
     25| 
     26| 	@Override
     27| 	public String Name() {
>>   28| 		return "HmacMD5";
     29| 	}
     30| 
     31| 	@Override
```
## S011 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: tools/speed-check.py:20
```
     17| 
     18| data = bytes(32)
     19| priv_key = ec.generate_private_key(ec.SECP256K1(), default_backend())
>>   20| priv_key.sign(data, ec.ECDSA(hashes.SHA256()))
     21| dt = timeit.timeit('priv_key.sign(data, ec.ECDSA(hashes.SHA256()))', number=number, globals=globals())
     22| print('Generation of digital signatures per second: {:.1f}'.format(number / dt))
     23| 
```
## S012 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:39
```
     36| 		FACT=114, FACTDOUBLE=115, FDIST=116, FIND=117, FINV=118, FISHER=119, FISHERINV=120, 
     37| 		FIXED=121, FLOOR=122, FORECAST=123, FV=124, GAMMADIST=125, GAMMAINV=126, 
     38| 		GAMMALN=127, GCD=128, GEOMEAN=129, GESTEP=130, HARMEAN=131, HAS=132, HASVALUE=133, 
>>   39| 		HEX2BIN=134, HEX2DEC=135, HEX2OCT=136, HMACMD5=137, HMACSHA1=138, HMACSHA256=139, 
     40| 		HMACSHA512=140, HOUR=141, HTMLDECODE=142, HTMLENCODE=143, HYPGEOMDIST=144, 
     41| 		IF=145, IFERROR=146, IFS=147, INDEXOF=148, INT=149, INTERCEPT=150, IPMT=151, 
     42| 		IRR=152, ISERROR=153, ISEVEN=154, ISLOGICAL=155, ISNONTEXT=156, ISNULL=157, 
```
## S013 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ike/pubkey.py:102
```
     99|     Ikev2AuthenticationMethod.DSS_DIGITAL_SIGNATURE,
    100|     Ikev2AuthenticationMethod.ECDSA_SHA_256_P_256,
    101|     Ikev2AuthenticationMethod.ECDSA_SHA_384_P_384,
>>  102|     Ikev2AuthenticationMethod.ECDSA_SHA_512_P_521,
    103|     Ikev2AuthenticationMethod.DIGITAL_SIGNATURE,
    104| )
    105| _IKEV2_PROBE_CERTREQ_ENCODINGS: tuple[Ikev2CertificateType, ...] = (
```
## S014 | QMIG-R12 AES-CBC | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1715
```
   1712| 
   1713| AeadBulkCipherDescriptor._ENCR_MAP = {  # pylint: disable=protected-access
   1714|     (Ikev2EncryptionAlgorithm.ENCR_AES_CBC, 128): AeadBulkCipherDescriptor(
>> 1715|         bulk_cipher=BlockCipher.AES_128, block_cipher_mode=BlockCipherMode.CBC,
   1716|     ),
   1717|     (Ikev2EncryptionAlgorithm.ENCR_AES_CBC, 192): AeadBulkCipherDescriptor(
   1718|         bulk_cipher=BlockCipher.AES_192, block_cipher_mode=BlockCipherMode.CBC,
```
## S015 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathorlib/hathorlib/nanocontracts/utils.py:80
```
     77|         raise NCFail('public_key is invalid') from e
     78| 
     79|     try:
>>   80|         pubkey.verify(signature, data, ec.ECDSA(hashes.SHA256()))
     81|         return True
     82|     except InvalidSignature:
     83|         return False
```
## S016 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39
```
     36| 		return Operand.Create(t);
     37| 	}
     38| 
>>   39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
     41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
```
## S017 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1830
```
   1827| 		public TerminalNode SHA256() { return getToken(mathParser.SHA256, 0); }
   1828| 		public TerminalNode SHA512() { return getToken(mathParser.SHA512, 0); }
   1829| 		public TerminalNode HMACMD5() { return getToken(mathParser.HMACMD5, 0); }
>> 1830| 		public TerminalNode HMACSHA1() { return getToken(mathParser.HMACSHA1, 0); }
   1831| 		public TerminalNode HMACSHA256() { return getToken(mathParser.HMACSHA256, 0); }
   1832| 		public TerminalNode HMACSHA512() { return getToken(mathParser.HMACSHA512, 0); }
   1833| 		public TerminalNode DATEVALUE() { return getToken(mathParser.DATEVALUE, 0); }
```
## S018 | QMIG-R10 ECDSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:29
```
     26| 
     27|     // EC Algorithm constants
     28|     public static final String EC_CURVE = "secp256r1";
>>   29|     public static final String EC_SIGN_ALGO = "SHA256withECDSA";
     30|     public static final int TOKEN_LENGTH = 16;
     31| 
     32|     // RSA Algorithm constants
```
## S019 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46
```
     43| 		return Operand.Create(t);
     44| 	}
     45| 
>>   46| 	private String GetHmacMd5String(byte[] buffer, String secret) {
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacMD5");
```
## S020 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:486
```
    483| 		public TerminalNode REGEX() { return getToken(mathParser.REGEX, 0); }
    484| 		public TerminalNode ISREGEX() { return getToken(mathParser.ISREGEX, 0); }
    485| 		public TerminalNode HMACMD5() { return getToken(mathParser.HMACMD5, 0); }
>>  486| 		public TerminalNode HMACSHA1() { return getToken(mathParser.HMACSHA1, 0); }
    487| 		public TerminalNode HMACSHA256() { return getToken(mathParser.HMACSHA256, 0); }
    488| 		public TerminalNode HMACSHA512() { return getToken(mathParser.HMACSHA512, 0); }
    489| 		public TerminalNode SPLIT() { return getToken(mathParser.SPLIT, 0); }
```
## S021 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ike/client.py:737
```
    734|             ],
    735|             authentication_methods=[
    736|                 Ikev1AuthenticationMethod.RSA_SIGNATURES,
>>  737|                 Ikev1AuthenticationMethod.ECDSA,
    738|                 Ikev1AuthenticationMethod.ECDSA_SHA_256_P_256,
    739|             ],
    740|         )
```
## S022 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/visitors/MathFunctionVisitor.java:362
```
    359|             case mathParser.HEX2BIN: return new Function_HEX2BIN(funcs);
    360|             case mathParser.HEX2DEC: return new Function_HEX2DEC(funcs);
    361|             case mathParser.HEX2OCT: return new Function_HEX2OCT(funcs);
>>  362|             case mathParser.HMACMD5: return new Function_HMACMD5(funcs);
    363|             case mathParser.HMACSHA1: return new Function_HMACSHA1(funcs);
    364|             case mathParser.HMACSHA256: return new Function_HMACSHA256(funcs);
    365|             case mathParser.HMACSHA512: return new Function_HMACSHA512(funcs);
```
## S023 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/visitors/MathFunctionVisitor.java:363
```
    360|             case mathParser.HEX2DEC: return new Function_HEX2DEC(funcs);
    361|             case mathParser.HEX2OCT: return new Function_HEX2OCT(funcs);
    362|             case mathParser.HMACMD5: return new Function_HMACMD5(funcs);
>>  363|             case mathParser.HMACSHA1: return new Function_HMACSHA1(funcs);
    364|             case mathParser.HMACSHA256: return new Function_HMACSHA256(funcs);
    365|             case mathParser.HMACSHA512: return new Function_HMACSHA512(funcs);
    366|             case mathParser.HOUR: return new Function_HOUR(funcs);
```
## S024 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py:91
```
     88|         ((SshHostKeyType.HOST_KEY, Authentication.DSS), SshKeyExchangeInitHostKeyDSS()),
     89|         ((SshHostKeyType.HOST_KEY, Authentication.ECDSA), SshKeyExchangeInitHostKeyECDSA()),
     90|         ((SshHostKeyType.HOST_KEY, Authentication.EDDSA), SshKeyExchangeInitHostKeyED25519()),
>>   91|         ((SshHostKeyType.HOST_KEY, Authentication.RSA), SshKeyExchangeInitHostKeyRSA()),
     92|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV00DSS()),
     93|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV00RSA()),
     94|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV01DSS()),
```
## S025 | QMIG-R05 MD5 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/binary/BuildContext.java:185
```
    182|         public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
    183|             String fileName = IOHelper.toString(sourceDir.relativize(file));
    184|             if (hashs != null)
>>  185|                 hashs.put(fileName, SecurityHelper.digest(SecurityHelper.DigestAlgorithm.MD5, file));
    186| 
    187|             // Create zip entry and transfer contents
    188|             output.putNextEntry(newEntry(fileName));
```
## S026 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastKeywords.java:218
```
    215|         put("LOWER", FastToken.LOWER);
    216|         put("TOLOWER", FastToken.LOWER);
    217|         put("MAX", FastToken.MAX);
>>  218|         put("MD5", FastToken.MD5);
    219|         put("MEDIAN", FastToken.MEDIAN);
    220|         put("MID", FastToken.MID);
    221|         put("MIN", FastToken.MIN);
```
## S027 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/client.py:130
```
    127| class SshKeyExchangeInitHostKeyRSA(SshKeyExchangeInitHostKeyBase):
    128|     def __init__(self):
    129|         super().__init__(
>>  130|             SshHostKeyType.HOST_KEY, Authentication.RSA
    131|         )
    132| 
    133| 
```
## S028 | QMIG-R09 EC (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/tls/crypto.py:228
```
    225|         TlsNamedCurve.X25519,
    226|         TlsNamedCurve.X448,
    227|         TlsNamedCurve.SECP256R1,
>>  228|         TlsNamedCurve.SECP384R1,
    229|         TlsNamedCurve.SECP521R1,
    230|         TlsNamedCurve.FFDHE2048,
    231|         TlsNamedCurve.FFDHE3072,
```
## S029 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:37
```
     34|     public static final int FIND = 117, FINV = 118, FISHER = 119, FISHERINV = 120, FIXED = 121, FLOOR = 122;
     35|     public static final int FORECAST = 123, FV = 124, GAMMADIST = 125, GAMMAINV = 126, GAMMALN = 127, GCD = 128;
     36|     public static final int GEOMEAN = 129, GESTEP = 130, HARMEAN = 131, HAS = 132, HASVALUE = 133, HEX2BIN = 134;
>>   37|     public static final int HEX2DEC = 135, HEX2OCT = 136, HMACMD5 = 137, HMACSHA1 = 138;
     38|     public static final int HMACSHA256 = 139, HMACSHA512 = 140, HOUR = 141, HTMLDECODE = 142;
     39|     public static final int HTMLENCODE = 143, HYPGEOMDIST = 144, IF = 145, IFERROR = 146, IFS = 147, INDEXOF = 148;
     40|     public static final int INT = 149, INTERCEPT = 150, IPMT = 151, IRR = 152, ISERROR = 153, ISEVEN = 154;
```
## S030 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:151
```
    148| 			"ISNULLORWHITESPACE", "ISNUMBER", "ISODD", "ISREGEX", "ISTEXT", "JIS", 
    149| 			"JOIN", "JSON", "LARGE", "LASTINDEXOF", "LCM", "LEFT", "LEN", "LN", "LOG", 
    150| 			"LOG10", "LOGINV", "LOGNORMDIST", "LOOKCEILING", "LOOKFLOOR", "LOWER", 
>>  151| 			"MAX", "MD5", "MEDIAN", "MID", "MIN", "MINUTE", "MIRR", "MOD", "MODE", 
    152| 			"MONTH", "MROUND", "MULTINOMIAL", "NEGBINOMDIST", "NETWORKDAYS", "NORMDIST", 
    153| 			"NORMINV", "NORMSDIST", "NORMSINV", "NOT", "NPER", "NPV", "OCT2BIN", 
    154| 			"OCT2DEC", "OCT2HEX", "ODD", "OR", "PARAM", "PEARSON", "PERCENTILE", 
```
## S031 | QMIG-R08 RSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:34
```
     31| 
     32|     // RSA Algorithm constants
     33| 
>>   34|     public static final String RSA_ALGO = "RSA";
     35|     public static final String RSA_SIGN_ALGO = "SHA256withRSA";
     36|     public static final String RSA_CIPHER_ALGO = "RSA/ECB/PKCS1Padding";
     37|     public static final String AES_CIPHER_ALGO = "AES/ECB/PKCS5Padding";
```
## S032 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/consensus/poa/poa.py:89
```
     86| 
     87|         public_key = get_public_key_from_bytes_compressed(public_key_bytes)
     88|         try:
>>   89|             public_key.verify(block.signature, hashed_poa_data, ec.ECDSA(hashes.SHA256()))
     90|         except CryptographyInvalidSignature:
     91|             # the signer_id is correct, but not the signature
     92|             continue
```
## S033 | QMIG-R12 AES-CBC | c0r0n3r/cryptolyzer :: cryptolyzer/common/crypto.py:275
```
    272|     })
    273| 
    274|     _BLOCK_SIZED_NONCE_MODES: typing.ClassVar[frozenset[BlockCipherMode]] = frozenset({
>>  275|         BlockCipherMode.CBC,
    276|     })
    277| 
    278|     mac_len: int | None = attr.ib(
```
## S034 | QMIG-R04 SHA-1 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/command/hash/IndexAssetCommand.java:106
```
    103|             logger.info("Indexing: '{}'", name);
    104| 
    105|             // Add to index and copy file
>>  106|             String digest = SecurityHelper.toHex(SecurityHelper.digest(DigestAlgorithm.SHA1, file));
    107|             IndexObject obj = new IndexObject(attrs.size(), digest);
    108|             objects.add(name, Launcher.gsonManager.gson.toJsonTree(obj));
    109|             uploadMap.put(resolveObjectFile(Path.of(""), digest).toString(), file);
```
## S035 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:39
```
     36| 		FACT=114, FACTDOUBLE=115, FDIST=116, FIND=117, FINV=118, FISHER=119, FISHERINV=120, 
     37| 		FIXED=121, FLOOR=122, FORECAST=123, FV=124, GAMMADIST=125, GAMMAINV=126, 
     38| 		GAMMALN=127, GCD=128, GEOMEAN=129, GESTEP=130, HARMEAN=131, HAS=132, HASVALUE=133, 
>>   39| 		HEX2BIN=134, HEX2DEC=135, HEX2OCT=136, HMACMD5=137, HMACSHA1=138, HMACSHA256=139, 
     40| 		HMACSHA512=140, HOUR=141, HTMLDECODE=142, HTMLENCODE=143, HYPGEOMDIST=144, 
     41| 		IF=145, IFERROR=146, IFS=147, INDEXOF=148, INT=149, INTERCEPT=150, IPMT=151, 
     42| 		IRR=152, ISERROR=153, ISEVEN=154, ISLOGICAL=155, ISNONTEXT=156, ISNULL=157, 
```
## S036 | QMIG-R05 MD5 | c0r0n3r/cryptolyzer :: cryptolyzer/fingerprint/decode.py:77
```
     74|     target_hash = attr.ib(init=False)
     75| 
     76|     def __attrs_post_init__(self):
>>   77|         tag_hash = hashlib.md5()
     78|         tag_hash.update(self.target.encode('ascii'))
     79|         self.target_hash = tag_hash.hexdigest()
     80| 
```
## S037 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/transaction/scripts/opcode.py:255
```
    252|         # pubkey is not compressed public key
    253|         raise ScriptError('OP_CHECKSIG: pubkey is not a public key') from e
    254|     try:
>>  255|         public_key.verify(signature, context.extras.tx.get_sighash_all_data(), ec.ECDSA(hashes.SHA256()))
    256|         # valid, push true to stack
    257|         context.stack.append(1)
    258|     except InvalidSignature:
```
## S038 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:49
```
     46| 	private String GetHmacMd5String(byte[] buffer, String secret) {
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
>>   49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacMD5");
     50| 			Mac hmacMd5 = Mac.getInstance("HmacMD5");
     51| 			hmacMd5.init(keySpec);
     52| 			byte[] hashMessage = hmacMd5.doFinal(buffer);
```
## S039 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastKeywords.java:288
```
    285|         put("SECH", FastToken.SECH);
    286|         put("SECOND", FastToken.SECOND);
    287|         put("SERIESSUM", FastToken.SERIESSUM);
>>  288|         put("SHA1", FastToken.SHA1);
    289|         put("SHA256", FastToken.SHA256);
    290|         put("SHA512", FastToken.SHA512);
    291|         put("SIGN", FastToken.SIGN);
```
## S040 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastFunctionFactory.java:250
```
    247|             case FastToken.SECH: return new Function_SECH(funcs);
    248|             case FastToken.SECOND: return new Function_SECOND(funcs);
    249|             case FastToken.SERIESSUM: return new Function_SERIESSUM(funcs);
>>  250|             case FastToken.SHA1: return new Function_SHA1(funcs);
    251|             case FastToken.SHA256: return new Function_SHA256(funcs);
    252|             case FastToken.SHA512: return new Function_SHA512(funcs);
    253|             case FastToken.SIGN: return new Function_SIGN(funcs);
```
## S041 | QMIG-R08 RSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:35
```
     32|     // RSA Algorithm constants
     33| 
     34|     public static final String RSA_ALGO = "RSA";
>>   35|     public static final String RSA_SIGN_ALGO = "SHA256withRSA";
     36|     public static final String RSA_CIPHER_ALGO = "RSA/ECB/PKCS1Padding";
     37|     public static final String AES_CIPHER_ALGO = "AES/ECB/PKCS5Padding";
     38| 
```
## S042 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:159
```
    156| 			"PROPER", "PV", "QUARTILE", "QUOTIENT", "RADIANS", "RANDBETWEEN", "RANK", 
    157| 			"RATE", "REGEX", "REGEXREPLACE", "REMOVEEND", "REMOVESTART", "REPLACE", 
    158| 			"REPT", "RIGHT", "RMB", "ROMAN", "ROUND", "ROUNDDOWN", "ROUNDUP", "SEARCH", 
>>  159| 			"SEC", "SECH", "SECOND", "SERIESSUM", "SHA1", "SHA256", "SHA512", "SIGN", 
    160| 			"SIN", "SINH", "SLN", "SLOPE", "SMALL", "SPLIT", "SQRT", "SQRTPI", "STARTSWITH", 
    161| 			"STDEV", "STDEVP", "SUBSTITUTE", "SUBSTRING", "SUM", "SUMIF", "SUMPRODUCT", 
    162| 			"SUMSQ", "SUMX2MY2", "SUMX2PY2", "SUMXMY2", "SWITCH", "SYD", "T", "TAN", 
```
## S043 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28
```
     25| 
     26| 	@Override
     27| 	public String Name() {
>>   28| 		return "HmacMD5";
     29| 	}
     30| 
     31| 	@Override
```
## S044 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:198
```
    195| 			"ISNULLORWHITESPACE", "ISNUMBER", "ISODD", "ISREGEX", "ISTEXT", "JIS", 
    196| 			"JOIN", "JSON", "LARGE", "LASTINDEXOF", "LCM", "LEFT", "LEN", "LN", "LOG", 
    197| 			"LOG10", "LOGINV", "LOGNORMDIST", "LOOKCEILING", "LOOKFLOOR", "LOWER", 
>>  198| 			"MAX", "MD5", "MEDIAN", "MID", "MIN", "MINUTE", "MIRR", "MOD", "MODE", 
    199| 			"MONTH", "MROUND", "MULTINOMIAL", "NEGBINOMDIST", "NETWORKDAYS", "NORMDIST", 
    200| 			"NORMINV", "NORMSDIST", "NORMSINV", "NOT", "NPER", "NPV", "OCT2BIN", 
    201| 			"OCT2DEC", "OCT2HEX", "ODD", "OR", "PARAM", "PEARSON", "PERCENTILE", 
```
## S045 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:49
```
     46| 	private String GetHmacSha1String(byte[] buffer, String secret) {
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
>>   49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacSHA1");
     50| 			Mac hmacSha1 = Mac.getInstance("HmacSHA1");
     51| 			hmacSha1.init(keySpec);
     52| 			byte[] hashMessage = hmacSha1.doFinal(buffer);
```
## S046 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:101
```
     98| 			"ISNONTEXT", "ISNULL", "ISNULLOREMPTY", "ISNULLORERROR", "ISNULLORWHITESPACE", 
     99| 			"ISNUMBER", "ISODD", "ISREGEX", "ISTEXT", "JIS", "JOIN", "JSON", "LARGE", 
    100| 			"LASTINDEXOF", "LCM", "LEFT", "LEN", "LN", "LOG", "LOG10", "LOGINV", 
>>  101| 			"LOGNORMDIST", "LOOKCEILING", "LOOKFLOOR", "LOWER", "MAX", "MD5", "MEDIAN", 
    102| 			"MID", "MIN", "MINUTE", "MIRR", "MOD", "MODE", "MONTH", "MROUND", "MULTINOMIAL", 
    103| 			"NEGBINOMDIST", "NETWORKDAYS", "NORMDIST", "NORMINV", "NORMSDIST", "NORMSINV", 
    104| 			"NOT", "NPER", "NPV", "OCT2BIN", "OCT2DEC", "OCT2HEX", "ODD", "OR", "PARAM", 
```
## S047 | QMIG-R08 RSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:36
```
     33| 
     34|     public static final String RSA_ALGO = "RSA";
     35|     public static final String RSA_SIGN_ALGO = "SHA256withRSA";
>>   36|     public static final String RSA_CIPHER_ALGO = "RSA/ECB/PKCS1Padding";
     37|     public static final String AES_CIPHER_ALGO = "AES/ECB/PKCS5Padding";
     38| 
     39|     // Algorithm size constants
```
## S048 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/client.py:137
```
    134| class SshKeyExchangeInitHostKeyECDSA(SshKeyExchangeInitHostKeyBase):
    135|     def __init__(self):
    136|         super().__init__(
>>  137|             SshHostKeyType.HOST_KEY, Authentication.ECDSA
    138|         )
    139| 
    140| 
```
## S049 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py:101
```
     98|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitX509CertificateDSS()),
     99|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitX509CertificateRSA()),
    100|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.DSS), SshKeyExchangeInitX509CertificateChainDSA()),
>>  101|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.ECDSA), SshKeyExchangeInitX509CertificateChainECDSA()),
    102|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.RSA), SshKeyExchangeInitX509CertificateChainRSA()),
    103|     ])
    104| 
```
## S050 | QMIG-R10 ECDSA (legacy API) | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/ECKeyPair.java:117
```
    114|     public ECDSASignature signAndGetECDSASignature(byte[] messageHash) {
    115|         BigInteger[] components = sign(messageHash);
    116|         // in bitcoin and ethereum we would/could use .toCanonicalised(), but not in NEO, AFAIK
>>  117|         return new ECDSASignature(components[0], components[1]);
    118|     }
    119| 
    120|     /**
```
## S051 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:50
```
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacSHA1");
>>   50| 			Mac hmacSha1 = Mac.getInstance("HmacSHA1");
     51| 			hmacSha1.init(keySpec);
     52| 			byte[] hashMessage = hmacSha1.doFinal(buffer);
     53| 			return bytesToHex(hashMessage);
```
## S052 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py:96
```
     93|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV00RSA()),
     94|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV01DSS()),
     95|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV01RSA()),
>>   96|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.ECDSA), SshKeyExchangeInitHostCertificateV01ECDSA()),
     97|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.EDDSA), SshKeyExchangeInitHostCertificateV01ED25519()),
     98|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitX509CertificateDSS()),
     99|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitX509CertificateRSA()),
```
## S053 | QMIG-R12 AES-CBC | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1106
```
   1103|             salt_length_bytes=0, authentication_tag_length_bytes=0,
   1104|         ),
   1105|         AeadBulkCipherDescriptor(
>> 1106|             bulk_cipher=BlockCipher.AES_256, block_cipher_mode=BlockCipherMode.CBC,
   1107|         ): Ikev2EncryptionTransformDerivationParameters(
   1108|             write_key_length_bytes=32, on_wire_initialization_vector_length_bytes=16,
   1109|             salt_length_bytes=0, authentication_tag_length_bytes=0,
```
## S054 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:41
```
     38| 
     39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
     43| 			return bytesToHex(retVal);
     44| 		} catch (Exception e) {
```
## S055 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:41
```
     38| 
     39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
     43| 			return bytesToHex(retVal);
     44| 		} catch (Exception e) {
```
## S056 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:485
```
    482| 		public TerminalNode TINV() { return getToken(mathParser.TINV, 0); }
    483| 		public TerminalNode REGEX() { return getToken(mathParser.REGEX, 0); }
    484| 		public TerminalNode ISREGEX() { return getToken(mathParser.ISREGEX, 0); }
>>  485| 		public TerminalNode HMACMD5() { return getToken(mathParser.HMACMD5, 0); }
    486| 		public TerminalNode HMACSHA1() { return getToken(mathParser.HMACSHA1, 0); }
    487| 		public TerminalNode HMACSHA256() { return getToken(mathParser.HMACSHA256, 0); }
    488| 		public TerminalNode HMACSHA512() { return getToken(mathParser.HMACSHA512, 0); }
```
## S057 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:572
```
    569|         IsParameter2[SHA1] = true;
    570|         IsParameter2[SHA256] = true;
    571|         IsParameter2[SHA512] = true;
>>  572|         IsParameter2[HMACMD5] = true;
    573|         IsParameter2[HMACSHA1] = true;
    574|         IsParameter2[HMACSHA256] = true;
    575|         IsParameter2[HMACSHA512] = true;
```
## S058 | QMIG-R09 EC (legacy API) | HathorNetwork/hathor-core :: hathorlib/hathorlib/utils/address.py:161
```
    158| 
    159| def get_public_key_from_bytes_compressed(public_key_bytes: bytes) -> ec.EllipticCurvePublicKey:
    160|     """Return the cryptography public key from the compressed bytes format."""
>>  161|     return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public_key_bytes)
    162| 
    163| 
    164| def get_address_b58_from_public_key(public_key: ec.EllipticCurvePublicKey) -> str:
```
## S059 | QMIG-R10 ECDSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:202
```
    199| 
    200|     private static Signature newECSignature() {
    201|         try {
>>  202|             return Signature.getInstance(EC_SIGN_ALGO);
    203|         } catch (NoSuchAlgorithmException e) {
    204|             throw new InternalError(e);
    205|         }
```
## S060 | QMIG-R05 MD5 | inspectIT/inspectit-ocelot :: components/inspectit-ocelot-configurationserver/src/main/java/rocks/inspectit/ocelot/agentconfiguration/AgentConfiguration.java:88
```
     85|         }
     86| 
     87|         String configYaml = yamlResult == null ? "" : new Yaml().dump(yamlResult);
>>   88|         String hash = DigestUtils.md5DigestAsHex(configYaml.getBytes(Charset.defaultCharset()));
     89| 
     90|         return new AgentConfiguration(mapping, documentationSuppliers, configYaml, hash);
     91|     }
```
## S061 | QMIG-R04 SHA-1 | c0r0n3r/cryptolyzer :: cryptolyzer/common/x509.py:206
```
    203|         for trust_store_owner in Entity.get_items_by_role(EntityRole.CA_TRUST_STORE_OWNER):
    204|             context = certvalidator.context.ValidationContext(
    205|                 weak_hash_algos=set(),
>>  206|                 whitelisted_certs=[item.fingerprints[Hash.SHA1] for item in self._validated.items],
    207|                 trust_roots=list(map(
    208|                     lambda root_certificate: self._get_asn1crypto_certificate(root_certificate.value.certificate),
    209|                     RootCertificate.get_items_by_trust_owner(trust_store_owner),
```
## S062 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:50
```
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacMD5");
>>   50| 			Mac hmacMd5 = Mac.getInstance("HmacMD5");
     51| 			hmacMd5.init(keySpec);
     52| 			byte[] hashMessage = hmacMd5.doFinal(buffer);
     53| 			return bytesToHex(hashMessage);
```
## S063 | QMIG-R10 ECDSA (legacy API) | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/ECKeyPair.java:195
```
    192|     private static KeyPair createSecp256r1KeyPair() throws NoSuchProviderException, NoSuchAlgorithmException,
    193|             InvalidAlgorithmParameterException {
    194| 
>>  195|         KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("ECDSA", BouncyCastleProvider.PROVIDER_NAME);
    196| 
    197|         ECGenParameterSpec ecGenParameterSpec = new ECGenParameterSpec("secp256r1");
    198|         keyPairGenerator.initialize(ecGenParameterSpec, SecureRandomUtils.secureRandom());
```
## S064 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ike/pubkey.py:100
```
     97| _IKEV2_PUBKEY_AUTH_METHODS: tuple[Ikev2AuthenticationMethod, ...] = (
     98|     Ikev2AuthenticationMethod.RSA_DIGITAL_SIGNATURE,
     99|     Ikev2AuthenticationMethod.DSS_DIGITAL_SIGNATURE,
>>  100|     Ikev2AuthenticationMethod.ECDSA_SHA_256_P_256,
    101|     Ikev2AuthenticationMethod.ECDSA_SHA_384_P_384,
    102|     Ikev2AuthenticationMethod.ECDSA_SHA_512_P_521,
    103|     Ikev2AuthenticationMethod.DIGITAL_SIGNATURE,
```
## S065 | QMIG-R08 RSA (legacy API) | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java:55
```
     52|             IOHelper.write(ecdsaPublicKeyPath, ecdsaPublicKey.getEncoded());
     53|             IOHelper.write(ecdsaPrivateKeyPath, ecdsaPrivateKey.getEncoded());
     54|         }
>>   55|         Path rsaPublicKeyPath = keyDirectory.resolve("rsa_id.pub"), rsaPrivateKeyPath = keyDirectory.resolve("rsa_id");
     56|         if (IOHelper.isFile(rsaPublicKeyPath) && IOHelper.isFile(rsaPrivateKeyPath)) {
     57|             logger.info("Reading RSA keypair");
     58|             rsaPublicKey = SecurityHelper.toPublicRSAKey(IOHelper.read(rsaPublicKeyPath));
```
## S066 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastFunctionFactory.java:190
```
    187|             case FastToken.LOOKFLOOR: return new Function_LOOKFLOOR(funcs);
    188|             case FastToken.LOWER: return new Function_LOWER(funcs);
    189|             case FastToken.MAX: return new Function_MAX(funcs);
>>  190|             case FastToken.MD5: return new Function_MD5(funcs);
    191|             case FastToken.MEDIAN: return new Function_MEDIAN(funcs);
    192|             case FastToken.MID: return new Function_MID(funcs);
    193|             case FastToken.MIN: return new Function_MIN(funcs);
```
## S067 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/nanocontracts/utils.py:60
```
     57| 
     58|     assert isinstance(nano_header.tx, Transaction)
     59|     data = nano_header.tx.get_sighash_all_data()
>>   60|     signature = privkey.sign(data, ec.ECDSA(hashes.SHA256()))
     61| 
     62|     nano_header.nc_script = P2PKH.create_input_data(public_key_bytes=pubkey_bytes, signature=signature)
     63| 
```
## S068 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:42
```
     39| 		if (args2.IsErrorOrNone()) {
     40| 			return args2;
     41| 		}
>>   42| 		String t = GetHmacMd5String(args1.TextValue().getBytes(StandardCharsets.UTF_8), args2.TextValue());
     43| 		return Operand.Create(t);
     44| 	}
     45| 
```
## S069 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1486
```
   1483| 			case HEX2BIN:
   1484| 			case HEX2DEC:
   1485| 			case HEX2OCT:
>> 1486| 			case HMACMD5:
   1487| 			case HMACSHA1:
   1488| 			case HMACSHA256:
   1489| 			case HMACSHA512:
```
## S070 | QMIG-R08 RSA (legacy API) | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:94
```
     91| 
     92|     public static KeyPair genRSAKeyPair(SecureRandom random) {
     93|         try {
>>   94|             KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA_ALGO);
     95|             generator.initialize(RSA_KEY_LENGTH_BITS, random);
     96|             return generator.genKeyPair();
     97|         } catch (NoSuchAlgorithmException e) {
```
## S071 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: tools/speed-check.py:25
```
     22| print('Generation of digital signatures per second: {:.1f}'.format(number / dt))
     23| 
     24| pub_key = priv_key.public_key()
>>   25| signature = priv_key.sign(data, ec.ECDSA(hashes.SHA256()))
     26| dt = timeit.timeit('pub_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))', number=number, globals=globals())
     27| print('Verification of digital signatures per second: {:.1f}'.format(number / dt))
```
## S072 | QMIG-R05 MD5 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/binary/BuildContext.java:226
```
    223| 
    224|         @Override
    225|         public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
>>  226|             byte[] digest = SecurityHelper.digest(SecurityHelper.DigestAlgorithm.MD5, file);
    227|             String fileName = IOHelper.toString(sourceDir.relativize(file));
    228|             if (hashs != null) {
    229|                 hashs.put(fileName, digest);
```
## S073 | QMIG-R04 SHA-1 | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1160
```
   1157|             mac_algorithm=MAC.MD5, integrity_check_value_length_bytes=16,
   1158|         ),
   1159|         Ikev2IntegrityAlgorithm.AUTH_HMAC_SHA1_160: Ikev2IntegrityTransformDerivationParameters(
>> 1160|             mac_algorithm=MAC.SHA1, integrity_check_value_length_bytes=20,
   1161|         ),
   1162|         # RFC 4868 §2.1 — HMAC-SHA2. Transform IDs 12 (SHA2-256-128), 13
   1163|         # (SHA2-384-192), 14 (SHA2-512-256). Truncated ICV is standard.
```
## S074 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:109
```
    106| 			"PPMT", "PRODUCT", "PROPER", "PV", "QUARTILE", "QUOTIENT", "RADIANS", 
    107| 			"RANDBETWEEN", "RANK", "RATE", "REGEX", "REGEXREPLACE", "REMOVEEND", 
    108| 			"REMOVESTART", "REPLACE", "REPT", "RIGHT", "RMB", "ROMAN", "ROUND", "ROUNDDOWN", 
>>  109| 			"ROUNDUP", "SEARCH", "SEC", "SECH", "SECOND", "SERIESSUM", "SHA1", "SHA256", 
    110| 			"SHA512", "SIGN", "SIN", "SINH", "SLN", "SLOPE", "SMALL", "SPLIT", "SQRT", 
    111| 			"SQRTPI", "STARTSWITH", "STDEV", "STDEVP", "SUBSTITUTE", "SUBSTRING", 
    112| 			"SUM", "SUMIF", "SUMPRODUCT", "SUMSQ", "SUMX2MY2", "SUMX2PY2", "SUMXMY2", 
```
## S075 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:144
```
    141| 			"EXP", "EXPONDIST", "FACT", "FACTDOUBLE", "FDIST", "FIND", "FINV", "FISHER", 
    142| 			"FISHERINV", "FIXED", "FLOOR", "FORECAST", "FV", "GAMMADIST", "GAMMAINV", 
    143| 			"GAMMALN", "GCD", "GEOMEAN", "GESTEP", "HARMEAN", "HAS", "HASVALUE", 
>>  144| 			"HEX2BIN", "HEX2DEC", "HEX2OCT", "HMACMD5", "HMACSHA1", "HMACSHA256", 
    145| 			"HMACSHA512", "HOUR", "HTMLDECODE", "HTMLENCODE", "HYPGEOMDIST", "IF", 
    146| 			"IFERROR", "IFS", "INDEXOF", "INT", "INTERCEPT", "IPMT", "IRR", "ISERROR", 
    147| 			"ISEVEN", "ISLOGICAL", "ISNONTEXT", "ISNULL", "ISNULLOREMPTY", "ISNULLORERROR", 
```
## S076 | QMIG-R09 EC (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/tls/crypto.py:229
```
    226|         TlsNamedCurve.X448,
    227|         TlsNamedCurve.SECP256R1,
    228|         TlsNamedCurve.SECP384R1,
>>  229|         TlsNamedCurve.SECP521R1,
    230|         TlsNamedCurve.FFDHE2048,
    231|         TlsNamedCurve.FFDHE3072,
    232|         TlsNamedCurve.FFDHE4096,
```
## S077 | QMIG-R10 ECDSA (legacy API) | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/ECKeyPair.java:101
```
     98|      * @return a raw {@link BigInteger} array with the signature.
     99|      */
    100|     public BigInteger[] sign(byte[] messageHash) {
>>  101|         ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
    102|         ECPrivateKeyParameters privKey = new ECPrivateKeyParameters(privateKey.getInt(),
    103|                 NeoConstants.secp256r1DomainParams());
    104|         signer.init(true, privKey);
```
## S078 | QMIG-R05 MD5 | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1157
```
   1154|         # the IANA registry for symmetry with the AH suites; some legacy
   1155|         # responders still advertise them.
   1156|         Ikev2IntegrityAlgorithm.AUTH_HMAC_MD5_128: Ikev2IntegrityTransformDerivationParameters(
>> 1157|             mac_algorithm=MAC.MD5, integrity_check_value_length_bytes=16,
   1158|         ),
   1159|         Ikev2IntegrityAlgorithm.AUTH_HMAC_SHA1_160: Ikev2IntegrityTransformDerivationParameters(
   1160|             mac_algorithm=MAC.SHA1, integrity_check_value_length_bytes=20,
```
## S079 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastKeywords.java:166
```
    163|         put("HEX2BIN", FastToken.HEX2BIN);
    164|         put("HEX2DEC", FastToken.HEX2DEC);
    165|         put("HEX2OCT", FastToken.HEX2OCT);
>>  166|         put("HMACMD5", FastToken.HMACMD5);
    167|         put("HMACSHA1", FastToken.HMACSHA1);
    168|         put("HMACSHA256", FastToken.HMACSHA256);
    169|         put("HMACSHA512", FastToken.HMACSHA512);
```
## S080 | QMIG-R05 MD5 | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1146
```
   1143|     ] = {
   1144|         # RFC 2403 — HMAC-MD5-96. Transform ID 1. 16-byte SK_ai key, 12-byte ICV.
   1145|         Ikev2IntegrityAlgorithm.AUTH_HMAC_MD5_96: Ikev2IntegrityTransformDerivationParameters(
>> 1146|             mac_algorithm=MAC.MD5, integrity_check_value_length_bytes=12,
   1147|         ),
   1148|         # RFC 2404 — HMAC-SHA1-96. Transform ID 2. 20-byte SK_ai key, 12-byte ICV.
   1149|         Ikev2IntegrityAlgorithm.AUTH_HMAC_SHA1_96: Ikev2IntegrityTransformDerivationParameters(
```
## S081 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:49
```
     46| 	private String GetHmacSha1String(byte[] buffer, String secret) {
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
>>   49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacSHA1");
     50| 			Mac hmacSha1 = Mac.getInstance("HmacSHA1");
     51| 			hmacSha1.init(keySpec);
     52| 			byte[] hashMessage = hmacSha1.doFinal(buffer);
```
## S082 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39
```
     36| 		return Operand.Create(t);
     37| 	}
     38| 
>>   39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
     41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
```
## S083 | QMIG-R02 ECDSA-P256 | GravitLauncher/Launcher :: components/launcher-utils/src/main/java/pro/gravit/utils/helper/SecurityHelper.java:28
```
     25|     public static final String EC_ALGO = "EC";
     26| 
     27|     // EC Algorithm constants
>>   28|     public static final String EC_CURVE = "secp256r1";
     29|     public static final String EC_SIGN_ALGO = "SHA256withECDSA";
     30|     public static final int TOKEN_LENGTH = 16;
     31| 
```
## S084 | QMIG-R12 AES-CBC | c0r0n3r/cryptolyzer :: cryptolyzer/ike/crypto.py:1115
```
   1112|         # Fixed 24-octet (168-bit) key, 8-octet block size (= 8-octet
   1113|         # on-wire IV), no salt, no tag.
   1114|         AeadBulkCipherDescriptor(
>> 1115|             bulk_cipher=BlockCipher.TRIPLE_DES_168, block_cipher_mode=BlockCipherMode.CBC,
   1116|         ): Ikev2EncryptionTransformDerivationParameters(
   1117|             write_key_length_bytes=24, on_wire_initialization_vector_length_bytes=8,
   1118|             salt_length_bytes=0, authentication_tag_length_bytes=0,
```
## S085 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46
```
     43| 		return Operand.Create(t);
     44| 	}
     45| 
>>   46| 	private String GetHmacMd5String(byte[] buffer, String secret) {
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacMD5");
```
## S086 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py:95
```
     92|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV00DSS()),
     93|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV00RSA()),
     94|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV01DSS()),
>>   95|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV01RSA()),
     96|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.ECDSA), SshKeyExchangeInitHostCertificateV01ECDSA()),
     97|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.EDDSA), SshKeyExchangeInitHostCertificateV01ED25519()),
     98|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitX509CertificateDSS()),
```
## S087 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/verification/on_chain_blueprint_verifier.py:151
```
    148|             raise NCInvalidPubKey('nc_pubkey is not a public key') from e
    149| 
    150|         try:
>>  151|             pubkey.verify(tx.nc_signature, data, ec.ECDSA(hashes.SHA256()))
    152|         except InvalidSignature as e:
    153|             raise NCInvalidSignature from e
    154| 
```
## S088 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/tls/client.py:342
```
    339|         super().__init__(
    340|             hostname=hostname,
    341|             protocol_version=protocol_version,
>>  342|             authentications=[Authentication.ECDSA, ],
    343|             named_curves=named_curves,
    344|             signature_algorithms=None,
    345|             extensions=extensions,
```
## S089 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/client.py:179
```
    176| class SshKeyExchangeInitHostCertificateV01ECDSA(SshKeyExchangeInitHostKeyBase):
    177|     def __init__(self):
    178|         super().__init__(
>>  179|             SshHostKeyType.HOST_CERTIFICATE, Authentication.ECDSA
    180|         )
    181| 
    182| 
```
## S090 | QMIG-R04 SHA-1 | c0r0n3r/cryptolyzer :: cryptolyzer/common/x509.py:263
```
    260|             trust_roots=[],
    261|             extra_trust_roots=[self._get_asn1crypto_certificate(self._validated.items[-1])],
    262|             weak_hash_algos=set(),
>>  263|             whitelisted_certs=[item.fingerprints[Hash.SHA1] for item in self._validated.items],
    264|             allow_fetching=True,
    265|         )
    266|         # NOTE: necessary only because of asn1crypto issue 262
```
## S091 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:26
```
     23| 
     24| 	@Override
     25| 	public String Name() {
>>   26| 		return "MD5";
     27| 	}
     28| 
     29| 	@Override
```
## S092 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/transaction/scripts/opcode.py:308
```
    305|         # pubkey is not compressed public key
    306|         raise ScriptError('OP_CHECKDATASIG: pubkey is not a public key') from e
    307|     try:
>>  308|         public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    309|         # valid, push true to stack
    310|         context.stack.append(data)
    311|     except InvalidSignature as e:
```
## S093 | QMIG-R08 RSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/tls/client.py:316
```
    313|         super().__init__(
    314|             hostname=hostname,
    315|             protocol_version=protocol_version,
>>  316|             authentications=[Authentication.RSA, ],
    317|             named_curves=named_curves,
    318|             signature_algorithms=None,
    319|             extensions=extensions,
```
## S094 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:28
```
     25| 
     26| 	@Override
     27| 	public String Name() {
>>   28| 		return "HmacSHA1";
     29| 	}
     30| 
     31| 	@Override
```
## S095 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:573
```
    570|         IsParameter2[SHA256] = true;
    571|         IsParameter2[SHA512] = true;
    572|         IsParameter2[HMACMD5] = true;
>>  573|         IsParameter2[HMACSHA1] = true;
    574|         IsParameter2[HMACSHA256] = true;
    575|         IsParameter2[HMACSHA512] = true;
    576|         IsParameter2[DATEVALUE] = true;
```
## S096 | QMIG-R10 ECDSA (legacy API) | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py:89
```
     86| class AnalyzerPublicKeys(AnalyzerSshBase):
     87|     _KEY_EXCHANGE_INIT_MESSAGES_BY_TYPE = collections.OrderedDict([
     88|         ((SshHostKeyType.HOST_KEY, Authentication.DSS), SshKeyExchangeInitHostKeyDSS()),
>>   89|         ((SshHostKeyType.HOST_KEY, Authentication.ECDSA), SshKeyExchangeInitHostKeyECDSA()),
     90|         ((SshHostKeyType.HOST_KEY, Authentication.EDDSA), SshKeyExchangeInitHostKeyED25519()),
     91|         ((SshHostKeyType.HOST_KEY, Authentication.RSA), SshKeyExchangeInitHostKeyRSA()),
     92|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV00DSS()),
```
## S097 | QMIG-R10 ECDSA (legacy API) | HathorNetwork/hathor-core :: hathor/wallet/keypair.py:93
```
     90|         private_key = self.get_private_key(password)
     91|         public_key = private_key.public_key()
     92|         public_key_bytes = get_public_key_bytes_compressed(public_key)
>>   93|         signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
     94|         script_input = P2PKH.create_input_data(public_key_bytes, signature)
     95|         return script_input
     96| 
```
## S098 | QMIG-R05 MD5 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastFunctionFactory.java:145
```
    142|             case FastToken.HEX2BIN: return new Function_HEX2BIN(funcs);
    143|             case FastToken.HEX2DEC: return new Function_HEX2DEC(funcs);
    144|             case FastToken.HEX2OCT: return new Function_HEX2OCT(funcs);
>>  145|             case FastToken.HMACMD5: return new Function_HMACMD5(funcs);
    146|             case FastToken.HMACSHA1: return new Function_HMACSHA1(funcs);
    147|             case FastToken.HMACSHA256: return new Function_HMACSHA256(funcs);
    148|             case FastToken.HMACSHA512: return new Function_HMACSHA512(funcs);
```
## S099 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA1.java:26
```
     23| 
     24| 	@Override
     25| 	public String Name() {
>>   26| 		return "SHA1";
     27| 	}
     28| 
     29| 	@Override
```
## S100 | QMIG-R04 SHA-1 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:50
```
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
     49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacSHA1");
>>   50| 			Mac hmacSha1 = Mac.getInstance("HmacSHA1");
     51| 			hmacSha1.init(keySpec);
     52| 			byte[] hashMessage = hmacSha1.doFinal(buffer);
     53| 			return bytesToHex(hashMessage);
```
