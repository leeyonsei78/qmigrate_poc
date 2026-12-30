# Precision review sheet (runA) — seed 20261231, population 383, sample 100

## S001 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8342
```
   8339|                               None)
   8340| 
   8341|   def testSecp256r1JavaUtilRandomNoParams(self):
>> 8342|     self.CheckLcgSampleSubset(SAMPLE_SECP256R1_JAVA_UTIL_RANDOM_SUBSET,
   8343|                               hidden_number_problem.SearchStrategy.DEFAULT,
   8344|                               None)
   8345| 
```
## S002 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/keypair_generator.py:38
```
     35|     Args:
     36|       seed: the initial seed used in the PRNG.
     37|     """
>>   38|     t = hashlib.sha1(seed).digest()
     39|     key = hashlib.sha1(t).digest()
     40|     self.orig_key = key
     41|     seed = hashlib.sha1(key).digest()
```
## S003 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/userauth/keyprovider/Pkcs8KeyPairParser.java:409
```
    406|     }
    407| 
    408|     private enum ECNamedCurveObjectIdentifier {
>>  409|         SECP256R1("1.2.840.10045.3.1.7", ECDSACurve.SECP256R1),
    410| 
    411|         SECP384R1("1.3.132.0.34", ECDSACurve.SECP384R1),
    412| 
```
## S004 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/jsse/provider/SignatureSchemeInfo.java:49
```
     46|         ed25519(SignatureScheme.ed25519, "Ed25519", true),
     47|         ed448(SignatureScheme.ed448, "Ed448", true),
     48| 
>>   49|         ecdsa_secp256r1_sha256(SignatureScheme.ecdsa_secp256r1_sha256, "SHA256withECDSA", "EC"),
     50|         ecdsa_secp384r1_sha384(SignatureScheme.ecdsa_secp384r1_sha384, "SHA384withECDSA", "EC"),
     51|         ecdsa_secp521r1_sha512(SignatureScheme.ecdsa_secp521r1_sha512, "SHA512withECDSA", "EC"),
     52| 
```
## S005 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:90
```
     87|             if not pu.cryptography_old_api():
     88|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     89|             else:
>>   90|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     91|             
     92|             encryptor = cipher.encryptor()
     93|             ciphertext = encryptor.update(plaintext) + encryptor.finalize()
```
## S006 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:285
```
    282|     '1dd0a378454692eb4ad68c86732404af3e73c6bf23a8ecc5449500fcab05208d')
    283| bad_ecdsa_msb_1.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    284|     'd94a29716364d9e8b67c411ee9357dd876370192')
>>  285| bad_ecdsa_msb_1.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    286| bad_ecdsa_msb_1.issuer_key_info.x = util.Hex2Bytes(
    287|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    288| bad_ecdsa_msb_1.issuer_key_info.y = util.Hex2Bytes(
```
## S007 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8280
```
   8277|     # it is possible to detect java.util.random with approximately
   8278|     # 70-80% success probability. Given more than two signatures the
   8279|     # probability becomes a bit better, but the check fails sometimes.
>> 8280|     self.CheckLcgSample(SAMPLE_SECP256R1_JAVA_UTIL_RANDOM,
   8281|                         lcg_constants.LcgName.JAVA_UTIL_RANDOM, 2, 1)
   8282| 
   8283|   def testSecp256k1JavaUtilRandomPrecomputation(self):
```
## S008 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/transport/kex/ECDHNistP.java:66
```
     63| 
     64|         @Override
     65|         public KeyExchange create() {
>>   66|             return new ECDHNistP("secp256r1", new SHA256());
     67|         }
     68| 
     69|         @Override
```
## S009 | QMIG-R02 ECDSA-P256 | Legrandin/pycryptodome :: lib/Crypto/SelfTest/Protocol/test_ecdh.py:181
```
    178| 
    179| def load_wycheproof_vectors_ecdh_keys():
    180|     vectors = []
>>  181|     for curve in ("secp224r1", "secp256r1", "secp384r1", "secp521r1"):
    182|         vectors += _load_tests_ecdh_keys("ecdh_%s_pem_test.json" % curve)
    183|     for curve in ("secp256r1", "secp384r1", "secp521r1", "secp256k1"):
    184|         vectors += _load_tests_ecdh_keys("ecdh_%s_webcrypto_test.json" % curve)
```
## S010 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:61
```
     58|         switch (sigID)
     59|         {
     60|         case ecdsa_secp256r1_sha256:
>>   61|             domainParams = ECNamedDomainParameters.lookup(SECObjectIdentifiers.secp256r1);
     62|             break;
     63|         case ecdsa_secp521r1_sha512:
     64|             domainParams = ECNamedDomainParameters.lookup(SECObjectIdentifiers.secp521r1);
```
## S011 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1447
```
   1444| 
   1445| CONSTANT_FACTORY: list[LcgConstants] = [
   1446|     SECP256R1_GMP32,
>> 1447|     SECP256R1_GMP40,
   1448|     SECP256R1_GMP64,
   1449|     SECP256R1_GMP128,
   1450|     SECP256R1_GMP196,
```
## S012 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:3180
```
   3177| 
   3178| SAMPLE_SECP256R1_GMP64_32: EcdsaSample = {
   3179|     "curve":
>> 3180|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   3181|     "priv":
   3182|         2381547652637799425826647849277346100439345184986014423280612503537612785443,
   3183|     "signatures": [{
```
## S013 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:43
```
     40| # Both Bias.MSB and Bias.COMMON_PREFIX find the private key from 40 signatures.
     41| SAMPLE_SECP256R1_8: EcdsaSample = {
     42|     "curve":
>>   43|         paranoid_pb2.CurveType.CURVE_SECP256R1,
     44|     "priv":
     45|         22470824440042017436789720217002565407737770068457900321343307987821884145944,
     46|     "signatures": [
```
## S014 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ec_util_test.py:341
```
    338|     )
    339| 
    340|   def testOutOfRangeBoundsRaiseValueError(self):
>>  341|     c = ec_util.CURVE_FACTORY[paranoid_pb2.CurveType.CURVE_SECP256R1]
    342|     assert c is not None
    343|     with self.assertRaises(ValueError):
    344|       c.BatchDL([c.g], 1 << 62)
```
## S015 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:107
```
    104|             if not pu.cryptography_old_api():
    105|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    106|             else:
>>  107|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    108| 
    109|             decryptor = cipher.decryptor()
    110|             plaintext = decryptor.update(ciphertext) + decryptor.finalize()
```
## S016 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/EcUtilsBenchmark.java:33
```
     30|     accpPrivateKey = keyPair.getPrivate();
     31| 
     32|     kpg = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
>>   33|     kpg.initialize(new ECGenParameterSpec("secp256r1"));
     34|     keyPair = kpg.generateKeyPair();
     35|     bcPrivateKey = keyPair.getPrivate();
     36|   }
```
## S017 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:290
```
    287|         rnd_int >>= 8
    288|     d_java = util.Bytes2Int(bytes(java_bytes))
    289|     key_java_p256 = _MakeECKeyFromPrivate(
>>  290|         paranoid_pb2.CurveType.CURVE_SECP256R1, d_java % int(p256.n)
    291|     )
    292| 
    293|     # 2. Python random.Random(0) randrange(1, n).
```
## S018 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:1058
```
   1055|             False,
   1056|         ),
   1057|         (
>> 1058|             paranoid_pb2.CurveType.CURVE_SECP256R1,
   1059|             p256,
   1060|             util.Bytes2Int(b'\x42' * 32) % int(p256.n),
   1061|             False,
```
## S019 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:938
```
    935| 
    936|   def testCheckUnseededRandECDSANonce(self):
    937|     check = ecdsa_sig_checks.CheckUnseededRandECDSANonce()
>>  938|     p256 = ec_util.CURVE_FACTORY[paranoid_pb2.CurveType.CURVE_SECP256R1]
    939|     p384 = ec_util.CURVE_FACTORY[paranoid_pb2.CurveType.CURVE_SECP384R1]
    940|     p521 = ec_util.CURVE_FACTORY[paranoid_pb2.CurveType.CURVE_SECP521R1]
    941|     assert p256 is not None and p384 is not None and p521 is not None
```
## S020 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:119
```
    116|     {
    117|         switch (sigID)
    118|         {
>>  119|         case ecdsa_secp256r1_sha256:
    120|         case ecdsa_secp521r1_sha512:
    121|         case ecdsa_secp384r1_sha384:
    122|             return ((ECPublicKeyParameters)key).getQ().getEncoded(false);
```
## S021 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8150
```
   8147|   # YY bits output was used.
   8148|   #
   8149|   # The largest LCG used by GMP has a 256 bit state and 128 bit output.
>> 8150|   # This means for example that ECDSA signatures for secp256r1 with
   8151|   # independently seeded instances of the random number generator do not
   8152|   # have any redundancy and hence can not be recognized with the method
   8153|   # tested here.
```
## S022 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:69
```
     66| good_ec_key_secp256k1.ec_info.y = util.Hex2Bytes(
     67|     '0e16ea79206f8039a817854ce05284995b3968c6ff6e3de7e443690902a5e7c6')
     68| 
>>   69| good_ec_key_secp256r1 = paranoid_pb2.ECKey()
     70| good_ec_key_secp256r1.ec_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
     71| good_ec_key_secp256r1.ec_info.x = util.Hex2Bytes(
     72|     '972ba353e0252fc905ba62045b1acbee742f1744382e05ddd66e1f59c7940a43')
```
## S023 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:1097
```
   1094|     r_weak = util.Bytes2Int(weak_sigs[0].ecdsa_sig_info.r)
   1095|     colliding_r64 = copy.deepcopy(good_ecdsa_secp256r1)
   1096|     colliding_r64.ecdsa_sig_info.r = util.Int2Bytes(r_weak ^ (1 << 80))
>> 1097|     forged_exact_r = copy.deepcopy(good_ecdsa_secp256r1)
   1098|     forged_exact_r.ecdsa_sig_info.r = util.Int2Bytes(r_weak)
   1099|     non_weak = [colliding_r64, forged_exact_r]
   1100|     self.assertFalse(check.Check(non_weak))
```
## S024 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/ec_util_test.py:45
```
     42|   main_curves = [
     43|       (n, c)
     44|       for n, c in curves
>>   45|       if n in ("secp256r1", "secp384r1", "secp521r1")
     46|   ]
     47| 
     48|   @parameterized.named_parameters(*curves)
```
## S025 | QMIG-R02 ECDSA-P256 | jwtk/jjwt :: api/src/main/java/io/jsonwebtoken/security/Keys.java:220
```
    217|      * <td>ES256</td>
    218|      * <td>256 bits</td>
    219|      * <td>{@code P-256}</td>
>>  220|      * <td>{@code secp256r1}</td>
    221|      * </tr>
    222|      * <tr>
    223|      * <td>ES384</td>
```
## S026 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:860
```
    857| # Bias.COMMON_PREFIX should find the private key with 18 signatures.
    858| SAMPLE_SECP256R1_WITH_OFFSET_16: EcdsaSample = {
    859|     "curve":
>>  860|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    861|     "priv":
    862|         34830213019577436787315413192344685478003280064873344898653323738461166241050,
    863|     "signatures": [
```
## S027 | QMIG-R02 ECDSA-P256 | Legrandin/pycryptodome :: lib/Crypto/SelfTest/Protocol/test_ecdh.py:122
```
    119|     vectors += _load_tests_ecdh("ecdh_secp521r1_ecpoint_test.json")
    120| 
    121|     vectors += _load_tests_ecdh("ecdh_secp224r1_test.json")
>>  122|     vectors += _load_tests_ecdh("ecdh_secp256r1_test.json")
    123|     vectors += _load_tests_ecdh("ecdh_secp384r1_test.json")
    124|     vectors += _load_tests_ecdh("ecdh_secp521r1_test.json")
    125|     vectors += _load_tests_ecdh("ecdh_secp256k1_test.json")
```
## S028 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:892
```
    889|     # Mixed batch: an issuer with one normal signature and one CVE-2008-0166
    890|     # signature has both flagged with d attached, while an unrelated strong
    891|     # issuer in the same batch remains unflagged.
>>  892|     p256 = ec_util.CURVE_FACTORY[paranoid_pb2.CurveType.CURVE_SECP256R1]
    893|     assert p256 is not None
    894|     compromised_d = rng.randrange(1 << 254, int(p256.n))
    895|     strong_nonce = rng.randrange(1 << 254, int(p256.n))
```
## S029 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/userauth/keyprovider/PuTTYKeyPairParser.java:147
```
    144|         final ECDSACurve ecdsaCurve;
    145|         switch (keyType) {
    146|             case ECDSA256:
>>  147|                 ecdsaCurve = ECDSACurve.SECP256R1;
    148|                 break;
    149|             case ECDSA384:
    150|                 ecdsaCurve = ECDSACurve.SECP384R1;
```
## S030 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:1106
```
   1103| # Bias.GENERALIZED should find the private key with 18 signatures.
   1104| SAMPLE_SECP256R1_ZEROS_96_160: EcdsaSample = {
   1105|     "curve":
>> 1106|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   1107|     "priv":
   1108|         27252716670553637860353847469097434815817558841540181451055081776057886420493,
   1109|     "signatures": [
```
## S031 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/asn1/nist/NISTNamedCurves.java:41
```
     38|         defineCurve("K-163", SECObjectIdentifiers.sect163k1);
     39|         defineCurve("P-521", SECObjectIdentifiers.secp521r1);
     40|         defineCurve("P-384", SECObjectIdentifiers.secp384r1);
>>   41|         defineCurve("P-256", SECObjectIdentifiers.secp256r1);
     42|         defineCurve("P-224", SECObjectIdentifiers.secp224r1);
     43|         defineCurve("P-192", SECObjectIdentifiers.secp192r1);
     44|     }
```
## S032 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:88
```
     85| 
     86|         elif cp.PROVIDER == cp.PROVIDER_PYCA:
     87|             if not pu.cryptography_old_api():
>>   88|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     89|             else:
     90|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     91|             
```
## S033 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:76
```
     73| # An issuer EC key where the words in the private key repeat.
     74| # The private key is
     75| # 0xe899250fe899250fe899250fe899250fe899250fe899250fe899250fe899250f
>>   76| bad_ecdsa_secp256r1_repeat = paranoid_pb2.ECDSASignature()
     77| bad_ecdsa_secp256r1_repeat.ecdsa_sig_info.algorithm = paranoid_pb2.SignatureAlgorithm.ECDSA_WITH_SHA512
     78| bad_ecdsa_secp256r1_repeat.ecdsa_sig_info.r = util.Hex2Bytes(
     79|     'a579c98160c2e4066f8defcc2a8510f027531287ee4b593fd9a2b17f6a9d86d9')
```
## S034 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:2955
```
   2952| # Bias.GENERALIZED should find the private key with 23-27 signatures.
   2953| SAMPLE_SECP256R1_U2F_MOST_SIGNIFICANT_WORD: EcdsaSample = {
   2954|     "curve":
>> 2955|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   2956|     "priv":
   2957|         42510475009311538394364635897347687318136571214211424020779251171083014704030,
   2958|     "signatures": [
```
## S035 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8040
```
   8037|     self.assertContainsSubset([priv], guesses)
   8038| 
   8039|   def testSecp256r1Msb8(self):
>> 8040|     self.CheckSample(SAMPLE_SECP256R1_8,
   8041|                      hidden_number_problem.Bias.COMMON_PREFIX, None)
   8042| 
   8043|   def testSecp256r1Msb8Direct(self):
```
## S036 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:356
```
    353|         % int(p256.n),
    354|     )
    355|     key_repeat_byte = _MakeECKeyFromPrivate(
>>  356|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    357|         util.Bytes2Int(b'\x42' * 32) % int(p256.n),
    358|     )
    359| 
```
## S037 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/common/ECDSACurve.java:23
```
     20|  */
     21| public enum ECDSACurve {
     22|     /** NIST P-256 */
>>   23|     SECP256R1("secp256r1"),
     24| 
     25|     /** NIST P-384 */
     26|     SECP384R1("secp384r1"),
```
## S038 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:1462
```
   1459|     SECP384R1_GMP196,
   1460|     SECP384R1_GMP200,
   1461|     SECP384R1_GMP256,
>> 1462|     SECP256R1_JAVA_UTIL_RANDOM,
   1463|     SECP256K1_JAVA_UTIL_RANDOM,
   1464|     SECP384R1_JAVA_UTIL_RANDOM,
   1465| ]
```
## S039 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:149
```
    146|     SignatureAlgorithmOID.RSA_WITH_SHA3_256: hashes.SHA3_256(),
    147|     SignatureAlgorithmOID.RSA_WITH_SHA3_384: hashes.SHA3_384(),
    148|     SignatureAlgorithmOID.RSA_WITH_SHA3_512: hashes.SHA3_512(),
>>  149|     SignatureAlgorithmOID.ECDSA_WITH_SHA1: hashes.SHA1(),
    150|     SignatureAlgorithmOID.ECDSA_WITH_SHA224: hashes.SHA224(),
    151|     SignatureAlgorithmOID.ECDSA_WITH_SHA256: hashes.SHA256(),
    152|     SignatureAlgorithmOID.ECDSA_WITH_SHA384: hashes.SHA384(),
```
## S040 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/math/ec/custom/sec/SecP256R1Curve.java:20
```
     17|     public static final BigInteger q = SecP256R1FieldElement.Q;
     18| 
     19|     private static final int SECP256R1_DEFAULT_COORDS = COORD_JACOBIAN;
>>   20|     private static final ECFieldElement[] SECP256R1_AFFINE_ZS = new ECFieldElement[] { new SecP256R1FieldElement(ECConstants.ONE) }; 
     21| 
     22|     protected SecP256R1Point infinity;
     23| 
```
## S041 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:259
```
    256|     ]
    257| }
    258| 
>>  259| SECP256R1_GMP196: LcgConstants = {
    260|     'curve':
    261|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    262|     'lcg':
```
## S042 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:139
```
    136|     private static final String[] CURVE_NAMES = new String[]{ "sect163k1", "sect163r1", "sect163r2", "sect193r1",
    137|         "sect193r2", "sect233k1", "sect233r1", "sect239k1", "sect283k1", "sect283r1", "sect409k1", "sect409r1",
    138|         "sect571k1", "sect571r1", "secp160k1", "secp160r1", "secp160r2", "secp192k1", "secp192r1", "secp224k1",
>>  139|         "secp224r1", "secp256k1", "secp256r1", "secp384r1", "secp521r1", "brainpoolP256r1", "brainpoolP384r1",
    140|         "brainpoolP512r1", "X25519", "X448", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1",
    141|         "Tc26-Gost-3410-12-256-paramSetA", "GostR3410-2001-CryptoPro-A", "GostR3410-2001-CryptoPro-B",
    142|         "GostR3410-2001-CryptoPro-C", "Tc26-Gost-3410-12-512-paramSetA", "Tc26-Gost-3410-12-512-paramSetB",
```
## S043 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:5326
```
   5323|     }]
   5324| }
   5325| 
>> 5326| SAMPLE_SECP256R1_GMP200_100: EcdsaSample = {
   5327|     "curve":
   5328|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   5329|     "priv":
```
## S044 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/primitives/serialization/ssh.py:1429
```
   1426|         else:
   1427|             assert isinstance(signature_key, rsa.RSAPublicKey)
   1428|             if self._inner_sig_type == _SSH_RSA:
>> 1429|                 hash_alg = hashes.SHA1()
   1430|             elif self._inner_sig_type == _SSH_RSA_SHA256:
   1431|                 hash_alg = hashes.SHA256()
   1432|             else:
```
## S045 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/AesKwp.java:74
```
     71|     wrapper.init(Cipher.WRAP_MODE, kek);
     72|     wrappedRsaKey = wrapper.wrap(unwrappedRsaKey);
     73| 
>>   74|     // SunJCE seems to have somewhat spotty impls. for secp256r1. if not
     75|     // found, set to null so the relevant EC benchmarks are skipped without
     76|     // interfering with the others.
     77|     try {
```
## S046 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/bc/BcITSPublicVerificationKey.java:36
```
     33|         ASN1ObjectIdentifier curveID = ((ECNamedDomainParameters)pubKey.getParameters()).getName();
     34|         ECPoint q = pubKey.getQ();
     35| 
>>   36|         if (curveID.equals(SECObjectIdentifiers.secp256r1))
     37|         {
     38|             return new PublicVerificationKey(
     39|                 PublicVerificationKey.ecdsaNistP256,
```
## S047 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:325
```
    322|     )
    323| 
    324|     # 4. Zero/empty seed hash, SHAKE-256, BIP-32, and repeated-byte scalars
>>  325|     # across secp256r1, secp384r1, and secp521r1.
    326|     key_sha256_empty_p256 = _MakeECKeyFromPrivate(
    327|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    328|         util.Bytes2Int(hashlib.sha256(b'').digest()) % int(p256.n),
```
## S048 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:69
```
     66| 
     67| SECP256R1_GMP32: LcgConstants = {
     68|     'curve':
>>   69|         paranoid_pb2.CurveType.CURVE_SECP256R1,
     70|     'lcg':
     71|         LcgName.GMP,
     72|     'lcg_size':
```
## S049 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:124
```
    121| 
    122| SECP256R1_GMP40: LcgConstants = {
    123|     'curve':
>>  124|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    125|     'lcg':
    126|         LcgName.GMP,
    127|     'lcg_size':
```
## S050 | QMIG-R04 SHA-1 | hierynomus/sshj :: src/main/java/net/schmizz/sshj/userauth/keyprovider/PuTTYKeyPairParser.java:340
```
    337|     private Mac prepareVerifyMacV2(final char[] passphrase) throws IOException {
    338|         // The key to the MAC is itself a SHA-1 hash of (v1/v2 key only):
    339|         try {
>>  340|             MessageDigest digest = MessageDigest.getInstance("SHA-1");
    341|             digest.update("putty-private-key-file-mac-key".getBytes());
    342|             if (passphrase != null) {
    343|                 byte[] encodedPassphrase = PasswordUtils.toByteArray(passphrase);
```
## S051 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/bc/BcMlsSigner.java:90
```
     87|         SecureRandom random = CryptoServicesRegistrar.getSecureRandom();
     88|         switch (sigID)
     89|         {
>>   90|         case ecdsa_secp256r1_sha256:
     91|         case ecdsa_secp521r1_sha512:
     92|         case ecdsa_secp384r1_sha384:
     93|             ECKeyPairGenerator pGen = new ECKeyPairGenerator();
```
## S052 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/MlsCipherSuite.java:106
```
    103|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA256Di
    104|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Di
    105|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES128GCM_SHA256_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES128GCM_SHA256_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
>>  106|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES256GCM_SHA384_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES256GCM_SHA384_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
    107|     public static final MlsCipherSuite BCMLS_192_MLKEM1024P384_AES256GCM_SHA384_P384 = new MlsCipherSuite(MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384, new BcMlsSigner(MlsSigner.ecdsa_secp384r1_sha384), new BcMlsKdf(new S
    108|     public static final MlsCipherSuite BCMLS_128_MLKEM768_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Digest()), new
    109|     public static final MlsCipherSuite BCMLS_128_MLKEM768_AES256GCM_SHA384_P256 = new MlsCipherSuite(MLS_128_MLKEM768_AES256GCM_SHA384_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA384Diges
```
## S053 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/x509/extensions.py:78
```
     75|         )
     76|         data = asn1.parse_spki_for_data(serialized)
     77| 
>>   78|     return hashlib.sha1(data).digest()
     79| 
     80| 
     81| def _make_sequence_methods(field_name: str):
```
## S054 | QMIG-R04 SHA-1 | nats-io/nats.java :: src/main/java/io/nats/client/support/WebSocket.java:133
```
    130|         // 4. Sec-WebSocket-Accept: base64(sha1(key + "258EAF..."))
    131|         MessageDigest sha1;
    132|         try {
>>  133|             sha1 = MessageDigest.getInstance("SHA-1");
    134|         } catch (NoSuchAlgorithmException ex) {
    135|             throw new IllegalStateException(ex);
    136|         }
```
## S055 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:456
```
    453|     'b774d673125c78aeb1cdac1bcbdef7e8f9f1cf936db8b5c0ed539f56c61a1e2c')
    454| bad_ecdsa_generalized_2.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    455|     '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969')
>>  456| bad_ecdsa_generalized_2.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    457| bad_ecdsa_generalized_2.issuer_key_info.x = util.Hex2Bytes(
    458|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    459| bad_ecdsa_generalized_2.issuer_key_info.y = util.Hex2Bytes(
```
## S056 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:139
```
    136| 
    137| _SIG_OIDS_TO_HASH: dict[ObjectIdentifier, hashes.HashAlgorithm | None] = {
    138|     SignatureAlgorithmOID.RSA_WITH_MD5: hashes.MD5(),
>>  139|     SignatureAlgorithmOID.RSA_WITH_SHA1: hashes.SHA1(),
    140|     SignatureAlgorithmOID._RSA_WITH_SHA1: hashes.SHA1(),
    141|     SignatureAlgorithmOID.RSA_WITH_SHA224: hashes.SHA224(),
    142|     SignatureAlgorithmOID.RSA_WITH_SHA256: hashes.SHA256(),
```
## S057 | QMIG-R04 SHA-1 | tlsfuzzer/python-ecdsa :: src/ecdsa/test_keys.py:937
```
    934|     b"\x00\x01\t\r\n\x00\x00\x00\xff\xf0"
    935| )
    936| assert len(data) % 4 == 0
>>  937| sha1 = hashlib.sha1()
    938| sha1.update(data)
    939| data_hash = sha1.digest()
    940| assert isinstance(data_hash, bytes)
```
## S058 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/SignatureScheme.java:247
```
    244|         case ecdsa_brainpoolP512r1tls13_sha512:
    245|             return NamedGroup.brainpoolP512r1tls13;
    246|         case ecdsa_secp256r1_sha256:
>>  247|             return NamedGroup.secp256r1;
    248|         case ecdsa_secp384r1_sha384:
    249|             return NamedGroup.secp384r1;
    250|         case ecdsa_secp521r1_sha512:
```
## S059 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/NamedGroup.java:152
```
    149|     {
    150|         switch (namedGroup)
    151|         {
>>  152|         case secp256r1:
    153|         case secp384r1:
    154|         case secp521r1:
    155|         case x25519:
```
## S060 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8103
```
   8100|     self.CheckSample(SAMPLE_SECP256R1_32, hidden_number_problem.Bias.MSB, None)
   8101| 
   8102|   def testSecp256r1Zeros(self):
>> 8103|     self.CheckSample(SAMPLE_SECP256R1_ZEROS_96_160,
   8104|                      hidden_number_problem.Bias.GENERALIZED, None)
   8105| 
   8106|   def testSecp256r1Glibc(self):
```
## S061 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:344
```
    341|     '22679be92f008d2d76ae06a3d46802be6108bfc7e955256cd786b2d54f59c1ae')
    342| bad_ecdsa_common_prefix_2.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    343|     'f7ff9e8b7bb2e09b70935a5d785e0cc5d9d0abf0')
>>  344| bad_ecdsa_common_prefix_2.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    345| bad_ecdsa_common_prefix_2.issuer_key_info.x = util.Hex2Bytes(
    346|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    347| bad_ecdsa_common_prefix_2.issuer_key_info.y = util.Hex2Bytes(
```
## S062 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8119
```
   8116|                      hidden_number_problem.Bias.GENERALIZED, None)
   8117| 
   8118|   def testSecp256r1PosixTruncated(self):
>> 8119|     self.CheckSample(SAMPLE_SECP256R1_POSIX_TRUNCATED,
   8120|                      hidden_number_problem.Bias.GENERALIZED, None)
   8121| 
   8122|   def testSecp256r1Mmix(self):
```
## S063 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/primitives/serialization/ssh.py:1444
```
   1441| 
   1442| 
   1443| def _get_ec_hash_alg(curve: ec.EllipticCurve) -> hashes.HashAlgorithm:
>> 1444|     if isinstance(curve, ec.SECP256R1):
   1445|         return hashes.SHA256()
   1446|     elif isinstance(curve, ec.SECP384R1):
   1447|         return hashes.SHA384()
```
## S064 | QMIG-R02 ECDSA-P256 | pyca/cryptography :: src/cryptography/hazmat/backends/openssl/backend.py:60
```
     57|     )
     58|     _fips_ecdh_curves = (
     59|         ec.SECP224R1,
>>   60|         ec.SECP256R1,
     61|         ec.SECP384R1,
     62|         ec.SECP521R1,
     63|     )
```
## S065 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:330
```
    327|     'b32d96b7ff5ab009979836a0442b94f4c4cc0cbab7618d3b8d9df6a5b8660b55')
    328| bad_ecdsa_common_prefix_1.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    329|     'f7ff9e8b7bb2e09b70935a5d785e0cc5d9d0abf0')
>>  330| bad_ecdsa_common_prefix_1.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    331| bad_ecdsa_common_prefix_1.issuer_key_info.x = util.Hex2Bytes(
    332|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    333| bad_ecdsa_common_prefix_1.issuer_key_info.y = util.Hex2Bytes(
```
## S066 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/data/debian_openssl_generator.py:184
```
    181|     while rem > 0:
    182|       j = 10 if rem >= 10 else rem
    183|       rem -= j
>>  184|       h = hashlib.sha1()
    185|       if first and self.pid != 0:
    186|         h.update(self.pack_pid)
    187|       first = False
```
## S067 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:1095
```
   1092|     # Zero-FP verification: 64-bit r-suffix collision and exact-r forgery with
   1093|     # invalid s must not be flagged.
   1094|     r_weak = util.Bytes2Int(weak_sigs[0].ecdsa_sig_info.r)
>> 1095|     colliding_r64 = copy.deepcopy(good_ecdsa_secp256r1)
   1096|     colliding_r64.ecdsa_sig_info.r = util.Int2Bytes(r_weak ^ (1 << 80))
   1097|     forged_exact_r = copy.deepcopy(good_ecdsa_secp256r1)
   1098|     forged_exact_r.ecdsa_sig_info.r = util.Int2Bytes(r_weak)
```
## S068 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:1104
```
   1101| 
   1102| # Sample with ECDSA signatures where bits 96 to 159 of k are 0.
   1103| # Bias.GENERALIZED should find the private key with 18 signatures.
>> 1104| SAMPLE_SECP256R1_ZEROS_96_160: EcdsaSample = {
   1105|     "curve":
   1106|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   1107|     "priv":
```
## S069 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:420
```
    417|     'cdf5818a45fd641048b3cc1a175c33dadff504c4067eb046b3de3a8b93a94dca')
    418| bad_ecdsa_common_postfix_5.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    419|     '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969')
>>  420| bad_ecdsa_common_postfix_5.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    421| bad_ecdsa_common_postfix_5.issuer_key_info.x = util.Hex2Bytes(
    422|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    423| bad_ecdsa_common_postfix_5.issuer_key_info.y = util.Hex2Bytes(
```
## S070 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:276
```
    273|         '6580d17dd84a873b14b9c0e1680bbdc87647f3c382902d2f58d2754b39bca874', 16
    274|     )
    275|     key_gmp_p256 = _MakeECKeyFromPrivate(
>>  276|         paranoid_pb2.CurveType.CURVE_SECP256R1,
    277|         gmp_unseeded_256 % int(p256.n),
    278|     )
    279| 
```
## S071 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:158
```
    155|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_256: hashes.SHA3_256(),
    156|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_384: hashes.SHA3_384(),
    157|     SignatureAlgorithmOID.ECDSA_WITH_SHA3_512: hashes.SHA3_512(),
>>  158|     SignatureAlgorithmOID.DSA_WITH_SHA1: hashes.SHA1(),
    159|     SignatureAlgorithmOID.DSA_WITH_SHA224: hashes.SHA224(),
    160|     SignatureAlgorithmOID.DSA_WITH_SHA256: hashes.SHA256(),
    161|     SignatureAlgorithmOID.ED25519: None,
```
## S072 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:170
```
    167| good_ec_key_secp256r1_2.ec_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    168| good_ec_key_secp256r1_2.ec_info.x = util.Hex2Bytes(
    169|     'a20114784470a43deb937c5b4c400c27ede413017b0afebf28c259efb01bc324')
>>  170| good_ec_key_secp256r1_2.ec_info.y = util.Hex2Bytes(
    171|     '971b6d3ad75954d739a89fca59e91b5a2b0e834449b821e15d8cc070883dfbce')
    172| 
    173| good_ec_secp256r1_keys = [good_ec_key_secp256r1, good_ec_key_secp256r1_2]
```
## S073 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:2370
```
   2367| # Bias.GENERALIZED should be able to find the private key with 12-14 signatures.
   2368| SAMPLE_SECP256R1_MMIX: EcdsaSample = {
   2369|     "curve":
>> 2370|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   2371|     "priv":
   2372|         717015370207230090787943425757304342590599557758633323975605237368658012014,
   2373|     "signatures": [
```
## S074 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/MlsCipherSuite.java:76
```
     73|     public static final short MLS_256_DHKEMP384_AES256GCM_SHA384_P384 = 0x0007;
     74| 
     75|     public static final MlsCipherSuite BCMLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA256Digest()
>>   76|     public static final MlsCipherSuite BCMLS_128_DHKEMP256_AES128GCM_SHA256_P256 = new MlsCipherSuite(MLS_128_DHKEMP256_AES128GCM_SHA256_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA256Dig
     77|     public static final MlsCipherSuite BCMLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new 
     78|     public static final MlsCipherSuite BCMLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 = new MlsCipherSuite(MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448, new BcMlsSigner(MlsSigner.ed448), new BcMlsKdf(new SHA512Digest()), new BcM
     79|     public static final MlsCipherSuite BCMLS_256_DHKEMP521_AES256GCM_SHA512_P521 = new MlsCipherSuite(MLS_256_DHKEMP521_AES256GCM_SHA512_P521, new BcMlsSigner(MlsSigner.ecdsa_secp521r1_sha512), new BcMlsKdf(new SHA512Dig
```
## S075 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/lcg_constants.py:67
```
     64|   # A list of pairs (c, d) allowing to detect the LCG.
     65|   constants: ConstantList
     66| 
>>   67| SECP256R1_GMP32: LcgConstants = {
     68|     'curve':
     69|         paranoid_pb2.CurveType.CURVE_SECP256R1,
     70|     'lcg':
```
## S076 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: tls/src/main/java/org/bouncycastle/tls/AbstractTlsClient.java:168
```
    165|             namedGroupRoles.contains(Integers.valueOf(NamedGroupRole.ecdsa)))
    166|         {
    167|             TlsUtils.addIfSupported(supportedGroups, crypto,
>>  168|                 new int[]{ NamedGroup.secp256r1, NamedGroup.secp384r1 });
    169|         }
    170| 
    171|         if (namedGroupRoles.contains(Integers.valueOf(NamedGroupRole.dh)))
```
## S077 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: mls/src/main/java/org/bouncycastle/mls/crypto/MlsCipherSuite.java:105
```
    102| 
    103|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA256Di
    104|     public static final MlsCipherSuite BCMLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Di
>>  105|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES128GCM_SHA256_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES128GCM_SHA256_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
    106|     public static final MlsCipherSuite BCMLS_128_MLKEM768P256_AES256GCM_SHA384_P256 = new MlsCipherSuite(MLS_128_MLKEM768P256_AES256GCM_SHA384_P256, new BcMlsSigner(MlsSigner.ecdsa_secp256r1_sha256), new BcMlsKdf(new SHA
    107|     public static final MlsCipherSuite BCMLS_192_MLKEM1024P384_AES256GCM_SHA384_P384 = new MlsCipherSuite(MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384, new BcMlsSigner(MlsSigner.ecdsa_secp384r1_sha384), new BcMlsKdf(new S
    108|     public static final MlsCipherSuite BCMLS_128_MLKEM768_AES256GCM_SHA384_Ed25519 = new MlsCipherSuite(MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519, new BcMlsSigner(MlsSigner.ed25519), new BcMlsKdf(new SHA384Digest()), new
```
## S078 | QMIG-R04 SHA-1 | google/paranoid_crypto :: paranoid_crypto/lib/keypair_generator.py:39
```
     36|       seed: the initial seed used in the PRNG.
     37|     """
     38|     t = hashlib.sha1(seed).digest()
>>   39|     key = hashlib.sha1(t).digest()
     40|     self.orig_key = key
     41|     seed = hashlib.sha1(key).digest()
     42|     self.key = key[:16]
```
## S079 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:2015
```
   2012| # Signatures generated with the POSIX LCG.
   2013| # This LCG uses s_n+1 = 25214903917 * s_n + 11 % 2**48.
   2014| # Bias.GENERALIZED should find the private key with 15-16 signatures.
>> 2015| SAMPLE_SECP256R1_POSIX: EcdsaSample = {
   2016|     "curve":
   2017|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   2018|     "priv":
```
## S080 | QMIG-R02 ECDSA-P256 | hierynomus/sshj :: src/main/java/com/hierynomus/sshj/userauth/keyprovider/OpenSSHKeyV1KeyFile.java:332
```
    329|                 kp = new KeyPair(publicKey, privateKey);
    330|                 break;
    331|             case ECDSA256:
>>  332|                 kp = new KeyPair(publicKey, createECDSAPrivateKey(kt, keyBuffer, ECDSACurve.SECP256R1));
    333|                 break;
    334|             case ECDSA384:
    335|                 kp = new KeyPair(publicKey, createECDSAPrivateKey(kt, keyBuffer, ECDSACurve.SECP384R1));
```
## S081 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: src/com/amazon/corretto/crypto/provider/EcUtils.java:129
```
    126|             }
    127|           } else if (name.startsWith("X9.62 ")) {
    128|             return name.substring(6);
>>  129|           } else if (name.equals("secp256r1")) {
    130|             return "prime256v1";
    131|           } else {
    132|             return name;
```
## S082 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: pkix/src/main/java/org/bouncycastle/its/jcajce/JceETSIKeyWrapper.java:67
```
     64|                 .setT(Arrays.copyOfRange(wrappedKey, size + secretKey.length, wrappedKey.length))
     65|                 .createEciesP256EncryptedKey();
     66| 
>>   67|             if (curveID.equals(SECObjectIdentifiers.secp256r1))
     68|             {
     69|                 return EncryptedDataEncryptionKey.eciesNistP256(key);
     70|             }
```
## S083 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:911
```
    908|         debian_nonce,
    909|         hashlib.sha256(b'debian-nonce-msg').digest(),
    910|     )
>>  911|     unrelated_good = copy.deepcopy(good_ecdsa_secp256r1)
    912|     mixed = [sig_normal_same_issuer, sig_weak_same_issuer, unrelated_good]
    913|     self.assertTrue(check.Check(mixed))
    914|     self.assertResults(mixed[:2], check.check_name, True)
```
## S084 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:2953
```
   2950| # Sample of ECDSA signatures with the Cr50 U2F weakness, but only in the most
   2951| # significant word.
   2952| # Bias.GENERALIZED should find the private key with 23-27 signatures.
>> 2953| SAMPLE_SECP256R1_U2F_MOST_SIGNIFICANT_WORD: EcdsaSample = {
   2954|     "curve":
   2955|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   2956|     "priv":
```
## S085 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:392
```
    389|     '74551e947c523d1f482caf86a3e6f048654c03e285a1bf9d05a4e6bc4ebc7458')
    390| bad_ecdsa_common_postfix_3.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    391|     '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969')
>>  392| bad_ecdsa_common_postfix_3.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    393| bad_ecdsa_common_postfix_3.issuer_key_info.x = util.Hex2Bytes(
    394|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    395| bad_ecdsa_common_postfix_3.issuer_key_info.y = util.Hex2Bytes(
```
## S086 | QMIG-R03 AES-128-CBC | markqvist/Reticulum :: RNS/Cryptography/AES.py:53
```
     50| 
     51|         elif cp.PROVIDER == cp.PROVIDER_PYCA:
     52|             if not pu.cryptography_old_api():
>>   53|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
     54|             else:
     55|                 cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
     56| 
```
## S087 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/compositesignatures/KeyFactorySpi.java:68
```
     65|     //    private static final AlgorithmIdentifier falcon512Identifier = new AlgorithmIdentifier(BCObjectIdentifiers.falcon_512);
     66|     private static final AlgorithmIdentifier ed25519 = new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519);
     67|     private static final AlgorithmIdentifier ed448 = new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed448);
>>   68|     private static final AlgorithmIdentifier ecDsaP256 = createECAlgID(SECObjectIdentifiers.secp256r1);
     69|     private static final AlgorithmIdentifier ecDsaP384 = createECAlgID(SECObjectIdentifiers.secp384r1);
     70|     private static final AlgorithmIdentifier ecDsaP521 = createECAlgID(SECObjectIdentifiers.secp521r1);
     71|     private static final AlgorithmIdentifier ecDsaBrainpoolP256r1 = createECAlgID(TeleTrusTObjectIdentifiers.brainpoolP256r1);
```
## S088 | QMIG-R04 SHA-1 | pyca/cryptography :: src/cryptography/hazmat/_oid.py:140
```
    137| _SIG_OIDS_TO_HASH: dict[ObjectIdentifier, hashes.HashAlgorithm | None] = {
    138|     SignatureAlgorithmOID.RSA_WITH_MD5: hashes.MD5(),
    139|     SignatureAlgorithmOID.RSA_WITH_SHA1: hashes.SHA1(),
>>  140|     SignatureAlgorithmOID._RSA_WITH_SHA1: hashes.SHA1(),
    141|     SignatureAlgorithmOID.RSA_WITH_SHA224: hashes.SHA224(),
    142|     SignatureAlgorithmOID.RSA_WITH_SHA256: hashes.SHA256(),
    143|     SignatureAlgorithmOID.RSA_WITH_SHA384: hashes.SHA384(),
```
## S089 | QMIG-R02 ECDSA-P256 | Legrandin/pycryptodome :: lib/Crypto/SelfTest/PublicKey/test_ECC_secp256k1.py:85
```
     82|         assert ECC.generate(curve=name).curve == "secp256k1"
     83|         assert _curves[name] is _curves["secp256k1"]
     84| 
>>   85|     def test_not_secp256r1(self):
     86|         assert _curves["secp256r1"] is not _curves["secp256k1"]
     87| 
     88| 
```
## S090 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ec_test.py:128
```
    125| # The private key is
    126| # 0xcdd0a1f300000000000000000000000000000000000000000000000000000000
    127| bad_ec_key_high_bits = paranoid_pb2.ECKey()
>>  128| bad_ec_key_high_bits.ec_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    129| bad_ec_key_high_bits.ec_info.x = util.Hex2Bytes(
    130|     '76735383072de0a595944e2ea0fc1d9edf8f996e033599c4bd609cb4da69d945')
    131| bad_ec_key_high_bits.ec_info.y = util.Hex2Bytes(
```
## S091 | QMIG-R02 ECDSA-P256 | corretto/amazon-corretto-crypto-provider :: benchmarks/lib/src/jmh/java/com/amazon/corretto/crypto/provider/benchmarks/KeyAgreementEcdh.java:20
```
     17| @State(Scope.Benchmark)
     18| public class KeyAgreementEcdh {
     19| 
>>   20|   @Param({"secp256r1", "secp384r1", "secp521r1", "X25519"})
     21|   public String curve;
     22| 
     23|   @Param({AmazonCorrettoCryptoProvider.PROVIDER_NAME, "BC", "SunEC", BenchmarkUtils.JOSTLE_PROVIDER_NAME})
```
## S092 | QMIG-R02 ECDSA-P256 | bcgit/bc-java :: core/src/main/java/org/bouncycastle/crypto/ec/CustomNamedCurves.java:340
```
    337|     /*
    338|      * secp256r1
    339|      */
>>  340|     static X9ECParametersHolder secp256r1 = new X9ECParametersHolder()
    341|     {
    342|         protected ECCurve createCurve()
    343|         {
```
## S093 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:378
```
    375|     '5c3145f4f8c438e26a55c7011a17fa6126c89d18504afac863f560305d8f56c1')
    376| bad_ecdsa_common_postfix_2.ecdsa_sig_info.message_hash = util.Hex2Bytes(
    377|     '185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969')
>>  378| bad_ecdsa_common_postfix_2.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    379| bad_ecdsa_common_postfix_2.issuer_key_info.x = util.Hex2Bytes(
    380|     '6bd8ef4185015cddc53a29b99be05be1009d6f15c9b1a63805ed3fef756ceb95')
    381| bad_ecdsa_common_postfix_2.issuer_key_info.y = util.Hex2Bytes(
```
## S094 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:592
```
    589|       sig.ecdsa_sig_info.r = util.Int2Bytes(r)
    590|       sig.ecdsa_sig_info.s = util.Int2Bytes(s)
    591|       sig.ecdsa_sig_info.message_hash = int(z).to_bytes(32, 'big')
>>  592|       sig.issuer_key_info.curve_type = paranoid_pb2.CurveType.CURVE_SECP256R1
    593|       sig.issuer_key_info.x = util.Int2Bytes(int(pub_x))
    594|       sig.issuer_key_info.y = util.Int2Bytes(int(pub_y))
    595|       reuse_sigs.append(sig)
```
## S095 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:7586
```
   7583| # A sample with 3 consecutive signatures generated with java.util.random.
   7584| SAMPLE_SECP256R1_JAVA_UTIL_RANDOM_SUBSET: EcdsaSample = {
   7585|     "curve":
>> 7586|         paranoid_pb2.CurveType.CURVE_SECP256R1,
   7587|     "priv":
   7588|         56862704069723227488271291161027614104849292961695987502215500686871002857043,
   7589|     "normalized":
```
## S096 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/paranoid_ecdsa_test.py:67
```
     64| )
     65| 
     66| good_ecdsa_sigs = [
>>   67|     good_ecdsa_secp256r1,
     68|     good_ecdsa_secp521r1,
     69|     # Make sure good deterministic ECDSA are not flagged:
     70|     copy.deepcopy(good_ecdsa_secp256r1),
```
## S097 | QMIG-R02 ECDSA-P256 | Legrandin/pycryptodome :: lib/Crypto/PublicKey/_point.py:112
```
    109| 
    110|     p192_names = ["p192", "NIST P-192", "P-192", "prime192v1", "secp192r1", "nistp192"]
    111|     p224_names = ["p224", "NIST P-224", "P-224", "prime224v1", "secp224r1", "nistp224"]
>>  112|     p256_names = ["p256", "NIST P-256", "P-256", "prime256v1", "secp256r1", "nistp256"]
    113|     p384_names = ["p384", "NIST P-384", "P-384", "prime384v1", "secp384r1", "nistp384"]
    114|     p521_names = ["p521", "NIST P-521", "P-521", "prime521v1", "secp521r1", "nistp521"]
    115|     ed25519_names = ["ed25519", "Ed25519"]
```
## S098 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:8337
```
   8334|                               lcg_constants.LcgName.GMP)
   8335| 
   8336|   def testSecp256r1Gmp128NoParams(self):
>> 8337|     self.CheckLcgSampleSubset(SAMPLE_SECP256R1_GMP128_64_SUBSET,
   8338|                               hidden_number_problem.SearchStrategy.DEFAULT,
   8339|                               None)
   8340| 
```
## S099 | QMIG-R02 ECDSA-P256 | google/paranoid_crypto :: paranoid_crypto/lib/hidden_number_problem_test.py:41
```
     38| 
     39| # Sample with ECDSA signatures where the 8 most significant bits of k are 0.
     40| # Both Bias.MSB and Bias.COMMON_PREFIX find the private key from 40 signatures.
>>   41| SAMPLE_SECP256R1_8: EcdsaSample = {
     42|     "curve":
     43|         paranoid_pb2.CurveType.CURVE_SECP256R1,
     44|     "priv":
```
## S100 | QMIG-R01 RSA-2048 | pyca/cryptography :: src/cryptography/hazmat/backends/openssl/backend.py:67
```
     64|     _fips_rsa_min_key_size = 2048
     65|     _fips_rsa_min_public_exponent = 65537
     66|     _fips_dsa_min_modulus = 1 << 2048
>>   67|     _fips_dh_min_key_size = 2048
     68|     _fips_dh_min_modulus = 1 << _fips_dh_min_key_size
     69| 
     70|     def __init__(self) -> None:
```
