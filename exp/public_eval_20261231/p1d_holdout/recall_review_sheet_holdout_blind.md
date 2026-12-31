# Recall review sheet (p1d holdout, BLIND — no scanner findings) — seed 20270102, pool 313 files, sample 100

## R001 | GianisTsol/python-p2p :: pythonp2p/crypto_funcs.py | 53 lines | kw_lines=4
```
      1| from Crypto.Hash import SHA256
      2| from Crypto.Signature import PKCS1_v1_5
>>    3| from Crypto.Cipher import PKCS1_OAEP
      4| from Crypto.PublicKey import RSA
      5| import base64
   ---
      6| import json
   ---
      8| 
      9| def generate_keys():
>>   10|     private_key = RSA.generate(2048)
     11|     public_key = private_key.publickey()
     12| 
   ---
     28| def load_key(key):
     29|     key = base64.b64decode(key)
>>   30|     return RSA.importKey(key)
     31| 
     32| 
   ---
```
## R002 | GianisTsol/python-p2p :: pythonp2p/file_transfer.py | 210 lines | kw_lines=3
```
      4| import time
      5| import struct
>>    6| import hashlib
      7| import os
      8| 
   ---
     14| 
     15|     def hash_data(self, data):
>>   16|         hasher = hashlib.md5()
     17|         hasher.update(data)
     18|         return str(hasher.hexdigest())
   ---
     19| 
     20|     def hashFile(self, filepath):
>>   21|         hasher = hashlib.md5()
     22|         try:
     23|             with open(filepath, "rb") as afile:
   ---
```
## R003 | HoloInsight/holoinsight :: server/common/common/src/main/java/io/holoinsight/server/common/AesUtil.java | 115 lines | kw_lines=15
```
      8| import org.apache.commons.codec.binary.Hex;
      9| 
>>   10| import javax.crypto.Cipher;
     11| import javax.crypto.SecretKey;
     12| import javax.crypto.spec.IvParameterSpec;
   ---
     28|    * 加密解密算法/加密模式/填充方式
     29|    */
>>   30|   private static final String CIPHER_ALGORITHM = "AES/CBC/PKCS5Padding";
     31|   private static final String AES = "AES";
     32| 
   ---
     33|   public static String aesEncryptHex(String value, String secretKey, String iv) throws Exception {
   ---
     35|       return "";
     36|     }
>>   37|     Cipher cipher = initCipher(Cipher.ENCRYPT_MODE, secretKey, iv);
     38|     byte[] buffer = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
     39|     return Hex.encodeHexString(buffer);
   ---
     45| 
     46|     byte[] buffer = Hex.decodeHex(value);
>>   47|     Cipher cipher = initCipher(Cipher.DECRYPT_MODE, secretKey, iv);
     48|     buffer = cipher.doFinal(buffer);
     49|     return new String(buffer, StandardCharsets.UTF_8);
   ---
     50|   }
     51| 
>>   52|   private static Cipher initCipher(int mode, String secretKey, String iv) throws Exception {
     53|     byte[] secretBytes = secretKey.getBytes(StandardCharsets.UTF_8);
     54|     byte[] keyBytes = new byte[16];
   ---
     55|     System.arraycopy(secretBytes, 0, keyBytes, 0, Math.min(secretBytes.length, keyBytes.length));
>>   56|     Key key = new SecretKeySpec(keyBytes, AES);
     57| 
     58|     if (iv == null || iv.length() == 0) {
   ---
>>   59|       Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
     60|       cipher.init(mode, key);
     61|       return cipher;
   ---
     65|       System.arraycopy(ivBytes, 0, ivKeyBytes, 0, Math.min(ivBytes.length, ivKeyBytes.length));
     66|       IvParameterSpec ivp = new IvParameterSpec(ivKeyBytes);
>>   67|       Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
     68|       cipher.init(mode, key, ivp);
     69|       return cipher;
   ---
     76|   public static String encodeBase64(String key, String iv, String content) {
     77|     try {
>>   78|       SecretKey secretKey = new SecretKeySpec(key.getBytes(), AES);
     79|       Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
     80|       cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv.getBytes()));
   ---
     81| 
   ---
     82|       // 获取加密内容的字节数组(这里要设置为utf-8)不然内容中如果有中文和英文混合中文就会解密为乱码
   ---
     99|   public static String decodeBase64(String key, String iv, String content) {
    100|     try {
>>  101|       SecretKey secretKey = new SecretKeySpec(key.getBytes(), AES);
    102|       Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
    103|       cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv.getBytes()));
   ---
    104| 
   ---
    105|       // 将加密并编码后的内容解码成字节数组
   ---
```
## R004 | HoloInsight/holoinsight :: server/common/common/src/main/java/io/holoinsight/server/common/MD5Hash.java | 58 lines | kw_lines=3
```
      7| 
      8| import java.nio.charset.StandardCharsets;
>>    9| import java.security.MessageDigest;
     10| import java.security.NoSuchAlgorithmException;
     11| 
   ---
     48|   public static String getMD5AsHex(byte[] key, int offset, int length) {
     49|     try {
>>   50|       MessageDigest md = MessageDigest.getInstance("MD5");
     51|       md.update(key, offset, length);
     52|       byte[] digest = md.digest();
   ---
     53|       return new String(Hex.encodeHex(digest));
     54|     } catch (NoSuchAlgorithmException e) {
>>   55|       throw new RuntimeException("Error computing MD5 hash", e);
     56|     }
     57|   }
   ---
```
## R005 | HoloInsight/holoinsight :: server/home/home-service/src/main/java/io/holoinsight/server/home/biz/access/MonitorAccessService.java | 162 lines | kw_lines=7
```
     17| import org.springframework.stereotype.Component;
     18| 
>>   19| import javax.crypto.Cipher;
     20| import javax.crypto.spec.SecretKeySpec;
     21| import jakarta.servlet.http.HttpServletRequest;
   ---
     56|       // AES专用密钥
     57|       final String aesKey = accessConfigService.getTokenAesKey();
>>   58|       final SecretKeySpec key = new SecretKeySpec(Hex.decodeHex(aesKey.toCharArray()), "AES");
     59| 
     60|       // 密码器
   ---
>>   61|       final Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
     62|       cipher.init(Cipher.ENCRYPT_MODE, key);
     63| 
   ---
     64|       final MonitorTokenData tokenData =
   ---
    146|       // AES专用密钥
    147|       final String aesKey = accessConfigService.getTokenAesKey();
>>  148|       final SecretKeySpec key = new SecretKeySpec(Hex.decodeHex(aesKey.toCharArray()), "AES");
    149| 
    150|       // 密码器
   ---
>>  151|       final Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
    152|       cipher.init(Cipher.DECRYPT_MODE, key);
    153| 
   ---
    154|       final byte[] tokenData = cipher.doFinal(Hex.decodeHex(token.toCharArray()));
   ---
```
## R006 | binarywang/WxJava :: weixin-java-channel/src/main/java/me/chanjar/weixin/channel/util/WxChCryptUtils.java | 51 lines | kw_lines=4
```
      4| import java.nio.charset.StandardCharsets;
      5| import java.security.AlgorithmParameters;
>>    6| import javax.crypto.Cipher;
      7| import javax.crypto.spec.IvParameterSpec;
      8| import javax.crypto.spec.SecretKeySpec;
   ---
     37|   public static String decrypt(String sessionKey, String encryptedData, String ivStr) {
     38|     try {
>>   39|       AlgorithmParameters params = AlgorithmParameters.getInstance("AES");
     40|       params.init(new IvParameterSpec(Base64.decodeBase64(ivStr)));
     41| 
   ---
>>   42|       Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
     43|       cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Base64.decodeBase64(sessionKey), "AES"), params);
     44| 
   ---
     45|       return new String(PKCS7Encoder.decode(cipher.doFinal(Base64.decodeBase64(encryptedData))), UTF_8);
   ---
```
## R007 | binarywang/WxJava :: weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java | 393 lines | kw_lines=12
```
     10| import org.xml.sax.InputSource;
     11| 
>>   12| import javax.crypto.Cipher;
     13| import javax.crypto.spec.IvParameterSpec;
     14| import javax.crypto.spec.SecretKeySpec;
   ---
     19| import java.nio.charset.Charset;
     20| import java.nio.charset.StandardCharsets;
>>   21| import java.security.MessageDigest;
     22| import java.security.SecureRandom;
     23| import java.util.Arrays;
   ---
    144|       return false;
    145|     }
>>  146|     return MessageDigest.isEqual(expected.getBytes(CHARSET), actual.getBytes(CHARSET));
    147|   }
    148| 
   ---
    183|     String nonce = genRandomStr();
    184| 
>>  185|     String signature = SHA1.gen(this.token, timeStamp, nonce, encryptedXml);
    186|     return generateXml(encryptedXml, signature, timeStamp, nonce);
    187|   }
   ---
    206|     String nonce = genRandomStr();
    207| 
>>  208|     String signature = SHA1.gen(this.token, timeStamp, nonce, encryptedXml);
    209|     return new EncryptContext(encryptedXml, signature, timeStamp, nonce);
    210|   }
   ---
    239|     try {
    240|       // 设置加密模式为AES的CBC模式
>>  241|       Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
    242|       SecretKeySpec keySpec = new SecretKeySpec(this.aesKey, "AES");
    243|       IvParameterSpec iv = new IvParameterSpec(this.aesKey, 0, 16);
   ---
    244|       cipher.init(Cipher.ENCRYPT_MODE, keySpec, iv);
   ---
    245| 
    246|       // 加密
   ---
    311|   public String decryptContent(String msgSignature, String timeStamp, String nonce, String encryptedContent) {
    312|     // 验证安全签名
>>  313|     String signature = SHA1.gen(this.token, timeStamp, nonce, encryptedContent);
    314|     if (!isSignatureEqual(signature, msgSignature)) {
    315|       throw new WxRuntimeException("加密消息签名校验失败");
   ---
    329|     try {
    330|       // 设置解密模式为AES的CBC模式
>>  331|       Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
    332|       SecretKeySpec keySpec = new SecretKeySpec(this.aesKey, "AES");
    333|       IvParameterSpec iv = new IvParameterSpec(Arrays.copyOfRange(this.aesKey, 0, 16));
   ---
    334|       cipher.init(Cipher.DECRYPT_MODE, keySpec, iv);
   ---
    335| 
    336|       // 使用BASE64对密文进行解码
   ---
```
## R008 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/api/WxCpChatDataService.java | 271 lines | kw_lines=1
```
     34| 
     35|   /**
>>   36|    * 设置公钥（RSA-2048 PEM 格式公钥），设置公钥之后消息才开始存档.
     37|    * <p>官方文档: <a href="https://developer.work.weixin.qq.com/document/path/99961">设置公钥</a></p>
     38|    *
   ---
```
## R009 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/api/WxCpGroupRobotService.java | 200 lines | kw_lines=4
```
     40|    *
     41|    * @param base64 图片内容的base64编码
>>   42|    * @param md5    图片内容（base64编码前）的md5值
     43|    * @throws WxErrorException 异常
     44|    */
   ---
>>   45|   void sendImage(String base64, String md5) throws WxErrorException;
     46| 
     47|   /**
   ---
     95|    * @param webhookUrl webhook地址
     96|    * @param base64     图片内容的base64编码
>>   97|    * @param md5        图片内容（base64编码前）的md5值
     98|    * @throws WxErrorException 异常
     99|    */
   ---
>>  100|   void sendImage(String webhookUrl, String base64, String md5) throws WxErrorException;
    101| 
    102|   /**
   ---
```
## R010 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/message/WxCpGroupRobotMessage.java | 465 lines | kw_lines=2
```
     53|    * 图片内容（base64编码前）的md5值
     54|    */
>>   55|   private String md5;
     56|   /**
     57|    * 图文消息，一个图文消息支持1到8条图文
   ---
    262|         JsonObject text = new JsonObject();
    263|         text.addProperty("base64", this.getBase64());
>>  264|         text.addProperty("md5", this.getMd5());
    265|         messageJson.add("image", text);
    266|         break;
   ---
```
## R011 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/oa/wedrive/WxCpFileMove.java | 139 lines | kw_lines=2
```
     99|     private String sha;
    100| 
>>  101|     @SerializedName("md5")
    102|     private String md5;
    103| 
   ---
    104|     /**
   ---
```
## R012 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/oa/wedrive/WxCpFileRename.java | 109 lines | kw_lines=2
```
     69|     private String url;
     70| 
>>   71|     @SerializedName("md5")
     72|     private String md5;
     73| 
   ---
     74|     /**
   ---
```
## R013 | binarywang/WxJava :: weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/oa/wedrive/WxCpWeDriveFileUploadInitRequest.java | 73 lines | kw_lines=1
```
     52| 
     53|   /**
>>   54|    * 文件各分块的 cumulative SHA-1 摘要数组，每块大小固定为 2MB（最后一块不超过 2MB）.
     55|    */
     56|   @SerializedName("block_sha")
   ---
```
## R014 | binarywang/WxJava :: weixin-java-miniapp/src/main/java/cn/binarywang/wx/miniapp/api/impl/BaseWxMaServiceImpl.java | 1287 lines | kw_lines=14
```
     28| import java.util.concurrent.locks.Lock;
     29| import java.util.function.Function;
>>   30| import javax.crypto.Cipher;
     31| import javax.crypto.spec.GCMParameterSpec;
     32| import javax.crypto.spec.SecretKeySpec;
   ---
     45| import me.chanjar.weixin.common.service.WxOcrService;
     46| import me.chanjar.weixin.common.util.DataUtils;
>>   47| import me.chanjar.weixin.common.util.crypto.SHA1;
     48| import me.chanjar.weixin.common.util.http.*;
     49| import me.chanjar.weixin.common.util.json.GsonParser;
   ---
    260|   public boolean checkSignature(String timestamp, String nonce, String signature) {
    261|     try {
>>  262|       return SHA1.gen(this.getWxMaConfig().getToken(), timestamp, nonce).equals(signature);
    263|     } catch (Exception e) {
    264|       log.error("Checking signature failed, and the reason is :{}", e.getMessage());
   ---
   1057| 
   1058|   /**
>> 1059|    * 构造 RSA 待签名串。
   1060|    *
   1061|    * <p>根据微信官方 API 签名规范，待签名串格式为：<br>
   ---
   1063|    * 字段之间使用换行符 {@code \n} 分隔，共 4 个字段，末尾无额外回车符。
   1064|    *
>> 1065|    * <p><b>注意：</b>RSA 私钥序列号（rsaKeySn）<b>不应</b>包含在待签名串中，它应通过请求头
   1066|    * {@code Wechatmp-Serial} 传递。4.8.0 曾错误地将 rsaKeySn 插入签名串（产生 5 个字段），
   1067|    * 导致所有走 API 签名路径的接口（包括 {@code getPhoneNumber}、同城配送等）返回 40234
   ---
   1114| 
   1115|     try {
>> 1116|       // 加密内容 AES
   1117|       Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
   1118|       SecretKeySpec aesKeySpec = new SecretKeySpec(realKey, "AES");
   ---
   1119|       GCMParameterSpec parameterSpec = new GCMParameterSpec(128, realIv);
   ---
   1120|       cipher.init(Cipher.ENCRYPT_MODE, aesKeySpec, parameterSpec);
   ---
   1121|       cipher.updateAAD(realAad);
   1122| 
   ---
   1131|       String requestJson = reqData.toString();
   1132| 
>> 1133|       // 计算签名 RSA，待签名串格式：urlpath\nappid\ntimestamp\npostdata
   1134|       String payload = buildSignaturePayload(urlPath, appId, timestamp, requestJson);
   1135|       byte[] dataBuffer = payload.getBytes(StandardCharsets.UTF_8);
   ---
   1142|         byte[] decoded = Base64.getDecoder().decode(rsaPrivateKey.getBytes(StandardCharsets.UTF_8));
   1143|         PKCS8EncodedKeySpec rsaKeySpec = new PKCS8EncodedKeySpec(decoded);
>> 1144|         priKey = (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(rsaKeySpec);
   1145|       } catch (Exception ex) {
   1146|         throw new SecurityException("解析RSA KEY失败，请检查ApiSignatureRsaPrivateKey是否正确，需要PKCS8格式私钥", ex);
   ---
   1147|       }
>> 1148|       Signature signature = Signature.getInstance("RSASSA-PSS");
   1149|       // salt长度，需与SHA256结果长度(32)一致
   1150|       PSSParameterSpec pssParameterSpec =
   ---
   1197|     byte[] ivBytes = Base64.getDecoder().decode(iv);
   1198| 
>> 1199|     Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
   1200|     GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(128, ivBytes);
   1201|     cipher.init(Cipher.DECRYPT_MODE, aesKeySpec, gcmParameterSpec);
   ---
   1202|     cipher.updateAAD(aadBytes);
   1203|     byte[] decryptedBytes = cipher.doFinal(newDataBytes);
   ---
```
## R015 | binarywang/WxJava :: weixin-java-miniapp/src/main/java/cn/binarywang/wx/miniapp/bean/internet/WxMaInternetUserKeyInfo.java | 56 lines | kw_lines=1
```
     45| 
     46|   /**
>>   47|    * 加密iv（Hex 编码，通常为 32 位十六进制字符，解码后为 16 字节，用于 AES-128-CBC）
     48|    */
     49|   private String iv;
   ---
```
## R016 | binarywang/WxJava :: weixin-java-mp/src/main/java/me/chanjar/weixin/mp/api/impl/BaseWxMpServiceImpl.java | 794 lines | kw_lines=3
```
     22| import me.chanjar.weixin.common.session.WxSessionManager;
     23| import me.chanjar.weixin.common.util.RandomUtils;
>>   24| import me.chanjar.weixin.common.util.crypto.SHA1;
     25| import me.chanjar.weixin.common.util.http.*;
     26| import me.chanjar.weixin.common.util.json.GsonParser;
   ---
    195|   public boolean checkSignature(String timestamp, String nonce, String signature) {
    196|     try {
>>  197|       return SHA1.gen(this.getWxMpConfigStorage().getToken(), timestamp, nonce)
    198|         .equals(signature);
    199|     } catch (Exception e) {
   ---
    250|     String randomStr = RandomUtils.getRandomStr();
    251|     String jsapiTicket = getJsapiTicket(false);
>>  252|     String signature = SHA1.genWithAmple("jsapi_ticket=" + jsapiTicket,
    253|       "noncestr=" + randomStr, "timestamp=" + timestamp, "url=" + url);
    254|     WxJsapiSignature jsapiSignature = new WxJsapiSignature();
   ---
```
## R017 | binarywang/WxJava :: weixin-java-open/src/main/java/me/chanjar/weixin/open/api/impl/WxOpenComponentServiceImpl.java | 1531 lines | kw_lines=2
```
     14| import me.chanjar.weixin.common.error.WxErrorException;
     15| import me.chanjar.weixin.common.error.WxRuntimeException;
>>   16| import me.chanjar.weixin.common.util.crypto.SHA1;
     17| import me.chanjar.weixin.common.util.http.URIUtil;
     18| import me.chanjar.weixin.common.util.http.SensitiveRequestUtils;
   ---
    140|   public boolean checkSignature(String timestamp, String nonce, String signature) {
    141|     try {
>>  142|       return SHA1.gen(getWxOpenConfigStorage().getComponentToken(), timestamp, nonce)
    143|         .equals(signature);
    144|     } catch (Exception e) {
   ---
```
## R018 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/ecommerce/TransactionsResult.java | 127 lines | kw_lines=1
```
    109|           .setPackageValue("prepay_id=" + this.prepayId).setNonceStr(nonceStr)
    110|           //签名类型，默认为RSA，仅支持RSA。
>>  111|           .setSignType("RSA").setPaySign(SignUtils.sign(jsapiResult.getSignStr(), privateKey));
    112|         return (T) jsapiResult;
    113|       case MWEB:
   ---
```
## R019 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/marketing/FavorStocksFlowGetResult.java | 46 lines | kw_lines=2
```
     39|    * 哈希算法类型
     40|    * <p>
>>   41|    * 哈希算法类型，目前只支持SHA1。
     42|    * 示例值：SHA1
     43|    */
   ---
     44|   @SerializedName("hash_type")
   ---
```
## R020 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/notify/WxPayRefundNotifyResult.java | 331 lines | kw_lines=7
```
      5| import java.io.Serializable;
      6| import java.nio.charset.StandardCharsets;
>>    7| import javax.crypto.Cipher;
      8| import javax.crypto.spec.SecretKeySpec;
      9| 
   ---
     54|     try {
     55|       final String keyMd5String = DigestUtils.md5Hex(mchKey).toLowerCase();
>>   56|       SecretKeySpec key = new SecretKeySpec(keyMd5String.getBytes(StandardCharsets.UTF_8), "AES");
     57| 
     58|       Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
   ---
     59|       cipher.init(Cipher.DECRYPT_MODE, key);
     60|       result.setReqInfo(ReqInfo.fromXML(new String(cipher.doFinal(Base64.decodeBase64(reqInfoString)),
   ---
     61|         StandardCharsets.UTF_8)));
   ---
    102|     try {
    103|       final String keyMd5String = DigestUtils.md5Hex(mchKey).toLowerCase();
>>  104|       SecretKeySpec key = new SecretKeySpec(keyMd5String.getBytes(StandardCharsets.UTF_8), "AES");
    105| 
    106|       Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
   ---
    107|       cipher.init(Cipher.DECRYPT_MODE, key);
    108|       decryptedReqInfo = new String(cipher.doFinal(Base64.decodeBase64(reqInfoString)), StandardCharsets.UTF_8);
   ---
    109|       loadReqInfo(decryptedReqInfo);
   ---
```
## R021 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/result/WxPayUnifiedOrderV3Result.java | 251 lines | kw_lines=1
```
    225|       .setPrepayId(prepayId)
    226|       //签名类型，默认为RSA，仅支持RSA。
>>  227|       .setSignType("RSA").setPaySign(SignUtils.sign(jsapiResult.getSignStr(), privateKey));
    228|     return jsapiResult;
    229|   }
   ---
```
## R022 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/CustomDeclarationV2Service.java | 43 lines | kw_lines=1
```
      9| import com.github.binarywang.wxpay.exception.WxPayException;
     10| 
>>   11| /** 微信支付境内商户 V2 报关。请求使用 XML 和 MD5 签名，无需商户证书。 */
     12| public interface CustomDeclarationV2Service {
     13| 
   ---
```
## R023 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/EntPayService.java | 158 lines | kw_lines=1
```
     65|    * 2、 确定public.pem文件的存放路径，同时修改代码中文件的输入路径，加载RSA公钥
     66|    * 3、 用标准的RSA加密库对敏感信息进行加密，选择RSA_PKCS1_OAEP_PADDING填充模式
>>   67|    * （eg：Java的填充方式要选 " RSA/ECB/OAEPWITHSHA-1ANDMGF1PADDING"）
     68|    * 4、 得到进行rsa加密并转base64之后的密文
     69|    * 5、 将密文传给微信侧相应字段，如付款接口（enc_bank_no/enc_true_name）
   ---
```
## R024 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/WxEntrustPapService.java | 235 lines | kw_lines=5
```
     18|   /**
     19|    * <a href="https://pay.weixin.qq.com/doc/v2/merchant/4011986768">公众号纯签约</a>。
>>   20|    * 按直连商户参数进行 MD5 签名，再对参数值编码。仅在 return_web 为 1 时传入该字段。
     21|    *
     22|    * @param wxMpEntrustRequest 协议模板、商户协议号、展示账号及未编码的通知地址等
   ---
     28|   /**
     29|    * <a href="https://pay.weixin.qq.com/doc/v2/merchant/4011987274">小程序纯签约</a>。
>>   30|    * 对原始参数使用 MD5 签名，只在返回的 JSON 中编码通知地址。客户端跳转路径为 pages/index/index。
     31|    *
     32|    * @param wxMaEntrustRequest 直连商户签约参数，通知地址传原文
   ---
     38|   /**
     39|    * <a href="https://pay.weixin.qq.com/doc/v2/merchant/4011987295">H5 纯签约</a>。
>>   40|    * 使用 V2 GET 获取跳转地址，未指定签名方式时默认 HMAC-SHA256，支持显式 MD5。
     41|    *
     42|    * @param wxH5EntrustRequest 直连商户签约参数，通知地址传原文，须提供用户 IP
   ---
    206|   /**
    207|    * <pre>
>>  208|    *   委托代扣扣款结果通知解析（显式指定签名类型，支持 MD5 / HMAC-SHA256）
    209|    *   详见：<a href="https://pay.weixin.qq.com/doc/v2/merchant/4011987465">扣款结果通知</a>
    210|    * </pre>
   ---
    211|    *
    212|    * @param xmlData  扣款结果通知 XML 报文
>>  213|    * @param signType 签名类型（可选，未传时优先取配置 signType，默认 MD5）
    214|    * @return 解析并验签后的扣款结果通知对象
    215|    * @throws WxPayException 报文为空、签名缺失或签名校验失败时抛出
   ---
```
## R025 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/WxPayService.java | 2129 lines | kw_lines=1
```
   1997|   /**
   1998|    * <a href="https://pay.weixin.qq.com/doc/global/v3/zh/4013013869">下载境外交易对账单</a>。
>> 1999|    * 商户号从配置读取。校验应答签名和完整文件的 SHA-1 后，用同目录临时文件原子替换目标文件。
   2000|    *
   2001|    * @param date 账单日期，格式 yyyyMMdd，微信仅支持最近 180 天
   ---
```
## R026 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/impl/AiPayServiceImpl.java | 183 lines | kw_lines=1
```
    120|     String signature;
    121|     try {
>>  122|       Signature signer = Signature.getInstance("SHA256withRSA");
    123|       signer.initSign(privateKey);
    124|       signer.update(signMessage.getBytes(StandardCharsets.UTF_8));
   ---
```
## R027 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/service/impl/ElectronicBillDownload.java | 90 lines | kw_lines=7
```
     19| import java.nio.file.StandardCopyOption;
     20| import java.security.DigestInputStream;
>>   21| import java.security.MessageDigest;
     22| import java.security.NoSuchAlgorithmException;
     23| import java.util.Locale;
   ---
     35|     String url = bill.getDownloadUrl();
     36|     checkUrl(url);
>>   37|     MessageDigest digest = newDigest(bill.getHashType());
     38|     String expected = bill.getHashValue();
     39|     if (expected.length() != digest.getDigestLength() * 2 || !expected.matches("[0-9a-fA-F]+")) {
   ---
     56|   }
     57| 
>>   58|   private static MessageDigest newDigest(String type) throws WxPayException {
     59|     try {
     60|       switch (type.toUpperCase(Locale.ROOT)) {
   ---
     61|         case "SHA256":
>>   62|           return MessageDigest.getInstance("SHA-256");
     63|         case "SM3":
     64|           return MessageDigest.getInstance("SM3", Sm2Provider.get());
   ---
     65|         case "SHA1":
     66|           return MessageDigest.getInstance("SHA-1");
   ---
     67|         default:
   ---
     68|           throw new WxPayException("不支持的电子回单摘要类型");
   ---
```
## R028 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/util/SignUtils.java | 269 lines | kw_lines=3
```
     53|   @Deprecated
     54|   public static String createSign(Map<String, String> params, String signKey) {
>>   55|     return createSign(params, SignType.MD5, signKey, new String[0]);
     56|   }
     57| 
   ---
    122|    * @param wxAppId     微信appid
    123|    * @param signKey     签名密钥
>>  124|    * @param signType    md5 目前接口要求使用的加密类型
    125|    * @return 签名字符串
    126|    */
   ---
    152|    * @param wwMsgType      消息类型
    153|    * @param signKey        签名密钥
>>  154|    * @param signType       md5 目前接口要求使用的加密类型
    155|    * @return 签名字符串
    156|    */
   ---
```
## R029 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/auth/PrivateKeySigner.java | 77 lines | kw_lines=1
```
     55|     String algorithm = privateKey.getAlgorithm();
     56|     if (!(privateKey instanceof ECKey) && !"EC".equalsIgnoreCase(algorithm)
>>   57|       && !"ECDSA".equalsIgnoreCase(algorithm) && !"SM2".equalsIgnoreCase(algorithm)) {
     58|       return WechatPaySignature.RSA_TYPE;
     59|     }
   ---
```
## R030 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/auth/WxPayValidator.java | 169 lines | kw_lines=4
```
     76| 
     77|   /**
>>   78|    * 校验境外对账单应答头中的签名，文件本身仍需单独核对 SHA-1。
     79|    *
     80|    * @param response 境外对账单下载应答
   ---
>>   81|    * @return 验签通过且格式正确的 SHA-1，否则为 null
     82|    * @throws IOException 读取应答失败
     83|    */
   ---
     87|       return null;
     88|     }
>>   89|     String sha1 = headers[0].getValue();
     90|     // 按境外对账单文档保留 JSON 冒号前后的空格，不读取或缓存账单实体。
     91|     return validateSignature(response, "{\"sha1\" : \"" + sha1 + "\"}") ? sha1 : null;
   ---
     92|   }
     93| 
   ---
```
## R031 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/util/AesUtils.java | 133 lines | kw_lines=10
```
      4| import org.apache.commons.lang3.StringUtils;
      5| 
>>    6| import javax.crypto.Cipher;
      7| import javax.crypto.Mac;
      8| import javax.crypto.NoSuchPaddingException;
   ---
     41|     throws GeneralSecurityException {
     42|     try {
>>   43|       Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     44| 
     45|       SecretKeySpec secretKeySpec = new SecretKeySpec(key, "AES");
   ---
     46|       GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, nonce);
     47| 
   ---
>>   48|       cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, spec);
     49|       if (associatedData != null) {
     50|         cipher.updateAAD(associatedData);
   ---
     61|     throws GeneralSecurityException, IOException {
     62|     try {
>>   63|       Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     64| 
     65|       SecretKeySpec key = new SecretKeySpec(aesKey, "AES");
   ---
     66|       GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, nonce);
     67| 
   ---
>>   68|       cipher.init(Cipher.DECRYPT_MODE, key, spec);
     69|       cipher.updateAAD(associatedData);
     70| 
   ---
     80|     throws GeneralSecurityException, IOException {
     81|     try {
>>   82|       Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     83| 
     84|       SecretKeySpec key = new SecretKeySpec(apiV3Key.getBytes(StandardCharsets.UTF_8), "AES");
   ---
     85|       GCMParameterSpec spec = new GCMParameterSpec(TAG_LENGTH_BIT, nonce.getBytes(StandardCharsets.UTF_8));
     86| 
   ---
>>   87|       cipher.init(Cipher.DECRYPT_MODE, key, spec);
     88|       cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));
     89| 
   ---
```
## R032 | binarywang/WxJava :: weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/util/SignUtils.java | 64 lines | kw_lines=1
```
     12|   public static String sign(String string, PrivateKey privateKey) {
     13|     try {
>>   14|       Signature sign = Signature.getInstance("SHA256withRSA");
     15|       sign.initSign(privateKey);
     16|       sign.update(string.getBytes());
   ---
```
## R033 | binarywang/WxJava :: weixin-java-qidian/src/main/java/me/chanjar/weixin/qidian/api/impl/BaseWxQidianServiceImpl.java | 410 lines | kw_lines=3
```
     16| import me.chanjar.weixin.common.executor.CommonUploadRequestExecutor;
     17| import me.chanjar.weixin.common.util.RandomUtils;
>>   18| import me.chanjar.weixin.common.util.crypto.SHA1;
     19| import me.chanjar.weixin.common.util.http.*;
     20| import me.chanjar.weixin.common.util.json.GsonParser;
   ---
     54|   public boolean checkSignature(String timestamp, String nonce, String signature) {
     55|     try {
>>   56|       return SHA1.gen(this.getWxMpConfigStorage().getToken(), timestamp, nonce).equals(signature);
     57|     } catch (Exception e) {
     58|       log.error("Checking signature failed, and the reason is :{}", e.getMessage());
   ---
    108|     String randomStr = RandomUtils.getRandomStr();
    109|     String jsapiTicket = getJsapiTicket(false);
>>  110|     String signature = SHA1.genWithAmple("jsapi_ticket=" + jsapiTicket, "noncestr=" + randomStr,
    111|       "timestamp=" + timestamp, "url=" + url);
    112|     WxJsapiSignature jsapiSignature = new WxJsapiSignature();
   ---
```
## R034 | binarywang/WxJava :: weixin-java-store/src/main/java/com/binarywang/wxjava/store/api/impl/BaseWxStoreServiceImpl.java | 538 lines | kw_lines=2
```
     20| import me.chanjar.weixin.common.executor.CommonUploadRequestExecutor;
     21| import me.chanjar.weixin.common.util.DataUtils;
>>   22| import me.chanjar.weixin.common.util.crypto.SHA1;
     23| import me.chanjar.weixin.common.util.http.RequestExecutor;
     24| import me.chanjar.weixin.common.util.http.RequestHttp;
   ---
     84|   public boolean checkSignature(String timestamp, String nonce, String signature) {
     85|     try {
>>   86|       return SHA1.gen(this.getConfig().getToken(), timestamp, nonce).equals(signature);
     87|     } catch (Exception e) {
     88|       log.error("Checking signature failed, and the reason is :{}", e.getMessage());
   ---
```
## R035 | binjr/binjr :: binjr-core/src/main/java/eu/binjr/core/data/adapters/SourceBinding.java | 256 lines | kw_lines=3
```
     25| import jakarta.xml.bind.annotation.*;
     26| 
>>   27| import java.security.MessageDigest;
     28| import java.security.NoSuchAlgorithmException;
     29| import java.util.Objects;
   ---
     35|     public static final String MIME_TYPE = "x-binjr/SourceBinding";
     36|     private static final Logger logger = Logger.create(SourceBinding.class);
>>   37|     private static final ThreadLocal<MessageDigest> threadLocalMessageDigest = ThreadLocal.withInitial(() -> {
     38|         try {
     39|             return MessageDigest.getInstance(UserPreferences.getInstance().colorNamesHashingAlgorithm.get());
   ---
     40|         } catch (NoSuchAlgorithmException e) {
     41|             logger.error("Failed to instantiate message digest: Unknown algorithm " +
   ---
```
## R036 | dhondta/python-codext :: src/codext/ciphers/atbash.py | 39 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Atbash Cipher Codec - atbash-based content encoding.
      3| 
      4| Atbash is an ancient Hebrew monoalphabetic substitution cipher that reverses the alphabet (A becomes Z, B becomes Y, and
   ---
```
## R037 | dhondta/python-codext :: src/codext/ciphers/bazeries.py | 121 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Bazeries Cipher Codec - bazeries content encoding.
      3| 
      4| The Bazeries cipher is an encryption system created by Etienne Bazeries that combines two Polybius grids and a
   ---
```
## R038 | dhondta/python-codext :: src/codext/ciphers/fractionatedmorse.py | 91 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Fractionated Morse Cipher Codec - fractionated Morse content encoding.
      3| 
      4| The Fractionated Morse cipher, described by M. E. Ohaver in 1937, first converts the text to Morse code, separating the
   ---
```
## R039 | dhondta/python-codext :: src/codext/ciphers/phillips.py | 108 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Phillips Cipher Codec - phillips content encoding.
      3| 
      4| The Phillips cipher is a polyalphabetic substitution cipher using 8 key squares.  The first square is a 5×5 grid built
   ---
```
## R040 | dhondta/python-codext :: src/codext/ciphers/playfair.py | 138 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Playfair Cipher Codec - playfair content encoding.
      3| 
      4| The Playfair cipher is a symmetric encryption method using polygram substitution with bigrams (pairs of letters),
   ---
```
## R041 | dhondta/python-codext :: src/codext/ciphers/route.py | 114 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Route Cipher Codec - route transposition content encoding.
      3| 
      4| The route cipher is a transposition cipher: the text is written in a grid of N columns (by rows, or down the columns
   ---
```
## R042 | dhondta/python-codext :: src/codext/ciphers/vernam.py | 69 lines | kw_lines=1
```
      1| # -*- coding: UTF-8 -*-
>>    2| """Vernam Cipher Codec - vernam content encoding.
      3| 
      4| The Vernam cipher, patented by Gilbert Vernam in 1919, XORs each character of the text with the corresponding character
   ---
```
## R043 | dhondta/python-codext :: src/codext/hashing/blake.py | 31 lines | kw_lines=2
```
      3| 
      4| BLAKE2, designed by Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn and Christian Winnerlein in 2012 and
>>    5|  derived from the SHA-3 finalist BLAKE, is a cryptographic hash function faster than MD5 and SHA-2. It comes in two
      6|  flavours: BLAKE2b (64-bit platforms, digests of 1 to 64 bytes) and BLAKE2s (8- to 32-bit platforms, digests of 1 to 32
      7|  bytes), the digest size being given in the codec name (e.g. "blake2b-32"). These codecs return the hexadecimal digest
   ---
     22|         l = (l or "64" if c == "b" else "32").lstrip("_-")
     23|         def _encode(data, error="strict"):
>>   24|             return getattr(hashlib, "blake2%s" % c)(b(data), digest_size=int(l)).hexdigest(), len(data)
     25|         return _encode
     26|     return _hash_transform
   ---
```
## R044 | dhondta/python-codext :: src/codext/hashing/cisco.py | 41 lines | kw_lines=2
```
      2| """Cisco PIX/ASA Hashing Codecs - string hashing with the Cisco PIX and ASA password hashes.
      3| 
>>    4| The Cisco PIX and ASA firewalls store passwords as the MD5 digest of the password (optionally salted with the user
      5|  name, repeated and padded with null bytes), with every fourth byte of the digest dropped and the result written with
      6|  the "./0-9A-Za-z" alphabet. The user name, when the password is associated with a user account, is given with the
   ---
     32|             size = 32 if asa and len(secret) > 16 else 16
     33|             secret = secret[:size].ljust(size, b"\x00")
>>   34|             digest = hashlib.md5(secret).digest()
     35|             return encode_bytes(bytes(c for i, c in enumerate(digest) if (i + 1) & 3)), len(text)
     36|         return _hash
   ---
```
## R045 | dhondta/python-codext :: src/codext/hashing/crypt.py | 42 lines | kw_lines=1
```
      3| 
      4| crypt is the password hashing function of Unix systems, used to store the passwords in /etc/shadow. The method is given
>>    5|  in the codec name among those available on the system (e.g. "crypt-sha512", "crypt-md5", Blowfish by default), a random
      6|  salt being generated each time, hence the output differs between calls. This codec is only available on Unix, relying
      7|  on the crypt module (or its legacycrypt replacement since Python 3.13), and returns the hash string (one-way), for use
   ---
```
## R046 | dhondta/python-codext :: src/codext/hashing/keccak.py | 87 lines | kw_lines=1
```
      4| Keccak was designed by Guido Bertoni, Joan Daemen, Michaël Peeters and Gilles Van Assche, and won the SHA-3 competition
      5|  in 2012. It is a sponge construction over the Keccak-f[1600] permutation, whose capacity is twice the digest size. The
>>    6|  SHA-3 standard (FIPS 202, provided by hashlib) differs from the original submission only in the padding of the data
      7|  (domain separation bits "01" added before the "10*1" padding). The original Keccak, implemented here, is still used
      8|  e.g. by Ethereum (Keccak-256).
   ---
```
## R047 | dhondta/python-codext :: src/codext/hashing/mscash.py | 40 lines | kw_lines=2
```
      4| Windows caches domain credentials as MS-CASH (aka Domain Cached Credentials, DCC): MS-CASHv1 (msdcc) is the MD4 digest
      5|  of the NT hash of the password concatenated with the lowercased user name (encoded in UTF-16LE), while MS-CASHv2
>>    6|  (msdcc2) derives a key from that digest with PBKDF2-HMAC-SHA1 (10240 iterations, the user name as salt). The user name
      7|  (required, as it is the salt) is given with the codec name (e.g. "mscash-Administrator"). These codecs return the
      8|  hexadecimal digest (one-way), for use with other codecs in encoding chains.
   ---
     32|                 return _dcc(text, u), len(text)
     33|             tmp = bytes.fromhex(_dcc(text, u))
>>   34|             return hashlib.pbkdf2_hmac("sha1", tmp, u.lower().encode("utf-16-le"), 10240, 16).hex(), len(text)
     35|         return _hash
     36|     return _factory
   ---
```
## R048 | dhondta/python-codext :: src/codext/hashing/oracle.py | 49 lines | kw_lines=4
```
      2| """Oracle Hashing Codecs - string hashing with the Oracle database password hashes.
      3| 
>>    4| The legacy Oracle 10g hash encrypts the uppercased user name and password (encoded in UTF-16BE) with DES in CBC mode,
      5|  twice (the last block of the first pass being the key of the second), the hash being the last block ; the user name
      6|  (the salt) is given with the codec name (e.g. "oracle10-SYSTEM"). The Oracle 11g hash ("S:") is the SHA-1 digest of
   ---
      7|  the password followed by a 10-byte random salt, hence its output differs between calls. These codecs return the hash
      8|  string (one-way), for use with other codecs in encoding chains.
   ---
     25| 
     26| def _des_cbc(key, value):
>>   27|     """ DES-CBC encryption of the null-padded value with a zero IV, returning only the last block. """
     28|     value += b"\x00" * (-len(value) % 8)
     29|     block = b"\x00" * 8
   ---
     43| def oracle11(text, errors="strict"):
     44|     salt = os.urandom(10)
>>   45|     return "S:" + (hashlib.sha1(b(text) + salt).hexdigest() + salt.hex()).upper(), len(text)
     46| 
     47| 
   ---
```
## R049 | dhondta/python-codext :: src/codext/hashing/phpass.py | 38 lines | kw_lines=3
```
      4| PHPass is the portable password hash of the PHP framework (used e.g. by WordPress and phpBB), of the form
      5|  "$P$" (or "$H$"), a character giving the iteration count as a power of 2, an 8-character salt and the hash. The hash
>>    6|  is the MD5 digest of the salt and password, re-hashed with the password the given number of times, written with the
      7|  "./0-9A-Za-z" alphabet. A random salt is generated each time, hence the output differs between calls ; the iteration
      8|  count is given with the codec name (e.g. "phpass-13", from 7 to 30, defaulting to 13). This codec returns the hash
   ---
     29|         data = b(ensure_str(text))
     30|         salt = "".join(ALPHABET[c & 63] for c in os.urandom(8))
>>   31|         digest = hashlib.md5(salt.encode() + data).digest()
     32|         for _ in range(1 << rounds):
     33|             digest = hashlib.md5(digest + data).digest()
   ---
     34|         return "$P$" + ALPHABET[rounds] + salt + encode_bytes(digest), len(text)
     35|     return _hash
   ---
```
## R050 | dhondta/python-codext :: src/codext/hashing/sha.py | 60 lines | kw_lines=12
```
      3| 
      4| The Secure Hash Algorithms are published by the NIST: SHA-0 (1993, 160 bits, withdrawn soon after its publication and
>>    5|  implemented here as it is not provided by hashlib), SHA-1 (1995, which only adds a one-bit rotation in the message
      6|  schedule of SHA-0, now broken), the SHA-2 family designed by the NSA (SHA-224, SHA-256, SHA-384 and SHA-512) and the
      7|  SHA-3 family (SHA3-224 to SHA3-512, based on Keccak, standardised in 2015). These codecs return the hexadecimal digest
   ---
     13| - transform file content from str to bytes (write)
     14| 
>>   15| Reference: https://en.wikipedia.org/wiki/SHA-1#SHA-0
     16|            https://csrc.nist.gov/pubs/fips/180-4/upd1/final
     17|            https://csrc.nist.gov/pubs/fips/202/final
   ---
     21| 
     22| def sha0(data):
>>   23|     # same as SHA-1 (see FIPS 180-4, section 6.1.2), without the 1-bit left rotation in the message schedule
     24|     d, m = b(data), 0xffffffff
     25|     d += b"\x80" + b"\x00" * (-(len(d) + 9) % 64) + (8 * len(d)).to_bytes(8, "big")
   ---
     45| 
     46| add("sha0", lambda s, error="strict": (sha0(s), len(s)), guess=None)
>>   47| add("sha1", lambda s, error="strict": (hashlib.sha1(b(s)).hexdigest(), len(s)), guess=None)
     48| add("sha224", lambda s, error="strict": (hashlib.sha224(b(s)).hexdigest(), len(s)), guess=None)
     49| add("sha256", lambda s, error="strict": (hashlib.sha256(b(s)).hexdigest(), len(s)), guess=None)
   ---
     50| add("sha384", lambda s, error="strict": (hashlib.sha384(b(s)).hexdigest(), len(s)), guess=None)
   ---
     51| add("sha512", lambda s, error="strict": (hashlib.sha512(b(s)).hexdigest(), len(s)), guess=None)
   ---
     52| add("sha3_224", lambda s, error="strict": (hashlib.sha3_224(b(s)).hexdigest(), len(s)), pattern=r"^sha3[-_]224$",
   ---
     53|     guess=None)
   ---
     54| add("sha3_256", lambda s, error="strict": (hashlib.sha3_256(b(s)).hexdigest(), len(s)), pattern=r"^sha3[-_]256$",
   ---
     55|     guess=None)
     56| add("sha3_384", lambda s, error="strict": (hashlib.sha3_384(b(s)).hexdigest(), len(s)), pattern=r"^sha3[-_]384$",
   ---
     57|     guess=None)
     58| add("sha3_512", lambda s, error="strict": (hashlib.sha3_512(b(s)).hexdigest(), len(s)), pattern=r"^sha3[-_]512$",
   ---
     59|     guess=None)
     60| 
   ---
```
## R051 | dhondta/python-codext :: src/codext/hashing/shake.py | 29 lines | kw_lines=1
```
     20|         l = (l or str(i)).lstrip("_-")
     21|         def _encode(data, error="strict"):
>>   22|             return getattr(hashlib, "shake_%d" % i)(b(data)).hexdigest(int(l)), len(data)
     23|         return _encode
     24|     return _hash_transform
   ---
```
## R052 | dhondta/python-codext :: src/codext/text.py | 333 lines | kw_lines=1
```
    101|        "ppc ppe ppo pps pri psg pso psr pte pur put pyo pyt que qui rac ram rar rca rcc rch rcp rde rdi rdp reb reg "
    102|        "rei rem reo req rer rew rfo rge rgl rhp ria ric rie rim rip ris riv rks rli rmo rne roc rod rof rog ron rop "
>>  103|        "ror rou rpr rpu rre rsa rsh rso rst rte rto rty run rus rve rvi rwi ryf ryi ryo sac sal sam sar sas sau sba "
    104|        "sbe sca sch scl scp scr sdi sdo seb sef seg sei sem sen sep seq sev sex sfi sfo sfr sfu sge sgi she sho shp "
    105|        "sht sib sim sis sit slo smp sno soc spa spi spl spo spu srs ssa ssf ssp ssr sst ssu stb std stf stg stl stm "
   ---
```
## R053 | huahua132/skynet_fly :: 3rd/openssl/wycheproof/java/com/google/security/wycheproof/EcUtil.java | 525 lines | kw_lines=8
```
     18| import java.security.GeneralSecurityException;
     19| import java.security.KeyPair;
>>   20| import java.security.KeyPairGenerator;
     21| import java.security.NoSuchAlgorithmException;
     22| import java.security.interfaces.ECPublicKey;
   ---
     23| import java.security.spec.ECField;
     24| import java.security.spec.ECFieldFp;
>>   25| import java.security.spec.ECGenParameterSpec;
     26| import java.security.spec.ECParameterSpec;
     27| import java.security.spec.ECPoint;
   ---
     42|   public static ECParameterSpec getCurveSpec(String name)
     43|       throws NoSuchAlgorithmException, InvalidParameterSpecException {
>>   44|     AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
     45|     parameters.init(new ECGenParameterSpec(name));
     46|     return parameters.getParameterSpec(ECParameterSpec.class);
   ---
     47|   }
   ---
     69|     if (name.equals("secp224r1")) {
     70|       return 224;
>>   71|     } else if (name.equals("secp256r1")) {
     72|       return 256;
     73|     } else if (name.equals("secp384r1")) {
   ---
    109|     if (name.equals("secp224r1")) {
    110|       return getNistP224Params();
>>  111|     } else if (name.equals("secp256r1")) {
    112|       return getNistP256Params();
    113|     } else if (name.equals("secp384r1")) {
   ---
    367|    * http://www.nsa.gov/ia/_files/SuiteB_Implementer_G-113808.pdf The point validations above are
    368|    * taken from recommendations for ECDH, because parameter checks in ECDH are much more important
>>  369|    * than for the case of ECDSA. Performing this test for ECDSA keys is mainly a sanity check.
    370|    *
    371|    * @param point the point that needs verification
   ---
    490|       throws GeneralSecurityException {
    491|     EllipticCurve curve = ecParams.getCurve();
>>  492|     KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
    493|     keyGen.initialize(ecParams);
    494|     BigInteger p = getModulus(curve);
   ---
```
## R054 | katvio/fractum :: src/utils/integrity.py | 46 lines | kw_lines=3
```
>>    1| import hashlib
      2| import os
      3| from pathlib import Path
   ---
     33|     if init_path.exists():
     34|         with open(init_path, "rb") as f:
>>   35|             integrity["tool_hash"] = hashlib.sha256(f.read()).hexdigest()
     36| 
     37|     # Hash of packages
   ---
     40|         for whl in packages_dir.glob("*.whl"):
     41|             with open(whl, "rb") as f:
>>   42|                 integrity["packages_hash"][whl.name] = hashlib.sha256(
     43|                     f.read()
     44|                 ).hexdigest()
   ---
```
## R055 | kpdyer/fteproxy :: fteproxy/record_layer.py | 288 lines | kw_lines=1
```
     17| ``hybrid`` (the default)
     18|     A 4-byte body length, followed on the wire by that many raw bytes:
>>   19|     ``nonce(12) || AES-128-CTR ciphertext || HMAC-SHA256 tag(16)`` from
     20|     :class:`fteproxy._AEADBody`, with ``seq`` bound into the tag. Only the
     21|     header blends in with the format; the body is high-entropy ciphertext.
   ---
```
## R056 | m32/endesive :: endesive/email/sign.py | 118 lines | kw_lines=3
```
     12| 
     13| 
>>   14| # micalg parameter values (RFC 5751 section 3.4.3.2); SHA-1 keeps the
     15| # "sha1" spelling of RFC 3851, which OpenSSL also writes
     16| MICALG = {
   ---
     17|     "sha1": b"sha1",
   ---
     18|     "sha224": b"sha-224",
     19|     "sha256": b"sha-256",
   ---
```
## R057 | m32/endesive :: endesive/hsm.py | 366 lines | kw_lines=11
```
      2| 
      3| import base64
>>    4| import hashlib
      5| 
      6| import PyKCS11
   ---
    243| 
    244|         # https://superuser.com/questions/421997/what-is-a-ssh-key-fingerprint-and-how-is-it-generated
>>  245|         # convert RSA Key to SSH Fingerprint
    246|         alg, key = (
    247|             self._cert.public_key()
   ---
    254| 
    255|         fp = b"SHA256:" + base64.b64encode(
>>  256|             hashlib.sha256(base64.b64decode(key)).digest()
    257|         )
    258|         cert = self._cert.public_bytes(serialization.Encoding.PEM)
   ---
    280|             data = other.encode() + b"=" * (-len(other) % 4)
    281|             fp = base64.b64decode(data)
>>  282|         elif alg == "MD5":
    283|             data = other.replace(":", " ")
    284|             fp = bytes.fromhex(data)
   ---
    302|         alg, fp = self._decode_fp(fp)
    303|         for key in self._a.get_keys():
>>  304|             kfp = getattr(hashlib, alg)(key.asbytes()).digest()
    305|             if kfp == fp:
    306|                 break
   ---
    315|             keyid: Key identifier returned by :meth:`certificate`.
    316|             data: Data to sign.
>>  317|             hashalgo: Hash algorithm name, one of ``sha1``, ``sha256``, or ``sha512``.
    318| 
    319|         Returns:
   ---
    323|             HSMError: If the hash algorithm is unsupported or the key cannot be used.
    324|         """
>>  325|         if hashalgo not in ("sha1", "sha256", "sha512"):
    326|             raise HSMError(
    327|                 f"Unsupported hash algorithm for SSH signing: {hashalgo}. "
   ---
>>  328|                 "Expected sha1, sha256 or sha512"
    329|             )
    330| 
   ---
    336|         # https://tools.ietf.org/html/draft-miller-ssh-agent-00#section-5.3
    337|         flags = {
>>  338|             "sha1": 0,
    339|             "sha256": 2,  # SSH_AGENT_RSA_SHA2_256
    340|             "sha512": 4,  # SSH_AGENT_RSA_SHA2_512
   ---
    343|         key = self.key(keyid)
    344| 
>>  345|         # AgentKey.sign_ssh_data is padding=PKCS1v15 alg=SHA1
    346|         # paramiko does not expose the ssh-agent sign flags to use sha2-256/512
    347|         # re-implement sign_ssh_agent ..
   ---
    360| 
    361|         # interpret
>>  362|         if alg in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
    363|             sig = d.get_binary()
    364|         else:
   ---
```
## R058 | m32/endesive :: endesive/xades/bes.py | 544 lines | kw_lines=4
```
      6| import base64
      7| import datetime
>>    8| import hashlib
      9| import io
     10| import logging
   ---
    104|             Base64 encoded SHA256 digest
    105|         """
>>  106|         h = hashlib.sha256(data).digest()
    107|         return base64.b64encode(h).decode()
    108| 
   ---
    308| 
    309|         if signaturemethod is None:
>>  310|             signaturemethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    311|         signedinfo = SignedInfo(
    312|             CanonicalizationMethod(
   ---
    480| 
    481|         if signaturemethod is None:
>>  482|             signaturemethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    483|         signedinfo = SignedInfo(
    484|             CanonicalizationMethod(
   ---
```
## R059 | mathiasertl/django-ca :: ca/django_ca/key_backends/base.py | 589 lines | kw_lines=9
```
     25| from cryptography import x509
     26| from cryptography.hazmat.primitives import hashes, serialization
>>   27| from cryptography.hazmat.primitives.asymmetric import ec, rsa
     28| from cryptography.hazmat.primitives.asymmetric.padding import AsymmetricPadding
     29| from cryptography.hazmat.primitives.asymmetric.types import (
   ---
     70|     def validate_key_size(self) -> Self:
     71|         """Validate that the key size is not set for invalid key types."""
>>   72|         if self.key_type in ("RSA", "DSA") and self.key_size is None:
     73|             self.key_size = model_settings.CA_DEFAULT_KEY_SIZE
     74|         elif self.key_type not in ("RSA", "DSA") and self.key_size is not None:
   ---
     75|             raise ValueError(f"Key size is not supported for {self.key_type} keys.")
     76|         return self
   ---
    325|         """Sign arbitrary data.
    326| 
>>  327|         The `algorithm` parameter is used when using RSA/DSA keys, `padding` is used for RSA keys and
    328|         `signature_algorithm` is used for Elliptic Curve keys.
    329| 
   ---
    374|         key type and algorithm.
    375|         """
>>  376|         if key_type not in ("DSA", "RSA", "EC"):
    377|             if algorithm is not None:
    378|                 raise ValueError(f"{key_type} keys do not allow an algorithm for signing.")
   ---
    450|         **Note** that you are not usually required to implement this method.
    451| 
>>  452|         This function is called when generating keys for DSA/RSA-based CAs or if the user explicitly requested
    453|         an RSA/DSA-based OCSP key but did *not* specify a key size.
    454| 
   ---
    455|         The default implementation returns the key size of the CA for RSA/DSA-based CAs and the
   ---
    456|         :ref:`CA_DEFAULT_KEY_SIZE <settings-ca-default-key-size>` setting otherwise.
    457|         """
   ---
    458|         public_key = ca.pub.loaded.public_key()
>>  459|         if isinstance(public_key, rsa.RSAPublicKey | constants.DSAPublicKey):
    460|             return public_key.key_size
    461|         return model_settings.CA_DEFAULT_KEY_SIZE
   ---
```
## R060 | mathiasertl/django-ca :: ca/django_ca/key_backends/hsm/backend.py | 430 lines | kw_lines=9
```
     21| from pkcs11 import Session
     22| from pkcs11.util.ec import decode_ec_private_key, decode_ec_public_key
>>   23| from pkcs11.util.rsa import decode_rsa_private_key, decode_rsa_public_key
     24| 
     25| from cryptography import x509
   ---
     26| from cryptography.hazmat.primitives import hashes, serialization
>>   27| from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
     28| from cryptography.hazmat.primitives.asymmetric.padding import AsymmetricPadding
     29| from cryptography.hazmat.primitives.asymmetric.types import (
   ---
     81|     use_model = HSMUsePrivateKeyOptions
     82| 
>>   83|     supported_key_types: tuple[SupportedKeyType, ...] = ("RSA", "EC", "Ed25519", "Ed448")
     84|     supported_hash_algorithms: tuple[SignatureHashAlgorithmName, ...] = (
     85|         "SHA-224",
   ---
    143|         key_type: SupportedKeyType = ca.key_backend_options["key_type"]
    144| 
>>  145|         if key_type == "RSA":
    146|             return PKCS11RSAPrivateKey(session, key_id, key_label)
    147|         if key_type == "Ed448":
   ---
    300|         public_key = certificate.public_key()
    301| 
>>  302|         if isinstance(key, rsa.RSAPrivateKey):
    303|             key_type: SupportedKeyType = "RSA"
    304|             key_der = key.private_bytes(
   ---
    305|                 encoding=serialization.Encoding.DER,
   ---
    378|                     raise ValueError("signature_algorithm is required for elliptic curve keys.")
    379|                 kwargs["signature_algorithm"] = signature_algorithm
>>  380|             elif isinstance(private_key, rsa.RSAPrivateKey):
    381|                 if algorithm is None:
    382|                     raise ValueError("algorithm is required for RSA keys.")
   ---
    383|                 if padding is None:
    384|                     raise ValueError("padding is required for RSA keys.")
   ---
    385|                 kwargs["padding"] = padding
    386|                 kwargs["algorithm"] = algorithm
   ---
```
## R061 | mathiasertl/django-ca :: ca/django_ca/key_backends/hsm/keys.py | 328 lines | kw_lines=14
```
     14| """Private key implementations that use an HSM in the background."""
     15| 
>>   16| import hashlib
     17| from copy import deepcopy
     18| from typing import ClassVar, Generic, NoReturn, Self, TypeVar, cast
   ---
     21| from pkcs11 import MGF, Mechanism, Session
     22| from pkcs11.constants import Attribute
>>   23| from pkcs11.util.ec import encode_ec_public_key, encode_ecdsa_signature
     24| from pkcs11.util.rsa import encode_rsa_public_key
     25| 
   ---
     26| from asn1crypto.core import OctetString
   ---
     27| from asn1crypto.keys import PublicKeyInfo
     28| from cryptography.hazmat.primitives import hashes, serialization
>>   29| from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, utils as asym_utils
     30| from cryptography.hazmat.primitives.asymmetric.padding import (
     31|     PSS,
   ---
     34|     calculate_max_pss_salt_length,
     35| )
>>   36| from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
     37| from cryptography.hazmat.primitives.asymmetric.utils import NoDigestInfo, Prehashed
     38| from cryptography.hazmat.primitives.serialization import load_der_public_key
   ---
    151| 
    152| # pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
>>  153| class PKCS11RSAPrivateKey(PKCS11PrivateKeyMixin, rsa.RSAPrivateKey):
    154|     """Private key implementation for RSA keys stored in a HSM."""
    155| 
   ---
    156|     key_type = pkcs11.KeyType.RSA
   ---
    157| 
    158|     def public_key(self) -> RSAPublicKey:
   ---
    282|     ) -> bytes:
    283|         if isinstance(signature_algorithm.algorithm, hashes.SHA224):
>>  284|             hasher = hashlib.sha224()
    285|         elif isinstance(signature_algorithm.algorithm, hashes.SHA256):
    286|             hasher = hashlib.sha256()
   ---
    287|         elif isinstance(signature_algorithm.algorithm, hashes.SHA384):
    288|             hasher = hashlib.sha384()
   ---
    289|         elif isinstance(signature_algorithm.algorithm, hashes.SHA512):
    290|             hasher = hashlib.sha512()
   ---
    291|         elif isinstance(
    292|             signature_algorithm.algorithm,
   ---
    302|         data = hasher.digest()
    303| 
>>  304|         signature = self.pkcs11_private_key.sign(data, mechanism=pkcs11.Mechanism.ECDSA)  # type: ignore[attr-defined]
    305|         return encode_ecdsa_signature(signature)
    306| 
   ---
    307| 
   ---
```
## R062 | mathiasertl/django-ca :: ca/django_ca/key_backends/hsm/mixins.py | 175 lines | kw_lines=2
```
    104|             raise ValueError(f"{key_label}: Private key with this label already exists.")
    105| 
>>  106|         if key_type == "RSA":
    107|             pkcs11_public_key, pkcs11_private_key = session.generate_keypair(
    108|                 pkcs11.KeyType.RSA, key_size, id=key_id.encode(), label=key_label, store=True
   ---
    109|             )
    110| 
   ---
```
## R063 | mathiasertl/django-ca :: ca/django_ca/key_backends/hsm/ocsp_backend.py | 113 lines | kw_lines=1
```
    100| 
    101|         with self.session() as session:
>>  102|             if key_type == "RSA":
    103|                 private_key: PKCS11PrivateKeyTypes = PKCS11RSAPrivateKey(session, key_id, key_label)
    104|             elif key_type == "Ed448":
   ---
```
## R064 | mathiasertl/django-ca :: ca/django_ca/management/commands/init_ca.py | 608 lines | kw_lines=1
```
    199|         )
    200|         self.add_algorithm(
>>  201|             general_group, default_text=f"{default} for RSA/EC keys, {dsa_default} for DSA keys"
    202|         )
    203| 
   ---
```
## R065 | mathiasertl/django-ca :: ca/django_ca/pydantic/certificate.py | 266 lines | kw_lines=4
```
     51| 
     52| 
>>   53| def ecdsa_validator(value: object) -> object:
     54|     """Validator for ECDSA model type."""
     55|     if isinstance(value, ec.ECDSA):
   ---
     56|         return ECDSAModel.model_validate(value)
   ---
     57|     return value
   ---
     59| 
     60| SignatureAlgorithmParameters = Annotated[
>>   61|     AsymmetricPaddingTypes | ECDSAModel | None, BeforeValidator(ecdsa_validator)
     62| ]
     63| 
   ---
```
## R066 | mathiasertl/django-ca :: devscripts/commands/recreate_fixtures.py | 799 lines | kw_lines=2
```
    645|         cert_values["key_filename"] = f"{cert_name}.key"
    646|         cert_values["pub_filename"] = f"{cert_name}.pub"
>>  647|         cert_values.setdefault("key_type", "RSA")
    648|         if cert_values["key_type"] in ("RSA", "DSA"):
    649|             cert_values.setdefault("key_size", DEFAULT_KEY_SIZE)
   ---
    650|         cert_values.setdefault("delta", timedelta())
   ---
```
## R067 | mathiasertl/django-ca :: devscripts/validation/docker_compose.py | 562 lines | kw_lines=1
```
    215| 
    216|                 # Write root CA and cert to disk for OpenSSL validation
>>  217|                 ca_subject = "rsa.example.com"  # created by create-testdata.py
    218|                 with open("ca.pem", "w", encoding="utf-8") as stream:
    219|                     compose_manage("backend", "view_ca", "--output-format=pem", ca_subject, stdout=stream)
   ---
```
## R068 | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/encryption/KeyEncapsulationService.java | 69 lines | kw_lines=1
```
     29|  * execution model using the {@link #executor()}.
     30|  * <p>
>>   31|  * Implementations MUST supply 256-bit AES keys only.
     32|  *
     33|  * @see KeyEncapsulationOptions
   ---
```
## R069 | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/encryption/KeyEncapsulationServices.java | 88 lines | kw_lines=12
```
     39| 
     40|     /**
>>   41|      * Returns a new {@link AsyncKeyEncapsulationService} implementation that uses the provided AES-256 {@link SecretKey} as
     42|      * a master key for encapsulating and decapsulating data keys.
     43|      * <p>
   ---
>>   44|      * The encapsulation uses AES-GCM ({@literal "AES/GCM/NoPadding"}) with the provided master key. The resulting
     45|      * encapsulation contains a 256-bit AES data encryption key protected by the master key, together with a 96-bit
     46|      * (12-byte) initialization vector (IV) and a 128-bit (16-byte) authentication tag.
   ---
     47|      * <p>
   ---
     48|      * The Java runtime determines and provides the {@link Provider} and {@link SecureRandom} according to its
>>   49|      * configuration. The provider is used for AES key generation and AES-GCM operations, while the {@link SecureRandom}
     50|      * is used as the source of initialization vectors.
     51|      *
   ---
>>   52|      * @param masterKey the AES-256 master key, must not be {@literal null}
     53|      * @return the new key encapsulation service
     54|      * @throws NoSuchAlgorithmException if the required AES algorithm is not available
   ---
     55|      */
     56|     public static AsyncKeyEncapsulationService local(SecretKey masterKey) throws NoSuchAlgorithmException {
   ---
     59| 
     60|     /**
>>   61|      * Returns a new {@link AsyncKeyEncapsulationService} implementation that uses the provided AES-256 {@link SecretKey} as
     62|      * a master key for encapsulating and decapsulating data keys.
     63|      * <p>
   ---
>>   64|      * The encapsulation uses AES-GCM ({@literal "AES/GCM/NoPadding"}) with the provided master key. The resulting
     65|      * encapsulation contains a 256-bit AES data encryption key protected by the master key, together with a 96-bit
     66|      * (12-byte) initialization vector (IV), sourced from the provided {@link SecureRandom}, and a 128-bit (16-byte)
   ---
     67|      * authentication tag.
   ---
     68|      * <p>
>>   69|      * The supplied {@link Provider} is used for AES key generation and AES-GCM operations. The supplied
     70|      * {@link SecureRandom} is used as the source of initialization vectors.
     71|      *
   ---
>>   72|      * @param masterKey      the AES-256 master key, must not be {@literal null}
     73|      * @param provider       the {@link Provider} to use for cryptographic operations, must not be {@literal null}
     74|      * @param ivSecureRandom the {@link SecureRandom} to use for IV generation, must not be {@literal null} and
   ---
     75|      *                       {@link SecureRandom#getProvider()} must resolve to the provider parameter
     76|      * @return the new key encapsulation service
>>   77|      * @throws NoSuchAlgorithmException if the required AES algorithm is not available
     78|      */
     79|     public static AsyncKeyEncapsulationService local(
   ---
```
## R070 | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/encryption/async/AsyncKeyEncapsulationService.java | 59 lines | kw_lines=1
```
     32|  * the calling thread.
     33|  * <p>
>>   34|  * Implementations MUST supply 256-bit AES keys only.
     35|  *
     36|  * @see KeyEncapsulationOptions
   ---
```
## R071 | neo4j/neo4j-java-driver :: driver/src/main/java/org/neo4j/driver/internal/pki/PemParser.java | 150 lines | kw_lines=2
```
     41|  * <li>PKCS#8/X.509 Public Key
     42|  * <li>PKCS#8 and encrypted PKCS#8 private keys
>>   43|  * <li>PKCS#1 encoded RSA, DSA and EC.
     44|  * <li>Encrypted PKCS#1 encoded RSA, DSA and EC.
     45|  */
   ---
     46| public final class PemParser {
   ---
```
## R072 | neo4j/neo4j-java-driver :: testkit-backend/src/main/java/neo4j/org/testkit/backend/messages/requests/NewDriver.java | 385 lines | kw_lines=2
```
    169|                 .map(profile -> {
    170|                     var masterKey = Optional.ofNullable(profile.getKek())
>>  171|                             .map(bytes -> (SecretKey) new SecretKeySpec(bytes, "AES"))
    172|                             .orElseGet(() -> {
    173|                                 KeyGenerator keyGenerator;
   ---
    174|                                 try {
>>  175|                                     keyGenerator = KeyGenerator.getInstance("AES");
    176|                                 } catch (NoSuchAlgorithmException e) {
    177|                                     throw new RuntimeException(e);
   ---
```
## R073 | pingidentity/ldapsdk :: src/com/unboundid/ldap/listener/SelfSignedCertificateGenerator.java | 283 lines | kw_lines=1
```
    229| 
    230|     argList.add("--key-algorithm");
>>  231|     argList.add("RSA");
    232| 
    233|     argList.add("--key-size-bits");
   ---
```
## R074 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/SCRAMBindRequest.java | 397 lines | kw_lines=3
```
     38| 
     39| 
>>   40| import java.security.MessageDigest;
     41| import java.util.List;
     42| import java.util.logging.Level;
   ---
    333|     try
    334|     {
>>  335|       final MessageDigest digest =
    336|            CryptoHelper.getMessageDigest(getDigestAlgorithmName());
    337|       return digest.digest(data);
   ---
    338|     }
   ---
```
## R075 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/unboundidds/AES256EncodedPassword.java | 1101 lines | kw_lines=9
```
     45| 
     46| import javax.crypto.BadPaddingException;
>>   47| import javax.crypto.Cipher;
     48| import javax.crypto.spec.GCMParameterSpec;
     49| 
   ---
     97|  *     With this encoding version, the following properties will be used:
     98|  *     <UL>
>>   99|  *       <LI>Cipher Transformation:  AES/GCM/NoPadding</LI>
    100|  *       <LI>Key Factory Algorithm:  PBKDF2WithHmacSHA512</LI>
    101|  *       <LI>Key Factory Iteration Count:  32,768</LI>
   ---
    143|  * <BR><BR>
    144|  * The second step is to apply any necessary padding to the password.  Because
>>  145|  * AES used in Galois Counter mode (GCM) behaves as a stream cipher, the size of
    146|  * the encrypted data can be used to determine the size of the plaintext that
    147|  * was encrypted.  This is undesirable when encrypting passwords because it can
   ---
    239|    */
    240|   @NotNull public static final String ENCODING_VERSION_0_CIPHER_ALGORITHM =
>>  241|        "AES";
    242| 
    243| 
   ---
    248|    */
    249|   @NotNull public static final String ENCODING_VERSION_0_CIPHER_TRANSFORMATION =
>>  250|        "AES/GCM/NoPadding";
    251| 
    252| 
   ---
    702|     // Create and initialize the cipher and use it to encrypt the padded
    703|     // password.
>>  704|     final Cipher cipher =
    705|          CryptoHelper.getCipher(ENCODING_VERSION_0_CIPHER_TRANSFORMATION);
    706|     cipher.init(Cipher.ENCRYPT_MODE, secretKey.getSecretKey(),
   ---
    707|          new GCMParameterSpec(ENCODING_VERSION_0_GCM_TAG_LENGTH_BITS,
    708|               initializationVector));
   ---
   1008|     // Create and initialize the cipher and use it to decrypt the padded
   1009|     // password.
>> 1010|     final Cipher cipher =
   1011|          CryptoHelper.getCipher(ENCODING_VERSION_0_CIPHER_TRANSFORMATION);
   1012|     cipher.init(Cipher.DECRYPT_MODE, secretKey.getSecretKey(),
   ---
   1013|          new GCMParameterSpec(ENCODING_VERSION_0_GCM_TAG_LENGTH_BITS,
   1014|               initializationVector));
   ---
```
## R076 | pingidentity/ldapsdk :: src/com/unboundid/ldap/sdk/unboundidds/logs/v2/syntax/LogFieldSyntax.java | 1259 lines | kw_lines=4
```
     38| 
     39| 
>>   40| import java.security.MessageDigest;
     41| import java.util.LinkedList;
     42| 
   ---
    158| 
    159|   // A set of thread-local message digests that may be used in processing.
>>  160|   @NotNull private final ThreadLocal<MessageDigest> threadLocalDigests;
    161| 
    162| 
   ---
   1188|   protected final byte[] sha256(@NotNull final ByteStringBuffer buffer)
   1189|   {
>> 1190|     MessageDigest digest = threadLocalDigests.get();
   1191|     if (digest == null)
   1192|     {
   ---
   1193|       try
   1194|       {
>> 1195|         digest = CryptoHelper.getMessageDigest(TOKEN_DIGEST_ALGORITHM);
   1196|       }
   1197|       catch (final Exception e)
   ---
```
## R077 | pingidentity/ldapsdk :: src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java | 4049 lines | kw_lines=6
```
    905|             {
    906|               final String lowerOption = StaticUtils.toLowerCase(saslOption);
>>  907|               if (lowerOption.equals("mech=cram-md5"))
    908|               {
    909|                 defaultMechChoice = "1";
   ---
    910|               }
>>  911|               else if (lowerOption.equals("mech=digest-md5"))
    912|               {
    913|                 defaultMechChoice = "2";
   ---
    951| 
    952|               argList.add("--saslOption");
>>  953|               argList.add("mech=CRAM-MD5");
    954|               argList.add("--saslOption");
    955|               argList.add("authID=" + authID);
   ---
    958| 
    959|               ArgumentHelper.addValueSuppressException(saslOptionArgument,
>>  960|                    "mech=CRAM-MD5");
    961|               ArgumentHelper.addValueSuppressException(saslOptionArgument,
    962|                    "authID=" + authID);
   ---
    981| 
    982|               argList.add("--saslOption");
>>  983|               argList.add("mech=DIGEST-MD5");
    984|               argList.add("--saslOption");
    985|               argList.add("authID=" + authID);
   ---
    986|               ArgumentHelper.addValueSuppressException(saslOptionArgument,
>>  987|                    "mech=DIGEST-MD5");
    988|               ArgumentHelper.addValueSuppressException(saslOptionArgument,
    989|                    "authID=" + authID);
   ---
```
## R078 | pingidentity/ldapsdk :: src/com/unboundid/util/PassphraseEncryptedInputStream.java | 360 lines | kw_lines=2
```
     42| import java.security.GeneralSecurityException;
     43| import java.security.InvalidKeyException;
>>   44| import javax.crypto.Cipher;
     45| import javax.crypto.CipherInputStream;
     46| 
   ---
    160|     this.encryptionHeader = encryptionHeader;
    161| 
>>  162|     final Cipher cipher = encryptionHeader.createCipher(Cipher.DECRYPT_MODE);
    163|     cipherInputStream = new CipherInputStream(wrappedInputStream, cipher);
    164|   }
   ---
```
## R079 | pingidentity/ldapsdk :: src/com/unboundid/util/PassphraseEncryptionCipherType.java | 367 lines | kw_lines=6
```
     39| 
     40| import java.util.concurrent.atomic.AtomicReference;
>>   41| import javax.crypto.Cipher;
     42| 
     43| 
   ---
     51| {
     52|   /**
>>   53|    * Cipher settings that use a 128-bit AES cipher.
     54|    */
     55|   AES_128("AES/CBC/PKCS5Padding", 128, "PBKDF2WithHmacSHA1",
   ---
     56|        PassphraseEncryptedOutputStream.
     57|             DEFAULT_AES_128_CIPHER_TYPE_ITERATION_COUNT,
   ---
     61| 
     62|   /**
>>   63|    * Cipher settings that use a 256-bit AES cipher.
     64|    */
     65|   AES_256("AES/CBC/PKCS5Padding", 256, "PBKDF2WithHmacSHA512",
   ---
     66|        PassphraseEncryptedOutputStream.
     67|             DEFAULT_AES_256_CIPHER_TYPE_ITERATION_COUNT,
   ---
    306|                   new byte[ct.getInitializationVectorLengthBytes()],
    307|                   null, ct.getMacAlgorithm());
>>  308|         header.createCipher(Cipher.ENCRYPT_MODE);
    309|         cipherType = ct;
    310|       }
   ---
```
## R080 | pingidentity/ldapsdk :: src/com/unboundid/util/SASLUtils.java | 2096 lines | kw_lines=10
```
     90|   /**
     91|    * The name of the SASL option that specifies the authentication ID.  It may
>>   92|    * be used in conjunction with the CRAM-MD5, DIGEST-MD5, GSSAPI, and PLAIN
     93|    * mechanisms.
     94|    */
   ---
     99|   /**
    100|    * The name of the SASL option that specifies the authorization ID.  It may
>>  101|    * be used in conjunction with the DIGEST-MD5, GSSAPI, and PLAIN mechanisms.
    102|    */
    103|   @NotNull public static final String SASL_OPTION_AUTHZ_ID = "authzID";
   ---
    175|   /**
    176|    * The name of the SASL option that specifies the realm name.  It may be used
>>  177|    * in conjunction with the DIGEST-MD5 and GSSAPI mechanisms.
    178|    */
    179|   @NotNull public static final String SASL_OPTION_REALM = "realm";
   ---
    228|   /**
    229|    * The name of the SASL option that specifies the username.  It may be
>>  230|    * used in conjunction with the SCRAM-SHA-1, SCRAM-SHA-256, and SCRAM-SHA-512
    231|    * mechanisms.
    232|    */
   ---
    849| 
    850|   /**
>>  851|    * Creates a SASL CRAM-MD5 bind request using the provided password and set of
    852|    * options.
    853|    *
   ---
    863|    * @param  controls           The set of controls to include in the request.
    864|    *
>>  865|    * @return  The SASL CRAM-MD5 bind request that was created.
    866|    *
    867|    * @throws  LDAPException  If a problem is encountered while trying to create
   ---
    920| 
    921|   /**
>>  922|    * Creates a SASL DIGEST-MD5 bind request using the provided password and set
    923|    * of options.
    924|    *
   ---
    934|    * @param  controls           The set of controls to include in the request.
    935|    *
>>  936|    * @return  The SASL DIGEST-MD5 bind request that was created.
    937|    *
    938|    * @throws  LDAPException  If a problem is encountered while trying to create
   ---
   1302| 
   1303|   /**
>> 1304|    * Creates a SASL SCRAM-SHA-1 bind request using the provided password and
   1305|    * set of options.
   1306|    *
   ---
   1316|    * @param  controls           The set of controls to include in the request.
   1317|    *
>> 1318|    * @return  The SASL SCRAM-SHA-1 bind request that was created.
   1319|    *
   1320|    * @throws  LDAPException  If a problem is encountered while trying to create
   ---
```
## R081 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/PEMFileKeyManager.java | 892 lines | kw_lines=3
```
     43| import java.net.Socket;
     44| import java.security.KeyStoreException;
>>   45| import java.security.MessageDigest;
     46| import java.security.Principal;
     47| import java.security.PrivateKey;
   ---
    339|     try
    340|     {
>>  341|       final MessageDigest sha256 =
    342|            CryptoHelper.getMessageDigest(ALIAS_FINGERPRINT_ALGORITHM);
    343|       final byte[] digestBytes =
   ---
    344|            sha256.digest(certificateChain[0].getEncoded());
   ---
```
## R082 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/RSAPrivateKey.java | 487 lines | kw_lines=42
```
     62| /**
     63|  * This class provides a data structure for representing the information
>>   64|  * contained in an RSA private key.  As per
     65|  * <A HREF="https://www.ietf.org/rfc/rfc8017.txt">RFC 8017</A> section A.1.2,
     66|  * an RSA private key is identified by OID 1.2.840.113549.1.1.1 and the value is
   ---
     67|  * encoded as follows:
     68|  * <PRE>
   ---
    101| 
    102| 
>>  103|   // The coefficient value for the RSA private key.
    104|   @NotNull private final BigInteger coefficient;
    105| 
   ---
>>  106|   // The exponent1 value for the RSA private key.
    107|   @NotNull private final BigInteger exponent1;
    108| 
   ---
>>  109|   // The exponent2 value for the RSA private key.
    110|   @NotNull private final BigInteger exponent2;
    111| 
   ---
>>  112|   // The modulus for the RSA private key.
    113|   @NotNull private final BigInteger modulus;
    114| 
   ---
>>  115|   // The prime1 value for the RSA private key.
    116|   @NotNull private final BigInteger prime1;
    117| 
   ---
>>  118|   // The prime2 value for the RSA private key.
    119|   @NotNull private final BigInteger prime2;
    120| 
   ---
>>  121|   // The private exponent for the RSA private key.
    122|   @NotNull private final BigInteger privateExponent;
    123| 
   ---
>>  124|   // The public exponent for the RSA private key.
    125|   @NotNull private final BigInteger publicExponent;
    126| 
   ---
>>  127|   // A list of information about additional primes used by the RSA private key.
    128|   @NotNull private final List<BigInteger[]> otherPrimeInfos;
    129| 
   ---
    134| 
    135|   /**
>>  136|    * Creates a new RSA private key with the provided information.
    137|    *
    138|    * @param  version          The version for this private key.  It must not be
   ---
    139|    *                          {@code null}.
>>  140|    * @param  modulus          The modulus for this RSA private key.  It must not
    141|    *                          be {@code null}.
    142|    * @param  publicExponent   The public exponent for this RSA private key.  It
   ---
    143|    *                          must not be {@code null}.
    144|    * @param  privateExponent  The private exponent for this RSA private key.  It
   ---
    145|    *                          must not be {@code null}.
    146|    * @param  prime1           The prime1 value for this RSA private key.  It
   ---
    147|    *                          must not be {@code null}.
    148|    * @param  prime2           The prime2 value for this RSA private key.  It
   ---
    149|    *                          must not be {@code null}.
    150|    * @param  exponent1        The exponent1 value for this RSA private key.  It
   ---
    151|    *                          must not be {@code null}.
    152|    * @param  exponent2        The exponent2 value for this RSA private key.  It
   ---
    153|    *                          must not be {@code null}.
    154|    * @param  coefficient      The coefficient for this RSA private key. It must
   ---
    155|    *                          not be {@code null}.
    156|    * @param  otherPrimeInfos  A list of information about additional primes used
   ---
    187| 
    188|   /**
>>  189|    * Creates a new RSA decoded private key from the provided octet string.
    190|    *
    191|    * @param  encodedPrivateKey  The encoded private key to be decoded as an RSA
   ---
    192|    *                            private key.
    193|    *
   ---
    194|    * @throws  CertException  If the provided private key cannot be decoded as an
>>  195|    *                         RSA private key.
    196|    */
    197|   RSAPrivateKey(@NotNull final ASN1OctetString encodedPrivateKey)
   ---
    262| 
    263|   /**
>>  264|    * Encodes this RSA private key to an ASN.1 octet string.
    265|    *
    266|    * @return  The ASN.1 octet string containing the encoded private key.
   ---
    301| 
    302|   /**
>>  303|    * Retrieves the version for the RSA private key.
    304|    *
    305|    * @return  The version for the RSA private key.
   ---
    306|    */
    307|   @NotNull()
   ---
    314| 
    315|   /**
>>  316|    * Retrieves the modulus (n) for the RSA private key.
    317|    *
    318|    * @return  The modulus for the RSA private key.
   ---
    319|    */
    320|   @NotNull()
   ---
    327| 
    328|   /**
>>  329|    * Retrieves the public exponent (e) for the RSA public key.
    330|    *
    331|    * @return  The public exponent for the RSA public key.
   ---
    332|    */
    333|   @NotNull()
   ---
    340| 
    341|   /**
>>  342|    * Retrieves the private exponent (d) for the RSA private key.
    343|    *
    344|    * @return  The private exponent for the RSA private key.
   ---
    345|    */
    346|   @NotNull()
   ---
    353| 
    354|   /**
>>  355|    * Retrieves the prime1 (p) value for the RSA private key.
    356|    *
    357|    * @return  The prime1 value for the RSA private key.
   ---
    358|    */
    359|   @NotNull()
   ---
    366| 
    367|   /**
>>  368|    * Retrieves the prime2 (q) value for the RSA private key.
    369|    *
    370|    * @return  The prime2 value for the RSA private key.
   ---
    371|    */
    372|   @NotNull()
   ---
    379| 
    380|   /**
>>  381|    * Retrieves the exponent1 value for the RSA private key.
    382|    *
    383|    * @return  The exponent1 value for the RSA private key.
   ---
    384|    */
    385|   @NotNull()
   ---
    392| 
    393|   /**
>>  394|    * Retrieves the exponent2 value for the RSA private key.
    395|    *
    396|    * @return  The exponent2 value for the RSA private key.
   ---
    397|    */
    398|   @NotNull()
   ---
    405| 
    406|   /**
>>  407|    * Retrieves the coefficient for the RSA private key.
    408|    *
    409|    * @return  The coefficient for the RSA private key.
   ---
    410|    */
    411|   @NotNull()
   ---
```
## R083 | pingidentity/ldapsdk :: src/com/unboundid/util/ssl/cert/X509Certificate.java | 2701 lines | kw_lines=13
```
     42| import java.math.BigInteger;
     43| import java.security.KeyPair;
>>   44| import java.security.KeyPairGenerator;
     45| import java.security.MessageDigest;
     46| import java.security.PrivateKey;
   ---
     47| import java.security.PublicKey;
   ---
    654|       switch (publicKeyAlgorithmIdentifier)
    655|       {
>>  656|         case RSA:
    657|           try
    658|           {
   ---
   1199|   {
   1200|     // Generate the key pair for the certificate.
>> 1201|     final KeyPairGenerator keyPairGenerator;
   1202|     try
   1203|     {
   ---
   1204|       keyPairGenerator =
>> 1205|            CryptoHelper.getKeyPairGenerator(publicKeyAlgorithm.getName());
   1206|     }
   1207|     catch (final Exception e)
   ---
   1317|       {
   1318|         if (publicKeyAlgorithmOID.equals(
>> 1319|              PublicKeyAlgorithmIdentifier.RSA.getOID()))
   1320|         {
   1321|           decodedPublicKey = new RSAPublicKey(encodedPublicKey);
   ---
   1332|       }
   1333| 
>> 1334|       final MessageDigest sha256 = CryptoHelper.getMessageDigest(
   1335|            SubjectKeyIdentifierExtension.
   1336|                 SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM);
   ---
   1454|     try
   1455|     {
>> 1456|       final MessageDigest sha256 = CryptoHelper.getMessageDigest(
   1457|            SubjectKeyIdentifierExtension.
   1458|                 SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM);
   ---
   2203| 
   2204|   /**
>> 2205|    * Retrieves the bytes that comprise a SHA-1 fingerprint of this certificate.
   2206|    *
   2207|    * @return  The bytes that comprise a SHA-1 fingerprint of this certificate.
   ---
   2208|    *
   2209|    * @throws  CertException  If a problem is encountered while computing the
   ---
   2214|          throws CertException
   2215|   {
>> 2216|     return getFingerprint("SHA-1");
   2217|   }
   2218| 
   ---
   2255|     try
   2256|     {
>> 2257|       final MessageDigest digest =
   2258|            CryptoHelper.getMessageDigest(digestAlgorithm);
   2259|       return digest.digest(x509CertificateBytes);
   ---
   2260|     }
   ---
```
## R084 | scalar-labs/btm :: btm/src/main/java/bitronix/tm/utils/CryptoEngine.java | 1086 lines | kw_lines=5
```
     19| import bitronix.tm.internal.BitronixRuntimeException;
     20| 
>>   21| import javax.crypto.Cipher;
     22| import javax.crypto.CipherInputStream;
     23| import javax.crypto.CipherOutputStream;
   ---
     72|         SecretKey secretKey = keyFactory.generateSecret(desKeySpec);
     73| 
>>   74|         Cipher desCipher = Cipher.getInstance(cipher);
     75|         desCipher.init(Cipher.ENCRYPT_MODE, secretKey);
     76| 
   ---
     77|         ByteArrayOutputStream bos = new ByteArrayOutputStream();
   ---
    103|         SecretKey secretKey = keyFactory.generateSecret(desKeySpec);
    104| 
>>  105|         Cipher desCipher = Cipher.getInstance(cipher);
    106|         desCipher.init(Cipher.DECRYPT_MODE, secretKey);
    107| 
   ---
    108|         byte[] cypherBytes = Base64.decode(data);
   ---
```
## R085 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/AccountSync.java | 195 lines | kw_lines=1
```
     91|     String ownerStamp(){
     92|         String uid=cloudUid();if(uid.isEmpty())return "guest";
>>   93|         try{byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(("hongguo-official-owner-v1\n"+uid).getBytes(java.nio.charset.StandardCharsets.UTF_8));StringBuilder value=new Strin
     94|         catch(java.security.NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}
     95|     }
   ---
```
## R086 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/BrowserCastServer.java | 470 lines | kw_lines=2
```
     23| import java.nio.charset.CodingErrorAction;
     24| import java.nio.charset.StandardCharsets;
>>   25| import java.security.MessageDigest;
     26| import java.security.SecureRandom;
     27| import java.util.ArrayList;
   ---
    144|     }
    145|     private static boolean sameSecret(String a, String b) {
>>  146|         return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
    147|     }
    148|     private static long add(long value, long increment) { return increment > Long.MAX_VALUE - value ? Long.MAX_VALUE : value + increment; }
   ---
```
## R087 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CencDecryptor.java | 423 lines | kw_lines=15
```
     10| import java.util.Comparator;
     11| import java.util.List;
>>   12| import javax.crypto.Cipher;
     13| import javax.crypto.spec.IvParameterSpec;
     14| import javax.crypto.spec.SecretKeySpec;
   ---
     15| 
>>   16| /** Bounded non-fragmented ISO CENC AES-CTR. Caller exclusively owns an unpublished temporary file. */
     17| final class CencDecryptor {
     18|     private static final int MAX_SAMPLES = 250_000, MAX_BOXES = 100_000, MAX_SUBSAMPLES = 1_000_000;
   ---
     45|     private CencDecryptor(RandomAccessFile file) throws IOException { this.file = file; length = file.length(); }
     46|     static void decryptInPlace(File input, byte[] key) throws Exception {
>>   47|         if (input == null || key == null || key.length != 16) throw invalid("AES-128 key or temporary file");
     48|         byte[] privateKey = key.clone();
     49|         try (RandomAccessFile file = new RandomAccessFile(input, "rw")) {
   ---
    335|         byte[] buffer = new byte[32 * 1024], output = new byte[32 * 1024 + 16];
    336|         byte[] window = new byte[512 * 1024];
>>  337|         SecretKeySpec aes = new SecretKeySpec(key, "AES");
    338|         Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
    339|         encrypted.sort(Comparator.comparingLong(sample -> sample.offset));
   ---
    340|         int idx = 0;
   ---
    343|             Sample first = encrypted.get(idx);
    344|             if (first.size <= 0) {
>>  345|                 ctr.init(Cipher.DECRYPT_MODE, aes, new IvParameterSpec(first.iv));
    346|                 if (ctr.doFinal().length != 0) throw invalid("unexpected AES-CTR buffering");
    347|                 idx++;
   ---
    348|                 continue;
   ---
    349|             }
    350|             if (first.size > window.length) {
>>  351|                 ctr.init(Cipher.DECRYPT_MODE, aes, new IvParameterSpec(first.iv));
    352|                 long at = first.offset;
    353|                 if (first.clear == null) crypt(ctr, at, first.size, buffer, output);
   ---
    354|                 else for (int s = 0; s < first.clear.length; s++) { at += first.clear[s]; crypt(ctr, at, first.cipher[s], buffer, output); at += first.cipher[s]; }
>>  355|                 if (ctr.doFinal().length != 0) throw invalid("unexpected AES-CTR buffering");
    356|                 idx++;
    357|                 continue;
   ---
    374|                 interrupted();
    375|                 Sample sample = encrypted.get(k);
>>  376|                 ctr.init(Cipher.DECRYPT_MODE, aes, new IvParameterSpec(sample.iv));
    377|                 int rel = (int) (sample.offset - winStart);
    378|                 if (sample.clear == null) {
   ---
    385|                     }
    386|                 }
>>  387|                 if (ctr.doFinal().length != 0) throw invalid("unexpected AES-CTR buffering");
    388|             }
    389|             file.seek(winStart);
   ---
    401|         if (file.length() != length) throw invalid("file length changed");
    402|     }
>>  403|     private void cryptInMemory(Cipher ctr, byte[] window, int offset, int length, byte[] output) throws Exception {
    404|         int remaining = length, pos = offset;
    405|         while (remaining > 0) {
   ---
    406|             int n = Math.min(32 * 1024, remaining);
    407|             int written = ctr.update(window, pos, n, output, 0);
>>  408|             if (written != n) throw invalid("unsupported AES-CTR provider buffering");
    409|             System.arraycopy(output, 0, window, pos, written);
    410|             pos += n; remaining -= n;
   ---
    411|         }
    412|     }
>>  413|     private void crypt(Cipher ctr, long offset, int length, byte[] buffer, byte[] output) throws Exception {
    414|         int remaining = length;
    415|         while (remaining > 0) {
   ---
    417|             file.seek(offset); file.readFully(buffer, 0, n);
    418|             int written = ctr.update(buffer, 0, n, output, 0);
>>  419|             if (written != n) throw invalid("unsupported AES-CTR provider buffering");
    420|             file.seek(offset); file.write(output, 0, written); offset += n; remaining -= n;
    421|         }
   ---
```
## R088 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/CryptoBridge.java | 41 lines | kw_lines=10
```
      3| import android.webkit.JavascriptInterface;
      4| import java.util.Base64;
>>    5| import java.security.MessageDigest;
      6| import javax.crypto.Cipher;
      7| import javax.crypto.spec.IvParameterSpec;
   ---
      8| import javax.crypto.spec.SecretKeySpec;
   ---
     19|             if ("digest".equals(input.optString("operation"))) {
     20|                 String algorithm = input.getString("algorithm");
>>   21|                 if (!algorithm.equals("MD5") && !algorithm.equals("SHA-512")) throw new Exception();
     22|                 result = MessageDigest.getInstance(algorithm).digest(data);
     23|             } else if ("decrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
   ---
     24|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
   ---
     25|                 if (key.length != 16 || iv.length != 16) throw new Exception();
   ---
>>   26|                 Cipher cipher = Cipher.getInstance(input.optBoolean("autoPadding", true) ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
     27|                 cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
     28|                 result = cipher.doFinal(data);
   ---
     29|             } else if ("encrypt".equals(input.optString("operation")) && "AES-128-CBC".equals(input.optString("algorithm"))) {
   ---
     30|                 byte[] key = Base64.getDecoder().decode(input.getString("key")), iv = Base64.getDecoder().decode(input.getString("iv"));
     31|                 if (key.length != 16 || iv.length != 16 || data.length == 0 || data.length % 16 != 0) throw new Exception();
   ---
>>   32|                 Cipher cipher = Cipher.getInstance(input.optBoolean("autoPadding", true) ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
     33|                 cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
     34|                 result = cipher.doFinal(data);
   ---
     35|             } else throw new Exception();
   ---
```
## R089 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/DanmakuSigner.java | 73 lines | kw_lines=6
```
      9| import java.nio.ByteOrder;
     10| import java.nio.charset.StandardCharsets;
>>   11| import java.security.MessageDigest;
     12| import java.util.*;
     13| import javax.crypto.Cipher;
   ---
     14| import javax.crypto.spec.IvParameterSpec;
     15| import javax.crypto.spec.SecretKeySpec;
   ---
     37|     static String gorgon(String q,long seconds,byte[] nonce)throws Exception {
     38|         int head2=((nonce[0]&255)%7+1)<<5,head3=0xe0|(nonce[1]&15);
>>   39|         byte[] seed=new byte[20];System.arraycopy(md5(bytes(q)),0,seed,0,4);seed[12]=0;seed[13]=1;seed[14]=7;seed[15]=4;ByteBuffer.wrap(seed).putInt(16,(int)seconds);
     40|         int[] key={0x4a,0,0x16,head3,0x47,0x6c,0,head2},box=new int[256];for(int i=0;i<256;i++)box[i]=i;
     41|         int j=0;for(int i=0;i<256;i++){j=(j+box[i]+key[i&7])&255;box[i]=box[j];} // Protocol assignment, intentionally NOT a swap.
   ---
     45|     }
     46|     static String ladon(String aid,long stamp,byte[] prefix)throws Exception {
>>   47|         byte[] digest=bytes(hex(md5(join(prefix,bytes(aid)))));long left=le(digest,0),right=le(digest,8);ArrayDeque<Long> queue=new ArrayDeque<>();queue.add(le(digest,16));queue.add(le(digest,24));lon
     48|         for(int i=0;i<34;i++){keys[i]=left;long mixed=(Long.rotateRight(right,8)+left)^i;queue.add(mixed);left=mixed^Long.rotateLeft(left,3);right=queue.remove();}
     49|         byte[] data=pad(bytes(stamp+"-1611921764-3019"));for(int offset=0;offset<data.length;offset+=16){long a=le(data,offset),b=le(data,offset+8);for(long key:keys){b=key^(a+Long.rotateRight(b,8));a
   ---
     56|         for(int offset=0;offset<data.length;offset+=16){long a=le(data,offset),b=le(data,offset+8);for(long round:rounds){long next=a^(Long.rotateLeft(b,1)&Long.rotateLeft(b,8))^Long.rotateLeft(b,2)^r
     57|         byte[] xor={(byte)0xd0,0x4f,(byte)0xfd,(byte)0xff,(byte)0xd0,0x4f,(byte)0xfd,(byte)0xff};for(int i=0;i<data.length;i++)data[i]^=xor[i%8];byte[] reverse=join(xor,data);for(int i=0;i<reverse.len
>>   58|         byte[] container=pad(join(new byte[]{(byte)0xa6,(byte)0xe7,(byte)0x83,(byte)0xee,0x70,1,0x10,9,0x18},reverse,new byte[]{0x56,0x7b}));Cipher cipher=Cipher.getInstance("AES/CBC/NoPadding");ciphe
     59|     }
     60|     static byte[] sm3(byte[] source){
   ---
     65|         ByteBuffer out=ByteBuffer.allocate(32);for(int n:state)out.putInt(n);return out.array();
     66|     }
>>   67|     static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}static byte[] md5(byte[] data)throws Exception{return MessageDigest.getInstance("MD5").digest(data);}
     68|     static byte[] pad(byte[] d){int n=16-d.length%16;byte[] out=Arrays.copyOf(d,d.length+n);Arrays.fill(out,d.length,out.length,(byte)n);return out;}
     69|     static long le(byte[] d,int n){return ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN).getLong(n);}static void putLe(byte[]d,int n,long v){ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN).putLon
   ---
```
## R090 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/IptvParser.java | 713 lines | kw_lines=2
```
      7| import java.net.URISyntaxException;
      8| import java.nio.charset.StandardCharsets;
>>    9| import java.security.MessageDigest;
     10| import java.security.NoSuchAlgorithmException;
     11| import java.util.ArrayList;
   ---
    437|     static String channelId(String key) {
    438|         try {
>>  439|             byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
    440|             StringBuilder out = new StringBuilder(18);
    441|             out.append("ch_");
   ---
```
## R091 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/OfficialApiClient.java | 84 lines | kw_lines=1
```
     52|     }
     53|     void registerDevice()throws Exception{
>>   54|         check();if(state.optBoolean("registered",false))return;long deadline=requestDeadline(),stamp=System.currentTimeMillis();byte[]seed=new byte[32];random.nextBytes(seed);byte[]body=PassportDevice
     55|         Response response=execute(new Request(REGISTER+"?"+raw,"POST",h,body,deadline));byte[]bytes=decoded(response);if(PassportDevice.encrypted(bytes))bytes=PassportDevice.decrypt(bytes);JSONObject 
     56|     }
   ---
```
## R092 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/OfficialLibrary.java | 294 lines | kw_lines=2
```
      5| import java.math.BigInteger;
      6| import java.nio.charset.StandardCharsets;
>>    7| import java.security.MessageDigest;
      8| import java.util.*;
      9| import java.util.function.BooleanSupplier;
   ---
    261|     private static JSONArray array(JSONObject value,String key)throws IOException{Object result=value.opt(key);if(!(result instanceof JSONArray))throw new IOException("云端响应缺少完整列表");return(JSONArray)re
    262|     private static JSONObject copy(JSONObject object)throws JSONException{return new JSONObject(object.toString());}
>>  263|     private static String digest(String value)throws Exception{byte[] result=MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));StringBuilder s=new StringBuilder();for
    264|     private static final class BoundedSnapshot {
    265|         final Map<String,JSONObject> rows=new LinkedHashMap<>();final Map<String,Integer> sizes=new HashMap<>();long bytes;
   ---
```
## R093 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/PassportConstants.java | 9 lines | kw_lines=1
```
      5|     static final byte[] SBOX=DanmakuSigner.unhex("fa7d086b9c59b34b045f39d0384a91990067a6209ff54d827326eedf18668333800319fbd9feaeaaa9b052c60bf379254e78b436ac5d1a279e88dbbd3c63ec4915c1301fdcb856d46ccdca
      6|     static final byte[] ORDERS=DanmakuSigner.unhex("0f0704000908030a060b050d0e010c020f05080c0009020103070e060b0a0d04060500070c000a04080f010b0d09020e060b02050403080101070a000d0c090e0d070e0f0b0208030c05
>>    7|     static final int[] MD5={0xa7aefe20, 0x7149f1d6, 0x47e4ca07, 0xe9b58f67, 0x93b924de, 0xc614d0f5, 0x38afe0ef, 0xb2bbad73, 0xe24444c3, 0x9d3aec9b, 0xdf7b37e4, 0xd8b16d40, 0xf8ac31b8, 0x76b9a90b, 0x31
      8|     private PassportConstants(){}
      9| }
   ---
```
## R094 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/SdkWire.java | 175 lines | kw_lines=1
```
    106|     }
    107| 
>>  108|     /** The route's XTEA variant: a CBC chain whose cycle count follows the 4-byte nonce. */
    109|     static byte[] xtea(byte[] data, byte[] key, byte[] nonce, boolean decrypt) throws IOException {
    110|         if (data.length == 0 || data.length % 8 != 0 || key.length != 16 || nonce.length != 4) throw new IOException("SDK XTEA 参数无效");
   ---
```
## R095 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/TvPosterLoader.java | 164 lines | kw_lines=1
```
     16| /** Bounded artwork loading for native TV UI.
     17|  *  Supports official Hongguo covers (with WebP twin rewrite), 25-source protected/encrypted covers
>>   18|  *  (Douban Referer, AES-128-CBC, Beabox XOR 0x12), and TVBox /tvbox-img or HTTP/HTTPS posters. */
     19| final class TvPosterLoader {
     20|     private static volatile Handler mainHandler;
   ---
```
## R096 | skydeadpeng/hongguo-android-cast :: android/app/src/main/java/io/github/jackotom/hongguo/android/UpstreamDeviceRegister.java | 261 lines | kw_lines=10
```
      3| import java.io.ByteArrayOutputStream;
      4| import java.nio.charset.StandardCharsets;
>>    5| import java.security.MessageDigest;
      6| import java.util.Map;
      7| import java.util.UUID;
   ---
      8| import java.util.concurrent.TimeUnit;
>>    9| import javax.crypto.Cipher;
     10| import javax.crypto.spec.IvParameterSpec;
     11| import javax.crypto.spec.SecretKeySpec;
   ---
     75|         headers.put("passport-sdk-version", "5051452");
     76|         headers.put("x-neptune", "-8|50:51:59:30:40:47:49:39");
>>   77|         headers.put("x-ss-stub", DanmakuSigner.hex(DanmakuSigner.md5(body)).toUpperCase(java.util.Locale.ROOT));
     78|         if (cookieHeader != null && !cookieHeader.isEmpty()) headers.put("Cookie", cookieHeader);
     79|         String raw = okhttpRegister(URL, headers, body);
   ---
    181|             int nonce = random.nextInt();
    182|             byte[] leNonce = new byte[]{(byte) nonce, (byte) (nonce >>> 8), (byte) (nonce >>> 16), (byte) (nonce >>> 24)};
>>  183|             java.security.MessageDigest md5 = java.security.MessageDigest.getInstance("MD5");
    184|             byte[] digest = md5.digest(concat(leNonce, "8662".getBytes(StandardCharsets.UTF_8)));
    185|             byte[] ascii = PlaybackSignerV5.hexText(digest).getBytes(StandardCharsets.US_ASCII);
   ---
    186|             long[] w = new long[4];
   ---
    236|     }
    237| 
>>  238|     /** ttEncrypt with the upstream KDF salt: 746305100000 || random32 || AES-CBC(sha512(c)||c). */
    239|     private static byte[] ttEncrypt(byte[] compressed) throws Exception {
    240|         byte[] random = SearchProtocol.random(32);
   ---
>>  241|         MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
    242|         byte[] inner = sha512.digest(random);
    243|         sha512.reset();
   ---
    244|         byte[] derived = sha512.digest(join(inner, KDF_SALT));
    245|         byte[] plaintext = join(sha512(compressed), compressed);
>>  246|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    247|         cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(java.util.Arrays.copyOfRange(derived, 0, 16), "AES"),
    248|             new IvParameterSpec(java.util.Arrays.copyOfRange(derived, 16, 32)));
   ---
    249|         return join(DanmakuSigner.unhex("746305100000"), random, cipher.doFinal(plaintext));
   ---
    250|     }
    251| 
>>  252|     private static byte[] sha512(byte[] value) throws Exception { return MessageDigest.getInstance("SHA-512").digest(value); }
    253|     private static byte[] join(byte[]... parts) {
    254|         int size = 0;
   ---
```
## R097 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/SourceRuntimeSupport.java | 307 lines | kw_lines=16
```
     12| import java.security.KeyFactory;
     13| import java.security.KeyPair;
>>   14| import java.security.KeyPairGenerator;
     15| import java.security.MessageDigest;
     16| import java.security.SecureRandom;
   ---
     17| import java.security.interfaces.ECPrivateKey;
   ---
     18| import java.security.interfaces.ECPublicKey;
>>   19| import java.security.spec.ECGenParameterSpec;
     20| import java.security.spec.ECParameterSpec;
     21| import java.security.spec.ECPoint;
   ---
     25| import java.util.Arrays;
     26| import java.util.Deque;
>>   27| import javax.crypto.Cipher;
     28| import javax.crypto.KeyAgreement;
     29| import javax.crypto.Mac;
   ---
     30| import javax.crypto.spec.GCMParameterSpec;
   ---
    221|     }
    222| 
>>  223|     static byte[] digest(String method, byte[] value) throws Exception { return MessageDigest.getInstance(method).digest(value); }
    224|     static byte[] gzip(byte[] data) throws IOException {
    225|         if (data.length > MAX_BYTES) throw new IOException("来源压缩数据过大");
   ---
    245|     static byte[] cbc(boolean encrypt, byte[] key, byte[] iv, byte[] data) throws Exception {
    246|         if (iv.length!=16) throw new IOException("来源加密参数无效");
>>  247|         Cipher cipher=Cipher.getInstance("AES/CBC/NoPadding");
    248|         cipher.init(encrypt?Cipher.ENCRYPT_MODE:Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));
    249|         return cipher.doFinal(data);
   ---
    250|     }
   ---
    251|     static byte[] gcm(boolean encrypt, byte[] key, byte[] iv, byte[] data, byte[] aad) throws Exception {
    252|         if (iv.length!=12) throw new IOException("来源加密参数无效");
>>  253|         Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
    254|         cipher.init(encrypt?Cipher.ENCRYPT_MODE:Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));
    255|         if (aad.length>0) cipher.updateAAD(aad);
   ---
    256|         return cipher.doFinal(data);
   ---
    264|     }
    265|     static byte[][] ecdhPair() throws Exception {
>>  266|         KeyPairGenerator generator=KeyPairGenerator.getInstance("EC");
    267|         generator.initialize(new ECGenParameterSpec("secp256r1"),RANDOM);
    268|         KeyPair pair=generator.generateKeyPair();
   ---
    269|         ECPoint point=((ECPublicKey)pair.getPublic()).getW();
   ---
    276|     static byte[] ecdh(byte[] prv, byte[] pub) throws Exception {
    277|         if (prv.length!=32 || pub.length!=65 || pub[0]!=4) throw new IOException("来源握手参数无效");
>>  278|         AlgorithmParameters parameters=AlgorithmParameters.getInstance("EC");
    279|         parameters.init(new ECGenParameterSpec("secp256r1"));
    280|         ECParameterSpec ec=parameters.getParameterSpec(ECParameterSpec.class);
   ---
    281|         ECPoint point=new ECPoint(new BigInteger(1,Arrays.copyOfRange(pub,1,33)),new BigInteger(1,Arrays.copyOfRange(pub,33,65)));
   ---
>>  282|         KeyFactory keys=KeyFactory.getInstance("EC");
    283|         KeyAgreement agreement=KeyAgreement.getInstance("ECDH");
    284|         agreement.init(keys.generatePrivate(new ECPrivateKeySpec(new BigInteger(1,prv),ec)));
   ---
    285|         agreement.doPhase(keys.generatePublic(new ECPublicKeySpec(point,ec)),true);
   ---
```
## R098 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/SourceService.java | 1024 lines | kw_lines=2
```
      8| import java.net.URI;
      9| import java.nio.charset.StandardCharsets;
>>   10| import java.security.MessageDigest;
     11| import java.util.*;
     12| import java.util.concurrent.*;
   ---
   1015|         }
   1016|         private static String publicEpisodeId(String input) throws Exception {
>> 1017|             byte[] hash = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
   1018|             char[] hex = "0123456789abcdef".toCharArray();
   1019|             StringBuilder result = new StringBuilder("ep_");
   ---
```
## R099 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxJarLoader.java | 469 lines | kw_lines=15
```
     11| import java.lang.reflect.Method;
     12| import java.nio.charset.StandardCharsets;
>>   13| import java.security.MessageDigest;
     14| import java.util.ArrayList;
     15| import java.util.HashMap;
   ---
    165|         File jarFile = new File(jarDir, fileName);
    166|         boolean validCached = jarFile.isFile() && jarFile.length() > 256
>>  167|             && (parsed.md5.isEmpty() || parsed.md5.equalsIgnoreCase(md5HexFile(jarFile)));
    168| 
    169|         if (!validCached) {
   ---
    178|             // Some community JARs are image-wrapped or base64-prefixed; detect ZIP magic PK (0x50 0x4B)
    179|             bytes = extractZipBytesIfEmbedded(bytes);
>>  180|             if (!parsed.md5.isEmpty()) {
    181|                 String actualMd5 = md5HexBytes(bytes);
    182|                 if (!parsed.md5.equalsIgnoreCase(actualMd5)) {
   ---
    183|                     // Log mismatch but continue if valid ZIP/DEX (some public configs ship stale MD5 comments)
    184|                     com.github.catvod.crawler.SpiderDebug.log("JAR MD5 mismatch expected=" + parsed.md5 + " actual=" + actualMd5);
   ---
    185|                 }
   ---
    186|             }
   ---
    407|     private static final class ParsedJarSpec {
    408|         final String url;
>>  409|         final String md5;
    410|         ParsedJarSpec(String url, String md5) { this.url = url; this.md5 = md5; }
    411|     }
   ---
    412| 
   ---
    414|         String[] parts = spec.split(";");
    415|         String url = parts.length > 0 ? parts[0].trim() : "";
>>  416|         String md5 = "";
    417|         for (int i = 1; i < parts.length; i++) {
    418|             String p = parts[i].trim();
   ---
>>  419|             if ("md5".equalsIgnoreCase(p) && i + 1 < parts.length) {
    420|                 md5 = parts[i + 1].trim();
    421|                 break;
   ---
    422|             }
   ---
    423|         }
>>  424|         return new ParsedJarSpec(url, md5);
    425|     }
    426| 
   ---
    431|     private static String sha256Hex(String input) {
    432|         try {
>>  433|             MessageDigest md = MessageDigest.getInstance("SHA-256");
    434|             byte[] dig = md.digest((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
    435|             StringBuilder sb = new StringBuilder(dig.length * 2);
   ---
    443|     private static String md5HexBytes(byte[] data) {
    444|         try {
>>  445|             MessageDigest md = MessageDigest.getInstance("MD5");
    446|             byte[] dig = md.digest(data);
    447|             StringBuilder sb = new StringBuilder(dig.length * 2);
   ---
    455|     private static String md5HexFile(File f) {
    456|         try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
>>  457|             MessageDigest md = MessageDigest.getInstance("MD5");
    458|             byte[] buf = new byte[16 * 1024];
    459|             int n;
   ---
```
## R100 | skydeadpeng/hongguo-android-cast :: android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxPanVault.java | 233 lines | kw_lines=15
```
     12| import java.nio.charset.StandardCharsets;
     13| import java.security.KeyStore;
>>   14| import java.security.MessageDigest;
     15| import java.security.SecureRandom;
     16| import java.security.Security;
   ---
     17| import java.util.Arrays;
     18| import javax.crypto.BadPaddingException;
>>   19| import javax.crypto.Cipher;
     20| import javax.crypto.KeyGenerator;
     21| import javax.crypto.Mac;
   ---
     25| import javax.crypto.spec.SecretKeySpec;
     26| 
>>   27| /** Hardware-backed AndroidKeyStore AES-256-GCM vault (API 23+) with Encrypt-then-MAC
     28|  *  AES-256-CBC + HMAC-SHA256 fallback for Android 5.0-5.1 (API 21-22).
     29|  *  Authenticates the scope (provider/feature key) as AAD.
   ---
     30|  *  Transparently reads legacy plaintext entries so existing logins migrate without data loss. */
   ---
     72|         SecretKey key = resolveKey();
     73|         boolean useKeyStoreIv = canUseKeyStore();
>>   74|         Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
     75|         if (useKeyStoreIv) {
     76|             // AndroidKeyStore requires randomized IV generation (caller-provided IV is rejected)
   ---
>>   77|             cipher.init(Cipher.ENCRYPT_MODE, key);
     78|         } else {
     79|             byte[] iv = new byte[12];
   ---
     80|             RNG.nextBytes(iv);
>>   81|             cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
     82|         }
     83|         if (!aad.isEmpty()) cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
   ---
    110|         byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
    111|         byte[] ct = Base64.decode(parts[1], Base64.NO_WRAP);
>>  112|         Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    113|         cipher.init(Cipher.DECRYPT_MODE, resolveKey(), new GCMParameterSpec(128, iv));
    114|         if (!aad.isEmpty()) cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
   ---
    115|         return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
   ---
    122|         byte[] iv = new byte[16];
    123|         RNG.nextBytes(iv);
>>  124|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    125|         cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
    126|         byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
   ---
    127|         byte[] aadBytes = (scope == null ? "" : scope).getBytes(StandardCharsets.UTF_8);
   ---
    154|         byte[] aadBytes = (scope == null ? "" : scope).getBytes(StandardCharsets.UTF_8);
    155|         byte[] expected = computeMac(macKey, aadBytes, iv, ct);
>>  156|         if (!MessageDigest.isEqual(expected, tag)) {
    157|             throw new BadPaddingException("Vault MAC verification failed");
    158|         }
   ---
>>  159|         Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    160|         cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
    161|         return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
   ---
    162|     }
   ---
    224|         synchronized (TvBoxPanVault.class) {
    225|             if (hostJvmEphemeralKey == null) {
>>  226|                 KeyGenerator gen = KeyGenerator.getInstance("AES");
    227|                 gen.init(256);
    228|                 hostJvmEphemeralKey = gen.generateKey();
   ---
```
