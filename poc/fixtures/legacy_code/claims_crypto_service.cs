using System;
using System.Security.Cryptography;

namespace Qmigrate.Synthetic.Claims;

// Synthetic .NET claims service. No real customer or claim data is present.
public sealed class ClaimsCryptoService
{
    public byte[] WrapDek(byte[] dek, RSAParameters publicParameters)
    {
        using var rsa = new RSACryptoServiceProvider(2048);
        rsa.ImportParameters(publicParameters);
        return rsa.Encrypt(dek, fOAEP: true);
    }

    public byte[] CreateSignature(byte[] canonical, byte[] privateKey)
    {
        using var signer = ECDsa.Create();
        signer.ImportECPrivateKey(privateKey, out _);
        return signer.SignData(canonical, HashAlgorithmName.SHA256);
    }

    public byte[] EncryptClaim(byte[] plaintext, byte[] key, byte[] iv)
    {
        using var legacy = new AesManaged { Key = key, IV = iv };
        using var encryptor = legacy.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }
}
