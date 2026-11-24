namespace SqlTunnel.Core.Security;

using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SqlTunnel.Core.Abstractions;
using SqlTunnel.Core.Configuration.Models;
using SqlTunnel.Core.Contracts;

public sealed class CrlCertificateRevocationChecker : ICertificateRevocationChecker
{
    private readonly Func<IReadOnlyList<byte[]>> _crlProvider;
    private readonly IClock _clock;

    public CrlCertificateRevocationChecker(byte[] crlDer, IClock? clock = null)
        : this(() => [crlDer], clock)
    {
        ArgumentNullException.ThrowIfNull(crlDer);
    }

    public CrlCertificateRevocationChecker(Func<IReadOnlyList<byte[]>> crlProvider, IClock? clock = null)
    {
        _crlProvider = crlProvider ?? throw new ArgumentNullException(nameof(crlProvider));
        _clock = clock ?? SystemClock.Instance;
    }

    public RevocationCheckResult CheckRevocation(
        X509Certificate2 leafCertificate,
        IReadOnlyList<X509Certificate2> chainCertificates,
        TrustConfig trustConfig)
    {
        ArgumentNullException.ThrowIfNull(leafCertificate);
        ArgumentNullException.ThrowIfNull(chainCertificates);
        ArgumentNullException.ThrowIfNull(trustConfig);

        if (trustConfig.RevocationMode != RevocationModeSetting.Online)
        {
            return new RevocationCheckResult(RevocationCheckOutcome.UnknownOrUnreachable, "Unsupported revocation mode.");
        }

        IReadOnlyList<byte[]> crls;
        try
        {
            crls = _crlProvider();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new RevocationCheckResult(
                RevocationCheckOutcome.UnknownOrUnreachable,
                $"CRL retrieval failed: {ex.Message}");
        }

        if (crls.Count == 0)
        {
            return new RevocationCheckResult(
                RevocationCheckOutcome.UnknownOrUnreachable,
                "No CRL data was available.");
        }

        if (chainCertificates.Count < 2)
        {
            return new RevocationCheckResult(
                RevocationCheckOutcome.UnknownOrUnreachable,
                "Issuing CA certificate is required to verify CRL.");
        }

        List<ParsedCrl> parsedCrls = [];
        DateTimeOffset now = _clock.UtcNow;

        foreach (byte[] crlBytes in crls)
        {
            if (!TryParseCrl(crlBytes, out ParsedCrl? parsed, out string? parseError))
            {
                return new RevocationCheckResult(
                    RevocationCheckOutcome.UnknownOrUnreachable,
                    parseError ?? "Invalid CRL encoding.");
            }

            parsedCrls.Add(parsed!);
        }

        // Check every non-root certificate in the chain (ExcludeRoot semantics).
        for (int i = 0; i < chainCertificates.Count - 1; i++)
        {
            X509Certificate2 subject = chainCertificates[i];
            X509Certificate2 issuer = chainCertificates[i + 1];

            ParsedCrl? matchingCrl = parsedCrls.FirstOrDefault(crl =>
                crl.IssuerRaw.Span.SequenceEqual(issuer.SubjectName.RawData));

            if (matchingCrl is null)
            {
                return new RevocationCheckResult(
                    RevocationCheckOutcome.UnknownOrUnreachable,
                    $"No CRL available for issuer '{issuer.Subject}'.");
            }

            if (!VerifyCrlSignature(matchingCrl, issuer))
            {
                return new RevocationCheckResult(
                    RevocationCheckOutcome.UnknownOrUnreachable,
                    $"CRL signature verification failed for issuer '{issuer.Subject}'.");
            }

            if (now < matchingCrl.ThisUpdate || matchingCrl.NextUpdate is null || now > matchingCrl.NextUpdate.Value)
            {
                return new RevocationCheckResult(
                    RevocationCheckOutcome.UnknownOrUnreachable,
                    "CRL is expired or not yet valid.");
            }

            var serial = new BigInteger(subject.SerialNumberBytes.Span, isUnsigned: true, isBigEndian: true);
            if (matchingCrl.RevokedSerials.Contains(serial))
            {
                return new RevocationCheckResult(
                    RevocationCheckOutcome.Revoked,
                    $"Certificate '{subject.Subject}' (serial {subject.SerialNumber}) is revoked.");
            }
        }

        return new RevocationCheckResult(RevocationCheckOutcome.Good);
    }

    private sealed record ParsedCrl(
        ReadOnlyMemory<byte> TbsBytes,
        string SignatureAlgorithmOid,
        byte[] SignatureBytes,
        ReadOnlyMemory<byte> IssuerRaw,
        DateTimeOffset ThisUpdate,
        DateTimeOffset? NextUpdate,
        HashSet<BigInteger> RevokedSerials);

    private static bool TryParseCrl(byte[] crlDer, out ParsedCrl? parsed, out string? error)
    {
        parsed = null;
        error = null;

        try
        {
            var rootReader = new AsnReader(crlDer, AsnEncodingRules.DER);
            AsnReader certList = rootReader.ReadSequence();
            rootReader.ThrowIfNotEmpty();

            ReadOnlyMemory<byte> tbsBytes = certList.PeekEncodedValue();
            AsnReader tbs = certList.ReadSequence();

            AsnReader sigAlgOuter = certList.ReadSequence();
            string sigAlgOid = sigAlgOuter.ReadObjectIdentifier();
            if (sigAlgOuter.HasData)
            {
                sigAlgOuter.ReadEncodedValue();
            }

            sigAlgOuter.ThrowIfNotEmpty();

            byte[] signatureBytes = certList.ReadBitString(out int unusedBits);
            if (unusedBits != 0)
            {
                error = "CRL signature bit string has non-zero unused bits.";
                return false;
            }

            certList.ThrowIfNotEmpty();

            if (tbs.PeekTag() == Asn1Tag.Integer)
            {
                _ = tbs.ReadInteger();
            }

            AsnReader tbsSigAlg = tbs.ReadSequence();
            _ = tbsSigAlg.ReadObjectIdentifier();
            if (tbsSigAlg.HasData)
            {
                tbsSigAlg.ReadEncodedValue();
            }

            tbsSigAlg.ThrowIfNotEmpty();

            ReadOnlyMemory<byte> issuerRaw = tbs.ReadEncodedValue();
            DateTimeOffset thisUpdate = ReadTime(tbs);

            DateTimeOffset? nextUpdate = null;
            if (tbs.HasData && IsTimeTag(tbs.PeekTag()))
            {
                nextUpdate = ReadTime(tbs);
            }

            var revokedSerials = new HashSet<BigInteger>();
            if (tbs.HasData && tbs.PeekTag() == Asn1Tag.Sequence)
            {
                AsnReader revokedSeq = tbs.ReadSequence();
                while (revokedSeq.HasData)
                {
                    AsnReader entry = revokedSeq.ReadSequence();
                    BigInteger serial = entry.ReadInteger();
                    _ = ReadTime(entry);
                    if (entry.HasData)
                    {
                        _ = entry.ReadEncodedValue();
                    }

                    entry.ThrowIfNotEmpty();
                    revokedSerials.Add(serial);
                }
            }

            parsed = new ParsedCrl(
                tbsBytes,
                sigAlgOid,
                signatureBytes,
                issuerRaw,
                thisUpdate,
                nextUpdate,
                revokedSerials);
            return true;
        }
        catch (AsnContentException ex)
        {
            error = $"Malformed DER CRL: {ex.Message}";
            return false;
        }
        catch (CryptographicException ex)
        {
            error = $"CRL parse error: {ex.Message}";
            return false;
        }
    }

    private static bool IsTimeTag(Asn1Tag tag) =>
        tag == Asn1Tag.UtcTime || tag == Asn1Tag.GeneralizedTime;

    private static DateTimeOffset ReadTime(AsnReader reader)
    {
        Asn1Tag tag = reader.PeekTag();
        if (tag == Asn1Tag.UtcTime)
        {
            return reader.ReadUtcTime();
        }

        if (tag == Asn1Tag.GeneralizedTime)
        {
            return reader.ReadGeneralizedTime();
        }

        throw new AsnContentException("Expected ASN.1 UTCTime or GeneralizedTime.");
    }

    private static bool VerifyCrlSignature(ParsedCrl crl, X509Certificate2 issuer)
    {
        HashAlgorithmName hashAlgorithm = crl.SignatureAlgorithmOid switch
        {
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => default
        };

        if (hashAlgorithm == default)
        {
            return false;
        }

        using RSA? rsa = issuer.GetRSAPublicKey();
        if (rsa is not null)
        {
            return rsa.VerifyData(crl.TbsBytes.Span, crl.SignatureBytes, hashAlgorithm, RSASignaturePadding.Pkcs1);
        }

        using ECDsa? ecdsa = issuer.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            return ecdsa.VerifyData(crl.TbsBytes.Span, crl.SignatureBytes, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
        }

        return false;
    }
}
