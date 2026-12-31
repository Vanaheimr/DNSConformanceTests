using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// A signing key that was stored and is loaded again: it has to be the key the
    /// parent's DS names, or the zone goes bogus at the next restart.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every other test signs with a key it generated a moment ago. An operator does
    /// not: the key-signing key is made once, its DS is published in the parent, and
    /// from then on it comes from a file. What a loader can get wrong - the public
    /// half it derives, the flags it publishes it under - changes the key tag and the
    /// digest, and neither shows until a validator comes from the parent.
    /// </para>
    /// <para>
    /// So the measure here is not Hermod's own export. RFC 6605 §6 and RFC 8080 §6
    /// print private keys with the DNSKEY and the DS that belong to them, which is one
    /// complete and foreign answer for each of the four elliptic-curve algorithms.
    /// RSA has no such example in PKCS#8, so there the platform's own RSA object is
    /// the reference, laid out by hand as RFC 3110 §2 says.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("RFC", "4034 §2")]
    public class StoredSigningKeyTests
    {

        #region Data

        private static DomainName Name(String Text)
            => DomainName.ParseLenient(Text);

        /// <summary>The PKCS#8 form of an ECDSA private key the RFC prints as a bare number.</summary>
        private static Byte[] Pkcs8(ECCurve Curve, String PrivateKeyBase64)
        {

            using var ecdsa = ECDsa.Create(new ECParameters {
                                  Curve  = Curve,
                                  D      = Convert.FromBase64String(PrivateKeyBase64)
                              });

            return ecdsa.ExportPkcs8PrivateKey();

        }

        private static Byte[] StoredKey(Byte Algorithm, String PrivateKeyBase64)

            => Algorithm switch {
                   13  => Pkcs8(ECCurve.NamedCurves.nistP256, PrivateKeyBase64),
                   14  => Pkcs8(ECCurve.NamedCurves.nistP384, PrivateKeyBase64),
                   _   => Convert.FromBase64String(PrivateKeyBase64)
               };

        #endregion


        #region The_Published_Keys_Load_As_The_Keys_Their_Ds_Names(...)

        [Test]
        [Property("RFC", "6605 §6")]
        [Property("RFC", "8080 §6")]
        [TestCase(13, "example.net.",
                  "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=",
                  "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
                  55648, 2,
                  "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
                  TestName = "Stored_key__P256_of_RFC_6605")]
        [TestCase(14, "example.net.",
                  "WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vwW7BOrbawVmVe0d9V94SR",
                  "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
                  10771, 4,
                  "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
                  TestName = "Stored_key__P384_of_RFC_6605")]
        [TestCase(15, "example.com.",
                  "ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=",
                  "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
                  3613, 2,
                  "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
                  TestName = "Stored_key__Ed25519_of_RFC_8080")]
        [TestCase(16, "example.com.",
                  "xZ+5Cgm463xugtkY5B0Jx6erFTXp13rYegst0qRtNsOYnaVpMx0Z/c5EiA9x8wWbDDct/U3FhYWA",
                  "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
                  9713, 2,
                  "6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7",
                  TestName = "Stored_key__Ed448_of_RFC_8080")]
        public void The_Published_Keys_Load_As_The_Keys_Their_Ds_Names(Int32   Algorithm,
                                                                      String  Zone,
                                                                      String  PrivateKey,
                                                                      String  PublicKey,
                                                                      Int32   KeyTag,
                                                                      Int32   DigestType,
                                                                      String  Digest)
        {

            using var key = DNSSECSigningKey.Import(Name(Zone),
                                                    (Byte) Algorithm,
                                                    StoredKey((Byte) Algorithm, PrivateKey),
                                                    KeySigningKey: true);

            var ds = key.DelegationSigner((Byte) DigestType);

            Assert.Multiple(() => {

                Assert.That(Convert.ToBase64String(key.DNSKEY.PublicKey),            Is.EqualTo(PublicKey));
                Assert.That(key.DNSKEY.Flags,                                        Is.EqualTo(257), "all four are published as secure entry points");
                Assert.That(key.DNSKEY.Protocol,                                     Is.EqualTo(3),   "RFC 4034 §2.1.2: the Protocol Field \"MUST have value 3\"");
                Assert.That(key.DNSKEY.Algorithm,                                    Is.EqualTo(Algorithm));
                Assert.That(key.IsKeySigningKey,                                     Is.True);

                Assert.That(key.KeyTag,                                              Is.EqualTo(KeyTag));
                Assert.That(Convert.ToHexString(ds.Digest).ToLowerInvariant(),       Is.EqualTo(Digest),
                            "this is the DS in the parent: another digest, and the chain ends there");

            });

        }

        #endregion

        #region An_Rsa_Key_Loads_As_Its_Exponent_And_Modulus(Algorithm)

        [Test]
        [Property("RFC", "3110 §2")]
        [TestCase(8,  TestName = "Stored_key__RSASHA256")]
        [TestCase(10, TestName = "Stored_key__RSASHA512")]
        public void An_Rsa_Key_Loads_As_Its_Exponent_And_Modulus(Int32 Algorithm)
        {

            using var rsa  = RSA.Create(2048);

            var parameters = rsa.ExportParameters(false);
            var expected   = new Byte[] { (Byte) parameters.Exponent!.Length }.
                                 Concat(parameters.Exponent).
                                 Concat(parameters.Modulus!).
                                 ToArray();

            using var key  = DNSSECSigningKey.Import(Name("example.net."), (Byte) Algorithm, rsa.ExportPkcs8PrivateKey());

            Assert.Multiple(() => {
                Assert.That(key.DNSKEY.PublicKey, Is.EqualTo(expected), "one octet of exponent length, the exponent, the modulus");
                Assert.That(key.DNSKEY.Algorithm, Is.EqualTo(Algorithm));
            });

        }

        #endregion

        #region What_Was_Exported_Loads_As_The_Same_Key(Algorithm, KeySigningKey)

        [Test]
        public void What_Was_Exported_Loads_As_The_Same_Key([Values(8, 10, 13, 14, 15, 16)]  Int32    Algorithm,
                                                            [Values]                         Boolean  KeySigningKey)
        {

            using var made    = DNSSECSigningKey.Generate    (Name("example.net."), (Byte) Algorithm, KeySigningKey);
            using var binary  = DNSSECSigningKey.Import      (Name("example.net."), (Byte) Algorithm, made.ExportPrivateKey(),       KeySigningKey);
            using var text    = DNSSECSigningKey.ImportBase64(Name("example.net."), (Byte) Algorithm, made.ExportPrivateKeyBase64(), KeySigningKey);

            Assert.Multiple(() => {

                foreach (var loaded in new[] { binary, text })
                {
                    Assert.That(ADNSResourceRecord.RDataOf(loaded.DNSKEY), Is.EqualTo(ADNSResourceRecord.RDataOf(made.DNSKEY)));
                    Assert.That(loaded.KeyTag,                             Is.EqualTo(made.KeyTag));
                    Assert.That(loaded.IsKeySigningKey,                    Is.EqualTo(KeySigningKey));
                }

            });

        }

        #endregion

        #region A_Loaded_Key_Is_A_Zone_Signing_Key_Unless_Asked_Otherwise()

        [Test]
        [Property("RFC", "4034 §2.1.1")]
        public void A_Loaded_Key_Is_A_Zone_Signing_Key_Unless_Asked_Otherwise()
        {

            // The stored form holds the private half and nothing about its job, so the
            // caller says which it is - and what it gets for saying nothing has to be
            // what Generate gives, or a zone-signing key changes its role, its flags
            // and with them its key tag by being written to a file and read again.
            using var made    = DNSSECSigningKey.Generate    (Name("example.net."), 13);
            using var binary  = DNSSECSigningKey.Import      (Name("example.net."), 13, made.ExportPrivateKey());
            using var text    = DNSSECSigningKey.ImportBase64(Name("example.net."), 13, made.ExportPrivateKeyBase64());

            Assert.Multiple(() => {
                Assert.That(binary.DNSKEY.Flags, Is.EqualTo(256));
                Assert.That(text.  DNSKEY.Flags, Is.EqualTo(256));
                Assert.That(binary.KeyTag,       Is.EqualTo(made.KeyTag));
                Assert.That(text.  KeyTag,       Is.EqualTo(made.KeyTag));
            });

        }

        #endregion

        #region A_Key_On_The_Other_Curve_Is_Refused(Algorithm)

        [Test]
        [Property("RFC", "6605 §4")]
        [TestCase(13, TestName = "Stored_key_refused__P384_key_as_algorithm_13")]
        [TestCase(14, TestName = "Stored_key_refused__P256_key_as_algorithm_14")]
        public void A_Key_On_The_Other_Curve_Is_Refused(Int32 Algorithm)
        {

            // An algorithm number is a curve and a hash together. A P-384 key published
            // as algorithm 13 is a DNSKEY of 96 octets where every validator reads 64.
            using var other = ECDsa.Create(Algorithm == 13
                                               ? ECCurve.NamedCurves.nistP384
                                               : ECCurve.NamedCurves.nistP256);

            Assert.That(() => DNSSECSigningKey.Import(Name("example.net."), (Byte) Algorithm, other.ExportPkcs8PrivateKey()),
                        Throws.ArgumentException);

        }

        #endregion

        #region An_Algorithm_It_Does_Not_Sign_With_Is_Refused(Algorithm)

        [Test]
        [TestCase(5,  TestName = "Stored_key_refused__RSASHA1")]
        [TestCase(7,  TestName = "Stored_key_refused__RSASHA1_NSEC3_SHA1")]
        [TestCase(0,  TestName = "Stored_key_refused__algorithm_0")]
        public void An_Algorithm_It_Does_Not_Sign_With_Is_Refused(Int32 Algorithm)
        {

            using var rsa = RSA.Create(2048);

            Assert.That(() => DNSSECSigningKey.Import(Name("example.net."), (Byte) Algorithm, rsa.ExportPkcs8PrivateKey()),
                        Throws.TypeOf<NotSupportedException>());

        }

        #endregion


        #region An_Algorithm_Is_Named_By_Its_Number_Or_Its_Mnemonic(Text, Algorithm)

        [Test]
        // The numbers and mnemonics of the IANA registry "DNS Security Algorithm Numbers".
        [TestCase("8",                 8)]
        [TestCase("RSASHA256",         8)]
        [TestCase("10",               10)]
        [TestCase("RSASHA512",        10)]
        [TestCase("13",               13)]
        [TestCase("ECDSAP256SHA256",  13)]
        [TestCase("14",               14)]
        [TestCase("ECDSAP384SHA384",  14)]
        [TestCase("15",               15)]
        [TestCase("ED25519",          15)]
        [TestCase("16",               16)]
        [TestCase("ED448",            16)]
        // As an operator types it.
        [TestCase("ecdsap256sha256",  13)]
        [TestCase(" ed25519 ",        15)]
        [TestCase("P-384",            14)]
        public void An_Algorithm_Is_Named_By_Its_Number_Or_Its_Mnemonic(String Text, Int32 Algorithm)
        {

            Assert.Multiple(() => {
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm(Text, out var algorithm), Is.True);
                Assert.That(algorithm,                                                       Is.EqualTo(Algorithm));
            });

        }

        #endregion

        #region What_Names_No_Signing_Algorithm_Is_Refused(Text)

        [Test]
        [TestCase("")]
        [TestCase("   ")]
        // Numbers of algorithms that exist and are not for signing, one that does not
        // exist, and one that is no octet.
        [TestCase("5")]
        [TestCase("7")]
        [TestCase("99")]
        [TestCase("269")]
        [TestCase("RSASHA1")]
        [TestCase("P521")]
        public void What_Names_No_Signing_Algorithm_Is_Refused(String Text)
        {

            Assert.Multiple(() => {
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm(Text, out var algorithm), Is.False);
                Assert.That(algorithm,                                                       Is.Zero);
            });

        }

        #endregion

    }

}
