using System.Buffers.Binary;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// RFC 8945 §5.3.1 - the signatures of a response that takes more than one
    /// message, each made over the one before it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The first message is signed like any answer. Every later one is digested from
    /// three things only: the MAC before it, the message, and the timers. Each of the
    /// three is a promise - no message is missing, none was changed, none is old - and
    /// a verifier that skips one still accepts every honest transfer.
    /// </para>
    /// <para>
    /// So the digest is laid out by hand here, and the chain is broken one link at a
    /// time.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8945 §5.3.1")]
    public class TsigStreamTests
    {

        #region Data

        private const           UInt64  T0      = 1_700_000_000;

        private static readonly Byte[]  Secret  = Convert.FromBase64String("YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=");

        /// <summary>The MAC of the message before: 32 octets, as HMAC-SHA256 makes them.</summary>
        private static readonly Byte[]  Prior   = [ .. Enumerable.Range(1, 32).Select(i => (Byte) i) ];

        private static TSIGKey Key(String Name = "test-key.", DomainName? Algorithm = null)
            => new (DomainName.Parse(Name), Secret, Algorithm);

        private static Byte[] Message(UInt16 Id = 0x4711)
            => RawDnsWriter.Query(Id, "example.", RawDnsType.A);

        private static Byte[] Signed(UInt64 TimeSigned = T0, UInt16 Fudge = 300, Byte[]? PriorMAC = null)
            => TSIGSigner.SignSubsequent(Message(), Key(), PriorMAC ?? Prior, out _, TimeSigned, Fudge);

        #endregion


        #region The_Digest_Is_The_Mac_Before_The_Message_And_The_Timers()

        [Test]
        public void The_Digest_Is_The_Mac_Before_The_Message_And_The_Timers()
        {

            var message = Message();
            var timers  = new Byte[8];

            // Forty-eight bits of time and sixteen of fudge. The time is past 2^32, so
            // that its upper sixteen bits are not all zero.
            const UInt64 time = 0x0001_6553_F100;
            BinaryPrimitives.WriteUInt16BigEndian(timers.AsSpan(0, 2), (UInt16) (time >> 32));
            BinaryPrimitives.WriteUInt32BigEndian(timers.AsSpan(2, 4), (UInt32) (time & 0xFFFFFFFF));
            BinaryPrimitives.WriteUInt16BigEndian(timers.AsSpan(6, 2), 300);

            // "Prior MAC (running)": with its length in front, as §4.3.1 digests the
            // MAC of a request. No key name, class, TTL or algorithm: "only the timers
            // are included in the second and subsequent messages, not all the TSIG
            // variables".
            var expected = HMACSHA256.HashData(Secret, (Byte[]) [ 0x00, 0x20, .. Prior, .. message, .. timers ]);

            TSIGSigner.SignSubsequent(message, Key(), Prior, out var mac, time, 300);

            Assert.That(mac, Is.EqualTo(expected));

        }

        #endregion

        #region A_Chain_Verifies_Link_By_Link()

        [Test]
        public void A_Chain_Verifies_Link_By_Link()
        {

            var first       = TSIGSigner.Sign(Message(), Key(), TimeSigned: T0);
            var firstResult = TSIGSigner.Verify(first, Key(), Now: T0);

            Assert.That(firstResult.IsValid, Is.True, firstResult.Description);

            var second      = TSIGSigner.SignSubsequent(Message(), Key(), firstResult.MAC!, out var secondMAC, T0);
            var third       = TSIGSigner.SignSubsequent(Message(), Key(), secondMAC,        out _,             T0 + 1);

            var result2     = TSIGSigner.VerifySubsequent(second, Key(), firstResult.MAC!, T0, Now: T0 + 1);
            var result3     = TSIGSigner.VerifySubsequent(third,  Key(), result2.MAC!,     T0, Now: T0 + 1);
            var skipped     = TSIGSigner.VerifySubsequent(third,  Key(), firstResult.MAC!, T0, Now: T0 + 1);

            Assert.Multiple(() => {

                Assert.That(result2.IsValid, Is.True, result2.Description);
                Assert.That(result2.MAC,     Is.EqualTo(secondMAC), "what the signer hands on is what the verifier finds");
                Assert.That(result3.IsValid, Is.True, result3.Description);

                // The same third message, with the second one taken out of the stream.
                Assert.That(skipped.IsValid, Is.False);
                Assert.That(skipped.Error,   Is.EqualTo(TSIGSigner.BADSIG));

            });

        }

        #endregion

        #region The_Shortest_Message_Is_A_Header()

        [Test]
        public void The_Shortest_Message_Is_A_Header()
        {

            // Twelve octets are a DNS message; eleven are not.
            var header = new Byte[12];

            var signed = TSIGSigner.SignSubsequent(header, Key(), Prior, out _, T0);

            Assert.Multiple(() => {
                Assert.That(TSIGSigner.VerifySubsequent(signed, Key(), Prior, Now: T0).IsValid, Is.True);
                Assert.That(() => TSIGSigner.SignSubsequent(new Byte[11], Key(), Prior, out _, T0), Throws.ArgumentException);
            });

        }

        #endregion

        #region A_Message_Without_A_Tsig_Is_No_Link()

        [Test]
        public void A_Message_Without_A_Tsig_Is_No_Link()
        {

            // It carries nothing to verify, which is a refusal and not an exception:
            // it is what the network sent.
            var result = TSIGSigner.VerifySubsequent(Message(), Key(), Prior, Now: T0);

            Assert.Multiple(() => {
                Assert.That(result.IsValid, Is.False);
                Assert.That(result.Error,   Is.EqualTo(TSIGSigner.BADSIG));
            });

        }

        #endregion

        #region Another_Key_Or_Algorithm_Is_A_Bad_Key()

        [Test]
        [Property("RFC", "8945 §5.2.1")]
        public void Another_Key_Or_Algorithm_Is_A_Bad_Key()
        {

            var otherName       = TSIGSigner.VerifySubsequent(Signed(), Key("other-key."),                           Prior, Now: T0);
            var otherAlgorithm  = TSIGSigner.VerifySubsequent(Signed(), Key(Algorithm: TSIGAlgorithms.HMACSHA512),   Prior, Now: T0);

            Assert.Multiple(() => {
                Assert.That(otherName.     IsValid, Is.False);
                Assert.That(otherName.     Error,   Is.EqualTo(TSIGSigner.BADKEY));
                Assert.That(otherAlgorithm.IsValid, Is.False);
                Assert.That(otherAlgorithm.Error,   Is.EqualTo(TSIGSigner.BADKEY));
            });

        }

        #endregion

        #region A_Changed_Message_Is_A_Bad_Signature()

        [Test]
        public void A_Changed_Message_Is_A_Bad_Signature()
        {

            var signed = Signed();
            signed[13] ^= 0x20;   // the first letter of the question's name

            var result = TSIGSigner.VerifySubsequent(signed, Key(), Prior, Now: T0);

            Assert.Multiple(() => {
                Assert.That(result.IsValid, Is.False);
                Assert.That(result.Error,   Is.EqualTo(TSIGSigner.BADSIG));
            });

        }

        #endregion

        #region The_Time_Signed_May_Stand_Still_And_Not_Go_Back(Previous, ShouldVerify)

        [Test]
        // "non-decreasing Time Signed values": messages of one second share it, so
        // equal is the ordinary case and one less is the first that is wrong.
        [TestCase(T0 - 1, true,   TestName = "Tsig_stream_time__later_than_the_one_before")]
        [TestCase(T0,     true,   TestName = "Tsig_stream_time__the_same_second")]
        [TestCase(T0 + 1, false,  TestName = "Tsig_stream_time__a_second_back")]
        public void The_Time_Signed_May_Stand_Still_And_Not_Go_Back(UInt64 Previous, Boolean ShouldVerify)
        {

            var result = TSIGSigner.VerifySubsequent(Signed(T0), Key(), Prior, Previous, Now: T0);

            Assert.Multiple(() => {
                Assert.That(result.IsValid, Is.EqualTo(ShouldVerify), result.Description);
                Assert.That(result.Error,   Is.EqualTo(ShouldVerify ? 0 : TSIGSigner.BADTIME));
            });

        }

        #endregion

        #region The_Fudge_Is_The_Last_Second_Inside(Now, ShouldVerify)

        [Test]
        [Property("RFC", "8945 §5.2.3")]
        [TestCase(T0 + 300, true,   TestName = "Tsig_stream_fudge__exactly_behind")]
        [TestCase(T0 + 301, false,  TestName = "Tsig_stream_fudge__one_past_behind")]
        [TestCase(T0 - 300, true,   TestName = "Tsig_stream_fudge__exactly_ahead")]
        [TestCase(T0 - 301, false,  TestName = "Tsig_stream_fudge__one_past_ahead")]
        public void The_Fudge_Is_The_Last_Second_Inside(UInt64 Now, Boolean ShouldVerify)
        {

            var result = TSIGSigner.VerifySubsequent(Signed(T0, 300), Key(), Prior, Now: Now);

            Assert.Multiple(() => {
                Assert.That(result.IsValid, Is.EqualTo(ShouldVerify), result.Description);
                Assert.That(result.Error,   Is.EqualTo(ShouldVerify ? 0 : TSIGSigner.BADTIME));
            });

        }

        #endregion

        #region An_Empty_Mac_Is_No_Mac()

        [Test]
        public void An_Empty_Mac_Is_No_Mac()
        {

            // As with an empty request MAC: two octets of zero length in front of the
            // message would be a digest nobody else computes.
            var message  = Message();
            var expected = HMACSHA256.HashData(Secret, (Byte[]) [ .. message, 0x00, 0x00, 0x65, 0x53, 0xF1, 0x00, 0x01, 0x2C ]);

            Assert.That(T0, Is.EqualTo(0x6553F100), "the timers above are written out");
            Assert.That(TSIGSigner.ComputeSubsequentMAC(message, Key(), [], T0, 300), Is.EqualTo(expected));

        }

        #endregion

    }

}
