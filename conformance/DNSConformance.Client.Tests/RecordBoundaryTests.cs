using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// Where one record ends and the next begins: RDLENGTH is "an unsigned 16 bit integer that
    /// specifies the length in octets of the RDATA field" (RFC 1035 §4.1.3), whatever the
    /// fields of the record's type add up to.
    /// </summary>
    [TestFixture]
    [Property("RFC", "1035 §4.1.3")]
    public class RecordBoundaryTests
    {

        private static async Task<DNSInfo> Ask(DNSResourceRecordTypes  Type,
                                               Func<Byte[], Byte[]>    Answer)
        {

            await using var server = new ScriptedUdpServer(request => Answer(request));

            await using var client = new DNSClient(
                                         IPv4Address.Localhost,
                                         IPPort.Parse((UInt16) server.Port),
                                         QueryTimeout:   TimeSpan.FromSeconds(1),
                                         UseQueryCache:  false
                                     );

            var response = await client.Query(DomainName.Parse("example.test."), [Type]);

            Assert.That(server.Requests, Is.Not.Empty, "the control: the server was asked");

            return response;

        }


        #region What_Is_Left_Of_An_RDATA_Is_Not_The_Next_Record(...)

        /// <summary>
        /// Two records are in the answer, and the RDATA of the first is longer than an address.
        /// What is left of it has the form of a record. A reader that goes on behind the four
        /// octets takes it for the second one.
        /// </summary>
        [TestCase(false, TestName = "What_Is_Left_Of_An_RDATA_Is_Not_The_Next_Record(the control: nothing is left)")]
        [TestCase(true,  TestName = "What_Is_Left_Of_An_RDATA_Is_Not_The_Next_Record(a record is left)",
                         Category = TestCategories.KnownIssue)]
        public async Task What_Is_Left_Of_An_RDATA_Is_Not_The_Next_Record(Boolean WithARest)
        {

            var hidden    = new RawDnsWriter().
                                RR("example.test", RawDnsType.A, RawDnsClass.IN, 300, RawDnsWriter.IPv4("192.0.2.66")).
                                ToArray();

            var response  = await Ask(DNSResourceRecordTypes.A,
                                      request => RawDnsResponder.Answer(request,
                                                     ("example.test", RawDnsType.A, 300, [.. RawDnsWriter.IPv4("192.0.2.1"), .. WithARest ? hidden : []]),
                                                     ("example.test", RawDnsType.A, 300, RawDnsWriter.IPv4("192.0.2.2"))));

            var addresses = response.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()).ToArray();

            if (WithARest)
                Assert.That(addresses, Has.No.Member("192.0.2.66"), "there is no such record in the message");

            else
                Assert.That(addresses, Is.EquivalentTo(new[] { "192.0.2.1", "192.0.2.2" }));

        }

        #endregion

        #region A_Number_That_Is_Not_All_There_Is_Not_Completed()

        /// <summary>
        /// The last octet of an SOA's MINIMUM is missing, at the end of the message. The field
        /// is how long a resolver keeps the denial (RFC 2308 §5), and there is no such value in
        /// this one.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Number_That_Is_Not_All_There_Is_Not_Completed()
        {

            Byte[] Negative(Byte[] Request, Int32 Missing)
            {

                var query = RawDnsReader.Parse(Request);
                var rdata = new RawDnsWriter().Name("ns.example.test").Name("host.example.test").
                                U32(1).U32(2).U32(3).U32(4).U32(300).ToArray();

                return new RawDnsWriter().
                           Header(query.Id, RawDnsResponder.DefaultFlags, 1, 0, 1, 0).
                           Question("example.test", RawDnsType.A, RawDnsClass.IN).
                           RR("example.test", RawDnsType.SOA, RawDnsClass.IN, 300, rdata[..^Missing]).
                           ToArray();

            }

            var whole = await Ask(DNSResourceRecordTypes.A, request => Negative(request, 0));
            var cut   = await Ask(DNSResourceRecordTypes.A, request => Negative(request, 1));

            Assert.Multiple(() => {

                Assert.That(whole.Authorities.OfType<SOA>().Select(soa => soa.Minimum.TotalSeconds),
                            Is.EqualTo(new[] { 300 }),
                            "the control: the SOA is read");

                Assert.That(cut.Authorities.OfType<SOA>(), Is.Empty, "an SOA without its last octet is none");

            });

        }

        #endregion

        #region An_OPT_Record_Longer_Than_The_Message_Is_Not_Read(...)

        /// <summary>
        /// The last record of the message says that two more octets follow. A message that
        /// was cut off is none, whatever could be read before the cut.
        /// </summary>
        [TestCase((UInt16) 0, TestName = "An_OPT_Record_Longer_Than_The_Message_Is_Not_Read(the control: it ends with the message)")]
        [TestCase((UInt16) 2, TestName = "An_OPT_Record_Longer_Than_The_Message_Is_Not_Read(two octets are missing)",
                              Category = TestCategories.KnownIssue)]
        [Property("RFC", "1035 §4.1.3; 6891 §6.1.2")]
        public async Task An_OPT_Record_Longer_Than_The_Message_Is_Not_Read(UInt16 Missing)
        {

            var response = await Ask(DNSResourceRecordTypes.A, request => {

                               var message = new RawDnsWriter().
                                                 Header(RawDnsReader.Parse(request).Id, RawDnsResponder.DefaultFlags, 1, 1, 0, 1).
                                                 Question("example.test", RawDnsType.A, RawDnsClass.IN).
                                                 RR("example.test", RawDnsType.A, RawDnsClass.IN, 300, RawDnsWriter.IPv4("192.0.2.1")).
                                                 Opt(1232).
                                                 ToArray();

                               message[^1] = (Byte) Missing;      // the end of RDLENGTH

                               return message;

                           });

            Assert.That(response.Answers.OfType<A>().Count(), Is.EqualTo(Missing == 0 ? 1 : 0));

        }

        #endregion

        #region A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others(...)

        /// <summary>
        /// The algorithms and fingerprint types of an SSHFP are registries that grow: 2 (RFC 6594)
        /// and 4 and 6 (RFC 7479, RFC 8709) came after RFC 4255. A host that publishes one more
        /// than a client knows has still published the one it knows.
        /// </summary>
        [TestCase((Byte) 4,  (Byte) 1,  20, TestName = "A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others(the control: both are known)")]
        [TestCase((Byte) 99, (Byte) 2,  32, TestName = "A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others(an algorithm)",
                                            Category = TestCategories.KnownIssue)]
        [TestCase((Byte) 4,  (Byte) 99, 48, TestName = "A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others(a fingerprint type)",
                                            Category = TestCategories.KnownIssue)]
        [Property("RFC", "4255 §3.1.1, §3.1.2")]
        public async Task A_Fingerprint_Nobody_Here_Can_Check_Does_Not_Cost_The_Others(Byte Algorithm, Byte FingerprintType, Int32 Length)
        {

            var known     = Enumerable.Repeat((Byte) 0xAB, 32).    ToArray();
            var other     = Enumerable.Repeat((Byte) 0xCD, Length).ToArray();

            var response  = await Ask(DNSResourceRecordTypes.SSHFP,
                                      request => RawDnsResponder.Answer(request,
                                                     ("example.test", (UInt16) 44, 300, [4, 2, .. known]),
                                                     ("example.test", (UInt16) 44, 300, [Algorithm, FingerprintType, .. other])));

            Assert.That(response.Answers.OfType<SSHFP>().Select(record => $"{(Byte) record.FingerprintAlgorithm} {(Byte) record.FingerprintType} {Convert.ToHexString(record.Fingerprint)}"),
                        Is.EquivalentTo(new[] { $"4 2 {Convert.ToHexString(known)}", $"{Algorithm} {FingerprintType} {Convert.ToHexString(other)}" }),
                        "both, each as it was sent");

        }

        #endregion

    }

}
