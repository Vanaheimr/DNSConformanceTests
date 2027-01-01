using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// RFC 2181 §11 at the client: "Those restrictions aside, any binary string whatever can
    /// be used as the label of any resource record." A response with a name that is no host
    /// name is a response, and the other records in it are as good as ever.
    /// </summary>
    [TestFixture]
    [Property("RFC", "2181 §11")]
    public class AnyLabelInAResponseTests
    {

        private static async Task<DNSInfo> Ask(String                  Name,
                                               DNSResourceRecordTypes  Type,
                                               Func<Byte[], Byte[]>    Answer)
        {

            await using var server = new ScriptedUdpServer(request => Answer(request));

            await using var client = new DNSClient(
                                         IPv4Address.Localhost,
                                         IPPort.Parse((UInt16) server.Port),
                                         QueryTimeout:   TimeSpan.FromSeconds(1),
                                         UseQueryCache:  false
                                     );

            var response = await client.Query(DomainName.Parse(Name), [Type]);

            Assert.That(server.Requests, Is.Not.Empty, "the control: the server was asked");

            return response;

        }

        /// <summary>The name &lt;Label&gt;.example.test, as it is on the wire.</summary>
        private static Byte[] WireName(String Label)
        {
            var label = Encoding.UTF8.GetBytes(Label);
            return new RawDnsWriter().RawLabel((Byte) label.Length, label).Name("example.test").ToArray();
        }


        #region A_Target_With_Any_Label_Is_Read(...)

        /// <summary>
        /// Two mail servers, of which one has a label that no host may have: no reason to go
        /// without the other one.
        /// </summary>
        [TestCase("my printer",  "my printer",   TestName = "A_Target_With_Any_Label_Is_Read(a space)")]
        [TestCase("a.b",         "a\\.b",            TestName = "A_Target_With_Any_Label_Is_Read(a dot inside the label)")]
        [TestCase("a\\b",        "a\\\\b",           TestName = "A_Target_With_Any_Label_Is_Read(a backslash)")]
        [TestCase("-edge-",      "-edge-",          TestName = "A_Target_With_Any_Label_Is_Read(hyphens at its ends)")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Target_With_Any_Label_Is_Read(String Label, String Presentation)
        {

            var response = await Ask("example.test.",
                                     DNSResourceRecordTypes.MX,
                                     request => RawDnsResponder.Answer(request,
                                                    ("example.test", RawDnsType.MX, 300, [0, 10, .. RawDnsWriter.NameBytes("mail.example.test")]),
                                                    ("example.test", RawDnsType.MX, 300, [0, 20, .. WireName(Label)])));

            Assert.That(response.Answers.OfType<MX>().Select(record => record.Exchange.FullName),
                        Is.EquivalentTo(new[] { "mail.example.test.", $"{Presentation}.example.test." }),
                        "both names; what would be a dot between labels, or begin an escape, is escaped (RFC 1035 §5.1)");

        }

        #endregion

        #region An_Alias_To_Any_Label_Is_Followed()

        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task An_Alias_To_Any_Label_Is_Followed()
        {

            var response = await Ask("www.example.test.",
                                     DNSResourceRecordTypes.A,
                                     request => {

                                         var query = RawDnsReader.Parse(request);

                                         return new RawDnsWriter().
                                                    Header(query.Id, RawDnsResponder.DefaultFlags, 1, 2, 0, 0).
                                                    Question("www.example.test", RawDnsType.A, RawDnsClass.IN).
                                                    RR("www.example.test", RawDnsType.CNAME, RawDnsClass.IN, 300, WireName("my web")).
                                                    Bytes(WireName("my web")).
                                                    U16(RawDnsType.A).
                                                    U16(RawDnsClass.IN).
                                                    U32(300).
                                                    U16(4).
                                                    Bytes(RawDnsWriter.IPv4("192.0.2.5")).
                                                    ToArray();

                                     });

            Assert.That(response.Answers.OfType<A>().Select(record => record.IPv4Address.ToString()),
                        Is.EqualTo(new[] { "192.0.2.5" }),
                        "the address at the end of the alias");

        }

        #endregion

    }

}
