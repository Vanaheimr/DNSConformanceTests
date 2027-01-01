using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// What the client takes from an answer section: the records at the name it asked for
    /// and along its aliases, and no others.
    ///
    /// <para>
    /// A server puts nothing else there (RFC 1034 §4.3.2 step 3). No RFC tells a stub
    /// resolver to look, so what follows is no conformance rule but what a caller relies on:
    /// it asks for an address, takes the address records of the answer, and does not compare
    /// names. And what the client keeps answers later questions, about the names the records
    /// have.
    /// </para>
    /// </summary>
    [TestFixture]
    public class AnswerRelevanceTests
    {

        #region Data

        private static DNSClient ClientFor(ScriptedUdpServer Server)
            => new (IPv4Address.Localhost,
                    IPPort.Parse((UInt16) Server.Port),
                    QueryTimeout:  TimeSpan.FromSeconds(3));

        private static String NameAskedFor(Byte[] Request)
            => RawDnsReader.Parse(Request).Questions.Single().Name.Canonical;

        private static String[] Addresses(DNSInfo Response)
            => [.. Response.Answers.OfType<A>().Select(record => $"{record.DomainName.FullName} {record.IPv4Address}")];

        #endregion


        #region A_Record_Of_Another_Name_Is_Not_Handed_On_And_Not_Kept()

        [Test]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Record_Of_Another_Name_Is_Not_Handed_On_And_Not_Kept()
        {

            await using var server = new ScriptedUdpServer(request =>
                                         NameAskedFor(request) == "www.example.test"
                                             ? RawDnsResponder.Answer(request,
                                                                      ("www.example.test",  RawDnsType.A, 300, RawDnsWriter.IPv4("192.0.2.1")),
                                                                      ("bank.example.test", RawDnsType.A, 300, RawDnsWriter.IPv4("192.0.2.66")))
                                             : RawDnsResponder.Answer(request,
                                                                      ("bank.example.test", RawDnsType.A, 300, RawDnsWriter.IPv4("192.0.2.2"))));

            await using var client = ClientFor(server);

            var www   = await client.Query(DomainName.Parse("www.example.test."),  [DNSResourceRecordTypes.A]);
            var bank  = await client.Query(DomainName.Parse("bank.example.test."), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {

                Assert.That(Addresses(www),
                            Is.EqualTo(new[] { "www.example.test. 192.0.2.1" }),
                            "the address of the name that was asked for, and no other");

                Assert.That(Addresses(bank),
                            Is.EqualTo(new[] { "bank.example.test. 192.0.2.2" }),
                            "the other name's address is what the server says when asked for it");

                Assert.That(server.Requests, Has.Count.EqualTo(2),
                            "and it was asked");

            });

        }

        #endregion

        #region The_Records_Along_An_Alias_Chain_Are_Kept()

        /// <summary>
        /// The control: names other than the one that was asked for belong to an answer when
        /// aliases lead to them, in whatever order the server wrote them.
        /// </summary>
        [Test]
        public async Task The_Records_Along_An_Alias_Chain_Are_Kept()
        {

            await using var server = new ScriptedUdpServer(request =>
                                         RawDnsResponder.Answer(request,
                                                                ("web.example.test", RawDnsType.A,     300, RawDnsWriter.IPv4("192.0.2.3")),
                                                                ("cdn.example.test", RawDnsType.CNAME, 300, RawDnsWriter.NameBytes("web.example.test")),
                                                                ("www.example.test", RawDnsType.CNAME, 300, RawDnsWriter.NameBytes("cdn.example.test"))));

            await using var client = ClientFor(server);

            var response = await client.Query(DomainName.Parse("www.example.test."), [DNSResourceRecordTypes.A]);

            Assert.Multiple(() => {

                Assert.That(Addresses(response),                       Is.EqualTo(new[] { "web.example.test. 192.0.2.3" }));
                Assert.That(response.Answers.OfType<CNAME>().Count(),  Is.EqualTo(2), "both aliases");
                Assert.That(server.Requests,                           Has.Count.EqualTo(1));

            });

        }

        #endregion

    }

}
