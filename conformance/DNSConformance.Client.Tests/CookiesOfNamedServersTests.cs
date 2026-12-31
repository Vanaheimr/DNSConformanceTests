using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// The client cookie (RFC 7873 §4.1) for a name server this client knows by a name alone:
    /// one asked over an SSH connection somebody else made, or through a delegate. There is no
    /// server address to derive the cookie from, and the rule stays what it is for: the same
    /// cookie for the same server, another one for another server.
    /// </summary>
    [TestFixture]
    [Property("RFC", "7873 §4.1")]
    public class CookiesOfNamedServersTests
    {

        #region Helpers

        private const UInt16 CookieOption = 10;

        private static readonly TimeSpan                 Timeout  = TimeSpan.FromSeconds(5);
        private static readonly DNSResourceRecordTypes[] TypeA    = [ DNSResourceRecordTypes.A ];

        private static Byte[] Answer(Byte[] Query)
            => RawDnsResponder.Answer(Query, ($"{RawDnsReader.Parse(Query).Questions[0].Name.Canonical}.", RawDnsType.A, 300, RawDnsWriter.IPv4("192.0.2.1")));

        /// <summary>The client half of the COOKIE option of a query, in hex; null where it has none.</summary>
        private static String? ClientCookieOf(Byte[] Query)
            => RawDnsReader.Parse(Query).Edns?.Options.Where(option => option.Code == CookieOption).Select(option => Convert.ToHexString(option.Data[..8])).SingleOrDefault();

        private static DNSClient ClientOf(DNSServerConfig Server)
            => new ([ Server ], QueryTimeout: Timeout, UseQueryCache: false);

        #endregion


        #region A_Server_Behind_A_Delegate_Has_A_Client_Cookie_Of_Its_Own

        [Test]
        public async Task A_Server_Behind_A_Delegate_Has_A_Client_Cookie_Of_Its_Own()
        {

            var asked = new ConcurrentQueue<(String Server, Byte[] Query)>();

            DNSServerConfig Named(String Name)
                => DNSServerConfig.Delegated(Name, (queries, _, _, _) => {
                       foreach (var query in queries)
                           asked.Enqueue((Name, query));
                       return Task.FromResult<IReadOnlyList<Byte[]>>([.. queries.Select(Answer)]);
                   }, Timeout);

            await using var client = ClientOf(Named("csms1"));

            async Task<String?> CookieFor(String Name)
            {

                client.SetDNSServers([ Named(Name) ]);

                var info = await client.Query(DNSServiceName.Parse("host.example."), TypeA);

                Assert.That(info.Answers.Count(), Is.EqualTo(1), $"{Name} answers");
                Assert.That(asked.Last().Server, Is.EqualTo(Name), "control: this one was asked");

                return ClientCookieOf(asked.Last().Query);

            }

            var first   = await CookieFor("csms1");
            var second  = await CookieFor("csms2");
            var again   = await CookieFor("csms1");

            Assert.Multiple(() => {
                Assert.That(first,   Is.Not.Null,            "the query carries a cookie");
                Assert.That(second,  Is.Not.Null);
                Assert.That(second,  Is.Not.EqualTo(first),  "another server gets another client cookie");
                Assert.That(again,   Is.EqualTo(first),      "and the same server the same one");
            });

        }

        #endregion

        #region A_Server_On_A_Handed_Over_Ssh_Connection_Is_Asked_By_Its_Name

        /// <summary>
        /// The connection is there already, so that a server known by its name alone needs no
        /// address: it is asked, with a cookie, and the same one the next time.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over SSH §7.1")]
        public async Task A_Server_On_A_Handed_Over_Ssh_Connection_Is_Asked_By_Its_Name()
        {

            await using var server = new ScriptedSshServer(Answer);
            await using var ssh    = await SSHClient.Connect("127.0.0.1", IPPort.Parse((UInt16) server.Port), server.ClientOptions());

            await using var client = ClientOf(DNSServerConfig.OverSSH(DomainName.Parse("ns1.example."), _ => ValueTask.FromResult(ssh)));

            var one = await client.Query(DNSServiceName.Parse("one.example."), TypeA);
            var two = await client.Query(DNSServiceName.Parse("two.example."), TypeA);

            var cookies = server.Requests.Select(ClientCookieOf).ToArray();

            Assert.Multiple(() => {
                Assert.That(one.Answers.Count(),  Is.EqualTo(1),         "the server is asked and answers");
                Assert.That(two.Answers.Count(),  Is.EqualTo(1));
                Assert.That(cookies,              Has.Length.EqualTo(2));
                Assert.That(cookies,              Has.None.Null,         "every query carries a cookie");
                Assert.That(cookies.Distinct(),   Has.Exactly(1).Items,  "the same one");
            });

        }

        #endregion

    }

}
