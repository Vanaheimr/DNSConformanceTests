using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// A NODATA the cache holds for a name it holds nothing else of (RFC 2308 §5: a negative
    /// answer is cached by name and type): it is the answer, and no name server is asked.
    /// </summary>
    /// <remarks>
    /// A NODATA this client was answered with brings an entry for the name along. One an
    /// application puts into <see cref="DNSCache"/> does not, which is what these tests do.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "2308 §5")]
    public class KeptNoDataTests
    {

        #region Data

        private const String Name = "host.example.";

        private static readonly DNSServiceName           Host      = DNSServiceName.Parse(Name);
        private static readonly TimeSpan                 Timeout   = TimeSpan.FromSeconds(5);

        private static readonly DNSResourceRecordTypes[] TypeAAAA  = [ DNSResourceRecordTypes.AAAA ];
        private static readonly DNSResourceRecordTypes[] BothTypes = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];

        /// <summary>A name server that answers every query with an address, and counts.</summary>
        private sealed class NameServer
        {

            public Int32 Asked;

            public DNSServerConfig Config
                => DNSServerConfig.Delegated("ns1", (queries, _, _, _) => {
                       Interlocked.Add(ref Asked, queries.Count);
                       return Task.FromResult<IReadOnlyList<Byte[]>>([.. queries.Select(Answer)]);
                   }, Timeout);

            private static Byte[] Answer(Byte[] Query)
                => RawDnsReader.Parse(Query).Questions[0].Type == RawDnsType.AAAA
                       ? RawDnsResponder.Answer(Query, (Name, RawDnsType.AAAA, 300, RawDnsWriter.IPv6("2001:db8::1")))
                       : RawDnsResponder.Answer(Query, (Name, RawDnsType.A,    300, RawDnsWriter.IPv4("192.0.2.1")));

        }

        private static DNSClient ClientOf(params DNSServerConfig[] Servers)
            => new (Servers, QueryTimeout: Timeout, UseQueryCache: true);

        private static void Keep(DNSClient Client, TimeSpan TimeToLive, params DNSResourceRecordTypes[] Types)
        {
            foreach (var type in Types)
                Client.DNSCache.AddNoData(Host, type, TimeToLive);
        }

        /// <summary>
        /// A NODATA as RFC 2308 §2.2 describes it - NOERROR and no answer -, told by a cache:
        /// AA is clear, as no authority for the name was asked (RFC 1035 §4.1.1), and TC is,
        /// as nothing is missing.
        /// </summary>
        private static void AssertNoData(DNSInfo Info, Boolean RecursionDesired = true)
        {
            Assert.Multiple(() => {
                Assert.That(Info.ResponseCode,         Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(Info.Answers,              Is.Empty);
                Assert.That(Info.Authorities,          Is.Empty);
                Assert.That(Info.AdditionalRecords,    Is.Empty);
                Assert.That(Info.AuthoritativeAnswer,  Is.False,                       "no authority said so just now");
                Assert.That(Info.IsTruncated,          Is.False,                       "nothing was cut");
                Assert.That(Info.RecursionAvailable,   Is.False,                       "no server offered recursion");
                Assert.That(Info.RecursionRequested,   Is.EqualTo(RecursionDesired),   "as the caller asked");
                Assert.That(Info.IsValid,              Is.True,                        "it is an answer");
                Assert.That(Info.IsTimeout,            Is.False,                       "and not the lack of one");
                Assert.That(Info.QueryId,              Is.Zero);
            });
        }

        #endregion


        #region A_NoData_Kept_Without_An_Entry_For_The_Name_Is_The_Answer

        [Test]
        public async Task A_NoData_Kept_Without_An_Entry_For_The_Name_Is_The_Answer()
        {

            var ns = new NameServer();

            await using var client = ClientOf(ns.Config);

            Keep(client, TimeSpan.FromMinutes(5), DNSResourceRecordTypes.AAAA);

            AssertNoData(await client.Query(Host, TypeAAAA));
            AssertNoData(await client.Query(Host, TypeAAAA, RecursionDesired: false), RecursionDesired: false);

            // Nothing said about an update is no wish for one.
            AssertNoData(await client.Query(Host, TypeAAAA, ForceUpdate: null));

            Assert.That(ns.Asked, Is.Zero, "no name server is asked for what the cache says there is none of");

            // The control: the same name server, asked for a type nothing is kept of.
            var a = await client.Query(Host, [ DNSResourceRecordTypes.A ]);

            Assert.Multiple(() => {
                Assert.That(ns.Asked,                       Is.EqualTo(1), "a NODATA is one for its type alone");
                Assert.That(a.Answers.OfType<A>().Count(),  Is.EqualTo(1));
            });

        }

        #endregion

        #region The_NoData_Response_That_Was_Kept_Is_Handed_Out_Again

        /// <summary>
        /// RFC 2308 §6: the authority section of a NODATA goes with it when it is served from
        /// the cache. The response kept is what is handed out.
        /// </summary>
        [Test]
        [Property("RFC", "2308 §5, §6")]
        public async Task The_NoData_Response_That_Was_Kept_Is_Handed_Out_Again()
        {

            var ns = new NameServer();

            await using var client = ClientOf(ns.Config);

            var kept = new DNSInfo(ns.Config, 0, false, false, true, true, DNSResponseCodes.NoError,
                                   [],
                                   [ new NS(DomainName.Parse("example."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse("ns1.example.")) ],
                                   [],
                                   true, false, Timeout, TimeSpan.Zero);

            client.DNSCache.AddNoData(Host, DNSResourceRecordTypes.AAAA, TimeSpan.FromMinutes(5), kept);

            var info = await client.Query(Host, TypeAAAA);

            Assert.Multiple(() => {
                Assert.That(info.Answers,                           Is.Empty);
                Assert.That(info.Authorities.OfType<NS>().Count(),  Is.EqualTo(1), "with its authority section");
                Assert.That(ns.Asked,                               Is.Zero);
            });

        }

        #endregion

        #region Every_Type_Asked_For_Must_Be_Known_To_Have_None

        [Test]
        public async Task Every_Type_Asked_For_Must_Be_Known_To_Have_None()
        {

            var ns = new NameServer();

            await using var client = ClientOf(ns.Config);

            Keep(client, TimeSpan.FromMinutes(5), DNSResourceRecordTypes.AAAA);

            var one = await client.Query(Host, BothTypes);

            Assert.That(one.Answers.OfType<A>().Count(), Is.EqualTo(1), "a NODATA for AAAA says nothing of the A record");

            await using var second = ClientOf(ns.Config);

            Keep(second, TimeSpan.FromMinutes(5), BothTypes);

            var before = ns.Asked;

            AssertNoData(await second.Query(Host, BothTypes));

            Assert.That(ns.Asked, Is.EqualTo(before), "with one for both, no name server is asked");

        }

        #endregion

        #region A_Kept_NoData_Is_Passed_Over

        /// <summary>
        /// The cache is passed over where the caller wants a new answer, and by a client that
        /// uses none; a NODATA whose time is over is none (RFC 2308 §5).
        /// </summary>
        [TestCase("ForceUpdate")]
        [TestCase("no cache")]
        [TestCase("expired")]
        public async Task A_Kept_NoData_Is_Passed_Over(String Why)
        {

            var ns = new NameServer();

            await using var client = new DNSClient([ ns.Config ], QueryTimeout: Timeout, UseQueryCache: Why != "no cache");

            Keep(client, Why == "expired" ? TimeSpan.FromMilliseconds(1) : TimeSpan.FromMinutes(5), DNSResourceRecordTypes.AAAA);

            await Task.Delay(50);

            var info = await client.Query(Host, TypeAAAA, ForceUpdate: Why == "ForceUpdate");

            Assert.Multiple(() => {
                Assert.That(ns.Asked,                             Is.EqualTo(1), "the name server is asked");
                Assert.That(info.Answers.OfType<AAAA>().Count(),  Is.EqualTo(1), "and its answer is the answer");
            });

        }

        #endregion

        #region A_Client_Without_A_Name_Server_Answers_A_Kept_NoData_For_A_Link_Local_Name

        /// <summary>
        /// A link-local name is not sent to a unicast server (RFC 6762 §22.1), so that it takes
        /// none to answer it: from the cache where that knows, and NXDOMAIN otherwise - the control.
        /// </summary>
        [Test]
        [Property("RFC", "2308 §5, 6762 §22.1")]
        public async Task A_Client_Without_A_Name_Server_Answers_A_Kept_NoData_For_A_Link_Local_Name()
        {

            await using var client = ClientOf();

            var printer = DNSServiceName.Parse("printer.local.");

            client.DNSCache.AddNoData(printer, DNSResourceRecordTypes.AAAA, TimeSpan.FromMinutes(5));

            AssertNoData(await client.Query(printer, TypeAAAA));

            Assert.That((await client.Query(DNSServiceName.Parse("scanner.local."), TypeAAAA)).ResponseCode, Is.EqualTo(DNSResponseCodes.NameError));

        }

        #endregion

    }

}
