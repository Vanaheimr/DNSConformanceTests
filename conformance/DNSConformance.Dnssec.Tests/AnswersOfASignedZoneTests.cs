using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Dnssec.Tests
{

    /// <summary>
    /// What a server puts into the answers of a signed zone that are more than one RRset
    /// long: aliases, their ends, wildcards, and names that are only there because something
    /// lies below them.
    ///
    /// <para>
    /// The zone was signed by BIND, and each expectation is what the RFCs ask for and what
    /// BIND 9.20 answers from the same file. Every record is compared, so that one that is
    /// missing shows as well as one too many.
    /// </para>
    /// </summary>
    [TestFixture]
    public class AnswersOfASignedZoneTests
    {

        #region Data

        private const String Origin = "answers.dnssec.test";

        // What closes a negative answer, whatever it is about: the SOA (RFC 2308 §3).
        private const String SOA    = "@ SOA, @ RRSIG SOA";

        private HermodServerFixture? server;

        [OneTimeSetUp]
        public async Task StartServer()
        {
            if (SignedZoneFixture.IsAvailableFor(Origin))
                server = await HermodServerFixture.StartAsync(
                             new HermodServerFixtureOptions {
                                 Zone = SignedZoneFixture.Load(Origin).ToZone()
                             }
                         );
        }

        [OneTimeTearDown]
        public async Task StopServer()
        {
            if (server is not null)
                await server.DisposeAsync();
        }

        [SetUp]
        public void RequireTheFixture()
        {
            if (server is null)
                Assert.Ignore($"The signed fixture for {Origin} is missing - run fixtures/zones/resign.sh.");
        }

        private async Task<RawDnsMessage> Ask(String Name, UInt16 Type)
        {

            var response = await RawDnsProbe.TcpAsync(
                                     server!.TcpPort,
                                     RawDnsWriter.Query(0x4035, $"{Name}.{Origin}", Type, ednsPayloadSize: 4096, dnssecOk: true)
                                 );

            Assert.That(response, Is.Not.Null, "the server must answer");

            return RawDnsReader.Parse(response!);

        }

        private static String TypeName(Int32 Type)

            => Type switch {
                   RawDnsType.A      => "A",
                   RawDnsType.NS     => "NS",
                   RawDnsType.CNAME  => "CNAME",
                   RawDnsType.SOA    => "SOA",
                   RawDnsType.NSEC   => "NSEC",
                   RawDnsType.RRSIG  => "RRSIG",
                   _                 => $"TYPE{Type}"
               };

        /// <summary>Each record as "name TYPE", a signature as "name RRSIG COVERED", sorted.</summary>
        private static String Records(IEnumerable<RawRecord> Section)

            => String.Join(", ",
                           Section.Select (record => {

                                       var name = record.Name.Canonical;
                                       name     = name == Origin ? "@" : name.Replace("." + Origin, "");

                                       // The type covered is the first field of the RDATA (RFC 4034 §3.1).
                                       return record.Type == RawDnsType.RRSIG
                                                  ? $"{name} RRSIG {TypeName((record.Rdata[0] << 8) | record.Rdata[1])}"
                                                  : $"{name} {TypeName(record.Type)}";

                                   }).
                                   OrderBy(text => text, StringComparer.Ordinal));

        private static String Sorted(String Records)

            => String.Join(", ", Records.Split(", ", StringSplitOptions.RemoveEmptyEntries).
                                         OrderBy(text => text, StringComparer.Ordinal));

        private async Task Expect(String Name, UInt16 Type, Int32 RCode, String Answers, String Authorities)
        {

            var response = await Ask(Name, Type);

            Assert.Multiple(() => {
                Assert.That(response.RCode,                 Is.EqualTo(RCode),                "the response code");
                Assert.That(response.AA,                    Is.True,                          "the zone is the server's own");
                Assert.That(Records(response.Answers),      Is.EqualTo(Sorted(Answers)),      "the answer section");
                Assert.That(Records(response.Authorities),  Is.EqualTo(Sorted(Authorities)),  "the authority section");
            });

        }

        #endregion


        #region An_Alias_Travels_With_Its_Signature()

        /// <summary>
        /// RFC 4035 §3.1.1: "When placing a signed RRset in the Answer section, the name
        /// server MUST also place its RRSIG RRs in the Answer section." The CNAME of an alias
        /// is such an RRset when something else was asked for, too.
        /// </summary>
        [Test]
        [Property("RFC", "4035 §3.1.1")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Alias_Travels_With_Its_Signature()

            => Expect("alias", RawDnsType.A, 0,
                      "alias CNAME, alias RRSIG CNAME, a A, a RRSIG A",
                      "");

        #endregion

        #region An_Alias_To_Nothing_Ends_In_A_Proven_NXDOMAIN()

        /// <summary>
        /// RFC 6604 §3: "The RCODE in the ultimate DNS response MUST BE set based on the final
        /// query cycle leading to that response." The last one finds no gone.answers, and says
        /// so with everything an NXDOMAIN has (RFC 4035 §3.1.3.2).
        /// </summary>
        [Test]
        [Property("RFC", "6604 §3")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Alias_To_Nothing_Ends_In_A_Proven_NXDOMAIN()

            => Expect("lost", RawDnsType.A, 3,
                      "lost CNAME, lost RRSIG CNAME",
                      $"{SOA}, @ NSEC, @ RRSIG NSEC, host.ent NSEC, host.ent RRSIG NSEC");

        #endregion

        #region An_Alias_To_A_Name_Without_The_Type_Ends_In_A_Proven_NODATA()

        /// <summary>
        /// RFC 2308 §2.2.1 for the alias, RFC 4035 §3.1.3.1 for the proof: the NSEC record of
        /// the name at the end.
        /// </summary>
        [Test]
        [Property("RFC", "4035 §3.1.3.1")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Alias_To_A_Name_Without_The_Type_Ends_In_A_Proven_NODATA()

            => Expect("empty", RawDnsType.A, 0,
                      "empty CNAME, empty RRSIG CNAME",
                      $"{SOA}, txt NSEC, txt RRSIG NSEC");

        #endregion

        #region An_Alias_From_A_Wildcard_Proves_That_The_Name_Is_Not_There()

        /// <summary>
        /// RFC 4035 §3.1.3.3: a wildcard answer comes with the NSEC record which proves that
        /// the zone has no closer match. For a validator, an alias from a wildcard without it
        /// is a forgery (RFC 4035 §5.3.4).
        /// </summary>
        [Test]
        [Property("RFC", "4035 §3.1.3.3")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Alias_From_A_Wildcard_Proves_That_The_Name_Is_Not_There()

            => Expect("x.star", RawDnsType.A, 0,
                      "x.star CNAME, x.star RRSIG CNAME, a A, a RRSIG A",
                      "*.star NSEC, *.star RRSIG NSEC");

        #endregion

        #region An_Alias_From_A_Wildcard_To_A_Name_Without_The_Type_Proves_Both()

        [Test]
        [Property("RFC", "4035 §3.1.3.3")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Alias_From_A_Wildcard_To_A_Name_Without_The_Type_Proves_Both()

            => Expect("x.void", RawDnsType.A, 0,
                      "x.void CNAME, x.void RRSIG CNAME",
                      $"{SOA}, *.void NSEC, *.void RRSIG NSEC, txt NSEC, txt RRSIG NSEC");

        #endregion

        #region An_Empty_Non_Terminal_Is_Proven_By_The_NSEC_That_Covers_It()

        /// <summary>
        /// Nothing is at ent.answers, and something below it: NODATA (RFC 4592 §2.2.2). It has
        /// no NSEC record of its own, and the proof is the one that covers it, whose next name
        /// lies below. Sent without, the answer is Bogus to everybody who validates.
        /// </summary>
        [Test]
        [Property("RFC", "4035 §3.1.3.2")]
        [Category(TestCategories.KnownIssue)]
        public Task An_Empty_Non_Terminal_Is_Proven_By_The_NSEC_That_Covers_It()

            => Expect("ent", RawDnsType.A, 0,
                      "",
                      $"{SOA}, empty NSEC, empty RRSIG NSEC");

        #endregion

        #region What_Was_Asked_Before_Is_Still_Proven(Name, Type)

        /// <summary>
        /// A client that asks twice has the second response from its cache, and that one has to
        /// have everything the verdict needs: the signatures, and for a wildcard and for what is
        /// not there the NSEC records of the authority section as well.
        /// </summary>
        [TestCase("a",        DNSResourceRecordTypes.A)]
        [TestCase("a",        DNSResourceRecordTypes.AAAA)]
        [TestCase("nobody",   DNSResourceRecordTypes.A)]
        [TestCase("ent",      DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [TestCase("x.wild",   DNSResourceRecordTypes.A)]
        [TestCase("alias",    DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [TestCase("lost",     DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [TestCase("empty",    DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [TestCase("x.star",   DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [TestCase("x.void",   DNSResourceRecordTypes.A, Category = TestCategories.KnownIssue)]
        [Property("RFC", "4035 §4.5, §5.3.4, §5.4")]
        public async Task What_Was_Asked_Before_Is_Still_Proven(String Name, DNSResourceRecordTypes Type)
        {

            var ownServer = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions { Zone = SignedZoneFixture.Load(Origin).ToZone() });

            await using var client = new DNSClient(
                                         IPv4Address.Localhost,
                                         IPPort.Parse(ownServer.UdpPort),
                                         QueryTimeout:  TimeSpan.FromSeconds(3)
                                     ) { DnssecOK = true };

            var qname      = DomainName.Parse($"{Name}.{Origin}.");
            var validator  = new DNSSECValidator(client, [ SignedZoneFixture.Load(Origin).DelegationSigner ]);

            async Task<DNSSECValidationResult> Ask()
                => await validator.ValidateAsync(await client.Query(qname, [ Type ]), (qname, Type));

            try
            {
                Assert.That(await Ask(),  Is.EqualTo(DNSSECValidationResult.Secure), "as it came");
            }
            finally
            {
                await ownServer.DisposeAsync();
            }

            Assert.That(await Ask(),  Is.EqualTo(DNSSECValidationResult.Secure), "from the cache, the server is gone");

        }

        #endregion

        #region No_Record_Is_Sent_Twice_For_ANY()

        /// <summary>
        /// The signatures are records of the name like the others, and are added to them for
        /// whoever sets DO. RFC 2181 §5 has no RRset with the same record in it twice.
        /// </summary>
        [Test]
        [Property("RFC", "2181 §5")]
        [Category(TestCategories.KnownIssue)]
        public Task No_Record_Is_Sent_Twice_For_ANY()

            => Expect("a", RawDnsType.ANY, 0,
                      "a A, a RRSIG A, a NSEC, a RRSIG NSEC",
                      "");

        #endregion

        #region The_SOA_Of_A_Negative_Answer_Has_The_Smaller_Time_To_Live(...)

        /// <summary>
        /// RFC 2308 §3: "The TTL of this record is set from the minimum of the MINIMUM field
        /// of the SOA record and the TTL of the SOA itself". The zone has 300 and 3600. And
        /// its signature, whose time to live is that of the record it covers (RFC 4034 §3).
        /// </summary>
        [TestCase("gone", TestName = "The_SOA_Of_A_Negative_Answer_Has_The_Smaller_Time_To_Live(NXDOMAIN)")]
        [TestCase("txt",  TestName = "The_SOA_Of_A_Negative_Answer_Has_The_Smaller_Time_To_Live(NODATA)")]
        [Property("RFC", "2308 §3")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_SOA_Of_A_Negative_Answer_Has_The_Smaller_Time_To_Live(String Name)
        {

            var negative  = await Ask(Name, RawDnsType.A);
            var apex      = RawDnsReader.Parse((await RawDnsProbe.TcpAsync(server!.TcpPort, RawDnsWriter.Query(1, Origin, RawDnsType.SOA)))!);

            Assert.Multiple(() => {

                Assert.That(apex.Answers.Select(record => record.Ttl),
                            Is.EqualTo(new[] { 3600u }),
                            "the control: asked for, the SOA has its own time to live");

                Assert.That(negative.Authorities.Where (record => record.Name.Canonical == Origin && record.Type != RawDnsType.NSEC).
                                                 Where (record => record.Type == RawDnsType.SOA || record.Rdata[1] == RawDnsType.SOA).
                                                 Select(record => record.Ttl),
                            Is.EqualTo(new[] { 300u, 300u }),
                            "the SOA and its signature, for as long as the negative answer may be kept");

            });

        }

        #endregion

    }

}
