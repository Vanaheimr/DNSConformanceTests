using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// What a zone tells those who follow it, which is what a DNS Push server
    /// (RFC 8765) sends on: each change once, whole, and in its order. And what a
    /// server says of a zone it has and cannot serve.
    /// </summary>
    /// <remarks>
    /// A subscriber keeps a copy of the zone and never looks at the original again. A
    /// change told twice, in parts, or after a later one leaves the copy wrong, and
    /// nothing on either side would say so.
    /// </remarks>
    [TestFixture]
    public class ZoneSubscriptionTests
    {

        #region Data

        private const String Origin = "follow.test.";

        private static InMemoryDNSZone NewZone()
            => new InMemoryDNSZone().Add(DNSZoneFile.Parse(
                   $"""
                   $ORIGIN {Origin}
                   $TTL 300
                   @     IN  SOA  ns1 hostmaster 1 7200 3600 1209600 300
                   @     IN  NS   ns1
                   ns1   IN  A    192.0.2.53
                   """,
                   DomainName.Parse(Origin)
               ));

        private static A Host(Byte Last)
            => new (DomainName.Parse("host." + Origin), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse($"192.0.2.{Last}"));

        /// <summary>A zone that is configured and has not been loaded.</summary>
        private sealed class NotLoaded : IDNSZoneStore
        {
            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
                => Task.FromResult(DNSZoneLookupResult.ServerFailure());
        }

        #endregion


        #region Without_A_Filter_It_Is_About_Every_Record()

        [Test]
        public void Without_A_Filter_It_Is_About_Every_Record()
        {

            var zone     = NewZone();
            var changes  = new List<DNSZoneChangeSet>();

            using var subscription = zone.Subscribe(changes.Add);

            zone.Add(Host(1));

            Assert.Multiple(() => {
                Assert.That(subscription.Records,         Has.Count.EqualTo(3), "the SOA, the NS and the address it starts from");
                Assert.That(changes,                      Has.Count.EqualTo(1));
                Assert.That(changes.Single().Added,       Has.Count.EqualTo(1));
                Assert.That(changes.Single().Removed,     Is.Empty);
                Assert.That(changes.Single().Revision,    Is.GreaterThan(subscription.Revision));
            });

        }

        #endregion

        #region Signing_The_Zone_Is_One_Change()

        [Test]
        [Property("RFC", "8765 §6.3")]
        public void Signing_The_Zone_Is_One_Change()
        {

            // Signing empties the zone and fills it again. A subscriber must not see
            // the moment in between, nor hear of the new records twice.
            var zone     = NewZone();
            var changes  = new List<DNSZoneChangeSet>();

            using var subscription = zone.Subscribe(changes.Add);
            using var key          = DNSSECSigningKey.Generate(DomainName.Parse(Origin), 13, KeySigningKey: true);

            zone.Sign([ key ]);

            Assert.Multiple(() => {
                Assert.That(changes,                                   Has.Count.EqualTo(1));
                Assert.That(changes[0].Added.OfType<DNSKEY>().Count(), Is.EqualTo(1));
                Assert.That(changes[0].Added.OfType<RRSIG>(),          Is.Not.Empty);
                Assert.That(changes[0].Added.OfType<A>(),              Is.Empty, "the address was there before");
                Assert.That(changes[0].Removed,                        Is.Empty);
            });

        }

        #endregion

        #region A_Follower_May_Not_Change_The_Zone_It_Is_Told_About()

        [Test]
        public void A_Follower_May_Not_Change_The_Zone_It_Is_Told_About()
        {

            // Its change would reach the second follower before the change it answers.
            var zone          = NewZone();
            var seenBySecond  = new List<DNSZoneChangeSet>();
            var answered      = false;

            using var first   = zone.Subscribe(_ => {
                                    if (!answered)
                                    {
                                        answered = true;
                                        zone.Add(Host(2));
                                    }
                                });

            using var second  = zone.Subscribe(seenBySecond.Add);

            zone.Add(Host(1));

            Assert.Multiple(() => {
                Assert.That(first.IsEnded,        Is.True,  "a follower that breaks the rule is one no longer");
                Assert.That(first.Fault,          Is.InstanceOf<InvalidOperationException>());
                Assert.That(second.IsEnded,       Is.False);
                Assert.That(seenBySecond,         Has.Count.EqualTo(1), "and the other one hears of the one change there was");
            });

            // The zone is no worse for it.
            zone.Add(Host(3));

            Assert.That(seenBySecond, Has.Count.EqualTo(2));

        }

        #endregion


        #region A_Zone_That_Is_Not_Loaded_Is_A_Server_Failure()

        [Test]
        [Property("RFC", "1034 §4.3.5")]
        public async Task A_Zone_That_Is_Not_Loaded_Is_A_Server_Failure()
        {

            // Not NXDOMAIN, which a resolver would keep, and not REFUSED: the server is
            // responsible for the name and cannot say.
            await using var server = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions { Zone = new NotLoaded(), EnableTcp = false });

            var raw      = await RawDnsProbe.UdpAsync(server.UdpPort, RawDnsWriter.Query(0x7001, "host." + Origin, RawDnsType.A));

            Assert.That(raw, Is.Not.Null);

            var response = RawDnsReader.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(response.RCode,             Is.EqualTo(2), "SERVFAIL");
                Assert.That(response.Flags & 0x0400,    Is.Zero,       "AA is clear");
                Assert.That(response.Answers,           Is.Empty);
            });

        }

        #endregion

    }

}
