using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// A client that validates DNSSEC and is subscribed to a name (white paper "DNS
    /// Push Notifications for OCPP", chapter 11, T9; section 6.4): a PUSH carries no
    /// signatures, so the pushed records do not answer it - a change pushed only
    /// tells it that what it holds is out of date, and it asks its name server
    /// again. A client that does not validate is answered from the push. Hermod's
    /// <c>DNSClient</c> and <c>DNSPushWatcher</c> against a scripted resolver and a
    /// scripted push server.
    /// </summary>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushValidatingClientTests
    {

        private const UInt16 A = 1;

        private const String Signed         = "signed.conformance.test.";
        private const String ResolvedValue  = "192.0.2.80";
        private const String PushedValue    = "192.0.2.81";

        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(1);

        private static readonly DNSServerCertificateValidationHandler AcceptAll = (_, _, _, _) => TLSValidationResult.Success();

        private static String[] Addresses(DNSInfo Info)
            => [ .. Info.Answers.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(record => record.IPv4Address.ToString()).Order() ];

        private static String[] Addresses(DNSPushWatch Watch)
            => [ .. Watch.Records.OfType<org.GraphDefined.Vanaheimr.Hermod.DNS.A>().Select(record => record.IPv4Address.ToString()).Order() ];

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, TimeSpan Timeout)
        {

            var until = DateTime.UtcNow + Timeout;

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(25);
            }

            return Condition();

        }


        [TestCase(true,  TestName = "A_Validating_Client_Is_Not_Answered_From_A_Push_But_Asks_Again_After_A_Pushed_Change")]
        [TestCase(false, TestName = "A_Client_That_Does_Not_Validate_Is_Answered_From_The_Push")]
        public async Task Subscribed_And_Asked(Boolean Validating)
        {

            // T9: "a validating client: a pushed record without a signature is not
            // used". The name server says 192.0.2.80, with a TTL of five minutes; the
            // push server pushes 192.0.2.81 - a change, which a PUSH carries without
            // its RRSIG (RFC 8765 §6.3.1 sends RRs, not RRsets with signatures).
            var subscribes = new ConcurrentQueue<Byte[]>();

            await using var resolver = new DnsPushWithoutTheServerTests.Resolver();

            resolver.Address[Signed] = (ResolvedValue, 300);

            IEnumerable<Byte[]> Respond(Byte[] Request)
            {

                if (!RawDsoMessage.IsDso(Request))
                    return [ RawDnsResponder.Rcode(Request, 5) ];

                var message = RawDsoMessage.Parse(Request);

                if (message.PrimaryTlv?.Type == RawDsoType.Keepalive && !message.QR && message.MessageId != 0)
                    return [ RawDsoMessage.Build(message.MessageId, [ RawDsoTlv.Keepalive(UInt32.MaxValue, 3_600_000) ], QR: true) ];

                if (message.PrimaryTlv?.Type != RawDsoType.Subscribe || message.QR)
                    return [];

                subscribes.Enqueue(Request);

                return [ RawDsoMessage.Build(message.MessageId, [], QR: true),
                         RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, new RawDnsWriter().RR(Signed, A, RawDnsClass.IN, 300, RawDnsWriter.IPv4(PushedValue)).ToArray())) ];

            }

            await using var push     = new ScriptedTlsServer(Respond);

            resolver.PushPort = (UInt16) push.Port;

            await using var client   = new DNSClient(IPv4Address.Localhost,
                                                     IPPort.Parse((UInt16) resolver.Port),
                                                     QueryTimeout:   QueryTimeout,
                                                     UseQueryCache:  true) {
                                           DnssecOK = Validating
                                       };

            // Asked once before the subscription: the answer is in the cache.
            var before = await client.Query(DNSServiceName.Parse(Signed), [ DNSResourceRecordTypes.A ], QueryTimeout);

            Assert.That(Addresses(before), Is.EqualTo(new[] { ResolvedValue }), "the name server's answer");

            await using var watcher  = new DNSPushWatcher(client) {
                                           CertificateValidator  = AcceptAll,
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(10)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Signed), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Contains(PushedValue), TimeSpan.FromSeconds(5)), Is.True,
                        $"subscribed, and the change pushed: {subscribes.Count} SUBSCRIBE(s), the watch {watch.Mode}, records {String.Join(", ", Addresses(watch))}");

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed));

            var askedBefore = resolver.AskedFor(Signed, A).Length;

            var after       = await client.Query(DNSServiceName.Parse(Signed), [ DNSResourceRecordTypes.A ], QueryTimeout);

            var askedAfter  = resolver.AskedFor(Signed, A).Length;

            if (Validating)
                Assert.Multiple(() => {
                    Assert.That(Addresses(after), Is.EqualTo(new[] { ResolvedValue }),
                                "a validating client is answered by its name server, whose answer it can validate, not by the unsigned PUSH");
                    Assert.That(askedAfter,       Is.GreaterThan(askedBefore),
                                "the pushed change dropped the cached answer: the name server is asked again, not the cache read");
                });

            else
                Assert.Multiple(() => {
                    Assert.That(Addresses(after), Is.EqualTo(new[] { PushedValue }),
                                "a client that does not validate is answered from the push (RFC 8765 §6.3.1)");
                    Assert.That(askedAfter,       Is.EqualTo(askedBefore),
                                "without asking its name server");
                });

        }

    }

}
