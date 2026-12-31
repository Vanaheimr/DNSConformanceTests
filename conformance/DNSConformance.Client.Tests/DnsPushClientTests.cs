using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Push Notifications (RFC 8765) on Hermod's push client, over a
    /// <see cref="DNSTCPClient"/> to a server the test plays message by message:
    /// every SUBSCRIBE, UNSUBSCRIBE and RECONFIRM read octet for octet, every
    /// PUSH built by the suite, compression pointers and all.
    /// </summary>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushClientTests
    {

        private static readonly TimeSpan Step     = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

        private const String Name   = "push.example.";
        private const String Other  = "other.example.";

        private const Byte NOERROR  = 0;
        private const Byte SERVFAIL = 2;
        private const Byte REFUSED  = 5;
        private const Byte DSOTYPENI = 11;

        private const UInt16 TypeANY = 255;


        #region Helpers

        private sealed class Session : IAsyncDisposable
        {

            public required ScriptedDsoServer    Server      { get; init; }
            public required DNSTCPClient         Client      { get; init; }
            public required DNSPushClient        Push        { get; init; }

            public RawStreamConnection?          Connection  { get; set; }

            public async ValueTask DisposeAsync()
            {
                try { await Push.DisposeAsync(); } catch { }
                await Client.DisposeAsync();
                await Server.DisposeAsync();
            }

        }

        private static Session NewSession()
        {

            var server = new ScriptedDsoServer();
            var client = new DNSTCPClient(IPv4Address.Localhost,
                                          Port:          IPPort.Parse((UInt16) server.Port),
                                          QueryTimeout:  Step);

            return new Session { Server = server, Client = client, Push = new DNSPushClient(client) };

        }

        /// <summary>
        /// Read what the client sends until a SUBSCRIBE arrives, answering a
        /// Keepalive that establishes the session on the way (RFC 8490 §5.1)
        /// with the given timeouts.
        /// </summary>
        private static async Task<RawDsoMessage> ReadSubscribe(Session  S,
                                                               UInt32   InactivityMs = 60_000,
                                                               UInt32   KeepaliveMs  = 60_000)
        {

            if (S.Connection is null)
            {
                S.Connection = await S.Server.NextConnectionAsync(Step);
                Assert.That(S.Connection, Is.Not.Null, "the push client connects");
            }

            while (true)
            {

                var raw = await S.Connection!.ReceiveMessageAsync(Step);

                Assert.That(raw, Is.Not.Null, "the client sends a SUBSCRIBE");
                Assert.That(RawDsoMessage.IsDso(raw!), Is.True);

                var message = RawDsoMessage.Parse(raw!);

                if (message.PrimaryTlv?.Type == RawDsoType.Keepalive && !message.QR && message.MessageId != 0)
                {
                    await S.Connection.SendAsync(RawDsoMessage.Build(message.MessageId, [RawDsoTlv.Keepalive(InactivityMs, KeepaliveMs)], QR: true));
                    continue;
                }

                Assert.That(message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe), $"a SUBSCRIBE, not {message}");

                return message;

            }

        }

        /// <summary>
        /// Subscribe to the A records of a name, and answer the SUBSCRIBE NOERROR.
        /// </summary>
        private static async Task<(DNSPushSubscription Subscription, RawDsoMessage Subscribe)> Subscribed(Session  S,
                                                                                                          String   Of           = Name,
                                                                                                          UInt32   InactivityMs = 60_000,
                                                                                                          UInt32   KeepaliveMs  = 60_000)
        {

            var subscribing = S.Push.SubscribeAsync(DNSServiceName.Parse(Of), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(S, InactivityMs, KeepaliveMs);

            await S.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            var subscription = await subscribing.WaitAsync(Step);

            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "a NOERROR response: the subscription is active");

            return (subscription, subscribe);

        }

        /// <summary>
        /// The octets of one change notification (§6.3.1), its owner name given
        /// as it goes on the wire — whole, or as a compression pointer.
        /// </summary>
        private static Byte[] Change(Byte[] Owner, UInt16 Type, UInt16 Class, UInt32 Ttl, Byte[] RData)

            => [.. Owner,
                (Byte) (Type  >> 8), (Byte) Type,
                (Byte) (Class >> 8), (Byte) Class,
                (Byte) (Ttl >> 24), (Byte) (Ttl >> 16), (Byte) (Ttl >> 8), (Byte) Ttl,
                (Byte) (RData.Length >> 8), (Byte) RData.Length,
                .. RData];

        private static Byte[] Whole(String Owner)
            => RawDnsWriter.NameBytes(Owner);

        /// <summary>
        /// A pointer to the owner name of the first change: offset 16 of the
        /// message, behind the twelve octets of the header and the four of the
        /// TLV's type and length (§6.3.1: offsets "relative to the beginning of
        /// the DNS message").
        /// </summary>
        private static readonly Byte[] ToFirstOwner = [0xC0, 0x10];

        private static Byte[] Push(params Byte[][] Changes)
            => RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, [.. Changes.SelectMany(change => change)]));

        private static Byte[] IPv4(String Address)
            => System.Net.IPAddress.Parse(Address).GetAddressBytes();

        private static String[] Addresses(DNSPushSubscription Subscription)
            => [.. Subscription.Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order()];

        private static String[] AddressesOf(IEnumerable<IDNSResourceRecord> Records)
            => [.. Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order()];

        /// <summary>
        /// The octets of one change notification whose RDLEN says something other
        /// than the length of the RDATA that follows it.
        /// </summary>
        private static Byte[] ChangeWithRdLength(Byte[] Owner, UInt16 Type, UInt16 Class, UInt32 Ttl, Byte[] RData, UInt16 RdLength)
        {

            var change = Change(Owner, Type, Class, Ttl, RData);

            change[^(RData.Length + 2)] = (Byte) (RdLength >> 8);
            change[^(RData.Length + 1)] = (Byte)  RdLength;

            return change;

        }

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, TimeSpan? Timeout = null)
        {

            var until = DateTime.UtcNow + (Timeout ?? Step);

            while (DateTime.UtcNow < until)
            {
                if (Condition())
                    return true;
                await Task.Delay(25);
            }

            return Condition();

        }

        private static async Task AssertClientAborts(RawStreamConnection Connection, String Because)
        {

            var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {
                Assert.That(before,      Is.Empty, $"{Because}: the client answers nothing");
                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                            $"{Because}: the client MUST forcibly abort the connection, a TCP RST (RFC 8490 §5.3) — this was {end}");
            });

        }

        #endregion


        #region SUBSCRIBE

        [Test]
        [Property("RFC", "8765 §6.2, §6.2.1")]
        public async Task The_Subscribe_Is_As_The_RFC_Lays_It_Out()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            Assert.Multiple(() => {

                Assert.That(subscribe.QR,        Is.False);
                Assert.That(subscribe.MessageId, Is.Not.Zero, "a SUBSCRIBE is a request with a nonzero MESSAGE ID (§6.2.1)");
                Assert.That(subscribe.Opcode,    Is.EqualTo(RawDsoMessage.DSOOpcode));

                Assert.That(new[] { subscribe.QdCount, subscribe.AnCount, subscribe.NsCount, subscribe.ArCount }, Is.All.Zero,
                            "the four count fields must be zero (§6.2.1)");

                Assert.That(subscribe.PrimaryTlv!.Data, Is.EqualTo(RawDsoTlv.Subscribe(Name, RawDnsType.A).Data),
                            "the DSO-DATA contains exactly one NAME, TYPE, and CLASS (§6.2.1)");

            });

            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true));

            Assert.That((await subscribing.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

        }


        [Test]
        [Property("RFC", "8765 §6.2.1")]
        public async Task Two_Subscriptions_Have_Two_Message_Ids_And_A_Duplicate_Is_Not_Sent()
        {

            await using var s = NewSession();

            var (_, first)  = await Subscribed(s, Name);
            var (_, second) = await Subscribed(s, Other);

            Assert.That(second.MessageId, Is.Not.EqualTo(first.MessageId),
                        "the MESSAGE ID MUST be set to a unique value that the client is not using for any other active operation on this DSO session (§6.2.1)");

            Assert.That(async () => await s.Push.SubscribeAsync(DNSServiceName.Parse(Name.ToUpperInvariant()), DNSResourceRecordTypes.A),
                        Throws.InstanceOf<InvalidOperationException>(),
                        "the same name in other letters, type and class is a duplicate");

            Assert.That((await s.Connection!.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "a client MUST NOT send a SUBSCRIBE message that duplicates the name, type and class of an existing active subscription (§6.2.1)");

        }


        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Subscribe_TLV_In_The_Response_Is_Ignored()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId,
                                                              [RawDsoTlv.Subscribe(Name, RawDnsType.A)],
                                                              QR: true));

            Assert.Multiple(async () => {

                Assert.That((await subscribing.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed),
                            "the response message is processed but the SUBSCRIBE TLV MUST be silently ignored (§6.2.2)");

                Assert.That((await s.Connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                            "and the session goes on");

            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Refusal_Waits_Out_Its_Retry_Delay_On_A_Session_That_Stays()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);
            var refused     = DateTimeOffset.UtcNow;

            // REFUSED, with a Retry Delay Additional TLV of two seconds.
            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [RawDsoTlv.RetryDelay(2_000)], QR: true, RCode: REFUSED));

            var subscription = await subscribing.WaitAsync(Step);

            Assert.Multiple(() => {
                Assert.That(subscription.State,        Is.EqualTo(DNSPushSubscriptionStates.Waiting));
                Assert.That(subscription.ResponseCode, Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(subscription.RetryAt,      Is.Not.Null.And.InRange(refused + TimeSpan.FromSeconds(1.5), refused + TimeSpan.FromSeconds(3)),
                            "the Retry Delay Additional TLV specifies a delay before the client attempts this operation again (§6.2.2)");
            });

            var early = await s.Connection.ReceiveAsync(TimeSpan.FromMilliseconds(1200));

            Assert.That(early.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"no new SUBSCRIBE, and no end of the session, before the delay — the server MAY allow the session to remain open, and clients MUST correctly handle it (§6.2.2); this was {early}");

            var again = await ReadSubscribe(s);

            Assert.That(DateTimeOffset.UtcNow - refused, Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1.8)),
                        "the SUBSCRIBE is asked again after the delay, on the session that stayed");

            Assert.That(again.PrimaryTlv!.Data, Is.EqualTo(subscribe.PrimaryTlv!.Data));

        }

        /// <summary>
        /// RFC 8765 §6.2.2: "For RCODE = 9 (NOTAUTH), the time delay applies to requests for other
        /// names falling within the same zone. [...] For all other RCODEs, the time delay applies to
        /// all subsequent requests to this server." A SUBSCRIBE answered SERVFAIL with a Retry Delay
        /// of two seconds, or DSOTYPENI, whose delay "SHOULD be one hour" where the server gives
        /// none: a subscription to another name, asked for right after, waits as well (finding 117).
        /// REFUSED is the exception the suite reads into the white paper: see
        /// <see cref="A_Refused_Name_Does_Not_Hold_Back_Another_Name"/>.
        /// </summary>
        [TestCase(SERVFAIL,  2_000)]
        [TestCase(DSOTYPENI, 0)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task An_Error_Holds_Back_The_Subscriptions_To_Other_Names(Byte RCode, Int32 RetryDelayMs)
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId,
                                                              RetryDelayMs > 0 ? [RawDsoTlv.RetryDelay((UInt32) RetryDelayMs)] : [],
                                                              QR:     true,
                                                              RCode:  RCode));

            await subscribing.WaitAsync(Step);

            var other = s.Push.SubscribeAsync(DNSServiceName.Parse(Other), DNSResourceRecordTypes.A);
            var next  = await s.Connection.ReceiveAsync(TimeSpan.FromMilliseconds(1200));

            Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"the delay applies to all subsequent requests to this server (RFC 8765 §6.2.2), but {(next.Message is { } m ? RawDsoMessage.Parse(m) : next)} went out");

            if (RetryDelayMs == 0)
                return;

            // Once the delay is over, both are asked for again.
            var later = await ReadSubscribe(s);

            Assert.That(later.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe), "after the delay, the server is asked again");

            await other.WaitAsync(Step).ContinueWith(_ => { });

        }

        /// <summary>
        /// The white paper "DNS Push for OCPP" refuses one name at a time - a name the login may not
        /// resolve, one beyond <c>maxSubscriptions</c> (section 5.2, T11 and T12) - and the station's
        /// other names are to be subscribed all the same. A REFUSED therefore holds back its own
        /// name, not the server (FINDINGS.md, Interpretations): the SUBSCRIBE for another name goes
        /// out at once, inside the refusal's Retry Delay of a minute.
        /// </summary>
        [Test]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Refused_Name_Does_Not_Hold_Back_Another_Name()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [RawDsoTlv.RetryDelay(60_000)], QR: true, RCode: REFUSED));

            var refused     = await subscribing.WaitAsync(Step);

            Assert.That(refused.State, Is.EqualTo(DNSPushSubscriptionStates.Waiting));

            var other       = s.Push.SubscribeAsync(DNSServiceName.Parse(Other), DNSResourceRecordTypes.A);
            var again       = await ReadSubscribe(s);

            await s.Connection.SendAsync(RawDsoMessage.Build(again.MessageId, [], QR: true, RCode: NOERROR));

            Assert.That((await other.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed),
                        "another name is subscribed inside the refusal's delay");

        }

        [Test]
        [Property("RFC", "8765 §6.4")]
        public async Task A_Subscribe_Cancelled_In_Flight_Is_Unsubscribed_When_Accepted()
        {

            await using var s = NewSession();

            using var cancel = new CancellationTokenSource();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A, CancellationToken: cancel.Token);
            var subscribe   = await ReadSubscribe(s);

            // The caller gives up while the SUBSCRIBE is on its way.
            cancel.Cancel();

            Assert.That(async () => await subscribing, Throws.InstanceOf<OperationCanceledException>());
            Assert.That(s.Push.Subscriptions, Is.Empty, "the token cancels the subscription (SubscribeAsync)");

            // The server accepts it all the same.
            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            var raw = await s.Connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null,
                        "the server now holds a subscription nobody wants: to cancel an individual subscription the client sends an UNSUBSCRIBE (§6.4)");

            var unsubscribe = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(unsubscribe.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));
                Assert.That(unsubscribe.MessageId,        Is.Zero, "an UNSUBSCRIBE is unidirectional (§6.4.1)");
                Assert.That(unsubscribe.PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId }),
                            "for the SUBSCRIBE that was accepted (§6.4.1)");
            });

        }

        /// <summary>
        /// RFC 8765 §6.4.1: "It is allowable for the client to issue an UNSUBSCRIBE message for a
        /// previous SUBSCRIBE request for which the client has not yet received a SUBSCRIBE
        /// response." Without one, the server that has accepted the first SUBSCRIBE gets a second
        /// for the same name, and §6.2.1 has it abort the connection for that.
        /// </summary>
        [TestCase(false, TestName = "A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again(by the same push client)")]
        [TestCase(true,  TestName = "A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again(by the next push client)")]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "8765 §6.2.1")]
        public async Task A_Name_Given_Up_On_In_Flight_Is_Unsubscribed_Before_It_Is_Subscribed_Again(Boolean ByTheNextPushClient)
        {

            await using var s = NewSession();

            using var cancel = new CancellationTokenSource();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A, CancellationToken: cancel.Token);
            var first       = await ReadSubscribe(s);

            // Given up on while the server's answer is on its way.
            DNSPushClient? next = null;

            if (ByTheNextPushClient)
            {
                await s.Push.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                next = new DNSPushClient(s.Client);
            }
            else
            {
                cancel.Cancel();
                Assert.That(async () => await subscribing, Throws.InstanceOf<OperationCanceledException>());
            }

            try
            {

                var again = (next ?? s.Push).SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
                var raw   = await s.Connection!.ReceiveMessageAsync(Step);

                Assert.That(raw, Is.Not.Null, "the client sends something");

                var unsubscribe = RawDsoMessage.Parse(raw!);

                Assert.That(unsubscribe.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe),
                            $"a client MUST NOT send a SUBSCRIBE message that duplicates the name, type and class of an existing active subscription (§6.2.1): the server may have accepted the first one, so its UNSUBSCRIBE comes before the second - this was {unsubscribe}");

                Assert.Multiple(() => {
                    Assert.That(unsubscribe.MessageId,        Is.Zero, "an UNSUBSCRIBE is unidirectional: its MESSAGE ID MUST be zero (§6.4.1)");
                    Assert.That(unsubscribe.PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (first.MessageId >> 8), (Byte) first.MessageId }),
                                "it names the SUBSCRIBE that was given up on (§6.4.1)");
                });

                var second = await ReadSubscribe(s);

                // Both are accepted: the answer to the first one is late, and still an expected one.
                await s.Connection.SendAsync(RawDsoMessage.Build(first. MessageId, [], QR: true, RCode: NOERROR));
                await s.Connection.SendAsync(RawDsoMessage.Build(second.MessageId, [], QR: true, RCode: NOERROR));

                var subscription = await again.WaitAsync(Step);

                await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.7"))));

                Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.7" })), Is.True,
                            "the second subscription is active, on the same session, and is pushed to");

            }
            finally
            {
                if (next is not null)
                    await next.DisposeAsync();
            }

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8765 §6.2")]
        public async Task A_Lost_Session_Is_Subscribed_Again_After_The_Initial_Backoff()
        {

            await using var s = NewSession();

            var (subscription, subscribe) = await Subscribed(s);

            var lost   = s.Connection!;
            lost.CloseGracefully();
            var closed = DateTimeOffset.UtcNow;

            Assert.That(await Eventually(() => subscription.State == DNSPushSubscriptionStates.Waiting), Is.True,
                        $"the session ended: the subscription waits for its next attempt (DNSPushSubscriptionStates.Waiting) — it is {subscription.State}");

            Assert.That(subscription.RetryAt, Is.Not.Null.And.InRange(closed + TimeSpan.FromSeconds(0.6), closed + TimeSpan.FromSeconds(1.6)),
                        "the first retry waits InitialBackoff, one second (DNSPushClient.InitialBackoff)");

            s.Connection = null;

            var again = await ReadSubscribe(s);

            Assert.Multiple(() => {
                Assert.That(DateTimeOffset.UtcNow - closed, Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(0.8)),
                            "not before the backoff");
                Assert.That(again.PrimaryTlv!.Data, Is.EqualTo(subscribe.PrimaryTlv!.Data),
                            "the client re-subscribes on its own after a lost session (DNSPushSubscription)");
            });

            await lost.DisposeAsync();

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8765 §6.2.2")]
        public async Task A_Session_Lost_During_A_Retry_Doubles_The_Backoff()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            // The first failure: REFUSED, with a Retry Delay shorter than the
            // initial backoff — the backoff of one second wins.
            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [RawDsoTlv.RetryDelay(500)], QR: true, RCode: REFUSED));

            var subscription = await subscribing.WaitAsync(Step);

            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Waiting));

            // The second: the retry's SUBSCRIBE loses its session unanswered.
            var retry = await ReadSubscribe(s);

            Assert.That(retry.PrimaryTlv!.Data, Is.EqualTo(subscribe.PrimaryTlv!.Data));

            var lost   = s.Connection;
            lost.CloseGracefully();
            var closed = DateTimeOffset.UtcNow;

            Assert.That(await Eventually(() => subscription.State == DNSPushSubscriptionStates.Waiting), Is.True,
                        $"the session ended: the subscription waits for its next attempt — it is {subscription.State}");

            Assert.That(subscription.RetryAt, Is.Not.Null.And.InRange(closed + TimeSpan.FromSeconds(1.6), closed + TimeSpan.FromSeconds(2.8)),
                        "the backoff doubles with every failure that follows (DNSPushClient.InitialBackoff): two seconds after the second failure in a row");

            s.Connection = null;
            await lost.DisposeAsync();

        }


        #endregion


        #region PUSH

        [Test]
        [Property("RFC", "8765 §6.3, §6.3.1")]
        public async Task A_Push_With_Compressed_Names_Adds_Its_Records()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            // Two adds, the second owner name a pointer back to the first, as
            // §6.3.1 says a server SHOULD write them.
            await s.Connection!.SendAsync(Push(Change(Whole(Name),  RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2"))));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 2), Is.True,
                        $"both records are added, the compressed name read against the message — the client has {String.Join(", ", Addresses(subscription))}");

            Assert.That(Addresses(subscription), Is.EqualTo(new[] { "192.0.2.1", "192.0.2.2" }));

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task Changes_Matching_No_Subscription_Are_Ignored_And_The_Rest_Applied()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            // Another name, another type, another class, and the two that match:
            // an A record and a CNAME, which matches a subscription of any type.
            await s.Connection!.SendAsync(Push(Change(Whole(Other), RawDnsType.A,     RawDnsClass.IN, 300, IPv4("192.0.2.66")),
                                               Change(Whole(Name),  RawDnsType.TXT,   RawDnsClass.IN, 300, [4, (Byte) 't', (Byte) 'e', (Byte) 'x', (Byte) 't']),
                                               Change(Whole(Name),  RawDnsType.A,     RawDnsClass.CH, 300, IPv4("192.0.2.67")),
                                               Change(Whole(Name),  RawDnsType.A,     RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                               Change(Whole(Name),  RawDnsType.CNAME, RawDnsClass.IN, 300, Whole("target.example."))));

            Assert.That(await Eventually(() => subscription.Records.Count == 2), Is.True,
                        $"the client MUST validate that the records being added correspond with at least one currently active subscription (§6.3.1) — it has {String.Join(", ", subscription.Records)}");

            Assert.Multiple(async () => {

                Assert.That(Addresses(subscription), Is.EqualTo(new[] { "192.0.2.1" }));

                Assert.That(subscription.Records.Select(record => record.Class), Is.All.EqualTo(DNSQueryClasses.IN),
                            "if the CLASS in the SUBSCRIBE request was not ANY (255), then the CLASS of the record must match the CLASS given in the SUBSCRIBE request (§6.3.1)");

                Assert.That(subscription.Records.Select(record => record.Type),
                            Is.EquivalentTo(new[] { DNSResourceRecordTypes.A, DNSResourceRecordTypes.CNAME }),
                            "the TYPE of the record must either be CNAME or match the TYPE given in the SUBSCRIBE request (§6.3.1)");

                Assert.That((await s.Connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                            "that particular record is silently ignored, not an error");

            });

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task Removals_One_By_One_And_Collective_Take_Records_Away()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            await s.Connection!.SendAsync(Push(Change(Whole(Name),  RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.3"))));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 3), Is.True);

            // TTL 0xFFFFFFFF: this one record is removed.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveOne, IPv4("192.0.2.2"))));

            Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.1", "192.0.2.3" })), Is.True,
                        $"TTL 0xFFFFFFFF removes the record with that RDATA (§6.3.1) — the client has {String.Join(", ", Addresses(subscription))}");

            // TTL 0xFFFFFFFE, RDLEN 0, type A, class IN: all A records of the name.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveCollective, [])));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 0), Is.True,
                        $"a collective remove of type A removes all records of that type (§6.3.1) — the client has {String.Join(", ", Addresses(subscription))}");

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Collective_Removal_Of_Class_ANY_Takes_Every_Record_Away()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            await s.Connection!.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 1), Is.True);

            // CLASS 255: all records of all types in all classes; TYPE zero.
            await s.Connection.SendAsync(Push(Change(Whole(Name), 0, RawDnsClass.ANY, RawPushChange.RemoveCollective, [])));

            Assert.That(await Eventually(() => subscription.Records.Count == 0), Is.True,
                        "if CLASS is 255 (ANY), then for the given name, this removes all records of all types in all classes (§6.3.1)");

        }


        [Test]
        [Property("RFC", "8765 §6")]
        public async Task A_Push_After_Unsubscribe_Is_Ignored()
        {

            await using var s = NewSession();

            var (stays,  _)         = await Subscribed(s, Other);
            var (leaves, subscribe) = await Subscribed(s, Name);

            await leaves.DisposeAsync();

            var raw = await s.Connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the client sends an UNSUBSCRIBE");

            var unsubscribe = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(unsubscribe.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));
                Assert.That(unsubscribe.MessageId,        Is.Zero,  "an UNSUBSCRIBE is unidirectional: its MESSAGE ID MUST be zero (§6.4.1)");
                Assert.That(unsubscribe.QR,               Is.False);
                Assert.That(unsubscribe.PrimaryTlv!.Data, Is.EqualTo(new[] { (Byte) (subscribe.MessageId >> 8), (Byte) subscribe.MessageId }),
                            "its DSO-DATA is the MESSAGE ID of the SUBSCRIBE (§6.4.1)");
            });

            // A PUSH that was in flight.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.9"))));

            Assert.That((await s.Connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "a client MUST be prepared to receive (and silently ignore) Push Notifications for subscriptions it has previously removed (§6)");

            // The control: the subscription that stays is still pushed to.
            await s.Connection.SendAsync(Push(Change(Whole(Other), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.8"))));

            Assert.That(await Eventually(() => Addresses(stays).SequenceEqual(new[] { "192.0.2.8" })), Is.True,
                        "the session and the other subscription go on");

        }


        /// <summary>
        /// The same rule where nobody is left to ignore it: the push client is gone, its DNS
        /// client and the session stay, and a PUSH was in flight.
        /// </summary>
        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("RFC", "8765 §6")]
        public async Task A_Push_After_The_Push_Client_Is_Gone_Is_Ignored()
        {

            await using var s = NewSession();

            await Subscribed(s);

            await s.Push.DisposeAsync();

            var raw = await s.Connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null, "the client sends an UNSUBSCRIBE");
            Assert.That(RawDsoMessage.Parse(raw!).PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));

            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.9"))));

            Assert.That((await s.Connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        "a client MUST be prepared to receive (and silently ignore) Push Notifications for subscriptions it has previously removed (§6)");

            // The control: the session goes on, and the next push client subscribes on it.
            await using var next = new DNSPushClient(s.Client);

            var subscribing = next.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s);

            await s.Connection.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            var subscription = await subscribing.WaitAsync(Step);

            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.8"))));

            Assert.That(await Eventually(() => Addresses(subscription).SequenceEqual(new[] { "192.0.2.8" })), Is.True,
                        "the next push client is pushed to on the same session, and the PUSH before it left nothing behind");

        }


        [Test]
        [Property("RFC", "8765 §6.5, §6.5.1")]
        public async Task A_Reconfirm_Is_Unidirectional_And_Names_One_Record()
        {

            await using var s = NewSession();

            await Subscribed(s);

            var sent = await s.Push.ReconfirmAsync(new A(DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("192.0.2.1")));

            Assert.That(sent, Is.True, "the RECONFIRM went out on the established session");

            var raw = await s.Connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);

            var reconfirm = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(reconfirm.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Reconfirm));
                Assert.That(reconfirm.MessageId,        Is.Zero, "a RECONFIRM is unidirectional: the MESSAGE ID field MUST be zero (§6.5.1)");
                Assert.That(reconfirm.QR,               Is.False);
                Assert.That(reconfirm.PrimaryTlv!.Data, Is.EqualTo(RawDsoTlv.Reconfirm(Name, RawDnsType.A, RawDnsClass.IN, IPv4("192.0.2.1")).Data),
                            "NAME, TYPE, CLASS and RDATA, with no RDLEN (§6.5.1)");
            });

        }

        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Collective_Removal_Of_One_Type_Leaves_The_Other_Types()
        {

            await using var s = NewSession();

            // A subscription of TYPE ANY, which holds records of every type.
            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.Any);
            var subscribe   = await ReadSubscribe(s);

            Assert.That(subscribe.PrimaryTlv!.Data, Is.EqualTo(RawDsoTlv.Subscribe(Name, TypeANY).Data));

            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            var subscription = await subscribing.WaitAsync(Step);

            await s.Connection.SendAsync(Push(Change(Whole(Name),  RawDnsType.A,   RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                              Change(ToFirstOwner, RawDnsType.TXT, RawDnsClass.IN, 300, [4, (Byte) 't', (Byte) 'e', (Byte) 'x', (Byte) 't'])));

            Assert.That(await Eventually(() => subscription.Records.Count == 2), Is.True,
                        $"both records are added — the client has {String.Join(", ", subscription.Records)}");

            // TTL 0xFFFFFFFE, RDLEN 0, TYPE A, CLASS IN.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveCollective, [])));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 0), Is.True);

            Assert.That(subscription.Records.Select(record => record.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.TXT }),
                        "if CLASS is not 255 (ANY) and TYPE is not 255 (ANY), then for the given name, this removes all records of the specified type in the specified class (§6.3.1) — not the TXT record");

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Change_With_A_TTL_Of_No_Meaning_Is_Ignored()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            // 0x80000000, the first TTL above the range of adds, and 0xFFFFFFFD,
            // the last below the two removals, then an add that is valid.
            await s.Connection!.SendAsync(Push(Change(Whole(Name),  RawDnsType.A, RawDnsClass.IN, 0x80000000u, IPv4("192.0.2.66")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 0xFFFFFFFDu, IPv4("192.0.2.67")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300,         IPv4("192.0.2.1"))));

            Assert.That(await Eventually(() => Addresses(subscription).Contains("192.0.2.1")), Is.True,
                        "other valid change notification records within this PUSH message are processed as usual (§6.3.1)");

            Assert.Multiple(async () => {

                Assert.That(Addresses(subscription), Is.EqualTo(new[] { "192.0.2.1" }),
                            "if the TTL is any value other than 0xFFFFFFFF, 0xFFFFFFFE, or a value in the range 0 to 0x7FFFFFFF, then the receiver SHOULD silently ignore this particular change notification record (§6.3.1)");

                Assert.That((await s.Connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                            "the connection is not terminated (§6.3.1)");

            });

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task Changes_Reach_The_Handlers_And_A_New_TTL_Is_A_Change()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            var seen = new System.Collections.Concurrent.ConcurrentQueue<DNSPushChanges>();

            subscription.OnChanges += (_, changes) => {
                seen.Enqueue(changes);
                return Task.CompletedTask;
            };

            // An add.
            await s.Connection!.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))));

            Assert.That(await Eventually(() => seen.Count == 1), Is.True,
                        $"the handlers are told the records changed (DNSPushSubscription.OnChanges) — they were told {seen.Count} time(s)");

            Assert.Multiple(() => {
                Assert.That(AddressesOf(seen.ElementAt(0).Added), Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(seen.ElementAt(0).Removed,            Is.Empty);
            });

            // The same record again, with the same TTL, beside a new one: only the
            // new one is a change.
            await s.Connection.SendAsync(Push(Change(Whole(Name),  RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                              Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2"))));

            Assert.That(await Eventually(() => seen.Count == 2), Is.True);

            Assert.That(AddressesOf(seen.ElementAt(1).Added), Is.EqualTo(new[] { "192.0.2.2" }),
                        "Added holds records that are new, or whose TTL changed (DNSPushChanges) — a record pushed again unchanged is neither");

            // The first record with another TTL.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 600, IPv4("192.0.2.1"))));

            Assert.That(await Eventually(() => seen.Count == 3), Is.True,
                        "a change to the TTL would produce a new update (§6.3.1)");

            Assert.Multiple(() => {

                Assert.That(AddressesOf(seen.ElementAt(2).Added),                      Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(seen.ElementAt(2).Added.Single().TimeToLive,              Is.EqualTo(TimeSpan.FromSeconds(600)));

                Assert.That(subscription.Records.OfType<A>().Single(record => record.IPv4Address.ToString() == "192.0.2.1").TimeToLive,
                            Is.EqualTo(TimeSpan.FromSeconds(600)),
                            "the TTL of an added record is stored by the client (§6.3.1)");

            });

            // A removal.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveOne, IPv4("192.0.2.2"))));

            Assert.That(await Eventually(() => seen.Count == 4), Is.True);

            Assert.Multiple(() => {
                Assert.That(seen.ElementAt(3).Added,                Is.Empty);
                Assert.That(AddressesOf(seen.ElementAt(3).Removed), Is.EqualTo(new[] { "192.0.2.2" }));
            });

        }


        [Test]
        [Property("RFC", "8490 §5.4.5")]
        public async Task A_Slow_Change_Handler_Does_Not_Hold_Up_The_Session()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            using var gate    = new ManualResetEventSlim(false);
            var       entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            // A handler that blocks its thread before its first await.
            subscription.OnChanges += (_, _) => {
                entered.TrySetResult();
                gate.Wait(TimeSpan.FromSeconds(10));
                return Task.CompletedTask;
            };

            try
            {

                await s.Connection!.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))));

                await entered.Task.WaitAsync(Step);

                // While the handler blocks: a request the client must answer.
                await s.Connection.SendAsync(RawDsoMessage.Request(0x3131, new RawDsoTlv(RawDsoType.Experimental, [1, 2])));

                var raw = await s.Connection.ReceiveMessageAsync(Step);

                Assert.That(raw, Is.Not.Null,
                            "the handlers are told off the reader, which must not wait for them (DNSPushClient.DispatchAsync): a DSO request MUST elicit a response (RFC 8490 §5.5)");

                var response = RawDsoMessage.Parse(raw!);

                Assert.Multiple(() => {
                    Assert.That(response.MessageId, Is.EqualTo(0x3131));
                    Assert.That(response.RCode,     Is.EqualTo(DSOTYPENI), "an unrecognized Primary TLV in a request (§5.4.5)");
                });

            }
            finally
            {
                gate.Set();
            }

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8765 §6.3.1")]
        public async Task Records_Age_Out_By_Their_TTL_Once_The_Session_Is_Gone()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            // One record that lives two seconds, one that lives five minutes.
            await s.Connection!.SendAsync(Push(Change(Whole(Name),  RawDnsType.A, RawDnsClass.IN,   2, IPv4("192.0.2.1")),
                                               Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.2"))));

            Assert.That(await Eventually(() => Addresses(subscription).Length == 2), Is.True);

            // The session ends. The client comes back after its backoff of one
            // second, and its Keepalive is left unanswered: nothing but the expiry
            // itself is due when the first record's TTL runs out.
            var lost   = s.Connection;
            lost.CloseGracefully();
            var closed = DateTime.UtcNow;

            Assert.That(await Eventually(() => !Addresses(subscription).Contains("192.0.2.1"), TimeSpan.FromSeconds(2.8)), Is.True,
                        "once a subscription is canceled (individually, or as a result of the DSO session being closed), record aging resumes and records are removed from the local cache when their TTL reaches zero (§6.3.1) — " +
                        $"{(DateTime.UtcNow - closed).TotalSeconds:F1} s after the end of the session the client still has {String.Join(", ", Addresses(subscription))}");

            Assert.Multiple(() => {
                Assert.That(DateTime.UtcNow - closed,  Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1.8)), "not before its TTL");
                Assert.That(Addresses(subscription),   Is.EqualTo(new[] { "192.0.2.2" }), "the record with the longer TTL stays");
            });

            await lost.DisposeAsync();

        }


        #endregion


        #region Fatal errors

        private static IEnumerable<TestCaseData> FatalPushes()
        {

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, []))))
                             .SetName("A_Fatal_Push_Aborts(no change notification, §6.3.1)");

            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, RawPushChange.RemoveCollective, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(collective removal with RDATA, §6.3.1)");

            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), TypeANY, RawDnsClass.IN, 300, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(an add of type ANY, §6.3.1)");

            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.ANY, RawPushChange.RemoveOne, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(a removal of class ANY, §6.3.1)");

            // One change whose RDATA makes the message 16,383 octets.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), 10, RawDnsClass.IN, 300, new Byte[16_383 - 16 - Whole(Name).Length - 10]))))
                             .SetName("A_Fatal_Push_Aborts(a message of 16,383 octets, §6.3.1)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2222, new RawDsoTlv(RawDsoType.Push, Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))))))
                             .SetName("A_Fatal_Push_Aborts(a PUSH with a MESSAGE ID, §6.3.1)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2223, RawDsoTlv.Subscribe(Name, RawDnsType.A))))
                             .SetName("A_Fatal_Push_Aborts(a SUBSCRIBE from the server, §6.2)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(1))))
                             .SetName("A_Fatal_Push_Aborts(an UNSUBSCRIBE from the server, §6.4)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2224, RawDsoTlv.Unsubscribe(1))))
                             .SetName("A_Fatal_Push_Aborts(an UNSUBSCRIBE request from the server, §6.4)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2225, RawDsoTlv.Reconfirm(Name, RawDnsType.A, RawDnsClass.IN, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(a RECONFIRM request from the server, §6.5)");

            yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Unidirectional(RawDsoTlv.Reconfirm(Name, RawDnsType.A, RawDnsClass.IN, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(a RECONFIRM from the server, §6.5)");

            // An owner name whose compression pointer points behind the end of
            // the message (32 octets), not to a prior occurrence.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change([0xC0, 0xFF], RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")))))
                             .SetName("A_Fatal_Push_Aborts(an owner name pointing past the message, §6.3.1, RFC 1035 §4.1.4)");

            // A whole change, then an owner name and four of the ten octets of
            // TYPE, CLASS, TTL and RDLEN.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                                                     new Byte[] { 0xC0, 0x10, 0x00, 0x01, 0x00, 0x01 })))
                             .SetName("A_Fatal_Push_Aborts(a change cut short in its fixed fields, §6.3.1)");

            // RDLEN 10, four octets of RDATA, and the end of the PUSH.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(ChangeWithRdLength(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"), RdLength: 10))))
                             .SetName("A_Fatal_Push_Aborts(an RDLEN past the end of the PUSH, §6.3.1, RFC 1035 §4.1.3)");

            // An A record with three octets of RDATA.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, [192, 0, 2]))))
                             .SetName("A_Fatal_Push_Aborts(an A record of three octets, §6.3.1, RFC 1035 §3.4.1)");

            // An A record with five octets of RDATA.
            yield return new TestCaseData((Func<Byte[]>) (() => Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, [192, 0, 2, 1, 0]))))
                             .SetName("A_Fatal_Push_Aborts(an A record of five octets, §6.3.1, RFC 1035 §3.4.1)");

        }

        [TestCaseSource(nameof(FatalPushes))]
        [Property("RFC", "8765 §6.2, §6.3, §6.3.1, §6.4, §6.5; 1035 §3.4.1, §4.1.3, §4.1.4")]
        public async Task A_Fatal_Push_Aborts(Func<Byte[]> Message)
        {

            await using var s = NewSession();

            await Subscribed(s);

            var message = Message();

            if (RawDsoMessage.Parse(message).PrimaryTlv?.Data.Length > 16_000)
                Assert.That(message.Length, Is.EqualTo(16_383), "one octet more than §6.3.1 allows");

            Assert.That(await s.Connection!.SendAsync(message), Is.True);

            await AssertClientAborts(s.Connection, "a fatal error of RFC 8765");

        }


        [Test]
        [Property("RFC", "8765 §6.3.1")]
        public async Task A_Push_Of_16382_Octets_Is_Read()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s);

            // The control of the case above: one octet less, and an A record
            // behind it to show the message was read.
            var push = Push(Change(Whole(Name),  10,           RawDnsClass.IN, 300, new Byte[16_382 - 16 - Whole(Name).Length - 10 - 2 - 10 - 4]),
                            Change(ToFirstOwner, RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1")));

            Assert.That(push.Length, Is.EqualTo(16_382));

            await s.Connection!.SendAsync(push);

            Assert.That(await Eventually(() => Addresses(subscription).Length == 1), Is.True,
                        "a PUSH of 16,382 octets is within the limit (§6.3.1)");

        }

        #endregion

        #region Lifetime

        [Test]
        public async Task Disposing_A_Push_Client_Twice_Does_No_Harm()
        {

            await using var s = NewSession();

            await s.Push.DisposeAsync();

            Assert.That(async () => await s.Push.DisposeAsync(), Throws.Nothing,
                        "DisposeAsync may be called more than once; the calls after the first do nothing (IAsyncDisposable)");

        }


        [Test]
        public async Task A_Disposed_Push_Client_Lets_Go_Of_Its_DNS_Client()
        {

            await using var s = NewSession();

            await Subscribed(s);

            await s.Push.DisposeAsync();

            DNSPushClient? again = null;

            try
            {
                Assert.That(() => again = new DNSPushClient(s.Client), Throws.Nothing,
                            "DisposeAsync lets go of the DNS client, which goes on (DNSPushClient.DisposeAsync): it may get a DNS Push client again");
            }
            finally
            {
                if (again is not null)
                    await again.DisposeAsync();
            }

        }

        #endregion


        #region A subscription is an active operation

        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3; 8765 §6.4")]
        public async Task A_Subscription_Keeps_Its_Session_Active_Until_It_Is_Unsubscribed()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

            var meanwhile = await s.Connection!.ReceiveAsync(TimeSpan.FromMilliseconds(2500));

            Assert.That(meanwhile.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"a subscription is a long-lived operation: while it is active, the inactivity timer remains cleared (RFC 8490 §6.3) — this was {meanwhile}");

            await subscription.DisposeAsync();

            var raw = await s.Connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(raw!).PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));

            var (end, _) = await s.Connection.ReceiveEndAsync(TimeSpan.FromSeconds(4));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"after its UNSUBSCRIBE nothing is in progress, and the client closes the session at its inactivity timeout (RFC 8490 §6.4.1) — this was {end}");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3; 8765 §6.2.2")]
        public async Task A_Refused_Subscribe_Leaves_Its_Session_Inactive()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

            // REFUSED, and not to be asked again for a minute.
            await s.Connection!.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [RawDsoTlv.RetryDelay(60_000)], QR: true, RCode: REFUSED));

            Assert.That((await subscribing.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Waiting));

            var (end, _) = await s.Connection.ReceiveEndAsync(TimeSpan.FromSeconds(4));

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"a refused SUBSCRIBE starts no long-lived operation: the session is inactive, and closed at its inactivity timeout (RFC 8490 §6.3, §6.4.1) — this was {end}");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3")]
        public async Task A_Subscribe_Awaiting_Its_Response_Keeps_Its_Session_Active()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

            var meanwhile   = await s.Connection!.ReceiveAsync(TimeSpan.FromMilliseconds(2500));

            Assert.That(meanwhile.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"for as long as the client has an outstanding operation in progress, the inactivity timer remains cleared (RFC 8490 §6.3) — this was {meanwhile}");

            await s.Connection.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            Assert.That((await subscribing.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed),
                        "and the late response is taken");

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.5.1")]
        public async Task A_Subscribe_Awaiting_Its_Response_Does_Not_Hold_Back_The_Keepalive()
        {

            await using var s = NewSession();

            var subscribing = s.Push.SubscribeAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);
            var subscribe   = await ReadSubscribe(s, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

            var raw         = await s.Connection!.ReceiveMessageAsync(TimeSpan.FromSeconds(14));

            Assert.That(raw, Is.Not.Null,
                        "if the keepalive interval elapses without any DNS messages being sent or received, the client MUST ... send a DSO Keepalive message (RFC 8490 §6.5.1) — an unanswered SUBSCRIBE is no message received");

            var keepalive   = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));
                Assert.That(keepalive.MessageId,        Is.Not.Zero.And.Not.EqualTo(subscribe.MessageId));
            });

            await s.Connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId, [RawDsoTlv.Keepalive(UInt32.MaxValue, 10_000)], QR: true));
            await s.Connection.SendAsync(RawDsoMessage.Build(subscribe.MessageId, [], QR: true, RCode: NOERROR));

            Assert.That((await subscribing.WaitAsync(Step)).State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

        }

        #endregion


        #region RECONFIRM

        [Test]
        [Property("RFC", "8765 §6.5")]
        public async Task Without_A_Session_A_Reconfirm_Is_Not_Sent()
        {

            await using var s = NewSession();

            var sent = await s.Push.ReconfirmAsync(new A(DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("192.0.2.1")));

            Assert.Multiple(() => {
                Assert.That(sent,                         Is.False, "a RECONFIRM goes out only on an established session");
                Assert.That(s.Server.ConnectionsAccepted, Is.Zero,  "and none is opened for it");
            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3; 8765 §6.5")]
        public async Task A_Reconfirm_Resets_The_Inactivity_Timer()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s, InactivityMs: 3_000, KeepaliveMs: 3_600_000);

            await subscription.DisposeAsync();

            var raw = await s.Connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(raw!).PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));

            Assert.That((await s.Connection.ReceiveAsync(TimeSpan.FromSeconds(2))).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            var reconfirmed = DateTime.UtcNow;

            Assert.That(await s.Push.ReconfirmAsync(new A(DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("192.0.2.1"))),
                        Is.True);

            raw = await s.Connection.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(raw!).PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Reconfirm));

            var (end, _) = await s.Connection.ReceiveEndAsync(TimeSpan.FromSeconds(6));
            var after    = DateTime.UtcNow - reconfirmed;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed), $"the session is closed at its inactivity timeout — {end}");

                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(2.4)),
                            $"counted from the RECONFIRM: the generation of any complete DNS message resets both timers (RFC 8490 §6.3) — it came {after.TotalSeconds:F1} s after it");

            });

        }


        [Test]
        [Category(TestCategories.Slow)]
        [Property("RFC", "8490 §6.3; 8765 §6")]
        public async Task A_Push_After_Unsubscribe_Resets_The_Inactivity_Timer()
        {

            await using var s = NewSession();

            var (subscription, _) = await Subscribed(s, InactivityMs: 3_000, KeepaliveMs: 3_600_000);

            await subscription.DisposeAsync();

            var raw = await s.Connection!.ReceiveMessageAsync(Step);

            Assert.That(raw, Is.Not.Null);
            Assert.That(RawDsoMessage.Parse(raw!).PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Unsubscribe));

            Assert.That((await s.Connection.ReceiveAsync(TimeSpan.FromSeconds(2))).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut));

            // A PUSH that was in flight: silently ignored (RFC 8765 §6), but a
            // complete DNS message all the same.
            await s.Connection.SendAsync(Push(Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.9"))));

            var pushed   = DateTime.UtcNow;

            var (end, _) = await s.Connection.ReceiveEndAsync(TimeSpan.FromSeconds(6));
            var after    = DateTime.UtcNow - pushed;

            Assert.Multiple(() => {

                Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed), $"the session is closed at its inactivity timeout — {end}");

                Assert.That(after, Is.GreaterThan(TimeSpan.FromSeconds(2.4)),
                            $"counted from the PUSH: the reception of any complete DNS message resets both timers (RFC 8490 §6.3) — it came {after.TotalSeconds:F1} s after it");

            });

        }

        #endregion


    }

}
