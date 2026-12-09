using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests;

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
    private const Byte REFUSED  = 5;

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
    /// Keepalive that establishes the session on the way (RFC 8490 §5.1).
    /// </summary>
    private static async Task<RawDsoMessage> ReadSubscribe(Session S)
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
                await S.Connection.SendAsync(RawDsoMessage.Build(message.MessageId, [RawDsoTlv.Keepalive(60_000, 60_000)], QR: true));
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
                                                                                                      String   Of = Name)
    {

        var subscribing = S.Push.SubscribeAsync(DNSServiceName.Parse(Of), DNSResourceRecordTypes.A);
        var subscribe   = await ReadSubscribe(S);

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

        // Another name, another type, and the two that match: an A record and
        // a CNAME, which matches a subscription of any type.
        await s.Connection!.SendAsync(Push(Change(Whole(Other), RawDnsType.A,     RawDnsClass.IN, 300, IPv4("192.0.2.66")),
                                           Change(Whole(Name),  RawDnsType.TXT,   RawDnsClass.IN, 300, [4, (Byte) 't', (Byte) 'e', (Byte) 'x', (Byte) 't']),
                                           Change(Whole(Name),  RawDnsType.A,     RawDnsClass.IN, 300, IPv4("192.0.2.1")),
                                           Change(Whole(Name),  RawDnsType.CNAME, RawDnsClass.IN, 300, Whole("target.example."))));

        Assert.That(await Eventually(() => subscription.Records.Count == 2), Is.True,
                    $"the client MUST validate that the records being added correspond with at least one currently active subscription (§6.3.1) — it has {String.Join(", ", subscription.Records)}");

        Assert.Multiple(async () => {

            Assert.That(Addresses(subscription), Is.EqualTo(new[] { "192.0.2.1" }));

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
                         .SetName("A_Fatal_Push_Aborts(a message of 16,383 octets, §6.3.1)")
                         .SetCategory(TestCategories.KnownIssue);  // finding 114

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2222, new RawDsoTlv(RawDsoType.Push, Change(Whole(Name), RawDnsType.A, RawDnsClass.IN, 300, IPv4("192.0.2.1"))))))
                         .SetName("A_Fatal_Push_Aborts(a PUSH with a MESSAGE ID, §6.3.1)");

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2223, RawDsoTlv.Subscribe(Name, RawDnsType.A))))
                         .SetName("A_Fatal_Push_Aborts(a SUBSCRIBE from the server, §6.2)")
                         .SetCategory(TestCategories.KnownIssue);  // finding 115

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(1))))
                         .SetName("A_Fatal_Push_Aborts(an UNSUBSCRIBE from the server, §6.4)");

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2224, RawDsoTlv.Unsubscribe(1))))
                         .SetName("A_Fatal_Push_Aborts(an UNSUBSCRIBE request from the server, §6.4)")
                         .SetCategory(TestCategories.KnownIssue);  // finding 115

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Request(0x2225, RawDsoTlv.Reconfirm(Name, RawDnsType.A, RawDnsClass.IN, IPv4("192.0.2.1")))))
                         .SetName("A_Fatal_Push_Aborts(a RECONFIRM request from the server, §6.5)")
                         .SetCategory(TestCategories.KnownIssue);  // finding 115

        yield return new TestCaseData((Func<Byte[]>) (() => RawDsoMessage.Unidirectional(RawDsoTlv.Reconfirm(Name, RawDnsType.A, RawDnsClass.IN, IPv4("192.0.2.1")))))
                         .SetName("A_Fatal_Push_Aborts(a RECONFIRM from the server, §6.5)");

    }

    [TestCaseSource(nameof(FatalPushes))]
    [Property("RFC", "8765 §6.2, §6.3, §6.3.1, §6.4, §6.5")]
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

}
