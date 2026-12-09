using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests;

/// <summary>
/// DNS Push Notifications (RFC 8765) on Hermod's server, over TLS as §5
/// requires: SUBSCRIBE, PUSH and UNSUBSCRIBE built and read by the suite,
/// and the zone changed under a subscription to see what is pushed. A PUSH
/// is judged by what it does to a client's copy of the answer set, so that
/// a removal may come one record at a time or as a collective one.
/// </summary>
[TestFixture]
[Property("RFC", "8765")]
public class DnsPushServerTests
{

    private static readonly TimeSpan Answer   = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

    private const Byte NOERROR  = 0;
    private const Byte NOTAUTH  = 9;

    private const UInt16 TypeANY = 255;

    private static readonly String Multi = ZoneFixtures.MultiName;
    private static readonly String AName = ZoneFixtures.AName;


    #region Helpers

    private sealed record PushServer(HermodServerFixture Fixture, InMemoryDNSZone Zone) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
            => Fixture.DisposeAsync();
    }

    private static async Task<PushServer> Start(Boolean   PushOverTcp        = false,
                                                TimeSpan? InactivityTimeout  = null)
    {

        var zone    = ZoneFixtures.CreateStandardZone();

        var fixture = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                               EnableTls             = true,
                                                               Zone                  = zone,
                                                               DNSPushOverTCP        = PushOverTcp,
                                                               DSOInactivityTimeout  = InactivityTimeout
                                                           });

        return new PushServer(fixture, zone);

    }

    private static Task<RawStreamConnection> ConnectTls(PushServer Server)
        => RawStreamConnection.ConnectAsync(Server.Fixture.TlsPort, Tls: true);

    private static async Task<RawDsoMessage?> Next(RawStreamConnection Connection, TimeSpan Timeout)
    {
        var raw = await Connection.ReceiveMessageAsync(Timeout);
        return raw is null ? null : RawDsoMessage.Parse(raw);
    }

    /// <summary>
    /// Send a SUBSCRIBE and read its response: the first message back.
    /// </summary>
    private static async Task<RawDsoMessage> Subscribe(RawStreamConnection  Connection,
                                                       UInt16               MessageId,
                                                       String               Name,
                                                       UInt16               Type)
    {

        Assert.That(await Connection.SendAsync(RawDsoMessage.Request(MessageId, RawDsoTlv.Subscribe(Name, Type))), Is.True);

        var response = await Next(Connection, Answer);

        Assert.That(response, Is.Not.Null, $"the SUBSCRIBE of {Name} is answered");

        return response!;

    }

    /// <summary>
    /// The next PUSH, checked as §6.3.1 lays it out, or null if none came.
    /// </summary>
    private static async Task<IReadOnlyList<RawPushChange>?> NextPush(RawStreamConnection  Connection,
                                                                      TimeSpan?            Timeout = null)
    {

        var push = await Next(Connection, Timeout ?? Answer);

        if (push is null)
            return null;

        Assert.Multiple(() => {
            Assert.That(push.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push), $"a PUSH, not {push}");
            Assert.That(push.MessageId,        Is.Zero,  "a PUSH is unidirectional: its MESSAGE ID MUST be zero (§6.3.1)");
            Assert.That(push.QR,               Is.False);
            Assert.That(new[] { push.QdCount, push.AnCount, push.NsCount, push.ArCount }, Is.All.Zero,
                        "the four count fields must be zero (§6.3.1)");
        });

        Assert.That(push.Wire.Length, Is.LessThanOrEqualTo(16_382),
                    "servers MUST NOT generate PUSH messages larger than 16,382 bytes (§6.3.1)");

        var changes = push.PushChanges();

        Assert.That(changes, Is.Not.Empty, "a PUSH Message MUST contain at least one change notification (§6.3.1)");

        foreach (var change in changes)
        {
            if (change.Ttl == RawPushChange.RemoveCollective)
                Assert.That(change.RData, Is.Empty, "for collective remove notifications, RDLEN MUST be zero (§6.3.1)");
            else
                Assert.That(change.Type == TypeANY || change.Class == RawDnsClass.ANY, Is.False,
                            $"type and class MUST NOT be 255 in an add or a single remove (§6.3.1): {change}");
        }

        return changes;

    }

    /// <summary>
    /// A client's copy of the answer set, as type and RDATA, with the changes
    /// of a PUSH applied the way §6.3.1 says they are.
    /// </summary>
    private sealed class AnswerSet
    {

        private readonly HashSet<(UInt16 Type, String RData)> records = [];

        public IReadOnlyCollection<(UInt16 Type, String RData)> Records
            => records;

        public void Apply(IEnumerable<RawPushChange> Changes, String Name)
        {
            foreach (var change in Changes)
            {

                Assert.That(change.Name.Canonical, Is.EqualTo(Name.TrimEnd('.').ToLowerInvariant()),
                            $"a change for the subscribed name only: {change}");

                Assert.That(change.Class, Is.EqualTo(RawDnsClass.IN).Or.EqualTo(RawDnsClass.ANY));

                if (change.IsAdd)
                    records.Add((change.Type, Convert.ToHexString(change.RData)));

                else if (change.Ttl == RawPushChange.RemoveOne)
                    records.Remove((change.Type, Convert.ToHexString(change.RData)));

                else if (change.Ttl == RawPushChange.RemoveCollective)
                    records.RemoveWhere(record => change.Class == RawDnsClass.ANY ||
                                                  change.Type  == TypeANY         ||
                                                  record.Type  == change.Type);

                else
                    Assert.Fail($"a TTL between 2^31 and 0xFFFFFFFD is neither an add nor a remove (§6.3.1): {change}");

            }
        }

    }

    private static String A(String Address)
        => Convert.ToHexString(System.Net.IPAddress.Parse(Address).GetAddressBytes());

    private static A ARecord(String Name, String Address)
        => new (DomainName.Parse(Name), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, IPv4Address.Parse(Address));

    /// <summary>
    /// A session with a subscription to every A record of <see cref="Multi"/>,
    /// and the answer set its initial PUSH holds.
    /// </summary>
    private static async Task<(RawStreamConnection Connection, AnswerSet Set)> SubscribedToMulti(PushServer Server)
    {

        var connection = await ConnectTls(Server);
        var response   = await Subscribe(connection, 0x4001, Multi, RawDnsType.A);

        Assert.That(response.RCode, Is.EqualTo(NOERROR));

        var set     = new AnswerSet();
        var initial = await NextPush(connection);

        Assert.That(initial, Is.Not.Null, "an initial PUSH, the answer set being non-empty (§6.3)");

        set.Apply(initial!, Multi);

        return (connection, set);

    }

    private static async Task AssertForciblyAborted(RawStreamConnection Connection, String Because)
    {

        var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

        Assert.Multiple(() => {
            Assert.That(before,      Is.Empty, $"{Because}: nothing is answered");
            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                        $"{Because}: the connection is forcibly aborted, a TCP RST (RFC 8490 §5.3) — this was {end}");
        });

    }

    /// <summary>
    /// The session goes on: a Keepalive request is answered.
    /// </summary>
    private static async Task AssertSessionGoesOn(RawStreamConnection Connection, String Because)
    {

        Assert.That(await Connection.SendAsync(RawDsoMessage.Request(0x4E4E, RawDsoTlv.Keepalive(15_000, 15_000))), Is.True, Because);

        var answer = await Next(Connection, Answer);

        Assert.That(answer,           Is.Not.Null, $"{Because}: the session still answers");
        Assert.That(answer!.MessageId, Is.EqualTo(0x4E4E), $"{Because}: the next message is the Keepalive response, not {answer}");

    }

    #endregion


    #region SUBSCRIBE

    [Test]
    [Property("RFC", "8765 §6.2.1, §6.2.2, §6.3, §6.3.1")]
    public async Task A_Subscribe_Is_Answered_And_Followed_By_The_Records_There_Are()
    {

        await using var server     = await Start();
        await using var connection = await ConnectTls(server);

        var response = await Subscribe(connection, 0x4001, Multi, RawDnsType.A);

        Assert.Multiple(() => {

            Assert.That(response.QR,        Is.True);
            Assert.That(response.Opcode,    Is.EqualTo(RawDsoMessage.DSOOpcode));
            Assert.That(response.MessageId, Is.EqualTo(0x4001), "in the SUBSCRIBE response, the server MUST echo back the MESSAGE ID value unchanged (§6.2.1)");
            Assert.That(response.RCode,     Is.EqualTo(NOERROR));

            Assert.That(new[] { response.QdCount, response.AnCount, response.NsCount, response.ArCount }, Is.All.Zero,
                        "the four count fields must be zero (§6.2.2)");

            Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.No.Member(RawDsoType.Subscribe),
                        "a SUBSCRIBE response message MUST NOT include a SUBSCRIBE TLV (§6.2.2)");

        });

        var initial = await NextPush(connection);

        Assert.That(initial, Is.Not.Null,
                    "the answer set was non-empty: an initial PUSH message will be sent immediately following the SUBSCRIBE Response (§6.3)");

        var set = new AnswerSet();
        set.Apply(initial!, Multi);

        Assert.That(set.Records, Is.EquivalentTo(ZoneFixtures.MultiAddresses.Select(address => (RawDnsType.A, A(address)))),
                    "the PUSH adds the three A records the name has");

    }


    [Test]
    [Property("RFC", "8765 §6.3, §6.3.1")]
    public async Task A_Record_Added_Later_Is_Pushed()
    {

        await using var server = await Start();

        var (connection, set) = await SubscribedToMulti(server);

        await using var _ = connection;

        server.Zone.Add(ARecord(Multi, "192.0.2.13"));

        var changes = await NextPush(connection);

        Assert.That(changes, Is.Not.Null, "a change to the answer set is communicated in a subsequent PUSH message (§6.3)");

        set.Apply(changes!, Multi);

        Assert.That(set.Records, Is.EquivalentTo(ZoneFixtures.MultiAddresses.Append("192.0.2.13").Select(address => (RawDnsType.A, A(address)))));

    }


    [Test]
    [Property("RFC", "8765 §6.3, §6.3.1")]
    public async Task Records_Removed_Later_Are_Pushed_As_Removals()
    {

        await using var server = await Start();

        var (connection, set) = await SubscribedToMulti(server);

        await using var _ = connection;

        server.Zone.Remove(DNSServiceName.Parse(Multi), DNSResourceRecordTypes.A);

        var changes = await NextPush(connection);

        Assert.That(changes, Is.Not.Null, "the removal is pushed (§6.3)");

        set.Apply(changes!, Multi);

        Assert.That(set.Records, Is.Empty, "and leaves the client's copy of the answer set empty");

    }


    [Test]
    [Property("RFC", "8765 §6.2.1, §6.3")]
    public async Task A_Name_Without_Records_Is_Subscribed_And_Pushed_When_It_Gets_One()
    {

        await using var server     = await Start();
        await using var connection = await ConnectTls(server);

        const String Later = "later.conformance.test.";

        var response = await Subscribe(connection, 0x4002, Later, RawDnsType.A);

        Assert.That(response.RCode, Is.EqualTo(NOERROR),
                    "the server MUST NOT return NXDOMAIN, and MUST accept the request (§6.2.1)");

        Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                    "no initial PUSH for an empty answer set (§6.3)");

        server.Zone.Add(ARecord(Later, "192.0.2.77"));

        var changes = await NextPush(connection);

        Assert.That(changes, Is.Not.Null, "the server MUST send Push Notifications if and when matching records are found in the future (§6.2.1)");

        var set = new AnswerSet();
        set.Apply(changes!, Later);

        Assert.That(set.Records, Is.EquivalentTo(new[] { (RawDnsType.A, A("192.0.2.77")) }));

    }


    [Test]
    [Property("RFC", "8765 §6.2.1")]
    public async Task A_Subscription_Of_Type_ANY_Gets_Every_Change()
    {

        await using var server     = await Start();
        await using var connection = await ConnectTls(server);

        var response = await Subscribe(connection, 0x4003, AName, TypeANY);

        Assert.That(response.RCode, Is.EqualTo(NOERROR));

        var set     = new AnswerSet();
        var initial = await NextPush(connection);

        Assert.That(initial, Is.Not.Null);
        set.Apply(initial!, AName);

        server.Zone.Add(new TXT(DomainName.Parse(AName), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, "pushed"));

        var changes = await NextPush(connection);

        Assert.That(changes, Is.Not.Null,
                    "the server MUST send Push Notification Updates for ALL record changes that match the subscription (§6.2.1)");

        set.Apply(changes!, AName);

        Assert.That(set.Records.Select(record => record.Type), Is.EquivalentTo(new[] { RawDnsType.A, RawDnsType.TXT }),
                    "the A record the name had, and the TXT record it got");

    }


    [Test]
    [Property("RFC", "8765 §6.2.2")]
    public async Task A_Name_Outside_The_Zone_Is_NOTAUTH()
    {

        await using var server     = await Start();
        await using var connection = await ConnectTls(server);

        var response = await Subscribe(connection, 0x4004, "elsewhere.example.", RawDnsType.A);

        Assert.That(response.RCode, Is.EqualTo(NOTAUTH), "NOTAUTH: the server is not authoritative for the requested name (§6.2.2)");

    }


    [Test]
    [Property("RFC", "8765 §5, §7")]
    public async Task No_Subscription_Over_Plain_TCP()
    {

        await using var server = await Start();
        await using var plain  = await RawStreamConnection.ConnectAsync(server.Fixture.TcpPort);

        var refused = await Subscribe(plain, 0x4005, Multi, RawDnsType.A);

        Assert.Multiple(async () => {

            Assert.That(refused.RCode, Is.Not.EqualTo(NOERROR),
                        "TLS is REQUIRED for every connection between a client subscriber and server (§5)");

            Assert.That((await plain.ReceiveAsync(Silence)).Outcome, Is.Not.EqualTo(RawStreamOutcome.Message),
                        "and nothing is pushed");

        });

        // The control: a server told to serve DNS Push over TCP subscribes.
        await using var permissive = await Start(PushOverTcp: true);
        await using var tcp        = await RawStreamConnection.ConnectAsync(permissive.Fixture.TcpPort);

        Assert.That((await Subscribe(tcp, 0x4006, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR),
                    "the same SUBSCRIBE over TCP to a server told to allow it");

    }


    [Test]
    [Property("RFC", "8765 §6.2.1")]
    public async Task A_Duplicate_Subscription_Aborts()
    {

        await using var server = await Start();

        var (connection, _) = await SubscribedToMulti(server);

        await using var _c = connection;

        // The same name, type and class, in other letters (RFC 20 case insensitivity).
        Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4007, RawDsoTlv.Subscribe(Multi.ToUpperInvariant(), RawDnsType.A))), Is.True);

        await AssertForciblyAborted(connection,
                                    "a SUBSCRIBE that duplicates the name, type and class of an active subscription (§6.2.1)");

    }

    #endregion


    #region UNSUBSCRIBE

    [Test]
    [Property("RFC", "8765 §6.4, §6.4.1")]
    public async Task Unsubscribe_Ends_The_Pushes()
    {

        await using var server = await Start();

        var (connection, set) = await SubscribedToMulti(server);

        await using var _ = connection;

        // While subscribed, a change is pushed: the control.
        server.Zone.Add(ARecord(Multi, "192.0.2.13"));
        Assert.That(await NextPush(connection), Is.Not.Null, "a change while subscribed is pushed");

        Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x4001))), Is.True);

        // A Keepalive exchanged behind it: the server has read the UNSUBSCRIBE
        // before the zone changes, so no PUSH can be "in flight" as §6 allows,
        // and no response to the UNSUBSCRIBE came before the Keepalive's.
        await AssertSessionGoesOn(connection, "there is no server response to an UNSUBSCRIBE message (§6.4.1), and it ends the subscription, not the session");

        server.Zone.Add(ARecord(Multi, "192.0.2.14"));

        var next = await connection.ReceiveAsync(Silence);

        Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                    $"after receipt of the UNSUBSCRIBE message, the SUBSCRIBE request is no longer active (§6.4.1) — this was {next}");

    }


    [Test]
    [Property("RFC", "8765 §6.4.1")]
    public async Task An_Unsubscribe_Matching_No_Subscription_Is_Ignored()
    {

        await using var server = await Start();

        var (connection, _) = await SubscribedToMulti(server);

        await using var _c = connection;

        Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x7777))), Is.True);

        await AssertSessionGoesOn(connection,
                                  "servers MUST silently ignore UNSUBSCRIBE messages that do not match any currently active subscription (§6.4.1)");

        server.Zone.Add(ARecord(Multi, "192.0.2.13"));

        Assert.That(await NextPush(connection), Is.Not.Null, "and the subscription that is active stays so");

    }

    #endregion


    #region Messages a client never sends

    [Test]
    [Property("RFC", "8490 §5.4.1, 8765 §6.4.1")]
    public async Task An_Unsubscribe_With_A_Message_Id_Aborts()
    {

        await using var server = await Start();

        var (connection, _) = await SubscribedToMulti(server);

        await using var _c = connection;

        Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4008, RawDsoTlv.Unsubscribe(0x4001))), Is.True);

        await AssertForciblyAborted(connection,
                                    "an UNSUBSCRIBE is unidirectional, its MESSAGE ID MUST be zero (8765 §6.4.1); one that is not is malformed (8490 §5.4.1)");

    }


    [TestCase(RawDsoType.Subscribe,   TestName = "A_Response_From_The_Client_Aborts(SUBSCRIBE)")]
    [TestCase(RawDsoType.Unsubscribe, TestName = "A_Response_From_The_Client_Aborts(UNSUBSCRIBE)")]
    [TestCase(RawDsoType.Reconfirm,   TestName = "A_Response_From_The_Client_Aborts(RECONFIRM)")]
    [Property("RFC", "8765 §6.2, §6.4, §6.5")]
    public async Task A_Response_From_The_Client_Aborts(UInt16 Type)
    {

        await using var server = await Start();

        var (connection, _) = await SubscribedToMulti(server);

        await using var _c = connection;

        var tlv = Type switch {
                      RawDsoType.Subscribe    => RawDsoTlv.Subscribe(AName, RawDnsType.A),
                      RawDsoType.Unsubscribe  => RawDsoTlv.Unsubscribe(0x4001),
                      _                       => RawDsoTlv.Reconfirm(AName, RawDnsType.A, RawDnsClass.IN, [192, 0, 2, 1])
                  };

        Assert.That(await connection.SendAsync(RawDsoMessage.Build(0x4001, [tlv], QR: true)), Is.True);

        await AssertForciblyAborted(connection, $"a {tlv} sent with the QR bit set, indicating that it is a response");

    }


    [Test]
    [Property("RFC", "8765 §6.3")]
    public async Task A_Push_From_The_Client_Aborts()
    {

        await using var server = await Start();

        var (connection, _) = await SubscribedToMulti(server);

        await using var _c = connection;

        // One change notification: an A record added at a.conformance.test.
        var change = new RawDnsWriter().Name(AName).ToArray()
                         .Concat(new Byte[] { 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 1 })
                         .ToArray();

        Assert.That(await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, change))), Is.True);

        await AssertForciblyAborted(connection, "a client MUST NOT send a PUSH message (§6.3)");

    }

    #endregion


    #region A subscription is an active operation

    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.2, §6.4.1, 8765 §6.2.1")]
    public async Task A_Subscription_Keeps_The_Session_From_Being_Inactive()
    {

        await using var server     = await Start(InactivityTimeout: TimeSpan.FromSeconds(1));
        await using var connection = await ConnectTls(server);

        // The session's inactivity timeout is the server's one second ...
        Assert.That(await connection.SendAsync(RawDsoMessage.Request(0x4009, RawDsoTlv.Keepalive(1_000, 15_000))), Is.True);

        var keepalive = await Next(connection, Answer);

        Assert.That(keepalive?.PrimaryTlv?.U32At(0), Is.EqualTo(1_000u), "the server grants an inactivity timeout of one second");

        // ... but an active long-lived operation means the session is not
        // inactive: no abort at five seconds, where a client that was would be
        // counted delinquent.
        Assert.That((await Subscribe(connection, 0x400A, Multi, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
        Assert.That(await NextPush(connection), Is.Not.Null);

        var (end, _) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(7));

        Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                    $"an operation being active on a DSO Session includes an active long-lived operation (8490 §6.2): the session is not ended — this was {end}");

        await AssertSessionGoesOn(connection, "seven seconds after the subscription");

    }

    #endregion

}
