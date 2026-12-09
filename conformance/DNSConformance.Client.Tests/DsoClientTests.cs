using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests;

/// <summary>
/// DNS Stateful Operations (RFC 8490) on Hermod's TCP client, against a
/// server the test plays message by message: what the client sends is read
/// octet for octet, what it is sent is built by the suite, and how it ends a
/// connection is told by TCP — a FIN when it closes gracefully, an RST when
/// it forcibly aborts (§5.3).
/// </summary>
[TestFixture]
[Property("RFC", "8490")]
public class DsoClientTests
{

    private static readonly TimeSpan Step     = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Silence  = TimeSpan.FromMilliseconds(1500);

    private static readonly DNSResourceRecordTypes[] TypeA = [ DNSResourceRecordTypes.A ];

    private const Byte NOERROR    = 0;
    private const Byte NOTIMP     = 4;
    private const Byte DSOTYPENI  = 11;

    private const UInt16 EdnsTcpKeepaliveCode = 11;


    #region Helpers

    private static DNSTCPClient ClientOf(ScriptedDsoServer Server)

        => new (IPv4Address.Localhost,
                Port:          IPPort.Parse((UInt16) Server.Port),
                QueryTimeout:  Step);

    /// <summary>
    /// A session the client asked for, as far as the server's side: the
    /// connection, the Keepalive request read from it, and the client's wait.
    /// </summary>
    private sealed record Asked(RawStreamConnection            Connection,
                                RawDsoMessage                  Request,
                                Task<DSOEstablishment>         Establishing);

    private static async Task<Asked> Ask(ScriptedDsoServer  Server,
                                         DNSTCPClient       Client,
                                         TimeSpan?          InactivityTimeout = null,
                                         TimeSpan?          KeepaliveInterval = null)
    {

        var establishing = Client.EstablishDSOAsync(InactivityTimeout, KeepaliveInterval);

        var connection   = await Server.NextConnectionAsync(Step);
        Assert.That(connection, Is.Not.Null, "the client connects to establish a session");

        var raw          = await connection!.ReceiveMessageAsync(Step);
        Assert.That(raw, Is.Not.Null, "and sends a message");
        Assert.That(RawDsoMessage.IsDso(raw!), Is.True, "a DSO message (OPCODE 6)");

        return new Asked(connection, RawDsoMessage.Parse(raw!), establishing);

    }

    private static Task<Boolean> Grant(Asked                    Asked,
                                       UInt32                   InactivityMs,
                                       UInt32                   KeepaliveMs,
                                       params RawDsoTlv[]       Extra)

        => Asked.Connection.SendAsync(RawDsoMessage.Build(Asked.Request.MessageId,
                                                          [RawDsoTlv.Keepalive(InactivityMs, KeepaliveMs), .. Extra],
                                                          QR: true));

    /// <summary>
    /// A session established with the given timeouts, the server's side of it.
    /// </summary>
    private static async Task<RawStreamConnection> Established(ScriptedDsoServer  Server,
                                                               DNSTCPClient       Client,
                                                               UInt32             InactivityMs = 60_000,
                                                               UInt32             KeepaliveMs  = 60_000)
    {

        var asked = await Ask(Server, Client);

        await Grant(asked, InactivityMs, KeepaliveMs);

        var result = await asked.Establishing.WaitAsync(Step);

        Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established), "the session is established");

        return asked.Connection;

    }

    /// <summary>
    /// The client forcibly aborted the connection (§5.3.1): an RST, with
    /// nothing sent before it.
    /// </summary>
    private static async Task AssertClientAborts(RawStreamConnection  Connection,
                                                 String               Because)
    {

        var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

        Assert.Multiple(() => {

            Assert.That(before, Is.Empty, $"{Because}: the client answers nothing");

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                        $"{Because}: the client MUST forcibly abort the connection, which §5.3 says is a TCP RST — this was {end}");

        });

    }

    /// <summary>
    /// Ask a query and answer it as the server; the query the server read.
    /// </summary>
    private static async Task<RawDnsMessage> QueryAnswered(DNSTCPClient         Client,
                                                           RawStreamConnection  Connection,
                                                           Byte[]?              OptRecord = null)
    {

        var query = Client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);

        var raw   = await Connection.ReceiveMessageAsync(Step);

        Assert.That(raw, Is.Not.Null, "the query reaches the server on the same connection");
        Assert.That(RawDsoMessage.IsDso(raw!), Is.False, "as an ordinary query");

        await Connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!, OptRecord));

        if (OptRecord is null)
        {
            var info = await query;
            Assert.That(info.Answers, Is.Not.Empty, "and is answered");
        }
        else
        {
            try { await query; } catch { }
        }

        return RawDnsReader.Parse(raw!);

    }

    private static Boolean CarriesEdnsTcpKeepalive(RawDnsMessage Query)
        => Query.Edns?.Options.Any(option => option.Code == EdnsTcpKeepaliveCode) == true;

    #endregion


    #region Establishing a session

    [Test]
    [Property("RFC", "8490 §5.1, §5.4, §5.4.1, §7.1")]
    public async Task The_Keepalive_That_Establishes_A_Session_Is_As_DSO_Says()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var asked   = await Ask(server, client, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30));
        var request = asked.Request;

        Assert.Multiple(() => {

            Assert.That(request.QR,         Is.False,  "a request has QR zero (§5.4.1)");
            Assert.That(request.MessageId,  Is.Not.Zero, "a DSO request has a nonzero MESSAGE ID (§5.4.1, §7.1)");
            Assert.That(request.Z,          Is.Zero,   "the Z bits are zero on transmission (§5.4.1)");
            Assert.That(request.RCode,      Is.Zero);

            Assert.That(new[] { request.QdCount, request.AnCount, request.NsCount, request.ArCount },
                        Is.All.Zero, "the four counts MUST be zero on transmission (§5.4)");

            Assert.That(request.PrimaryTlv?.Type,        Is.EqualTo(RawDsoType.Keepalive), "the Primary TLV is the Keepalive (§5.2, §7.1)");
            Assert.That(request.PrimaryTlv?.Data.Length, Is.EqualTo(8));
            Assert.That(request.PrimaryTlv!.U32At(0),    Is.EqualTo(20_000), "the inactivity timeout asked for, in milliseconds");
            Assert.That(request.PrimaryTlv!.U32At(4),    Is.EqualTo(30_000), "the keepalive interval asked for");

        });

        // The server decides, and the client "MUST respect" what it grants (§7.1).
        await Grant(asked, 40_000, 3_600_000);

        var result = await asked.Establishing.WaitAsync(Step);

        Assert.Multiple(() => {
            Assert.That(result.Result,               Is.EqualTo(DSOEstablishmentResults.Established));
            Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(40)), "the inactivity timeout the server granted");
            Assert.That(client.DSOKeepaliveInterval, Is.EqualTo(TimeSpan.FromHours(1)),    "the keepalive interval the server granted");
        });

    }


    [Test]
    [Property("RFC", "8490 §5.1.1")]
    public async Task After_NOTIMP_No_DSO_Message_Goes_Out_On_That_Connection()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var asked = await Ask(server, client);

        await asked.Connection.SendAsync(RawDsoMessage.Build(asked.Request.MessageId, [], QR: true, RCode: NOTIMP));

        var result = await asked.Establishing.WaitAsync(Step);

        Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.NotSupported),
                    "NOTIMP: the client MUST assume that the server does not implement DSO at all (§5.1.1)");

        // "the client is permitted to continue sending DNS messages on that
        // connection but MUST NOT issue further DSO messages on that connection".
        await QueryAnswered(client, asked.Connection);

        var again = await client.EstablishDSOAsync().WaitAsync(Step);
        var next  = await asked.Connection.ReceiveAsync(Silence);

        Assert.Multiple(() => {
            Assert.That(next.Outcome,               Is.Not.EqualTo(RawStreamOutcome.Message), "no further DSO message on that connection");
            Assert.That(again.IsEstablished,        Is.False);
            Assert.That(server.ConnectionsAccepted, Is.EqualTo(1), "and none on another");
        });

    }


    [TestCase(10_000u, true,  TestName = "A_Keepalive_Interval_Below_Ten_Seconds_Aborts(10000 ms is accepted)")]
    [TestCase( 9_999u, false, TestName = "A_Keepalive_Interval_Below_Ten_Seconds_Aborts(9999 ms aborts)")]
    [Property("RFC", "8490 §6.5.2, §7.1")]
    public async Task A_Keepalive_Interval_Below_Ten_Seconds_Aborts(UInt32 KeepaliveMs, Boolean Accepted)
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var asked = await Ask(server, client);

        await Grant(asked, 15_000, KeepaliveMs);

        var result = await asked.Establishing.WaitAsync(Step);

        if (Accepted)
        {
            Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established), "ten seconds is the least a server may grant");
            return;
        }

        Assert.That(result.IsEstablished, Is.False);

        await AssertClientAborts(asked.Connection,
                                 "a DSO Keepalive specifying a keepalive interval of less than ten seconds is a fatal error (§6.5.2)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.2, §7.1")]
    public async Task A_Keepalive_Response_Without_Its_TLV_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var asked = await Ask(server, client);

        await asked.Connection.SendAsync(RawDsoMessage.Build(asked.Request.MessageId, [], QR: true));

        await AssertClientAborts(asked.Connection,
                                 "a response that lacks the TLV its specification requires — exactly one Keepalive TLV (§7.1) — is a fatal error (§5.4.2)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.5")]
    public async Task An_Unknown_Additional_TLV_In_The_Response_Is_Ignored()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var asked = await Ask(server, client);

        await Grant(asked, 15_000, 15_000, new RawDsoTlv(RawDsoType.Experimental, [7, 7]));

        var result = await asked.Establishing.WaitAsync(Step);

        Assert.That(result.Result, Is.EqualTo(DSOEstablishmentResults.Established),
                    "unrecognized TLVs in a DSO response MUST be silently ignored (§5.4.5)");

    }

    #endregion


    #region What the server sends on a session

    [Test]
    [Property("RFC", "8490 §7.1, §7.1.1")]
    public async Task A_Keepalive_From_The_Server_Updates_The_Timeouts_And_Is_Not_Answered()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Keepalive(120_000, 180_000)));

        var next = await connection.ReceiveAsync(Silence);

        Assert.Multiple(() => {

            Assert.That(next.Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                        $"the client MUST NOT generate a response to a server-initiated DSO Keepalive message (§7.1) — it sent {next}");

            Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromMinutes(2)), "the new inactivity timeout is in force (§7.1.1)");
            Assert.That(client.DSOKeepaliveInterval, Is.EqualTo(TimeSpan.FromMinutes(3)), "and the new keepalive interval");

        });

    }


    [Test]
    [Property("RFC", "8490 §7.1")]
    public async Task A_Keepalive_Request_From_The_Server_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Request(0x5E5E, RawDsoTlv.Keepalive(15_000, 15_000)));

        await AssertClientAborts(connection, "a DSO Keepalive request message with a nonzero MESSAGE ID from the server (§7.1)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.1, §5.5.2")]
    public async Task A_Response_With_Message_Id_Zero_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Build(0, [RawDsoTlv.Keepalive(15_000, 15_000)], QR: true));

        await AssertClientAborts(connection, "a DSO response (QR=1) whose MESSAGE ID is zero (§5.4.1)");

    }


    [Test]
    [Property("RFC", "8490 §5.5.2")]
    public async Task A_Response_To_No_Request_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Build(0x7777, [RawDsoTlv.Keepalive(15_000, 15_000)], QR: true));

        await AssertClientAborts(connection, "a response whose MESSAGE ID matches none of the client's outstanding operations (§5.5.2)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.3, §5.4.5")]
    public async Task An_Unknown_Unidirectional_Message_From_The_Server_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Experimental, [1])));

        await AssertClientAborts(connection, "a DSO unidirectional message with an unrecognized Primary TLV (§5.4.5)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.5, §5.5")]
    public async Task An_Unknown_Request_From_The_Server_Is_Answered_DSOTYPENI()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        await connection.SendAsync(RawDsoMessage.Request(0x3131, new RawDsoTlv(RawDsoType.Experimental, [1, 2])));

        var raw = await connection.ReceiveMessageAsync(Step);

        Assert.That(raw, Is.Not.Null, "a DSO request MUST elicit a corresponding response (§5.5)");

        var response = RawDsoMessage.Parse(raw!);

        Assert.Multiple(() => {

            Assert.That(response.QR,        Is.True);
            Assert.That(response.MessageId, Is.EqualTo(0x3131), "with a matching MESSAGE ID (§5.4.5)");
            Assert.That(response.RCode,     Is.EqualTo(DSOTYPENI), "and RCODE DSOTYPENI (§5.4.5)");

            Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.No.Member(RawDsoType.Experimental),
                        "the error response MUST NOT contain a copy of the unrecognized Primary TLV (§5.4.5)");

        });

    }

    #endregion


    #region The edns-tcp-keepalive option

    [Test]
    [Property("RFC", "8490 §7.1.2, §5.4.6")]
    public async Task No_Edns_Tcp_Keepalive_Option_Goes_Out_On_A_Session()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        client.EDNSOptions.Add(new EDNSKeepaliveOption());

        // The control: on a connection with no session the client was told to
        // send the option, and does.
        var plainConnectionTask = server.NextConnectionAsync(Step);
        var plainQuery          = client.Query(DNSServiceName.Parse("plain.example."), TypeA, Step);
        var plain               = await plainConnectionTask;

        Assert.That(plain, Is.Not.Null);

        var plainRaw = await plain!.ReceiveMessageAsync(Step);

        Assert.That(plainRaw, Is.Not.Null);
        Assert.That(CarriesEdnsTcpKeepalive(RawDnsReader.Parse(plainRaw!)), Is.True,
                    "without a session the client sends the edns-tcp-keepalive option it was told to");

        await plain.SendAsync(ScriptedDsoServer.AnswerTo(plainRaw!));
        await plainQuery;

        // The session is established on that same connection.
        var establishing = client.EstablishDSOAsync();
        var keepalive    = await plain.ReceiveMessageAsync(Step);

        Assert.That(keepalive, Is.Not.Null);

        await plain.SendAsync(RawDsoMessage.Build(RawDsoMessage.Parse(keepalive!).MessageId,
                                                  [RawDsoTlv.Keepalive(60_000, 60_000)],
                                                  QR: true));

        Assert.That((await establishing.WaitAsync(Step)).IsEstablished, Is.True);

        var onSession = await QueryAnswered(client, plain);

        Assert.That(CarriesEdnsTcpKeepalive(onSession), Is.False,
                    "a client that has sent a DSO message to establish a session MUST NOT send an edns-tcp-keepalive EDNS(0) Option from this point on (§7.1.2)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.6, §7.1.2")]
    public async Task An_Edns_Tcp_Keepalive_Option_From_The_Server_On_A_Session_Aborts()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        // An OPT record whose one option is edns-tcp-keepalive with a timeout
        // of 10 seconds, as a server answering RFC 7828 would send it.
        var opt = new RawDnsWriter().Opt(1232, options: [0x00, 0x0B, 0x00, 0x02, 0x00, 0x64]).ToArray();

        var query = client.Query(DNSServiceName.Parse("dso.example."), TypeA, Step);
        var raw   = await connection.ReceiveMessageAsync(Step);

        Assert.That(raw, Is.Not.Null);

        await connection.SendAsync(ScriptedDsoServer.AnswerTo(raw!, opt));

        try { await query; } catch { }

        await AssertClientAborts(connection,
                                 "a message on a DSO Session that contains an edns-tcp-keepalive EDNS(0) Option is a fatal error (§5.4.6)");

    }

    #endregion


    #region The end of a session

    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.6.1, §6.6.3, §7.2.1")]
    public async Task A_Retry_Delay_Is_Followed_By_A_Graceful_Close_And_Respected()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client);

        var sent = DateTimeOffset.UtcNow;

        await connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(3_000)));

        var (end, before) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

        Assert.Multiple(() => {

            Assert.That(before, Is.Empty,
                        "the client MUST NOT send a response to a Retry Delay (§7.2.1)");

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"upon receipt of a DSO Retry Delay message the client MUST make note of the reconnect delay and then immediately close the connection gracefully (§6.6.1) — a FIN, not an RST (§5.3); this was {end}");

        });

        // §6.6.3: "the client MUST respect the indicated delay ... before
        // attempting to reconnect".
        try { await client.Query(DNSServiceName.Parse("early.example."), TypeA, TimeSpan.FromSeconds(1)); } catch { }

        Assert.That(await server.NextConnectionAsync(TimeSpan.FromMilliseconds(500)), Is.Null,
                    "no connection to the server within the Retry Delay (§6.6.3)");

        Assert.That(server.ConnectionsAccepted, Is.EqualTo(1));

        var notBefore = client.DSORetryNotBefore;

        Assert.That(notBefore, Is.Not.Null.And.InRange(sent + TimeSpan.FromSeconds(2.5), sent + TimeSpan.FromSeconds(4)),
                    "the client holds off for the three seconds the server asked for");

        // After it, the client connects again.
        var rest = notBefore!.Value - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(300);

        if (rest > TimeSpan.Zero)
            await Task.Delay(rest);

        var later     = client.Query(DNSServiceName.Parse("later.example."), TypeA, Step);
        var reconnect = await server.NextConnectionAsync(Step);

        Assert.That(reconnect, Is.Not.Null, "once the Retry Delay has passed the client connects again");

        var raw = await reconnect!.ReceiveMessageAsync(Step);

        Assert.That(raw, Is.Not.Null);

        await reconnect.SendAsync(ScriptedDsoServer.AnswerTo(raw!));

        Assert.That((await later).Answers, Is.Not.Empty);

    }


    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.4.1, §7.1")]
    public async Task An_Idle_Session_Is_Closed_Gracefully_At_Its_Inactivity_Timeout()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        var connection = await Established(server, client, InactivityMs: 1_000, KeepaliveMs: 3_600_000);

        var started       = DateTime.UtcNow;
        var (end, before) = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(8));
        var after         = DateTime.UtcNow - started;

        Assert.Multiple(() => {

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Closed),
                        $"the client MUST close the connection gracefully when the inactivity timeout elapses (§6.4.1) — a FIN (§5.3); this was {end} after {after.TotalSeconds:F1} s");

            Assert.That(after, Is.LessThan(TimeSpan.FromSeconds(5)),
                        "before the server may count the client delinquent, at five seconds");

            Assert.That(before.Where(RawDsoMessage.IsDso).Select(m => RawDsoMessage.Parse(m).PrimaryTlv?.Type),
                        Has.None.Not.EqualTo(RawDsoType.Keepalive),
                        "nothing but a Keepalive before it");

        });

    }


    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.5.1, §7.1")]
    public async Task A_Quiet_Session_Gets_A_Keepalive_At_Its_Keepalive_Interval()
    {

        await using var server = new ScriptedDsoServer();
        await using var client = ClientOf(server);

        // An infinite inactivity timeout (0xFFFFFFFF, §7.1) and the shortest
        // keepalive interval a server may grant.
        var connection = await Established(server, client, InactivityMs: UInt32.MaxValue, KeepaliveMs: 10_000);

        var started = DateTime.UtcNow;
        var raw     = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(16));
        var after   = DateTime.UtcNow - started;

        Assert.That(raw, Is.Not.Null,
                    "if the keepalive interval elapses without any DNS messages, the client MUST send a DSO Keepalive (§6.5.1)");

        var keepalive = RawDsoMessage.Parse(raw!);

        Assert.Multiple(() => {

            Assert.That(keepalive.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive));
            Assert.That(keepalive.QR,               Is.False);
            Assert.That(keepalive.MessageId,        Is.Not.Zero, "a client's Keepalive is a request with a nonzero MESSAGE ID (§7.1)");

            Assert.That(after, Is.InRange(TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(15)),
                        $"at the keepalive interval of ten seconds — it came after {after.TotalSeconds:F1} s");

        });

        await connection.SendAsync(RawDsoMessage.Build(keepalive.MessageId,
                                                       [RawDsoTlv.Keepalive(UInt32.MaxValue, 10_000)],
                                                       QR: true));

        Assert.That((await connection.ReceiveAsync(Silence)).Outcome, Is.EqualTo(RawStreamOutcome.TimedOut),
                    "and the session goes on");

    }

    #endregion

}
