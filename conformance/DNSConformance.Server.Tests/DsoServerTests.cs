using NUnit.Framework;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests;

/// <summary>
/// DNS Stateful Operations (RFC 8490) on Hermod's server, judged on the
/// octets: every message here is built by the suite, every answer read by the
/// suite, and a forcible abort is told from a graceful close by what TCP
/// says, an RST and not a FIN (§5.3).
/// </summary>
[TestFixture]
[Property("RFC", "8490")]
public class DsoServerTests
{

    private static readonly TimeSpan Answer  = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Silence = TimeSpan.FromMilliseconds(1500);

    private const Byte NOERROR    = 0;
    private const Byte FORMERR    = 1;
    private const Byte NOTIMP     = 4;
    private const Byte DSOTYPENI  = 11;

    /// <summary>
    /// The edns-tcp-keepalive option of RFC 7828, with no timeout: what a
    /// client sends in a query.
    /// </summary>
    private static readonly Byte[] EdnsTcpKeepalive = [0x00, 0x0B, 0x00, 0x00];

    private HermodServerFixture server = null!;

    [OneTimeSetUp]
    public async Task StartServer()
        => server = await HermodServerFixture.StartAsync();

    [OneTimeTearDown]
    public async Task StopServer()
        => await server.DisposeAsync();


    #region Helpers

    private Task<RawStreamConnection> Connect()
        => RawStreamConnection.ConnectAsync(server.TcpPort);

    private static RawDsoTlv ClientKeepalive
        => RawDsoTlv.Keepalive(15_000, 15_000);

    /// <summary>
    /// Send one DSO message and read the next message as DSO; null if none came.
    /// </summary>
    private static async Task<RawDsoMessage?> Exchange(RawStreamConnection  Connection,
                                                       Byte[]               Message)
    {

        Assert.That(await Connection.SendAsync(Message), Is.True, "the message could be written");

        var answer = await Connection.ReceiveMessageAsync(Answer);

        return answer is null ? null : RawDsoMessage.Parse(answer);

    }

    /// <summary>
    /// Establish a DSO session with a Keepalive request (§5.1, §7.1).
    /// </summary>
    private static async Task<RawDsoMessage> Establish(RawStreamConnection  Connection,
                                                       UInt16               MessageId = 0x5101)
    {

        var response = await Exchange(Connection, RawDsoMessage.Request(MessageId, ClientKeepalive));

        Assert.That(response,         Is.Not.Null,         "the Keepalive request was answered");
        Assert.That(response!.RCode,  Is.EqualTo(NOERROR), "and the session established");

        return response;

    }

    /// <summary>
    /// A fatal error: the connection is forcibly aborted (§5.3.1), which is a
    /// TCP RST (§5.3), and nothing is answered first.
    /// </summary>
    private static async Task AssertForciblyAborted(RawStreamConnection  Connection,
                                                    String               Because)
    {

        var (end, before) = await Connection.ReceiveEndAsync(TimeSpan.FromSeconds(5));

        Assert.Multiple(() => {

            Assert.That(before,       Is.Empty,
                        $"{Because}: nothing is answered, not even an error");

            Assert.That(end.Outcome,  Is.EqualTo(RawStreamOutcome.Reset),
                        $"{Because}: the connection is forcibly aborted, which RFC 8490 §5.3 says is a TCP RST — this was {end}");

        });

    }

    private async Task AssertAnswersOrdinaryQueries(RawStreamConnection Connection, String Because)
    {

        Assert.That(await Connection.SendAsync(RawDnsWriter.Query(0x0A0A, ZoneFixtures.AName, RawDnsType.A)), Is.True);

        var raw = await Connection.ReceiveMessageAsync(Answer);

        Assert.That(raw, Is.Not.Null, $"{Because}: an ordinary query is still answered");

        var response = RawDnsReader.Parse(raw!);

        Assert.Multiple(() => {
            Assert.That(response.Id,      Is.EqualTo(0x0A0A));
            Assert.That(response.Answers, Is.Not.Empty, Because);
        });

    }

    #endregion


    #region Establishing a session

    [Test]
    [Property("RFC", "8490 §5.1, §5.4, §5.4.1, §7.1")]
    public async Task A_Keepalive_Request_Is_Answered_As_DSO_Says()
    {

        await using var connection = await Connect();

        var response = await Exchange(connection, RawDsoMessage.Request(0x4C31, ClientKeepalive));

        Assert.That(response, Is.Not.Null, "a Keepalive request is answered (§5.5)");

        Assert.Multiple(() => {

            Assert.That(response!.QR,         Is.True,             "a response has QR one (§5.4.1)");
            Assert.That(response.Opcode,      Is.EqualTo(6),       "OPCODE is DSO");
            Assert.That(response.MessageId,   Is.EqualTo(0x4C31),  "the MESSAGE ID of the request (§5.4.1)");
            Assert.That(response.RCode,       Is.EqualTo(NOERROR), "a server that implements DSO MUST answer a Keepalive NOERROR (§5.1.1, §5.2)");
            Assert.That(response.Z,           Is.Zero,             "the Z bits are zero on transmission (§5.4.1)");

            Assert.That(new[] { response.QdCount, response.AnCount, response.NsCount, response.ArCount },
                        Is.All.Zero,
                        "the four counts MUST be zero on transmission (§5.4)");

            Assert.That(response.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive),
                        "the Keepalive TLV is the Response Primary TLV and comes first (§5.4.2, §7.1)");

            Assert.That(response.Tlvs.Count(tlv => tlv.Type == RawDsoType.Keepalive), Is.EqualTo(1),
                        "exactly one Keepalive TLV (§7.1)");

            Assert.That(response.PrimaryTlv?.Data.Length, Is.EqualTo(8),
                        "inactivity timeout and keepalive interval, 32 bits each (§7.1)");

        });

        var keepaliveInterval = response!.PrimaryTlv!.U32At(4);

        Assert.That(keepaliveInterval, Is.GreaterThanOrEqualTo(10_000),
                    "a server MUST NOT send a keepalive interval of less than ten seconds (§6.5.2, §7.1)");

    }


    [Test]
    [Property("RFC", "8490 §5.1, §6.1")]
    public async Task A_Session_Still_Answers_Ordinary_Queries()
    {

        await using var connection = await Connect();

        await Establish(connection);
        await AssertAnswersOrdinaryQueries(connection, "on an established DSO session");

    }


    [Test]
    [Property("RFC", "8490 §5.4.1")]
    public async Task The_Z_Bits_Are_Ignored_On_Reception()
    {

        await using var connection = await Connect();

        var response = await Exchange(connection, RawDsoMessage.Build(0x2B2B, [ClientKeepalive], Z: 0x7F));

        Assert.That(response, Is.Not.Null, "a Keepalive request with every Z bit set is still a Keepalive request");

        Assert.Multiple(() => {
            Assert.That(response!.RCode, Is.EqualTo(NOERROR), "the Z bits MUST be ignored on reception (§5.4.1)");
            Assert.That(response.Z,      Is.Zero,             "and set to zero on transmission");
        });

    }


    [Test]
    [Property("RFC", "8490 §5.1.1")]
    public async Task A_Server_Without_DSO_Answers_NOTIMP()
    {

        await using var plain = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions { EnableDSO = false });
        await using var connection = await RawStreamConnection.ConnectAsync(plain.TcpPort);

        var response = await Exchange(connection, RawDsoMessage.Request(0x0404, ClientKeepalive));

        Assert.That(response, Is.Not.Null, "an unknown OPCODE is answered");

        Assert.Multiple(() => {
            Assert.That(response!.MessageId, Is.EqualTo(0x0404));
            Assert.That(response.RCode,      Is.EqualTo(NOTIMP),
                        "NOTIMP tells the client the server does not implement DSO (§5.1.1)");
        });

        await AssertAnswersOrdinaryQueries(connection, "after a DSO request a server without DSO refused");

    }


    [Test]
    [Property("RFC", "8490 §5")]
    public async Task No_Session_Is_Established_Over_Udp()
    {

        // "the current specification of DNS-over-UDP [RFC1035] does not provide
        // in-order delivery or session semantics and hence cannot be used" (§5).
        var raw = await RawDnsProbe.UdpAsync(server.UdpPort,
                                             RawDsoMessage.Request(0x0D0D, ClientKeepalive),
                                             TimeSpan.FromSeconds(2));

        if (raw is null)
            return;

        var response = RawDsoMessage.Parse(raw);

        Assert.That(response.RCode, Is.Not.EqualTo(NOERROR),
                    "a Keepalive over UDP is no session: whatever answers it is not a NOERROR");

    }

    #endregion


    #region Errors that are answered

    [TestCase("QDCOUNT")]
    [TestCase("ANCOUNT")]
    [TestCase("NSCOUNT")]
    [TestCase("ARCOUNT")]
    [Property("RFC", "8490 §5.4")]
    public async Task A_DSO_Message_With_A_Count_That_Is_Not_Zero_Is_FORMERR(String Count)
    {

        await using var connection = await Connect();

        var request = RawDsoMessage.Build(0x0F0F, [ClientKeepalive],
                                          QdCount: (UInt16) (Count == "QDCOUNT" ? 1 : 0),
                                          AnCount: (UInt16) (Count == "ANCOUNT" ? 1 : 0),
                                          NsCount: (UInt16) (Count == "NSCOUNT" ? 1 : 0),
                                          ArCount: (UInt16) (Count == "ARCOUNT" ? 1 : 0));

        var response = await Exchange(connection, request);

        Assert.That(response, Is.Not.Null, $"a DSO message with {Count} one is answered");

        Assert.Multiple(() => {
            Assert.That(response!.MessageId, Is.EqualTo(0x0F0F));
            Assert.That(response.QR,         Is.True);
            Assert.That(response.RCode,      Is.EqualTo(FORMERR),
                        "if any of the count fields are not zero, then a FORMERR MUST be returned (§5.4)");
        });

    }


    [Test]
    [Property("RFC", "8490 §5.4.5")]
    public async Task An_Unknown_Primary_TLV_In_A_Request_Is_DSOTYPENI()
    {

        await using var connection = await Connect();

        await Establish(connection);

        var response = await Exchange(connection,
                                      RawDsoMessage.Request(0x7E57, new RawDsoTlv(RawDsoType.Experimental, [1, 2, 3, 4])));

        Assert.That(response, Is.Not.Null, "a request with an unrecognized Primary TLV is answered");

        Assert.Multiple(() => {

            Assert.That(response!.MessageId, Is.EqualTo(0x7E57), "with a matching MESSAGE ID (§5.4.5)");
            Assert.That(response.RCode,      Is.EqualTo(DSOTYPENI), "and RCODE DSOTYPENI (§5.4.5)");

            Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.No.Member(RawDsoType.Experimental),
                        "the error response MUST NOT contain a copy of the unrecognized Primary TLV (§5.4.5)");

        });

        await AssertAnswersOrdinaryQueries(connection, "after a DSOTYPENI");

    }


    [Test]
    [Property("RFC", "8490 §5.4.5")]
    public async Task An_Unknown_Additional_TLV_Is_Silently_Ignored()
    {

        await using var connection = await Connect();

        var response = await Exchange(connection,
                                      RawDsoMessage.Request(0xADD1,
                                                            ClientKeepalive,
                                                            new RawDsoTlv(RawDsoType.Experimental, [9, 9, 9])));

        Assert.That(response, Is.Not.Null);

        Assert.Multiple(() => {
            Assert.That(response!.RCode,            Is.EqualTo(NOERROR),
                        "unrecognized Additional TLVs MUST be silently ignored (§5.4.5)");
            Assert.That(response.PrimaryTlv?.Type,  Is.EqualTo(RawDsoType.Keepalive),
                        "and the rest handled as if they were not there");
        });

    }


    [Test]
    [Property("RFC", "8490 §7.3")]
    public async Task Padding_In_A_Request_Means_Padding_In_Its_Response()
    {

        await using var connection = await Connect();

        // "PADDING bytes of any value MUST be accepted" (§7.3), so not zeros.
        var response = await Exchange(connection,
                                      RawDsoMessage.Request(0x9AD0, ClientKeepalive, RawDsoTlv.Padding(23, 0xA5)));

        Assert.That(response, Is.Not.Null);

        Assert.Multiple(() => {

            Assert.That(response!.RCode, Is.EqualTo(NOERROR),
                        "a padded Keepalive is a Keepalive");

            Assert.That(response.Tlvs.Select(tlv => tlv.Type), Has.Member(RawDsoType.EncryptionPadding),
                        "if a DSO request message is received with an Encryption Padding TLV, then the DSO response MUST also include an Encryption Padding TLV (§7.3)");

            Assert.That(response.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Keepalive),
                        "the Keepalive stays the Response Primary TLV (§5.4.2)");

        });

    }

    #endregion


    #region Fatal errors

    [Test]
    [Property("RFC", "8490 §5.4.3, §5.4.5")]
    public async Task An_Unknown_Primary_TLV_In_A_Unidirectional_Message_Aborts()
    {

        await using var connection = await Connect();

        await Establish(connection);
        await connection.SendAsync(RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Experimental, [1])));

        await AssertForciblyAborted(connection,
                                    "a DSO unidirectional message with an unrecognized Primary TLV (§5.4.5): a DSOTYPENI MUST NOT be returned");

    }


    [Test]
    [Property("RFC", "8490 §7.1")]
    public async Task A_Keepalive_With_Message_Id_Zero_Aborts()
    {

        await using var connection = await Connect();

        await Establish(connection);
        await connection.SendAsync(RawDsoMessage.Unidirectional(ClientKeepalive));

        await AssertForciblyAborted(connection, "a DSO Keepalive message with a zero MESSAGE ID (§7.1)");

    }


    [TestCase(true,  TestName = "A_Retry_Delay_From_A_Client_Aborts(as a request)")]
    [TestCase(false, TestName = "A_Retry_Delay_From_A_Client_Aborts(unidirectional)")]
    [Property("RFC", "8490 §6.6.1, §7.2.1")]
    public async Task A_Retry_Delay_From_A_Client_Aborts(Boolean AsRequest)
    {

        await using var connection = await Connect();

        await Establish(connection);

        await connection.SendAsync(AsRequest
                                       ? RawDsoMessage.Request(0x2E2E, RawDsoTlv.RetryDelay(1000))
                                       : RawDsoMessage.Unidirectional(RawDsoTlv.RetryDelay(1000)));

        await AssertForciblyAborted(connection, "a DSO message whose Primary TLV is Retry Delay, from a client (§7.2.1)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.1, §5.5.2")]
    public async Task A_Response_With_Message_Id_Zero_Aborts()
    {

        await using var connection = await Connect();

        await Establish(connection);
        await connection.SendAsync(RawDsoMessage.Build(0, [ClientKeepalive], QR: true));

        await AssertForciblyAborted(connection, "a DSO response (QR=1) whose MESSAGE ID is zero (§5.4.1)");

    }


    [Test]
    [Property("RFC", "8490 §5.5.2")]
    public async Task A_Response_To_No_Request_Aborts()
    {

        await using var connection = await Connect();

        await Establish(connection);
        await connection.SendAsync(RawDsoMessage.Build(0x6666, [ClientKeepalive], QR: true));

        await AssertForciblyAborted(connection,
                                    "a response whose MESSAGE ID matches none of the server's outstanding operations (§5.5.2)");

    }


    [Test]
    [Property("RFC", "8490 §5.4.6, §7.1.2; 7828 §3.2.1")]
    public async Task An_Edns_Tcp_Keepalive_Option_On_A_Session_Aborts()
    {

        var query = RawDnsWriter.Query(0x0B0B, ZoneFixtures.AName, RawDnsType.A,
                                       ednsPayloadSize: 1232,
                                       ednsOptions:     EdnsTcpKeepalive);

        // The control: on a connection that is no DSO session the option is
        // RFC 7828's to send, and the query is answered.
        await using (var plain = await Connect())
        {

            Assert.That(await plain.SendAsync(query), Is.True);

            var raw = await plain.ReceiveMessageAsync(Answer);

            Assert.That(raw, Is.Not.Null, "without a DSO session the same query is answered");
            Assert.That(RawDnsReader.Parse(raw!).Answers, Is.Not.Empty);

        }

        await using var connection = await Connect();

        await Establish(connection);
        await connection.SendAsync(query);

        await AssertForciblyAborted(connection,
                                    "a message on a DSO Session with an edns-tcp-keepalive EDNS(0) option is a fatal error (§5.4.6)");

    }

    #endregion


    #region The end of a session

    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.4.1, §7.1")]
    public async Task A_Delinquent_Client_Is_Forcibly_Aborted()
    {

        await using var strict = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                                          DSOInactivityTimeout = TimeSpan.FromSeconds(1)
                                                                      });

        await using var connection = await RawStreamConnection.ConnectAsync(strict.TcpPort);

        var established = await Establish(connection);

        Assert.That(established.PrimaryTlv!.U32At(0), Is.EqualTo(1000),
                    "the server grants the inactivity timeout it is configured with (§7.1)");

        // The client stays: it neither closes at the inactivity timeout, as it
        // MUST (§6.4.1), nor does anything else. "Too much time" is five seconds
        // or twice the inactivity timeout, whichever is greater: five here.
        var started     = DateTime.UtcNow;
        var (end, _)    = await connection.ReceiveEndAsync(TimeSpan.FromSeconds(12));
        var after       = DateTime.UtcNow - started;

        Assert.Multiple(() => {

            Assert.That(end.Outcome, Is.EqualTo(RawStreamOutcome.Reset),
                        $"the server MUST consider the client delinquent and MUST forcibly abort the DSO Session (§6.4.1) — this was {end} after {after.TotalSeconds:F1} s");

            Assert.That(after, Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1)),
                        "not before the client has even been told to close");

        });

    }


    [Test]
    [Category(TestCategories.Slow)]
    [Property("RFC", "8490 §6.6.1, §6.6.1.1, §7.2.1")]
    public async Task A_Server_That_Stops_Sends_A_Retry_Delay_And_Then_Ignores_Requests()
    {

        var stopping = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                                DSORetryDelayOnStop = TimeSpan.FromSeconds(3),
                                                                DSOStopGracePeriod  = TimeSpan.FromSeconds(3)
                                                            });

        await using var connection = await RawStreamConnection.ConnectAsync(stopping.TcpPort);

        await Establish(connection);

        var stop = Task.Run(async () => await stopping.DisposeAsync());

        try
        {

            var raw = await connection.ReceiveMessageAsync(TimeSpan.FromSeconds(5));

            Assert.That(raw, Is.Not.Null, "a server shedding its clients sends a Retry Delay (§6.6.1)");

            var retry = RawDsoMessage.Parse(raw!);

            Assert.Multiple(() => {

                Assert.That(retry.Opcode,           Is.EqualTo(6));
                Assert.That(retry.QR,               Is.False, "it is no response");
                Assert.That(retry.MessageId,        Is.Zero,  "the MESSAGE ID MUST be set to zero (§7.2.1)");
                Assert.That(retry.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.RetryDelay));
                Assert.That(retry.PrimaryTlv?.Data.Length, Is.EqualTo(4), "the delay in 32 bits (§7.2)");
                Assert.That(retry.PrimaryTlv!.U32At(0), Is.EqualTo(3000), "the delay the server is configured with");

            });

            // §6.6.1.1: requests that arrive after the Retry Delay "MUST
            // silently ignore ... and MUST NOT generate any response".
            await connection.SendAsync(RawDnsWriter.Query(0x1A1A, ZoneFixtures.AName, RawDnsType.A));

            var next = await connection.ReceiveAsync(Silence);

            Assert.That(next.Outcome, Is.Not.EqualTo(RawStreamOutcome.Message),
                        "a request after the Retry Delay gets no response (§6.6.1.1)");

        }
        finally
        {
            await connection.DisposeAsync();
            await stop;
        }

    }

    #endregion

}
