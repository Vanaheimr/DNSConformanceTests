using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Server.Tests;

/// <summary>
/// What a DNS Push server of a Local Controller or a CSMS adds to RFC 8765
/// (white paper "DNS Push Notifications for OCPP", chapter 5): the number of
/// subscriptions one client may hold (section 5.2, criterion T12), and the push
/// proxy that watches a name outside the zone once for all its subscribers
/// (section 5.3, criterion T10). Hermod's server, the suite playing the clients
/// with SUBSCRIBE and PUSH built and read by itself, and a scripted upstream
/// resolver that counts every question.
/// </summary>
[TestFixture]
[Property("RFC", "8765")]
public class DnsPushProxyAndLimitsTests
{

    private static readonly TimeSpan Answer   = TimeSpan.FromSeconds(3);

    private const Byte NOERROR  = 0;
    private const Byte REFUSED  = 5;


    #region Helpers

    private sealed record PushServer(HermodServerFixture Fixture, InMemoryDNSZone Zone) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
            => Fixture.DisposeAsync();
    }

    private static async Task<PushServer> Start(Int32?        MaxSubscriptions  = null,
                                                DNSPushProxy? Proxy             = null)
    {

        var zone    = ZoneFixtures.CreateStandardZone();

        var fixture = await HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                                                               EnableTls                         = true,
                                                               Zone                              = zone,
                                                               DNSPushMaxSubscriptionsPerClient  = MaxSubscriptions,
                                                               DNSPushProxy                      = Proxy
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
    /// Send a SUBSCRIBE and read its response, the PUSH messages that come
    /// before it set aside: on a session that has subscriptions already, a
    /// change may be pushed at any time.
    /// </summary>
    private static async Task<RawDsoMessage> Subscribe(RawStreamConnection  Connection,
                                                       UInt16               MessageId,
                                                       String               Name,
                                                       UInt16               Type,
                                                       List<RawDsoMessage>? PushedMeanwhile = null)
    {

        Assert.That(await Connection.SendAsync(RawDsoMessage.Request(MessageId, RawDsoTlv.Subscribe(Name, Type))), Is.True);

        var until = DateTime.UtcNow + Answer;

        while (DateTime.UtcNow < until)
        {

            var message = await Next(Connection, until - DateTime.UtcNow);

            if (message is null)
                break;

            if (message.QR && message.MessageId == MessageId)
                return message;

            PushedMeanwhile?.Add(message);

        }

        Assert.Fail($"the SUBSCRIBE of {Name} is answered");
        return null!;

    }

    /// <summary>
    /// The next PUSH, or null when none came in time.
    /// </summary>
    private static async Task<IReadOnlyList<RawPushChange>?> NextPush(RawStreamConnection Connection, TimeSpan? Timeout = null)
    {

        var push = await Next(Connection, Timeout ?? Answer);

        if (push is null)
            return null;

        Assert.That(push.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Push), $"a PUSH, not {push}");

        return push.PushChanges();

    }

    private static String Hex(String Address)
        => Convert.ToHexString(System.Net.IPAddress.Parse(Address).GetAddressBytes());

    private static A ARecord(String Name, String Address)
        => new (DomainName.Parse(Name), DNSQueryClasses.IN, ZoneFixtures.DefaultTtl, IPv4Address.Parse(Address));

    /// <summary>
    /// The refusal of a SUBSCRIBE beyond the limit: REFUSED, as section 5.2
    /// has it, with a Retry Delay TLV, and without an extended DNS error - a
    /// DSO response has no OPT record to carry one (RFC 8490 §5.4).
    /// </summary>
    private static void AssertRefusedWithRetryDelay(RawDsoMessage Response, String Because)
    {

        var retryDelay = Response.Tlvs.FirstOrDefault(tlv => tlv.Type == RawDsoType.RetryDelay);

        Assert.Multiple(() => {
            Assert.That(Response.RCode,   Is.EqualTo(REFUSED), $"{Because}: \"REFUSED for the rest\" (T12), not RCODE {Response.RCode}");
            Assert.That(retryDelay,       Is.Not.Null,         $"{Because}: the refusal says when to ask again, a Retry Delay TLV");
            Assert.That(Response.ArCount, Is.Zero,             $"{Because}: no OPT record, so no extended DNS error (section 5.2)");
        });

    }

    /// <summary>
    /// A stream to the server over loopback TCP whose server side is served by
    /// <see cref="DNSServer.ServeFramedStreamAsync"/> under the given login, as
    /// the channel of an SSH connection is: the transport knows the client.
    /// </summary>
    private sealed class LoginStream : IAsyncDisposable
    {

        private readonly TcpListener              listener = new (System.Net.IPAddress.Loopback, 0);
        private readonly CancellationTokenSource  cts      = new ();
        private          TcpClient?               accepted;
        private          Task?                    served;

        public RawStreamConnection Connection { get; private set; } = null!;

        public static async Task<LoginStream> OpenAsync(DNSServer Server, String Login)
        {

            var stream = new LoginStream();

            stream.listener.Start();

            var port       = ((IPEndPoint) stream.listener.LocalEndpoint).Port;
            var accepting  = stream.listener.AcceptTcpClientAsync();

            stream.Connection = await RawStreamConnection.ConnectAsync(port, Tls: false);
            stream.accepted   = await accepting;

            var local  = new IPSocket(IPv4Address.Localhost, IPPort.Parse((UInt16) port));
            var remote = new IPSocket(IPv4Address.Localhost, IPPort.Parse((UInt16) ((IPEndPoint) stream.accepted.Client.RemoteEndPoint!).Port));

            stream.served = Server.ServeFramedStreamAsync(stream.accepted.GetStream(),
                                                          local,
                                                          remote,
                                                          "SSH",
                                                          ClientIdentity:      Login,
                                                          EndOnProtocolError:  true,
                                                          Secure:              true,
                                                          CancellationToken:   stream.cts.Token);

            return stream;

        }

        public async ValueTask DisposeAsync()
        {

            await Connection.DisposeAsync();
            await cts.CancelAsync();

            try
            {
                if (served is not null)
                    await served.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (Exception e) when (e is OperationCanceledException or IOException or TimeoutException or InvalidDataException or EndOfStreamException) { }

            accepted?.Dispose();
            listener.Stop();

        }

    }

    #endregion


    #region The limit per client (section 5.2, T12)

    [Test]
    public async Task Beyond_The_Limit_A_Subscribe_Is_REFUSED_With_A_Retry_Delay_And_The_Others_Stay()
    {

        // T12: "A station asks for more than maxSubscriptions." - "REFUSED for the
        // rest; the ones it has stay."
        await using var server     = await Start(MaxSubscriptions: 2);
        await using var connection = await ConnectTls(server);

        var pushed = new List<RawDsoMessage>();

        Assert.That((await Subscribe(connection, 0x5101, ZoneFixtures.MultiName, RawDnsType.A,   pushed)).RCode, Is.EqualTo(NOERROR), "the first of two");
        Assert.That((await Subscribe(connection, 0x5102, ZoneFixtures.AName,     RawDnsType.A,   pushed)).RCode, Is.EqualTo(NOERROR), "the second of two");

        AssertRefusedWithRetryDelay(await Subscribe(connection, 0x5103, ZoneFixtures.TxtName, RawDnsType.TXT, pushed), "the third");

        // The initial PUSH of the second subscription may still be on its way.
        while (await Next(connection, TimeSpan.FromMilliseconds(500)) is RawDsoMessage late)
            pushed.Add(late);

        server.Zone.Add(ARecord(ZoneFixtures.MultiName, "192.0.2.13"));
        server.Zone.Add(ARecord(ZoneFixtures.AName,     "192.0.2.2"));

        var changes = new List<RawPushChange>();

        while (changes.Count(change => change.IsAdd) < 2 && await NextPush(connection) is IReadOnlyList<RawPushChange> more)
            changes.AddRange(more);

        Assert.Multiple(() => {
            Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.MultiName.TrimEnd('.') && Convert.ToHexString(change.RData) == Hex("192.0.2.13")),
                        Is.True, "the first subscription stays and is pushed its change");
            Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.AName.TrimEnd('.')     && Convert.ToHexString(change.RData) == Hex("192.0.2.2")),
                        Is.True, "and so does the second");
            Assert.That(changes.Any(change => change.Name.Canonical == ZoneFixtures.TxtName.TrimEnd('.')),
                        Is.False, "the refused one is pushed nothing");
        });

    }

    [Test]
    public async Task A_Client_The_Transport_Does_Not_Know_Is_Counted_Per_Session()
    {

        // Section 5.2 counts "a client its transport knows - the login of a
        // DNS-over-SSH channel - over all its sessions, one it does not per
        // session": a TLS client without a certificate is one it does not know.
        await using var server = await Start(MaxSubscriptions: 1);
        await using var first  = await ConnectTls(server);
        await using var second = await ConnectTls(server);

        Assert.That((await Subscribe(first,  0x5201, ZoneFixtures.MultiName, RawDnsType.A)).RCode, Is.EqualTo(NOERROR), "the first session's one");

        AssertRefusedWithRetryDelay(await Subscribe(first, 0x5202, ZoneFixtures.AName, RawDnsType.A), "the first session's second");

        Assert.That((await Subscribe(second, 0x5203, ZoneFixtures.AName,     RawDnsType.A)).RCode, Is.EqualTo(NOERROR),
                    "another session from the same address has a limit of its own");

    }

    [Test]
    public async Task A_Login_Is_Counted_Over_All_Its_Sessions_And_An_Unsubscribe_Frees_Its_Place()
    {

        await using var server   = await Start(MaxSubscriptions: 2);
        await using var first    = await LoginStream.OpenAsync(server.Fixture.Server, "cs001");
        await using var second   = await LoginStream.OpenAsync(server.Fixture.Server, "cs001");
        await using var other    = await LoginStream.OpenAsync(server.Fixture.Server, "cs002");

        Assert.That((await Subscribe(first.Connection,  0x5301, ZoneFixtures.MultiName, RawDnsType.A)).RCode, Is.EqualTo(NOERROR));
        Assert.That((await Subscribe(first.Connection,  0x5302, ZoneFixtures.AName,     RawDnsType.A)).RCode, Is.EqualTo(NOERROR));

        AssertRefusedWithRetryDelay(await Subscribe(second.Connection, 0x5303, ZoneFixtures.TxtName, RawDnsType.TXT),
                                    "the login's third, on its second session");

        Assert.That((await Subscribe(other.Connection,  0x5304, ZoneFixtures.TxtName,   RawDnsType.TXT)).RCode, Is.EqualTo(NOERROR),
                    "another login has a limit of its own");

        // RFC 8765 §6.4: an UNSUBSCRIBE ends the subscription; its place is free.
        Assert.That(await first.Connection.SendAsync(RawDsoMessage.Unidirectional(RawDsoTlv.Unsubscribe(0x5302))), Is.True);

        RawDsoMessage? again = null;

        for (var attempt = 0; attempt < 20 && again?.RCode != NOERROR; attempt++)
        {
            if (attempt > 0)
                await Task.Delay(100);
            again = await Subscribe(second.Connection, (UInt16) (0x5310 + attempt), ZoneFixtures.TxtName, RawDnsType.TXT);
        }

        Assert.That(again?.RCode, Is.EqualTo(NOERROR), "after the UNSUBSCRIBE on its first session, the login's second session has its place");

    }

    #endregion


    #region The push proxy (section 5.3, T10)

    private const String Printer = "printer.office.example.";

    /// <summary>
    /// An upstream resolver that knows one A record of <see cref="Printer"/>
    /// with a short TTL, whose address the test may change, and that counts the
    /// questions for it. It knows no DSO: it is asked over UDP.
    /// </summary>
    private sealed class Upstream : IAsyncDisposable
    {

        private readonly ScriptedUdpServer server;

        public volatile String                         Address = "192.0.2.80";
        public readonly UInt32                         Ttl;
        public readonly ConcurrentQueue<TimeSpan>      Asked   = new();
        public readonly Stopwatch                      Clock   = Stopwatch.StartNew();

        public Int32 Port => server.Port;

        public Upstream(UInt32 Ttl)
        {
            this.Ttl = Ttl;
            server   = new ScriptedUdpServer(Respond);
        }

        private Byte[]? Respond(Byte[] Request)
        {

            var question = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient).Questions[0];

            if (question.Name.Canonical.TrimEnd('.') + "." != Printer || question.Type != RawDnsType.A)
                return RawDnsResponder.Rcode(Request, 3);

            Asked.Enqueue(Clock.Elapsed);

            return RawDnsResponder.Answer(Request, (Printer, RawDnsType.A, Ttl, RawDnsWriter.IPv4(Address)));

        }

        public ValueTask DisposeAsync()
            => server.DisposeAsync();

    }

    [Test]
    public async Task A_Hundred_Subscribers_Of_A_Name_Upstream_Are_One_Query_Per_TTL_And_All_Get_Its_Change()
    {

        // T10: "100 stations subscribe to the same name at a Local Controller
        // whose upstream does not push." - "One upstream query per TTL; a change
        // upstream reaches all 100 by PUSH."
        const Int32 Stations = 100;

        await using var upstream = new Upstream(Ttl: 3);

        using var       client   = new DNSClient(IPv4Address.Localhost,
                                                 IPPort.Parse((UInt16) upstream.Port),
                                                 QueryTimeout:   TimeSpan.FromSeconds(2),
                                                 UseQueryCache:  false);

        await using var watcher  = new DNSPushWatcher(client) {
                                       Services                = [],
                                       SubscribeAtNameServers  = false,
                                       QueryTimeout            = TimeSpan.FromSeconds(2)
                                   };

        await using var proxy    = new DNSPushProxy(watcher);
        await using var server   = await Start(Proxy: proxy);

        var stations = new List<RawStreamConnection>();

        try
        {

            for (var i = 0; i < Stations; i++)
            {

                var station  = await ConnectTls(server);
                stations.Add(station);

                var response = await Subscribe(station, (UInt16) (0x6000 + i), Printer, RawDnsType.A);

                Assert.That(response.RCode, Is.EqualTo(NOERROR), $"station {i + 1}: a name outside the zone is the push proxy's (section 5.3)");

            }

            // Every station is pushed the address there is, the first ones perhaps
            // only once the proxy had its first answer.
            await Task.WhenAll(stations.Select(async (station, i) => {
                var initial = await NextPush(station, TimeSpan.FromSeconds(10));
                Assert.That(initial?.Any(change => change.IsAdd && Convert.ToHexString(change.RData) == Hex("192.0.2.80")), Is.True,
                            $"station {i + 1}: an initial PUSH with the record upstream");
            }));

            var changedAt = upstream.Clock.Elapsed;
            upstream.Address = "192.0.2.81";

            await Task.WhenAll(stations.Select(async (station, i) => {

                var until = DateTime.UtcNow + TimeSpan.FromSeconds(20);

                while (DateTime.UtcNow < until)
                {
                    var changes = await NextPush(station, until - DateTime.UtcNow);
                    if (changes is null)
                        break;
                    if (changes.Any(change => change.IsAdd && Convert.ToHexString(change.RData) == Hex("192.0.2.81")))
                        return;
                }

                Assert.Fail($"station {i + 1}: the change upstream reaches it by PUSH");

            }));

            var elapsed  = upstream.Clock.Elapsed;
            var asked    = upstream.Asked.ToArray();

            // At most one query a TTL - RFC 8765 §6.8 has the next one no sooner
            // than two seconds after it -, and one more for the slack of the
            // clock: never one per station.
            var most     = (Int32) Math.Ceiling(elapsed.TotalSeconds / upstream.Ttl) + 1;

            TestContext.Out.WriteLine($"{asked.Length} upstream queries in {elapsed.TotalSeconds:F1} s: " +
                                      String.Join(", ", asked.Select(at => $"{at.TotalSeconds:F1}")) +
                                      $"; changed at {changedAt.TotalSeconds:F1} s");

            Assert.Multiple(() => {
                Assert.That(asked.Length, Is.GreaterThanOrEqualTo(2),    "the proxy asked upstream, and again after the TTL");
                Assert.That(asked.Length, Is.LessThanOrEqualTo(most),    $"one upstream query per TTL for all {Stations} stations");
                Assert.That(asked.Zip(asked.Skip(1), (a, b) => b - a),
                            Is.All.GreaterThanOrEqualTo(TimeSpan.FromSeconds(upstream.Ttl) - TimeSpan.FromMilliseconds(250)),
                            "no query before the TTL of the last answer ran out");
            });

        }
        finally
        {
            foreach (var station in stations)
                await station.DisposeAsync();
        }

    }

    #endregion

}
