using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// What a server makes of its options before the first query: the sockets it is
    /// handed, how many streams it holds at once, and the timers it refuses to start
    /// with.
    /// </summary>
    [TestFixture]
    public class ServerListenerTests
    {

        #region Data

        private static readonly System.Net.IPAddress IPv4 = System.Net.IPAddress.Loopback;
        private static readonly System.Net.IPAddress IPv6 = System.Net.IPAddress.IPv6Loopback;

        /// <summary>The standard zone, and a note of where each request came from.</summary>
        private sealed class Noting(ConcurrentQueue<String> Seen) : IDNSRequestHandler
        {

            private readonly AuthoritativeDNSRequestHandler zone = new (ZoneFixtures.CreateStandardZone());

            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket Request, CancellationToken CancellationToken = default)
            {
                Seen.Enqueue(Request.RemoteSocket.IPAddress.ToString());
                return zone.ProcessDNSRequest(Request, CancellationToken);
            }

        }

        private static DNSServer NewServer(DNSServerOptions Options, IDNSRequestHandler? Handler = null)
            => new (Handler ?? new AuthoritativeDNSRequestHandler(ZoneFixtures.CreateStandardZone()), Options);

        private static DNSServerOptions TcpOnly(Int32 MaxConcurrentStreams = 0, TimeSpan? ReadTimeout = null)

            => new () {
                   EnableUDPUnicast      = false,
                   EnableUDPMulticast    = false,
                   EnableTCPUnicast      = true,
                   TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                   EnableTLSUnicast      = false,
                   MaxConcurrentStreams  = MaxConcurrentStreams,
                   TCPReadTimeout        = ReadTimeout ?? new DNSServerOptions().TCPReadTimeout
               };

        private static Byte[] Query(UInt16 Id)
            => RawDnsWriter.Query(Id, ZoneFixtures.AName, RawDnsType.A);

        private static Byte[] Framed(Byte[] Message)
            => [ (Byte) (Message.Length >> 8), (Byte) Message.Length, .. Message ];

        /// <summary>The next message on the stream, or null where it ended.</summary>
        private static async Task<Byte[]?> ReceiveAsync(Stream Stream, CancellationToken CancellationToken)
        {

            try
            {

                var length  = new Byte[2];
                await Stream.ReadExactlyAsync(length, CancellationToken);

                var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await Stream.ReadExactlyAsync(message, CancellationToken);

                return message;

            }
            // Closed with the query unread in its buffer, a socket answers with a reset.
            catch (Exception e) when (e is EndOfStreamException or IOException)
            {
                return null;
            }

        }

        private static async Task<Byte[]?> AskAsync(TcpClient Client, UInt16 Id, CancellationToken CancellationToken)
        {

            try
            {
                await Client.GetStream().WriteAsync(Framed(Query(Id)), CancellationToken);
            }
            catch (IOException)
            {
                return null;
            }

            return await ReceiveAsync(Client.GetStream(), CancellationToken);

        }

        #endregion


        #region A_Dual_Mode_Udp_Socket_It_Is_Handed_Shows_Every_Client_By_Its_Own_Address()

        [Test]
        [Property("RFC", "7873 §5.2.1")]
        public async Task A_Dual_Mode_Udp_Socket_It_Is_Handed_Shows_Every_Client_By_Its_Own_Address()
        {

            // A socket handed over by systemd is one socket for both families, and it
            // says ::ffff:127.0.0.1 for a client at 127.0.0.1. What the server does by
            // address - a zone transfer it allows, a cookie it derives - needs the
            // address the client has.
            using var socket  = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true };
            socket.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Any, 0));

            var seen          = new ConcurrentQueue<String>();
            var server        = NewServer(new DNSServerOptions {
                                    EnableUDPUnicast            = true,
                                    InheritedUDPUnicastSockets  = [ socket ],
                                    EnableUDPMulticast          = false,
                                    EnableTCPUnicast            = false,
                                    EnableTLSUnicast            = false
                                }, new Noting(seen));

            var port          = ((IPEndPoint) socket.LocalEndPoint!).Port;

            await server.Start();

            try
            {

                var overIPv4 = await RawDnsProbe.UdpAsync(port, Query(0x6101), TimeSpan.FromSeconds(10));
                var fromIPv4 = seen.ToArray();

                Assert.Multiple(() => {
                    Assert.That(overIPv4,          Is.Not.Null, "answered, to the address it came from");
                    Assert.That(fromIPv4.Distinct(), Is.EqualTo(new[] { "127.0.0.1" }));
                });

                seen.Clear();

                using var udp = new UdpClient(AddressFamily.InterNetworkV6);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

                await udp.SendAsync(Query(0x6102), new IPEndPoint(IPv6, port), cts.Token);

                var answer    = await udp.ReceiveAsync(cts.Token);

                Assert.Multiple(() => {
                    Assert.That(RawDnsReader.Parse(answer.Buffer).Id, Is.EqualTo(0x6102));
                    Assert.That(System.Net.IPAddress.Parse(seen.Distinct().Single()), Is.EqualTo(IPv6), "which is no mapped address and stays as it is");
                });

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region A_Dual_Mode_Tcp_Socket_It_Is_Handed_Shows_Every_Client_By_Its_Own_Address()

        [Test]
        public async Task A_Dual_Mode_Tcp_Socket_It_Is_Handed_Shows_Every_Client_By_Its_Own_Address()
        {

            using var socket  = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true };
            socket.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Any, 0));
            socket.Listen();

            var seen          = new ConcurrentQueue<String>();
            var server        = NewServer(new DNSServerOptions {
                                    EnableUDPUnicast            = false,
                                    EnableUDPMulticast          = false,
                                    EnableTCPUnicast            = true,
                                    InheritedTCPUnicastSockets  = [ socket ],
                                    EnableTLSUnicast            = false
                                }, new Noting(seen));

            var port          = ((IPEndPoint) socket.LocalEndPoint!).Port;

            await server.Start();

            try
            {

                var answer = await RawDnsProbe.TcpAsync(port, Query(0x6103), TimeSpan.FromSeconds(10));

                Assert.Multiple(() => {
                    Assert.That(answer, Is.Not.Null);
                    Assert.That(seen,   Is.EqualTo(new[] { "127.0.0.1" }));
                });

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Tls_On_The_Wildcard_Answers_On_Both_Families()

        [Test]
        public async Task Tls_On_The_Wildcard_Answers_On_Both_Families()
        {

            // As over UDP in DualStackListenerTests: "any" means both.
            using var certificate = TestCertificate.CreateServerCertificate();

            var server = NewServer(new DNSServerOptions {
                             EnableUDPUnicast      = false,
                             EnableUDPMulticast    = false,
                             EnableTCPUnicast      = false,
                             EnableTLSUnicast      = true,
                             TLSUnicastSocket      = new IPSocket(IPvXAddress.Any, IPPort.Zero),
                             TLSServerCertificate  = certificate
                         });

            await server.Start();

            try
            {

                var port = server.ActiveTLSUnicastSocket?.Port.ToUInt16() ?? 0;

                Assert.That(port, Is.Not.Zero);

                foreach (var address in new[] { IPv4, IPv6 })
                {

                    using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                    using var client  = new TcpClient(address.AddressFamily);

                    await client.ConnectAsync(address, port, cts.Token);

                    await using var tls = new System.Net.Security.SslStream(client.GetStream(), false, (_, _, _, _) => true);
                    await tls.AuthenticateAsClientAsync("localhost");

                    await tls.WriteAsync(Framed(Query(0x6104)), cts.Token);

                    Assert.That(await ReceiveAsync(tls, cts.Token), Is.Not.Null, $"an answer over TLS at {address}");

                }

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion


        #region A_Limit_Of_Streams_Admits_As_Many_And_Turns_The_Next_Away()

        [Test]
        [Property("RFC", "7766 §6.2.2")]
        public async Task A_Limit_Of_Streams_Admits_As_Many_And_Turns_The_Next_Away()
        {

            var server   = NewServer(TcpOnly(MaxConcurrentStreams: 2));
            var rejected = new ConcurrentQueue<String>();

            server.OnDNSStreamConnectionRejected += (serverType, _) => rejected.Enqueue(serverType);

            await server.Start();

            try
            {

                using var cts    = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                var       port   = server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16();

                async Task<TcpClient> Connect()
                {
                    var client = new TcpClient();
                    await client.ConnectAsync(IPv4, port, cts.Token);
                    return client;
                }

                using var first  = await Connect();
                var firstAnswer  = await AskAsync(first,  1, cts.Token);

                using var second = await Connect();
                var secondAnswer = await AskAsync(second, 2, cts.Token);

                using var third  = await Connect();
                var thirdAnswer  = await AskAsync(third,  3, cts.Token);

                Assert.Multiple(() => {
                    Assert.That(firstAnswer,    Is.Not.Null, "the first of two");
                    Assert.That(secondAnswer,   Is.Not.Null, "the second of two: a limit of two is two");
                    Assert.That(thirdAnswer,    Is.Null,     "the third is closed, unanswered");
                    Assert.That(rejected.Count, Is.EqualTo(1));
                });

                // The ones it holds are not disturbed, and a place given back is a
                // place: the count goes down when a connection ends.
                Assert.That(await AskAsync(second, 4, cts.Token), Is.Not.Null);

                first.Close();

                Byte[]? answer = null;

                while (answer is null && !cts.IsCancellationRequested)
                {
                    using var next = await Connect();
                    answer = await AskAsync(next, 5, cts.Token);
                    if (answer is null)
                        await Task.Delay(50, cts.Token);
                }

                Assert.That(answer, Is.Not.Null);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region No_Read_Timeout_Is_No_Timeout_Of_Zero()

        [Test]
        public async Task No_Read_Timeout_Is_No_Timeout_Of_Zero()
        {

            // A message in two pieces, so that the server has to wait for the second.
            var server = NewServer(TcpOnly(ReadTimeout: TimeSpan.Zero));

            await server.Start();

            try
            {

                using var cts    = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                using var client = new TcpClient { NoDelay = true };

                await client.ConnectAsync(IPv4, server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16(), cts.Token);

                var stream       = client.GetStream();
                var frame        = Framed(Query(0x6105));

                await stream.WriteAsync(frame.AsMemory(0, 10), cts.Token);
                await Task.Delay(300, cts.Token);
                await stream.WriteAsync(frame.AsMemory(10),    cts.Token);

                Assert.That(await ReceiveAsync(stream, cts.Token), Is.Not.Null);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion


        #region A_Session_Timer_That_Cannot_Be_Is_Refused_At_The_Start(...)

        /// <summary>
        /// RFC 8490 §6.5.2: "The keepalive interval MUST NOT be less than ten seconds".
        /// The other three are only required to be lengths of time.
        /// </summary>
        [Test]
        [Property("RFC", "8490 §6.5.2")]
        [TestCase("keepalive",   10_000,  true)]
        [TestCase("keepalive",    9_999,  false)]
        [TestCase("keepalive",       -1,  true,   Description = "Timeout.InfiniteTimeSpan: never")]
        [TestCase("inactivity",       0,  true)]
        [TestCase("inactivity",      -1,  true,   Description = "Timeout.InfiniteTimeSpan: never")]
        [TestCase("inactivity",  -1_000,  false)]
        [TestCase("retry delay",      0,  true)]
        [TestCase("retry delay", -1_000,  false)]
        [TestCase("grace period",     0,  true)]
        [TestCase("grace period",-1_000,  false)]
        public async Task A_Session_Timer_That_Cannot_Be_Is_Refused_At_The_Start(String Timer, Int32 Milliseconds, Boolean Starts)
        {

            var defaults = new DNSServerOptions();
            var value    = TimeSpan.FromMilliseconds(Milliseconds);

            var server   = NewServer(new DNSServerOptions {
                               EnableUDPUnicast      = false,
                               EnableUDPMulticast    = false,
                               EnableTCPUnicast      = true,
                               TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                               EnableTLSUnicast      = false,
                               DSOKeepaliveInterval  = Timer == "keepalive"    ? value : defaults.DSOKeepaliveInterval,
                               DSOInactivityTimeout  = Timer == "inactivity"   ? value : defaults.DSOInactivityTimeout,
                               DSORetryDelayOnStop   = Timer == "retry delay"  ? value : defaults.DSORetryDelayOnStop,
                               DSOStopGracePeriod    = Timer == "grace period" ? value : defaults.DSOStopGracePeriod
                           });

            if (!Starts)
            {
                Assert.That(async () => await server.Start(), Throws.InvalidOperationException);
                return;
            }

            await server.Start();

            try
            {
                Assert.That(await RawDnsProbe.TcpAsync(server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16(), Query(0x6106), TimeSpan.FromSeconds(10)),
                            Is.Not.Null);
            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

    }

}
