using System.Buffers.Binary;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// DNS over SSH at the server (white paper "DNS over SSH"): what
    /// <see cref="DNSServer.ServeSSHSubsystemAsync"/> makes of a channel. Hermod's SSH
    /// carries the octets, and every DNS message on it is built and read by the suite.
    /// </summary>
    [TestFixture]
    public class DnsOverSshServerTests
    {

        #region Data

        private static readonly TimeSpan Answer = TimeSpan.FromSeconds(10);

        private DNSServer  dns  = null!;
        private SshServer  ssh  = null!;

        [OneTimeSetUp]
        public async Task StartServers()
        {

            dns = new DNSServer(
                      new AuthoritativeDNSRequestHandler(ZoneFixtures.CreateStandardZone()),
                      new DNSServerOptions {
                          EnableUDPUnicast    = false,
                          EnableUDPMulticast  = false,
                          EnableTCPUnicast    = true,
                          TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                          EnableDNSPush       = true
                      }
                  );

            await dns.Start();

            ssh = new SshServer(new SshServerOptions {
                      HostKeys       = [ ScriptedSshServer.SharedHostKey ],
                      Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(ScriptedSshServer.SharedClientKey.PublicKeyBlob),
                      Subsystems     = (_, name, _) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                           name == DNSServer.SSHSubsystemName
                                                               ? dns.ServeSSHSubsystemAsync
                                                               : null
                                                       )
                  });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));

        }

        [OneTimeTearDown]
        public async Task StopServers()
        {
            await ssh.DisposeAsync();
            await dns.Stop();
        }

        private ValueTask<SSHClient> ConnectAsync(CancellationToken CancellationToken)

            => SSHClient.Connect(
                   "127.0.0.1",
                   ssh.LocalEndPoint.Port,
                   ScriptedSshServer.ClientOptions(ScriptedSshServer.SharedHostKey, ScriptedSshServer.SharedClientKey),
                   CancellationToken
               );

        /// <summary>The next message of the channel without its length, or null where the channel ended before one began.</summary>
        private static async Task<Byte[]?> ReadAsync(SshMuxChannel Channel, CancellationToken CancellationToken)
        {

            var length = new Byte[2];

            if (await Channel.Input.ReadAtLeastAsync(length, 2, throwOnEndOfStream: false, CancellationToken) < 2)
                return null;

            var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];

            await Channel.Input.ReadExactlyAsync(message, CancellationToken);

            return message;

        }

        private static async Task AssertAnswersAQuery(SshMuxChannel Channel, UInt16 Id, String Because, CancellationToken CancellationToken)
        {

            await Channel.SendDataAsync(ScriptedSshServer.Framed(RawDnsWriter.Query(Id, ZoneFixtures.AName, RawDnsType.A)), CancellationToken);

            var raw = await ReadAsync(Channel, CancellationToken);

            Assert.That(raw, Is.Not.Null, Because);

            var response = RawDnsReader.Parse(raw!);

            Assert.Multiple(() => {
                Assert.That(response.Id,      Is.EqualTo(Id), Because);
                Assert.That(response.Answers, Is.Not.Empty,   Because);
            });

        }

        #endregion


        #region A_Subscription_Is_Served_Over_SSH()

        [Test]
        [Property("RFC", "8765 §5, §6.2")]
        public async Task A_Subscription_Is_Served_Over_SSH()
        {

            // RFC 8765 §5 requires TLS of a connection that carries DNS Push, for its
            // confidentiality and authentication. SSH gives both, and the white paper
            // on DNS over SSH lets it stand in. Plain TCP of the same server does not.
            using var cts = new CancellationTokenSource(Answer);

            var subscribe = RawDsoMessage.Request(0x2001, RawDsoTlv.Subscribe(ZoneFixtures.MultiName, RawDnsType.A));

            await using var client  = await ConnectAsync(cts.Token);
            var             channel = await client.OpenSubsystem(DNSServer.SSHSubsystemName, cts.Token);

            await channel.SendDataAsync(ScriptedSshServer.Framed(subscribe), cts.Token);

            var granted = await ReadAsync(channel, cts.Token);
            var pushed  = await ReadAsync(channel, cts.Token);

            var refused = await RawDnsProbe.TcpAsync(dns.ActiveTCPUnicastSocket!.Value.Port.ToUInt16(), subscribe);

            Assert.That(granted, Is.Not.Null);
            Assert.That(pushed,  Is.Not.Null);
            Assert.That(refused, Is.Not.Null);

            Assert.Multiple(() => {

                Assert.That(RawDsoMessage.Parse(granted!).MessageId,        Is.EqualTo(0x2001));
                Assert.That(RawDsoMessage.Parse(granted!).RCode,            Is.Zero, "the SUBSCRIBE is granted over SSH");
                Assert.That(RawDsoMessage.Parse(pushed!).PrimaryTlv?.Type,  Is.EqualTo(RawDsoType.Push), "and the records there are follow it");

                Assert.That(RawDsoMessage.Parse(refused!).RCode,            Is.Not.Zero, "over TCP it is refused (RFC 8765 §5)");

            });

        }

        #endregion

        #region A_Length_No_Message_Has_Ends_The_Channel_And_Not_The_Connection(Octets)

        [Test]
        [Property("RFC",   "4254 §6.10")]
        [Property("Paper", "DNS over SSH §3.5")]
        [TestCase("0000",                       TestName = "Ssh_protocol_error__length_of_zero")]
        [TestCase("000b0001010000010000000000", TestName = "Ssh_protocol_error__eleven_octets")]
        public async Task A_Length_No_Message_Has_Ends_The_Channel_And_Not_The_Connection(String Octets)
        {

            using var cts = new CancellationTokenSource(Answer);

            await using var client  = await ConnectAsync(cts.Token);
            var             channel = await client.OpenSubsystem(DNSServer.SSHSubsystemName, cts.Token);

            // The control: until the protocol error the channel is served.
            await AssertAnswersAQuery(channel, 0x2101, "a query before the protocol error is answered", cts.Token);

            await channel.SendDataAsync(Convert.FromHexString(Octets), cts.Token);

            Assert.That(await ReadAsync(channel, cts.Token), Is.Null, "a protocol error is not answered, it ends the channel");

            var statuses = new List<UInt32>();

            while (await channel.ReadRequestAsync(cts.Token) is SshChannelRequest request)
                if (request.Type == "exit-status")
                    statuses.Add(BinaryPrimitives.ReadUInt32BigEndian(request.Data));

            Assert.That(statuses, Is.EqualTo(new UInt32[] { 1 }), "with exit-status 1, once (RFC 4254 §6.10)");

            var next = await client.OpenSubsystem(DNSServer.SSHSubsystemName, cts.Token);

            await AssertAnswersAQuery(next, 0x2102, "the SSH connection stays, and serves another channel", cts.Token);

        }

        #endregion

    }

}
