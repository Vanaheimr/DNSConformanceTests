using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using DNSConformance.Core;
using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// Which push server a client takes, and which it does not (white paper "DNS
    /// Push Notifications for OCPP", chapter 11): a server that fails its
    /// authentication is no server at all (T6, section 8.1); a zone that publishes
    /// <c>_dns-push-ssh._tcp</c> is dialled over SSH, its host key held to what the
    /// SSHFP records said (T16), and not dialled where they said nothing that
    /// validates (T17); and where a zone publishes both services, the order of the
    /// configuration decides, not the SRV priorities (T18, decision Q9).
    /// Hermod's <c>DNSPushWatcher</c> against a scripted resolver and scripted push
    /// servers over TLS and SSH.
    /// </summary>
    /// <remarks>
    /// SSHFP records are validated by the caller of the watcher - in the reference
    /// implementation the node, with DNSSEC -, which hands the watcher the SSH
    /// options of a target, or none (<c>SSHOptionsAsync</c>). Here the test is that
    /// caller: a host key pinned is an SSHFP record that validated, null is one that
    /// did not.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765")]
    public class DnsPushServerChoiceTests
    {

        private const UInt16 SOA  = 6;
        private const UInt16 A    = 1;
        private const UInt16 SRV  = 33;

        private const String Zone     = "conformance.test.";
        private const String Watched  = "station.conformance.test.";
        private const String Pushed   = "192.0.2.90";
        private const String Polled   = "192.0.2.91";
        private const String PushTls  = "_dns-push-tls._tcp.conformance.test.";
        private const String PushSsh  = "_dns-push-ssh._tcp.conformance.test.";

        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(2);


        #region Helpers

        /// <summary>
        /// The resolver: the SOA of <see cref="Zone"/>, the SRV records the test sets,
        /// an A record of every target at 127.0.0.1, and the A record of
        /// <see cref="Watched"/> as <see cref="Polled"/>, with the TTL the test sets -
        /// what a client that polls sees. Every question is recorded.
        /// </summary>
        private sealed class Resolver : IAsyncDisposable
        {

            public readonly Dictionary<String, (UInt16 Priority, UInt16 Port, String Target)[]>  Srv = [];
            public          UInt32                                                              WatchedTtl = 300;
            public readonly ConcurrentQueue<(String Name, UInt16 Type, TimeSpan At)>            Asked = new();
            public readonly Stopwatch                                                           Clock = Stopwatch.StartNew();

            private readonly ScriptedUdpServer server;

            public Int32 Port => server.Port;

            public Resolver()
                => server = new ScriptedUdpServer(Respond);

            public TimeSpan[] AskedFor(String Name, UInt16 Type)
                => [ .. Asked.Where(q => q.Name == Name && q.Type == Type).Select(q => q.At) ];

            private Byte[]? Respond(Byte[] Request)
            {

                var question = RawDnsReader.Parse(Request, RawDnsReaderOptions.Lenient).Questions[0];
                var name     = question.Name.Canonical.TrimEnd('.') + ".";

                Asked.Enqueue((name, question.Type, Clock.Elapsed));

                if (question.Type == SOA && name == Zone)
                    return RawDnsResponder.Answer(Request, (Zone, SOA, 3600, Soa()));

                if (question.Type == SRV && Srv.TryGetValue(name, out var srv))
                    return RawDnsResponder.Answer(Request, [ .. srv.Select(r => (name, SRV, 300u, SrvData(r.Priority, 0, r.Port, r.Target))) ]);

                if (question.Type == A && name == Watched)
                    return RawDnsResponder.Answer(Request, (Watched, A, WatchedTtl, RawDnsWriter.IPv4(Polled)));

                if (question.Type == A && name.EndsWith("." + Zone) && name != Watched)
                    return RawDnsResponder.Answer(Request, (name, A, 300u, RawDnsWriter.IPv4("127.0.0.1")));

                return name == Zone || name.EndsWith("." + Zone)
                           ? RawDnsResponder.Negative(Request, 0, Zone)
                           : RawDnsResponder.Rcode(Request, 3);

            }

            public ValueTask DisposeAsync()
                => server.DisposeAsync();

        }

        private static Byte[] Soa()
            => RawDnsWriter.Soa("ns1." + Zone, "hostmaster." + Zone, Minimum: 3600);

        private static Byte[] SrvData(UInt16 Priority, UInt16 Weight, UInt16 Port, String Target)
            => new RawDnsWriter().U16(Priority).U16(Weight).U16(Port).Name(Target).ToArray();

        /// <summary>
        /// A push server, scripted: a Keepalive that establishes the session is answered
        /// with long timeouts, a SUBSCRIBE with NOERROR and a PUSH of
        /// <see cref="Watched"/>'s A record as <see cref="Pushed"/>. The SUBSCRIBEs are
        /// counted.
        /// </summary>
        private sealed class PushScript
        {

            private Int32 subscribes;

            public Int32 Subscribes => Volatile.Read(ref subscribes);

            public IEnumerable<Byte[]> Respond(Byte[] Request)
            {

                if (!RawDsoMessage.IsDso(Request))
                    return [ RawDnsResponder.Rcode(Request, 5) ];

                var message = RawDsoMessage.Parse(Request);

                if (message.PrimaryTlv?.Type == RawDsoType.Keepalive && !message.QR && message.MessageId != 0)
                    return [ RawDsoMessage.Build(message.MessageId, [ RawDsoTlv.Keepalive(UInt32.MaxValue, 3_600_000) ], QR: true) ];

                if (message.PrimaryTlv?.Type == RawDsoType.Subscribe && !message.QR)
                {

                    Interlocked.Increment(ref subscribes);

                    var change = new RawDnsWriter().RR(Watched, A, RawDnsClass.IN, 300, RawDnsWriter.IPv4(Pushed)).ToArray();

                    return [ RawDsoMessage.Build(message.MessageId, [], QR: true),
                             RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push, change)) ];

                }

                return [];

            }

        }

        private static DNSClient ClientOf(Resolver Resolver)
            => new (IPv4Address.Localhost,
                    IPPort.Parse((UInt16) Resolver.Port),
                    QueryTimeout:   QueryTimeout,
                    UseQueryCache:  false);

        private static readonly DNSServerCertificateValidationHandler AcceptAll = (_, _, _, _) => TLSValidationResult.Success();

        /// <summary>
        /// The SSH options of a target whose SSHFP records validated: its host key
        /// pinned, the zone's login.
        /// </summary>
        private static SSHClientOptions Validated()
            => ScriptedSshServer.ClientOptions(ScriptedSshServer.SharedHostKey, ScriptedSshServer.SharedClientKey);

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

        #endregion


        #region T6: no session with a server that failed its authentication

        [Test]
        public async Task A_Tls_Push_Server_Whose_Certificate_Is_Not_Accepted_Is_Sent_No_Subscribe()
        {

            // T6: "A PUSH over a session whose server failed authentication." -
            // "Never: the session is not established (section 8.1)." RFC 8765 §7.2:
            // the client "MUST" authenticate the server; a certificate turned down
            // ends it before a single DNS message.
            var             script   = new PushScript();
            await using var push     = new ScriptedTlsServer(script.Respond);
            await using var resolver = new Resolver();

            resolver.Srv[PushTls] = [ (0, (UInt16) push.Port, "push.conformance.test.") ];

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           CertificateValidator  = (_, _, _, _) => TLSValidationResult.Failed("not the push server's certificate"),
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Length > 0, TimeSpan.FromSeconds(5)), Is.True, "the records are polled instead");

            Assert.Multiple(() => {
                Assert.That(push.Requests,     Is.Empty,                              "not a message reaches a server whose certificate was turned down");
                Assert.That(script.Subscribes, Is.Zero,                               "no SUBSCRIBE");
                Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "no subscription");
                Assert.That(Addresses(watch),  Is.EqualTo(new[] { Polled }),          "and nothing pushed: the records are those asked for");
            });

        }

        [Test]
        public async Task Without_A_Validator_A_Certificate_The_Machine_Does_Not_Trust_Is_Not_Accepted()
        {

            // No validator given to the watcher nor to its DNS client: the machine
            // judges, and the suite's self-signed certificate is no machine's.
            var             script   = new PushScript();
            await using var push     = new ScriptedTlsServer(script.Respond);
            await using var resolver = new Resolver();

            resolver.Srv[PushTls] = [ (0, (UInt16) push.Port, "push.conformance.test.") ];

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           QueryTimeout  = QueryTimeout,
                                           RetryDelay    = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Length > 0, TimeSpan.FromSeconds(5)), Is.True, "the records are polled instead");

            Assert.Multiple(() => {
                Assert.That(push.Requests,     Is.Empty,                              "not a message reaches a server the machine does not trust");
                Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling));
            });

        }

        [Test]
        public async Task An_Ssh_Push_Server_With_Another_Host_Key_Is_Sent_No_Subscribe()
        {

            // T6 over SSH: the host key is not the one the SSHFP records name. The
            // client turns away at the key exchange, before it signs in.
            var             script   = new PushScript();
            await using var push     = new ScriptedSshServer(script.Respond, HostKey: SshHostKey.GenerateEd25519());
            await using var resolver = new Resolver();

            resolver.Srv[PushSsh] = [ (0, (UInt16) push.Port, "push.conformance.test.") ];

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           Services      = [ DNSPushServices.SSH ],
                                           SSHOptions    = _ => Validated(),
                                           QueryTimeout  = QueryTimeout,
                                           RetryDelay    = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Length > 0, TimeSpan.FromSeconds(5)), Is.True, "the records are polled instead");

            Assert.Multiple(() => {
                Assert.That(push.ConnectionCount,     Is.GreaterThan(0),                     "the client dialled the target");
                Assert.That(push.LoginAttempts,       Is.Zero,                               "and did not sign in at a host whose key is not the one it was told");
                Assert.That(push.SubsystemRequests,   Is.Zero,                               "nor ask for the channel");
                Assert.That(script.Subscribes,        Is.Zero,                               "no SUBSCRIBE");
                Assert.That(watch.Mode,               Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(Addresses(watch),         Is.EqualTo(new[] { Polled }));
            });

        }

        #endregion


        #region T16, T17: push servers over SSH, found by _dns-push-ssh._tcp

        [Test]
        public async Task A_Zone_Publishing_Dns_Push_Ssh_Is_Subscribed_To_Over_Ssh_At_Its_Srv_Target()
        {

            // T16: the SRV target at the record's port, the host key authenticated by
            // the validated SSHFP record, the channel opened with the zone's login,
            // and the subscription made.
            var             script   = new PushScript();
            await using var push     = new ScriptedSshServer(script.Respond);
            await using var resolver = new Resolver();

            resolver.Srv[PushSsh] = [ (0, (UInt16) push.Port, "push.conformance.test.") ];

            var asked = new ConcurrentQueue<DNSPushServer>();

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           Services         = [ DNSPushServices.SSH ],
                                           SSHOptionsAsync  = (server, _) => { asked.Enqueue(server); return ValueTask.FromResult<SSHClientOptions?>(Validated()); },
                                           QueryTimeout     = QueryTimeout,
                                           RetryDelay       = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Contains(Pushed), TimeSpan.FromSeconds(5)), Is.True, "the PUSH arrives");

            Assert.Multiple(() => {
                Assert.That(resolver.AskedFor(PushSsh, SRV),                     Is.Not.Empty,                        "_dns-push-ssh._tcp under the zone is asked for");
                Assert.That(asked.Select(server => server.Target.FullName.TrimEnd('.')),
                                                                                 Is.EqualTo(new[] { "push.conformance.test" }), "the SRV target is the one whose SSHFP records are asked about");
                Assert.That(asked.Select(server => (Int32) server.Port.ToUInt16()),
                                                                                 Is.EqualTo(new[] { push.Port }),     "at the record's port");
                Assert.That(push.AuthenticationCount,                            Is.EqualTo(1),                       "one login");
                Assert.That(push.ChannelsOpened,                                 Is.EqualTo(1),                       "one channel of the subsystem");
                Assert.That(script.Subscribes,                                   Is.EqualTo(1),                       "one SUBSCRIBE");
                Assert.That(watch.Mode,                                          Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.Server?.Service,                               Is.EqualTo(DNSPushServices.SSH));
                Assert.That(Addresses(watch),                                    Is.EqualTo(new[] { Pushed }),        "the pushed record, not the polled one");
            });

        }

        [Test]
        public async Task An_Ssh_Target_Whose_Sshfp_Records_Do_Not_Validate_Is_Not_Dialled_And_Asked_About_Again_Later()
        {

            // T17: "the SSHFP record does not validate, and no pin or host CA is
            // configured." - "The target is not used; the Local Controller asks again
            // at TTL end."
            var             script   = new PushScript();
            await using var push     = new ScriptedSshServer(script.Respond);
            await using var resolver = new Resolver { WatchedTtl = 2 };

            resolver.Srv[PushSsh] = [ (0, (UInt16) push.Port, "push.conformance.test.") ];

            var asked = new ConcurrentQueue<TimeSpan>();

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           Services         = [ DNSPushServices.SSH ],
                                           SSHOptionsAsync  = (_, _) => { asked.Enqueue(resolver.Clock.Elapsed); return ValueTask.FromResult<SSHClientOptions?>(null); },
                                           QueryTimeout     = QueryTimeout,
                                           RetryDelay       = TimeSpan.FromSeconds(2)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => asked.Count >= 2, TimeSpan.FromSeconds(12)), Is.True,
                        $"the target is asked about again: {asked.Count} time(s) in 12 s");

            var times = asked.ToArray();

            Assert.Multiple(() => {
                Assert.That(push.ConnectionCount,  Is.Zero,                               "a target without a key to hold it to is not dialled");
                Assert.That(script.Subscribes,     Is.Zero);
                Assert.That(watch.Mode,            Is.EqualTo(DNSPushWatchModes.Polling), "the records are polled");
                Assert.That(Addresses(watch),      Is.EqualTo(new[] { Polled }));
                Assert.That(times[1] - times[0],   Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1.8)),
                            "not again before the TTL of what was polled ran out");
            });

        }

        #endregion


        #region T18: TLS and SSH, in the order of the configuration

        [Test]
        public async Task Of_Both_Services_The_Tls_Targets_Are_Tried_First_Whatever_The_Srv_Priorities()
        {

            // T18: "the SSH targets with the better SRV priority; discover is
            // ["tls", "ssh"]." - "The TLS targets are tried first; the SSH targets only
            // when no TLS target accepts." Decision Q9: "TLS or SSH chosen by the
            // configuration, not by SRV priorities".
            var             tlsScript = new PushScript();
            var             sshScript = new PushScript();
            await using var tls       = new ScriptedTlsServer(tlsScript.Respond);
            await using var ssh       = new ScriptedSshServer(sshScript.Respond);
            await using var resolver  = new Resolver();

            resolver.Srv[PushTls] = [ (10, (UInt16) tls.Port, "tls.conformance.test.") ];
            resolver.Srv[PushSsh] = [ ( 0, (UInt16) ssh.Port, "ssh.conformance.test.") ];

            var sshAsked = 0;

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           Services              = [ DNSPushServices.TLS, DNSPushServices.SSH ],
                                           CertificateValidator  = AcceptAll,
                                           SSHOptions            = _ => { Interlocked.Increment(ref sshAsked); return Validated(); },
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Contains(Pushed), TimeSpan.FromSeconds(5)), Is.True, "the PUSH arrives");

            Assert.Multiple(() => {
                Assert.That(watch.Server?.Service,  Is.EqualTo(DNSPushServices.TLS), "the TLS target, of the worse priority");
                Assert.That(tlsScript.Subscribes,   Is.EqualTo(1));
                Assert.That(ssh.ConnectionCount,    Is.Zero,                         "the SSH target is not dialled while a TLS target accepts");
                Assert.That(sshAsked,               Is.Zero,                         "nor its SSH options asked for");
            });

        }

        [Test]
        public async Task Of_Both_Services_The_Ssh_Targets_Are_Tried_When_No_Tls_Target_Accepts()
        {

            var             sshScript = new PushScript();
            await using var ssh       = new ScriptedSshServer(sshScript.Respond);
            await using var resolver  = new Resolver();

            // The TLS target turns its certificate down: no TLS target accepts.
            var             tlsScript = new PushScript();
            await using var tls       = new ScriptedTlsServer(tlsScript.Respond);

            resolver.Srv[PushTls] = [ (10, (UInt16) tls.Port, "tls.conformance.test.") ];
            resolver.Srv[PushSsh] = [ ( 0, (UInt16) ssh.Port, "ssh.conformance.test.") ];

            using var       client   = ClientOf(resolver);
            await using var watcher  = new DNSPushWatcher(client) {
                                           Services              = [ DNSPushServices.TLS, DNSPushServices.SSH ],
                                           CertificateValidator  = (_, _, _, _) => TLSValidationResult.Failed("not this one"),
                                           SSHOptions            = _ => Validated(),
                                           QueryTimeout          = QueryTimeout,
                                           RetryDelay            = TimeSpan.FromMinutes(5)
                                       };

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Watched), DNSResourceRecordTypes.A);

            Assert.That(await Eventually(() => Addresses(watch).Contains(Pushed), TimeSpan.FromSeconds(8)), Is.True, "the PUSH arrives over SSH");

            Assert.Multiple(() => {
                Assert.That(watch.Server?.Service,  Is.EqualTo(DNSPushServices.SSH));
                Assert.That(tls.Requests,           Is.Empty,                         "the TLS target was tried, and sent nothing once turned down");
                Assert.That(sshScript.Subscribes,   Is.EqualTo(1));
            });

        }

        #endregion

    }

}
