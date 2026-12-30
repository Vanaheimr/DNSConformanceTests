using System.Collections.Concurrent;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS Push at a name server asked through a delegate, on Hermod's watcher: DNS over OCPP
    /// carries the queries, and - where the far end takes them - the DSO messages (white paper
    /// "DNS Push for OCPP" §4.3). <see cref="DnsPushAtTheNameServersTests"/> asks the same over
    /// TLS and SSH, and <see cref="DnsPushOverADelegateClientTests"/> the push client alone.
    /// </summary>
    /// <remarks>
    /// The far end is two delegates of this file: one answers queries, the other takes DSO
    /// messages and has the test answer them.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "8765 §6.1")]
    [Property("WhitePaper", "DNS Push for OCPP §4.3")]
    public class DnsPushThroughADelegateAtTheNameServersTests
    {

        #region Helpers

        private const String Name      = "push.example.";
        private const String Polled    = "192.0.2.53";
        private const String Pushed    = "192.0.2.1";

        private static readonly TimeSpan Step = TimeSpan.FromSeconds(5);

        private static readonly DNSResourceRecordTypes[] TypeA = [ DNSResourceRecordTypes.A ];

        /// <summary>The CSMS: its answers to queries, and the DSO messages that reach it.</summary>
        private sealed class FarEnd
        {

            private readonly Channel<(RawDsoMessage Message, TaskCompletionSource<IReadOnlyList<Byte[]>?> Reply)> dso = Channel.CreateUnbounded<(RawDsoMessage, TaskCompletionSource<IReadOnlyList<Byte[]>?>)>();

            public Int32 Queries;

            public Task<IReadOnlyList<Byte[]>> Resolve(IReadOnlyList<Byte[]> Messages, TimeSpan Timeout, Object? Context, CancellationToken Token)
            {
                Interlocked.Add(ref Queries, Messages.Count);
                return Task.FromResult<IReadOnlyList<Byte[]>>([.. Messages.Select(query => RawDnsResponder.Answer(query, (Name, RawDnsType.A, 300, RawDnsWriter.IPv4(Polled))))]);
            }

            public Task<IReadOnlyList<Byte[]>?> TakeDSO(IReadOnlyList<Byte[]> Messages, CancellationToken Token)
            {
                var reply = new TaskCompletionSource<IReadOnlyList<Byte[]>?>(TaskCreationOptions.RunContinuationsAsynchronously);
                dso.Writer.TryWrite((RawDsoMessage.Parse(Messages.Single()), reply));
                return reply.Task.WaitAsync(Token);
            }

            /// <summary>The SUBSCRIBE that reaches it, answered NOERROR.</summary>
            public async Task AcceptSubscribe()
            {

                using var timeout    = new CancellationTokenSource(Step);
                var (message, reply) = await dso.Reader.ReadAsync(timeout.Token);

                Assert.That(message.PrimaryTlv?.Type, Is.EqualTo(RawDsoType.Subscribe), $"a SUBSCRIBE, not {message}");

                reply.SetResult([ RawDsoMessage.Build(message.MessageId, [], QR: true) ]);

            }

            public Boolean GotDSO
                => dso.Reader.TryPeek(out _);

        }

        private static DNSClient ClientOf(DNSServerConfig Server)
            => new ([ Server ], QueryTimeout: Step, UseQueryCache: true);

        private static DNSPushWatcher WatcherOf(DNSClient                                         Client,
                                                ConcurrentQueue<DNSPushAttemptResults>  Told)
        {

            var watcher = new DNSPushWatcher(Client) {
                              Services      = [],
                              QueryTimeout  = Step
                          };

            watcher.OnNameServerAnswered += (_, _, _, _, _, result, _) => {
                Told.Enqueue(result);
                return Task.CompletedTask;
            };

            return watcher;

        }

        private static String[] Addresses(DNSPushWatch Watch)
            => [.. Watch.Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order()];

        private static async Task<Boolean> Eventually(Func<Boolean> Condition)
        {

            for (var until = DateTime.UtcNow + Step; DateTime.UtcNow < until; await Task.Delay(25))
                if (Condition())
                    return true;

            return Condition();

        }

        #endregion


        #region A_Watch_Subscribes_Through_A_Delegate_That_Carries_DSO

        /// <summary>
        /// The SUBSCRIBE goes to the far end the queries go to, what it pushes is what the watch
        /// holds, and a query for the name is answered with it.
        /// </summary>
        [Test]
        public async Task A_Watch_Subscribes_Through_A_Delegate_That_Carries_DSO()
        {

            var       farEnd = new FarEnd();
            var       told   = new ConcurrentQueue<DNSPushAttemptResults>();
            using var dso    = new DNSDelegatedDSO("csms", farEnd.TakeDSO);

            await using var client   = ClientOf(DNSServerConfig.Delegated("csms", farEnd.Resolve, DSO: dso));
            await using var watcher  = WatcherOf(client, told);

            var watching = watcher.WatchAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A);

            await farEnd.AcceptSubscribe();

            var push = RawDsoMessage.Unidirectional(new RawDsoTlv(RawDsoType.Push,
                                                                  new RawDnsWriter().RR(Name, RawDnsType.A, RawDnsClass.IN, 300, RawDnsWriter.IPv4(Pushed)).ToArray()));

            Assert.That(await dso.ReceiveAsync([ push ]), Is.True, "what is pushed is taken");

            var watch = await watching.WaitAsync(Step);

            Assert.That(await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed && Addresses(watch).SequenceEqual([ Pushed ])), Is.True,
                        $"the watch is pushed: {watch.Mode}, {String.Join(", ", Addresses(watch))}");

            var before = farEnd.Queries;
            var info   = await client.Query(DNSServiceName.Parse(Name), TypeA);

            Assert.Multiple(() => {
                Assert.That(told,                                                             Is.EqualTo(new[] { DNSPushAttemptResults.Subscribed }));
                Assert.That(info.Answers.OfType<A>().Select(a => a.IPv4Address.ToString()),   Is.EqualTo(new[] { Pushed }), "what was pushed is the answer");
                Assert.That(info.Origin.Transport,                                            Is.EqualTo(DNSTransport.Delegated));
                Assert.That(farEnd.Queries,                                                   Is.EqualTo(before),           "and no query goes out for it");
            });

            // The connection goes first, so that the watcher has nobody to unsubscribe at.
            dso.Disconnected();

        }

        #endregion

        #region A_Delegate_Without_DSO_Is_Polled_And_Not_Asked_To_Subscribe

        /// <summary>
        /// A delegate that carries queries alone has no way to subscribe: the name is asked for
        /// instead, and nobody is told of an attempt, as none was made.
        /// </summary>
        [Test]
        public async Task A_Delegate_Without_DSO_Is_Polled_And_Not_Asked_To_Subscribe()
        {

            var farEnd = new FarEnd();
            var told   = new ConcurrentQueue<DNSPushAttemptResults>();

            await using var client   = ClientOf(DNSServerConfig.Delegated("csms", farEnd.Resolve));
            await using var watcher  = WatcherOf(client, told);

            var watch = await watcher.WatchAsync(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A).WaitAsync(Step);

            Assert.That(await Eventually(() => Addresses(watch).SequenceEqual([ Polled ])), Is.True, "the name is asked for");

            Assert.Multiple(() => {
                Assert.That(watch.Mode,     Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(farEnd.GotDSO,  Is.False);
                Assert.That(told,           Is.Empty,  "no attempt to subscribe was made at a server that cannot take one");
            });

        }

        #endregion

    }

}
