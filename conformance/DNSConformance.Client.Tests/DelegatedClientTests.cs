using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;
using DNSConformance.Core.Scripted;

namespace DNSConformance.Client.Tests
{

    /// <summary>
    /// DNS queries another protocol carries in batches: the client side of DNS over
    /// OCPP, <see cref="DNSDelegatedClient"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The white paper "DNS over OCPP" sends one to sixteen DNS messages in one
    /// <c>ResolveDNS</c> and has as many answers come back, in the order of the
    /// queries. What a message says is DNS and is judged here by the suite's own
    /// reader; what a batch is, is the paper's section 3.
    /// </para>
    /// <para>
    /// The far end is a delegate of this file: it records what it is given and
    /// answers what the test says, so no OCPP is needed, and nothing of Hermod's
    /// answering side (<c>DNSBatchResponder</c>) stands behind these tests.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("Paper", "DNS over OCPP §3")]
    public class DelegatedClientTests
    {

        #region Data

        /// <summary>The EDNS(0) option code of Padding (RFC 7830 §3).</summary>
        private const UInt16 PaddingOption = 12;

        private static readonly TimeSpan Timeout   = TimeSpan.FromSeconds(5);

        /// <summary>Long enough for what a test asks together to be queued together, on a busy machine too.</summary>
        private static readonly TimeSpan Gathering = TimeSpan.FromMilliseconds(150);

        private static readonly DNSResourceRecordTypes[] TypeA    = [ DNSResourceRecordTypes.A ];
        private static readonly DNSResourceRecordTypes[] TwoTypes = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];


        private sealed record Batch(Byte[][] Queries, TimeSpan Timeout, Object? Context, CancellationToken Token)
        {
            public String[] Names
                => [.. Queries.Select(query => RawDnsReader.Parse(query).Questions[0].Name.Canonical)];
        }


        /// <summary>
        /// The carrier: records every batch, and answers it as the test says.
        /// </summary>
        private sealed class Carrier(Func<Batch, Task<IReadOnlyList<Byte[]>>> Respond)
        {

            private Int32 outstanding;
            private Int32 mostOutstanding;

            public ConcurrentQueue<Batch>  Batches            { get; } = new();

            /// <summary>The most batches that were ever outstanding at the same time.</summary>
            public Int32                   MostOutstanding    => Volatile.Read(ref mostOutstanding);

            public Carrier(Func<Byte[], Byte[]> AnswerOne)
                : this(batch => Task.FromResult<IReadOnlyList<Byte[]>>([.. batch.Queries.Select(AnswerOne)]))
            { }

            public async Task<IReadOnlyList<Byte[]>> Send(IReadOnlyList<Byte[]>  Queries,
                                                          TimeSpan               BatchTimeout,
                                                          Object?                Context,
                                                          CancellationToken      Token)
            {

                var now = Interlocked.Increment(ref outstanding);

                for (var most = MostOutstanding; now > most; most = MostOutstanding)
                    Interlocked.CompareExchange(ref mostOutstanding, now, most);

                try
                {
                    var batch = new Batch([.. Queries], BatchTimeout, Context, Token);
                    Batches.Enqueue(batch);
                    return await Respond(batch);
                }
                finally
                {
                    Interlocked.Decrement(ref outstanding);
                }

            }

            public async Task HasBatches(Int32 Count)
            {
                for (var clock = Stopwatch.StartNew(); Batches.Count < Count; await Task.Delay(5))
                    if (clock.Elapsed > TimeSpan.FromSeconds(10))
                        Assert.Fail($"{Count} batches were expected at the carrier, {Batches.Count} arrived");
            }

        }


        /// <summary>
        /// An address that says which query it answers: "host7.example." has 192.0.2.7.
        /// </summary>
        private static Byte[] AnswerWithAddress(Byte[] Query)
        {

            var question  = RawDnsReader.Parse(Query).Questions[0];
            var name      = $"{question.Name.Canonical}.";
            var host      = Byte.TryParse(new String([.. name.TakeWhile(c => c != '.').Where(Char.IsAsciiDigit)]), out var number) ? number : (Byte) 0;

            return question.Type == RawDnsType.AAAA
                       ? RawDnsResponder.Answer(Query, (name, RawDnsType.AAAA, 300, RawDnsWriter.IPv6($"2001:db8::{host}")))
                       : RawDnsResponder.Answer(Query, (name, RawDnsType.A,    300, [192, 0, 2, host]));

        }

        private static String[] AddressesOf(DNSInfo Answer)
            => [.. Answer.Answers.OfType<A>().Select(a => a.IPv4Address.ToString())];

        private static Task<DNSInfo> AskFor(IDNSClient Client, Int32 Host, TimeSpan? QueryTimeout = null, CancellationToken Token = default)
            => Client.Query(DNSServiceName.Parse($"host{Host}.example."), TypeA, QueryTimeout ?? Timeout, CancellationToken: Token);

        #endregion


        #region What a query says (section 3.2)

        /// <summary>
        /// The example of section 3.5, whose octets the paper calls test vectors.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.5, T1, T2")]
        public async Task The_Example_Of_The_Paper_Goes_Out_And_Is_Read_Octet_For_Octet()
        {

            String[] queries = [ "AAABAAABAAAAAAABBG50czEDY3BvB2V4YW1wbGUAAAEAAQAAKRAAAAAAAAAA",
                                 "AAABAAABAAAAAAABBG50czEDY3BvB2V4YW1wbGUAABwAAQAAKRAAAAAAAAAA" ];

            String[] answers = [ "AACBgAABAAEAAAABBG50czEDY3BvB2V4YW1wbGUAAAEAAcAMAAEAAQAADhAABMAAAnsAACkQAAAAAAAAAA==",
                                 "AACBgAABAAAAAQABBG50czEDY3BvB2V4YW1wbGUAABwAAcARAAYAAQAADhAAJwNuczHAEQpob3N0bWFzdGVywBF4xCWZAAAcIAAADhAAEnUAAAAOEAAAKRAAAAAAAAAA" ];

            var carrier = new Carrier(_ => Task.FromResult<IReadOnlyList<Byte[]>>([.. answers.Select(Convert.FromBase64String)]));

            // "unpadded here for brevity"
            await using var client = new DNSDelegatedClient("lc1", carrier.Send) { PaddingBlockSize = 0 };

            var answer = await client.Query(DomainName.Parse("nts1.cpo.example"), TwoTypes, Timeout);

            Assert.That(carrier.Batches, Has.Count.EqualTo(1), "T1: A and AAAA of a name in one ResolveDNS with two queries");

            Assert.Multiple(() => {
                Assert.That(carrier.Batches.Single().Queries.Select(Convert.ToBase64String),  Is.EqualTo(queries));
                Assert.That(AddressesOf(answer),                                               Is.EqualTo(new[] { "192.0.2.123" }));
                Assert.That(answer.Answers.OfType<A>().Single().TimeToLive,                    Is.EqualTo(TimeSpan.FromSeconds(3600)));
                Assert.That(answer.Answers.OfType<AAAA>(),                                     Is.Empty);
                Assert.That(answer.Authorities.OfType<SOA>().Count(),                          Is.EqualTo(1));
                Assert.That(answer.ResponseCode,                                               Is.EqualTo(DNSResponseCodes.NoError));
            });

        }


        /// <summary>
        /// "Queries only", one question each, "DNS ID 0", and 4096 octets on offer.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.2")]
        [Property("RFC",   "9619 §4, 8484 §4.1, 6891 §6.1.2")]
        public async Task Every_Query_Is_A_Query_Of_One_Question_With_ID_0_And_Offers_4096_Octets()
        {

            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            await client.Query(DNSServiceName.Parse("host1.example."), TwoTypes, Timeout);
            await client.Query(DNSServiceName.Parse("host2.example."), TypeA,    Timeout);

            var queries = carrier.Batches.SelectMany(batch => batch.Queries).Select(query => RawDnsReader.Parse(query)).ToArray();

            Assert.That(queries, Has.Length.EqualTo(3));

            Assert.Multiple(() => {

                Assert.That(queries.Select(query => query.Questions[0].Type),  Is.EqualTo(new[] { RawDnsType.A, RawDnsType.AAAA, RawDnsType.A }));

                foreach (var query in queries)
                {
                    Assert.That(query.Id,                 Is.Zero,             "\"The DNS ID of a query SHOULD be 0\"");
                    Assert.That(query.QR,                 Is.False);
                    Assert.That(query.Opcode,             Is.Zero);
                    Assert.That(query.Questions,          Has.Count.EqualTo(1), "\"exactly one question\"");
                    Assert.That(query.RD,                 Is.True,             "recursion is desired where nobody says otherwise");
                    Assert.That(query.Edns?.PayloadSize,  Is.EqualTo(4096),    "\"A sender SHOULD offer 4096\"");
                    Assert.That(query.Edns?.Do,           Is.False);
                }

            });

        }


        /// <summary>
        /// What the client is told to ask with is in the query: DO, RD, options, the size.
        /// </summary>
        [Test]
        [Property("RFC", "6891 §6.1.2, 3225 §3, 1035 §4.1.1")]
        public async Task What_The_Client_Is_Set_To_Ask_With_Is_In_The_Query()
        {

            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, RecursionDesired: false) {
                                         DnssecOK        = true,
                                         UDPPayloadSize  = 1400
                                     };

            client.EDNSOptions.Add(new EDNSOption((EDNSOptionCode) 65001, [ 1, 2, 3 ]));

            await client.Query(DNSServiceName.Parse("host1.example."), TypeA, Timeout);
            await client.Query(DNSServiceName.Parse("host2.example."), TypeA, Timeout, RecursionDesired: true);

            var queries = carrier.Batches.SelectMany(batch => batch.Queries).Select(query => RawDnsReader.Parse(query)).ToArray();

            Assert.That(queries, Has.Length.EqualTo(2));

            Assert.Multiple(() => {

                Assert.That(queries[0].RD, Is.False, "the client's own setting");
                Assert.That(queries[1].RD, Is.True,  "what one query says goes before it");

                foreach (var query in queries)
                {
                    Assert.That(query.Edns?.Do,           Is.True);
                    Assert.That(query.Edns?.PayloadSize,  Is.EqualTo(1400));
                    Assert.That(query.Edns?.Options.Where(option => option.Code == 65001).Select(option => option.Data),
                                                          Is.EqualTo(new[] { new Byte[] { 1, 2, 3 } }));
                    Assert.That(query.Wire.Length % 128,  Is.Zero, "and it is padded all the same");
                }

            });

        }


        /// <summary>
        /// "a sender SHOULD pad every query to a multiple of 128 octets".
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.2, T16")]
        [Property("RFC",   "8467 §4.1, 7830 §3")]
        public async Task Queries_Are_Padded_To_The_Closest_Multiple_Of_128_Octets()
        {

            // The last name does not fit one block. The label lengths of the two in
            // the middle are chosen so that the query with an empty Padding option
            // is exactly 128 octets long, and one octet more.
            //   header 12, question name+4, OPT 11, option header 4: name = 97 and 98.
            String NameOf(Int32 WireLength)
                => $"{new String('a', 60)}.{new String('b', WireLength - 1 - 61 - 1)}.";

            String[] names    = [ "a.example.", NameOf(97), NameOf(98), $"{new String('a', 60)}.{new String('b', 60)}.{new String('c', 60)}.example." ];

            async Task<Byte[][]> Asked(Action<DNSDelegatedClient> Set)
            {

                var carrier = new Carrier(AnswerWithAddress);

                await using var client = new DNSDelegatedClient("lc1", carrier.Send);
                Set(client);

                foreach (var name in names)
                    await client.Query(DNSServiceName.Parse(name), TypeA, Timeout);

                return [.. carrier.Batches.SelectMany(batch => batch.Queries)];

            }

            static Int32 PaddingOptionsOf(Byte[] Query)
                => (RawDnsReader.Parse(Query).Edns?.Options ?? []).Count(option => option.Code == PaddingOption);

            var padded    = await Asked(_      => { });
            var unpadded  = await Asked(client => client.PaddingBlockSize = 0);
            var withoutOpt = await Asked(client => client.UDPPayloadSize   = 0);

            Assert.Multiple(() => {

                Assert.That(padded.  Select(query => query.Length),     Is.EqualTo(new[] { 128, 128, 256, 256 }),
                            "RFC 8467 §4.1: \"Clients SHOULD pad queries to the closest multiple of 128 octets\"");
                Assert.That(padded.  Select(PaddingOptionsOf),          Is.All.EqualTo(1));

                Assert.That(unpadded.Select(query => query.Length),     Is.EqualTo(new[] { 38, 124, 125, 219 }),
                            "the control: what the queries are long without the option");
                Assert.That(unpadded.Select(PaddingOptionsOf),          Is.All.Zero);

                Assert.That(withoutOpt.Select(query => RawDnsReader.Parse(query).Edns), Is.All.Null,
                            "a client told to offer no size sends no OPT record");
                Assert.That(withoutOpt.Select(query => query.Length),   Is.EqualTo(new[] { 27, 113, 114, 208 }),
                            "and with no OPT record there is nothing to pad with");

            });

        }

        #endregion

        #region What a batch is (sections 3.2, 3.4 and 6.1)

        /// <summary>
        /// "While a ResolveDNS is outstanding, the sender has no other CALL outstanding".
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.4, §6.1")]
        public async Task One_Batch_Is_Outstanding_And_What_Is_Asked_Meanwhile_Goes_Together_In_The_Next()
        {

            var letGo   = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var carrier = new Carrier(async batch => {
                                          await letGo.Task;
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            var first  = AskFor(client, 1);
            await carrier.HasBatches(1);

            var others = new[] { AskFor(client, 2), AskFor(client, 3), AskFor(client, 4) };

            // Long enough for a second sender, were there one, to have sent.
            await Task.Delay(200);
            Assert.That(carrier.Batches, Has.Count.EqualTo(1), "nothing else goes out while one batch is outstanding");

            letGo.SetResult();

            var answers = await Task.WhenAll([ first, .. others ]);

            Assert.Multiple(() => {
                Assert.That(answers.Select(answer => AddressesOf(answer).Single()),
                                                         Is.EqualTo(new[] { "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4" }));
                Assert.That(carrier.Batches.Select(batch => batch.Names),
                                                         Is.EqualTo(new[] { new[] { "host1.example" },
                                                                            new[] { "host2.example", "host3.example", "host4.example" } }));
                Assert.That(carrier.MostOutstanding,     Is.EqualTo(1));
                Assert.That(client.BatchesSent,          Is.EqualTo(2));
            });

        }


        /// <summary>
        /// "queries: DNS message[1..16]".
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.2")]
        public async Task A_Batch_Has_At_Most_Sixteen_Queries_In_The_Order_They_Were_Asked()
        {

            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var answers = await Task.WhenAll(Enumerable.Range(1, 40).Select(host => AskFor(client, host)));

            Assert.Multiple(() => {
                Assert.That(carrier.Batches.Select(batch => batch.Queries.Length),   Is.EqualTo(new[] { 16, 16, 8 }));
                Assert.That(carrier.Batches.SelectMany(batch => batch.Names),        Is.EqualTo(Enumerable.Range(1, 40).Select(host => $"host{host}.example")));
                Assert.That(answers.Select(answer => AddressesOf(answer).Single()),  Is.EqualTo(Enumerable.Range(1, 40).Select(host => $"192.0.2.{host}")));
                Assert.That(carrier.MostOutstanding,                                 Is.EqualTo(1));
            });

        }


        /// <summary>
        /// Section 5.4: the queries of one request came the same way.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §5.4")]
        public async Task Only_Queries_Asked_For_The_Same_Context_Share_A_Batch()
        {

            // "via" is said once for the whole request, so queries that came through
            // different nodes cannot be in one. Equal is enough: the two "cs1" here
            // are two objects.
            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            async Task<DNSInfo> For(String? Via, Int32 Host)
            {
                DNSDelegatedClient.BatchContext = Via is null ? null : new String(Via.ToCharArray());
                return await AskFor(client, Host);
            }

            var answers = await Task.WhenAll(For("cs1", 1), For(null, 2), For("cs2", 3), For("cs1", 4), For(null, 5));

            Assert.Multiple(() => {
                Assert.That(carrier.Batches.Select(batch => (String?) batch.Context),  Is.EqualTo(new[] { "cs1", null, "cs2" }));
                Assert.That(carrier.Batches.Select(batch => batch.Names),              Is.EqualTo(new[] { new[] { "host1.example", "host4.example" },
                                                                                                          new[] { "host2.example", "host5.example" },
                                                                                                          new[] { "host3.example" } }));
                Assert.That(answers.Select(answer => AddressesOf(answer).Single()),
                                                                                       Is.EqualTo(new[] { "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5" }));
                Assert.That(DNSDelegatedClient.BatchContext,                           Is.Null, "a context stays with whoever set it");
            });

        }


        /// <summary>
        /// The first query after a quiet spell does not wait longer than it was told to.
        /// </summary>
        [Test]
        public async Task Without_A_Batch_Delay_A_Query_Goes_At_Once_And_With_One_It_Waits_For_Others()
        {

            var carrier = new Carrier(AnswerWithAddress);

            await using (var prompt = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: TimeSpan.Zero))
            {
                await AskFor(prompt, 1);
                await AskFor(prompt, 2);
            }

            Assert.That(carrier.Batches.Select(batch => batch.Queries.Length), Is.EqualTo(new[] { 1, 1 }));

            await using var patient = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: TimeSpan.FromMilliseconds(400));

            var first  = AskFor(patient, 3);
            await Task.Delay(50);
            var second = AskFor(patient, 4);
            await Task.WhenAll(first, second);

            Assert.That(carrier.Batches.Skip(2).Select(batch => batch.Names), Is.EqualTo(new[] { new[] { "host3.example", "host4.example" } }));

        }

        #endregion

        #region What an answer is (section 3.3)

        /// <summary>
        /// "Everything that went wrong with a query is said in DNS".
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.3, T3")]
        public async Task What_One_Answer_Says_Is_Said_Of_Its_Own_Query_Only()
        {

            var carrier = new Carrier(query => RawDnsReader.Parse(query).Questions[0].Name.Canonical switch {
                                                   "host2.example" => RawDnsResponder.Rcode(query, 5),
                                                   "host3.example" => RawDnsResponder.Rcode(query, 2),
                                                   "host4.example" => RawDnsResponder.Negative(query, 3, "example."),
                                                   _               => AnswerWithAddress(query)
                                               });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var answers = await Task.WhenAll(Enumerable.Range(1, 5).Select(host => AskFor(client, host)));

            Assert.Multiple(() => {
                Assert.That(carrier.Batches, Has.Count.EqualTo(1));
                Assert.That(answers.Select(answer => answer.ResponseCode),
                            Is.EqualTo(new[] { DNSResponseCodes.NoError, DNSResponseCodes.Refused, DNSResponseCodes.ServerFailure,
                                               DNSResponseCodes.NameError, DNSResponseCodes.NoError }));
                Assert.That(answers.Select(AddressesOf),
                            Is.EqualTo(new[] { new[] { "192.0.2.1" }, [], [], [], new[] { "192.0.2.5" } }));
                Assert.That(client.LastError, Is.Null, "a refusal in DNS is an answer, no failure of the carrier");
            });

        }


        /// <summary>
        /// An answer that is missing, none, or no DNS message costs its own query and no other.
        /// </summary>
        [TestCase("null")]
        [TestCase("empty")]
        [TestCase("garbage")]
        [TestCase("cut")]
        [TestCase("another question")]
        [Property("Paper", "DNS over OCPP §3.3")]
        public async Task An_Answer_That_Is_None_Costs_Its_Own_Query_And_No_Other(String What)
        {

            var carrier = new Carrier(query => RawDnsReader.Parse(query).Questions[0].Name.Canonical != "host2.example"
                                                   ? AnswerWithAddress(query)
                                                   : What switch {
                                                         "null"     => null!,
                                                         "empty"    => [],
                                                         "garbage"  => [ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF ],
                                                         "cut"      => AnswerWithAddress(query)[..^3],
                                                         _          => RawDnsResponder.Answer(
                                                                           RawDnsWriter.Query(0, "other.example.", RawDnsType.A),
                                                                           ("other.example.", RawDnsType.A, 300, [192, 0, 2, 66])
                                                                       )
                                                     });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var clock   = Stopwatch.StartNew();
            var answers = await Task.WhenAll(Enumerable.Range(1, 3).Select(host => AskFor(client, host)));

            Assert.Multiple(() => {
                Assert.That(carrier.Batches,                 Has.Count.EqualTo(1));
                Assert.That(AddressesOf(answers[0]),         Is.EqualTo(new[] { "192.0.2.1" }));
                Assert.That(AddressesOf(answers[2]),         Is.EqualTo(new[] { "192.0.2.3" }));
                Assert.That(AddressesOf(answers[1]),         Is.Empty);
                Assert.That(answers[1].IsValid,              Is.False, "it is no answer, and not said to be one");
                Assert.That(answers[1].ResponseCode,         Is.Not.EqualTo(DNSResponseCodes.NoError));
                Assert.That(clock.Elapsed,                   Is.LessThan(TimeSpan.FromSeconds(3)), "and nobody waits for its deadline");
            });

        }


        /// <summary>
        /// Fewer answers than queries: those at the end have none.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.3")]
        public async Task Queries_Beyond_The_Last_Answer_Fail_And_The_Others_Are_Answered()
        {

            var carrier = new Carrier(batch => Task.FromResult<IReadOnlyList<Byte[]>>([.. batch.Queries.Take(2).Select(AnswerWithAddress)]));

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var answers = await Task.WhenAll(Enumerable.Range(1, 3).Select(host => AskFor(client, host)));

            Assert.Multiple(() => {
                Assert.That(answers.Select(AddressesOf),             Is.EqualTo(new[] { new[] { "192.0.2.1" }, new[] { "192.0.2.2" }, [] }));
                Assert.That(answers[2].IsValid,                      Is.False);
                Assert.That(answers[2].IsTimeout,                    Is.False, "the carrier answered; nothing ran out of time");
                Assert.That(answers[2].ResponseCode,                 Is.EqualTo(DNSResponseCodes.ServerFailure));
            });

        }


        /// <summary>
        /// An answer too long for the size on offer says so, and the caller is told.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.2, T14")]
        [Property("RFC",   "1035 §4.1.1")]
        public async Task A_Truncated_Answer_Is_Told_To_Be_Truncated()
        {

            var carrier = new Carrier(TruncatedToOneAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            var answer = await AskFor(client, 1);

            Assert.Multiple(() => {
                Assert.That(answer.IsTruncated,   Is.True);
                Assert.That(answer.IsValid,       Is.True);
            });

        }

        #endregion

        #region Truncated answers and the cache

        /// <summary>
        /// One of the two addresses, and TC.
        /// </summary>
        private static Byte[] TruncatedToOneAddress(Byte[] Query)

            => RawDnsResponder.Build(
                   Query,
                   RawDnsResponder.DefaultFlags | RawDnsFlags.TC,
                   ($"{RawDnsReader.Parse(Query).Questions[0].Name.Canonical}.", RawDnsType.A, 300, [192, 0, 2, 1])
               );

        /// <summary>
        /// Both addresses.
        /// </summary>
        private static Byte[] BothAddresses(Byte[] Query)
        {
            var name = $"{RawDnsReader.Parse(Query).Questions[0].Name.Canonical}.";
            return RawDnsResponder.Answer(Query,
                                          (name, RawDnsType.A, 300, [192, 0, 2, 1]),
                                          (name, RawDnsType.A, 300, [192, 0, 2, 2]));
        }


        private static async Task AssertTheRestIsAskedFor(DNSServerConfig Server, Func<Int32> Asked, Boolean Truncated)
        {

            using var client = new DNSClient([ Server ], QueryTimeout: Timeout) { MaxRetries = 0 };

            var first  = await client.Query(DomainName.Parse("host1.example."), TypeA);
            var second = await client.Query(DomainName.Parse("host1.example."), TypeA);

            if (!Truncated)
            {
                Assert.That(Asked(), Is.EqualTo(1), "the control: a complete answer is cached, and answers the second query");
                return;
            }

            Assert.That(first.IsTruncated, Is.True, "the first answer was one address and TC");

            Assert.Multiple(() => {
                Assert.That(Asked(),              Is.EqualTo(2),
                            "RFC 1035 §7.4: \"When a response is truncated, and a resolver doesn't know whether it has a complete set, it should not cache a possibly partial set of RRs.\"");
                Assert.That(AddressesOf(second),  Is.EquivalentTo(new[] { "192.0.2.1", "192.0.2.2" }),
                            "so the second query is asked, and gets the whole set");
            });

        }


        /// <summary>
        /// Finding 127: a set of which only a part arrived is not cached as the set. Through a delegate.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Property("RFC",   "1035 §7.4, 2181 §9")]
        [Property("Paper", "DNS over OCPP §3.2")]
        public async Task A_Truncated_Answer_Through_A_Delegate_Is_Not_Cached(Boolean Truncated)
        {

            var asked   = 0;
            var carrier = new Carrier(query => Interlocked.Increment(ref asked) == 1 && Truncated
                                                   ? TruncatedToOneAddress(query)
                                                   : BothAddresses(query));

            await AssertTheRestIsAskedFor(
                      DNSServerConfig.Delegated("lc1", carrier.Send, Timeout),
                      () => Volatile.Read(ref asked),
                      Truncated
                  );

        }


        /// <summary>
        /// Finding 127 over TCP, with nothing of the delegate in it.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Property("RFC", "1035 §7.4, 2181 §9")]
        public async Task A_Truncated_Answer_Over_Tcp_Is_Not_Cached(Boolean Truncated)
        {

            var asked = 0;

            await using var server = new ScriptedTcpServer(query => Interlocked.Increment(ref asked) == 1 && Truncated
                                                                        ? TruncatedToOneAddress(query)
                                                                        : BothAddresses(query));

            await AssertTheRestIsAskedFor(
                      new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(server.Port), DNSTransport.TCP, Timeout),
                      () => Volatile.Read(ref asked),
                      Truncated
                  );

        }

        #endregion

        #region When the carrier fails, or takes too long (sections 3.3 and 3.4)

        /// <summary>
        /// A CALLERROR is of the whole request.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.3")]
        public async Task A_Batch_That_Fails_Fails_All_Its_Queries_And_The_Next_Is_Sent()
        {

            var failure = new InvalidOperationException("NotImplemented");
            var fail    = true;
            var carrier = new Carrier(batch => fail
                                                   ? throw failure
                                                   : Task.FromResult<IReadOnlyList<Byte[]>>([.. batch.Queries.Select(AnswerWithAddress)]));

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            Assert.That(client.LastError, Is.Null, "before the first batch");

            var failed    = await Task.WhenAll(AskFor(client, 1), AskFor(client, 2));
            var lastError = client.LastError;

            fail = false;
            var answered  = await AskFor(client, 3);

            Assert.Multiple(() => {

                foreach (var answer in failed)
                {
                    Assert.That(answer.IsValid,       Is.False);
                    Assert.That(answer.IsTimeout,     Is.False);
                    Assert.That(answer.ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));
                }

                Assert.That(lastError,                Is.SameAs(failure));
                Assert.That(AddressesOf(answered),    Is.EqualTo(new[] { "192.0.2.3" }));
                Assert.That(client.LastError,         Is.Null, "the last batch was answered");
                Assert.That(carrier.Batches,          Has.Count.EqualTo(2));

            });

        }


        /// <summary>
        /// A context that cannot be compared: the caller's own code, called by the sender.
        /// </summary>
        private sealed class Incomparable
        {
            public override Boolean Equals(Object? Other) => throw new InvalidOperationException("not comparable");
            public override Int32   GetHashCode()         => 0;
        }


        /// <summary>
        /// What fails outside of any batch fails what waits, and no more than that.
        /// </summary>
        [Test]
        public async Task A_Sender_That_Failed_Fails_What_Waits_And_The_Next_Query_Has_One_Of_Its_Own()
        {

            // Whose queries may share a batch is asked of the contexts, and theirs
            // is code of the caller. Where it throws, no batch is made at all.
            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            async Task<DNSInfo> ForSomebodyIncomparable(Int32 Host)
            {
                DNSDelegatedClient.BatchContext = new Incomparable();
                return await AskFor(client, Host);
            }

            var clock    = Stopwatch.StartNew();
            var failed   = await Task.WhenAll(ForSomebodyIncomparable(1), ForSomebodyIncomparable(2));
            var waited   = clock.Elapsed;

            Assert.That(carrier.Batches, Is.Empty, "the control: the sender failed before it had a batch");

            var answered = await AskFor(client, 3);

            Assert.Multiple(() => {

                foreach (var answer in failed)
                {
                    Assert.That(answer.IsValid,    Is.False);
                    Assert.That(answer.IsTimeout,  Is.False);
                }

                Assert.That(waited,                 Is.LessThan(TimeSpan.FromSeconds(3)), "they are told at once, and not by their deadlines");
                Assert.That(AddressesOf(answered),  Is.EqualTo(new[] { "192.0.2.3" }));

            });

        }


        /// <summary>
        /// The batch is given the time of the query that may wait the longest, and every query keeps its own.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.4")]
        public async Task Every_Query_Has_Its_Own_Deadline_And_The_Batch_The_Longest_Of_Them()
        {

            var letGo   = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var carrier = new Carrier(async batch => {
                                          await letGo.Task;
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var clock     = Stopwatch.StartNew();
            var hasty     = AskFor(client, 1, TimeSpan.FromSeconds(1));
            var patient   = AskFor(client, 2, TimeSpan.FromSeconds(20));

            var timedOut  = await hasty;
            var waited    = clock.Elapsed;

            Assert.That(patient.IsCompleted, Is.False, "the other query still waits");

            letGo.SetResult();
            var answered  = await patient;
            var batch     = carrier.Batches.Single();

            Assert.Multiple(() => {
                Assert.That(timedOut.IsTimeout,     Is.True);
                Assert.That(waited,                 Is.InRange(TimeSpan.FromMilliseconds(900), TimeSpan.FromSeconds(4)));
                Assert.That(AddressesOf(answered),  Is.EqualTo(new[] { "192.0.2.2" }));
                Assert.That(batch.Queries,          Has.Length.EqualTo(2));
                Assert.That(batch.Timeout,          Is.InRange(TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(20)),
                            "the longest of the two, less what it waited already");
            });

        }


        /// <summary>
        /// A query without a time limit waits for its answer, alone and beside one that has a limit.
        /// </summary>
        /// <remarks>
        /// The answer comes after a second and a half. The hasty query's second is over by then.
        /// </remarks>
        [TestCase(20,   false, TestName = "A_Query_Waits_For_A_Slow_Answer(20 seconds, alone)")]
        [TestCase(20,   true,  TestName = "A_Query_Waits_For_A_Slow_Answer(20 seconds, beside a hasty one)")]
        [TestCase(null, false, TestName = "A_Query_Waits_For_A_Slow_Answer(no limit, alone)")]
        [TestCase(null, true,  TestName = "A_Query_Waits_For_A_Slow_Answer(no limit, beside a hasty one)")]
        [Property("Paper", "DNS over OCPP §3.4")]
        public async Task A_Query_Waits_For_A_Slow_Answer(Int32? Seconds, Boolean BesideAHastyOne)
        {

            var carrier = new Carrier(async batch => {
                                          await Task.Delay(TimeSpan.FromSeconds(1.5));
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send, BatchDelay: Gathering);

            var hasty    = BesideAHastyOne
                               ? AskFor(client, 1, TimeSpan.FromSeconds(1))
                               : null;
            var answer   = await AskFor(client, 2, Seconds is { } limit
                                                       ? TimeSpan.FromSeconds(limit)
                                                       : System.Threading.Timeout.InfiniteTimeSpan);

            if (hasty is not null)
                Assert.That((await hasty).IsTimeout,  Is.True, "the query with a second to wait has run out of it");

            Assert.Multiple(() => {
                Assert.That(answer.IsTimeout,         Is.False);
                Assert.That(AddressesOf(answer),      Is.EqualTo(new[] { "192.0.2.2" }));
                Assert.That(carrier.Batches,          Has.Count.EqualTo(1));
            });

        }


        /// <summary>
        /// Nothing but its caller ends the wait of a query without a time limit, and then it holds up no other.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.4")]
        public async Task A_Cancelled_Query_Without_A_Time_Limit_Holds_Up_No_Other()
        {

            // The first batch is never answered, and its token not heeded.
            var carrier = new Carrier(async batch => {
                                          if (batch.Names[0] == "host1.example")
                                              await Task.Delay(System.Threading.Timeout.Infinite, CancellationToken.None);
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client  = new DNSDelegatedClient("lc1", carrier.Send);
            using var       gone    = new CancellationTokenSource();

            var first     = AskFor(client, 1, System.Threading.Timeout.InfiniteTimeSpan, gone.Token);
            await carrier.HasBatches(1);
            gone.Cancel();

            Assert.That((await first).IsValid, Is.False);

            var second    = await AskFor(client, 2, TimeSpan.FromSeconds(10));

            Assert.That(AddressesOf(second), Is.EqualTo(new[] { "192.0.2.2" }));

        }


        /// <summary>
        /// "timeout: integer, 1..30": a batch is never given less than a second.
        /// </summary>
        [Test]
        [Property("Paper", "DNS over OCPP §3.2")]
        public async Task A_Batch_Is_Given_At_Least_One_Second()
        {

            var carrier = new Carrier(AnswerWithAddress);

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            await AskFor(client, 1, TimeSpan.FromMilliseconds(700));

            Assert.That(carrier.Batches.Single().Timeout, Is.EqualTo(TimeSpan.FromSeconds(1)));

        }


        /// <summary>
        /// A carrier that never answers, whether or not it heeds its token, holds up nothing beyond its time.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        [Property("Paper", "DNS over OCPP §3.4")]
        public async Task A_Carrier_That_Never_Answers_Holds_Up_The_Next_Batch_No_Longer_Than_Its_Time(Boolean HeedsItsToken)
        {

            var carrier = new Carrier(async batch => {
                                          if (batch.Names[0] == "host1.example")
                                              await Task.Delay(System.Threading.Timeout.Infinite, HeedsItsToken ? batch.Token : default);
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            var silent   = AskFor(client, 1, TimeSpan.FromSeconds(1));
            await carrier.HasBatches(1);
            var next     = AskFor(client, 2, TimeSpan.FromSeconds(10));

            var timedOut = await silent;
            var answered = await next;

            Assert.Multiple(() => {
                Assert.That(timedOut.IsTimeout,                             Is.True);
                Assert.That(timedOut.IsValid,                               Is.False);
                Assert.That(carrier.Batches.First().Token.IsCancellationRequested, Is.True, "the carrier is told that nobody waits any more");
                Assert.That(AddressesOf(answered),                          Is.EqualTo(new[] { "192.0.2.2" }));
            });

        }


        /// <summary>
        /// What nobody waits for any more is not asked.
        /// </summary>
        [TestCase("timed out")]
        [TestCase("cancelled")]
        [Property("Paper", "DNS over OCPP §6.1")]
        public async Task A_Query_Nobody_Waits_For_Any_More_Is_Not_Sent(String Why)
        {

            // §6.1: "Few, batched requests" - every one of them holds up the
            // station's other messages.
            var letGo   = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var carrier = new Carrier(async batch => {
                                          await letGo.Task;
                                          return [.. batch.Queries.Select(AnswerWithAddress)];
                                      });

            await using var client = new DNSDelegatedClient("lc1", carrier.Send);

            var first = AskFor(client, 1);
            await carrier.HasBatches(1);

            using var cancelled = new CancellationTokenSource();

            var clock     = Stopwatch.StartNew();
            var abandoned = Why == "cancelled"
                                ? AskFor(client, 2, Token: cancelled.Token)
                                : AskFor(client, 2, TimeSpan.FromMilliseconds(300));
            var waiting   = AskFor(client, 3);

            if (Why == "cancelled")
                await cancelled.CancelAsync();

            var gone      = await abandoned;
            var waited    = clock.Elapsed;

            letGo.SetResult();
            await Task.WhenAll(first, waiting);

            Assert.Multiple(() => {
                Assert.That(gone.IsValid,                                   Is.False);
                Assert.That(gone.IsTimeout,                                 Is.EqualTo(Why == "timed out"));
                Assert.That(waited,                                         Is.LessThan(TimeSpan.FromSeconds(3)), "it did not wait for the batch before it");
                Assert.That(carrier.Batches.SelectMany(batch => batch.Names), Is.EqualTo(new[] { "host1.example", "host3.example" }));
            });

        }


        /// <summary>
        /// A client that is closed answers whoever waits, and takes no more queries.
        /// </summary>
        [Test]
        public async Task A_Client_That_Is_Closed_Fails_What_Waits_At_Once()
        {

            var carrier = new Carrier(async batch => {
                                          await Task.Delay(System.Threading.Timeout.Infinite, batch.Token);
                                          return [];
                                      });

            var client      = new DNSDelegatedClient("lc1", carrier.Send);
            var outstanding = AskFor(client, 1, TimeSpan.FromSeconds(30));
            await carrier.HasBatches(1);
            var queued      = AskFor(client, 2, TimeSpan.FromSeconds(30));

            var clock       = Stopwatch.StartNew();
            await client.DisposeAsync();
            var answers     = await Task.WhenAll(outstanding, queued);

            Assert.Multiple(() => {

                Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(5)));

                foreach (var answer in answers)
                {
                    Assert.That(answer.IsValid,    Is.False);
                    Assert.That(answer.IsTimeout,  Is.False, "it did not run out of time, it was closed");
                }

                Assert.That(carrier.Batches.Single().Token.IsCancellationRequested, Is.True);

            });

            await Assert.ThrowsAsync<ObjectDisposedException>(() => AskFor(client, 3));

            // Closing it twice is closing it once.
            await client.DisposeAsync();

        }

        #endregion

    }

}
