using System.Buffers.Binary;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.Fixtures;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// RFC 5936 §2.2 and RFC 8945 §5.3.1 — a response of more than one message on a
    /// stream, and the signatures that hold its messages together.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The Hermod server has no zone transfer of its own, but a request handler may
    /// answer with one: the messages after the first travel with it as
    /// <c>ContinuationResponses</c>, and framing, order and signatures are the server's
    /// work. So the handler here is the suite's, and what is read off the socket is
    /// Hermod's.
    /// </para>
    /// <para>
    /// The signatures are checked with <see cref="TSIGSigner.VerifySubsequent"/>, whose
    /// digest <c>TsigStreamTests</c> lays out by hand.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Property("RFC", "5936 §2.2")]
    public class MultiMessageResponseTests
    {

        #region Data

        private static readonly Byte[] Secret = Convert.FromBase64String("c2VydmVyLXNpZGUtdHNpZy10ZXN0LXNlY3JldC0xMjM0NTY3OA==");

        private static TSIGKey Key()
            => new (DomainName.Parse("server-key."), Secret);

        /// <summary>
        /// Answers every query with so many messages, each holding one address record
        /// that says which message it is: 192.0.2.1, 192.0.2.2, ...
        /// </summary>
        private sealed class InMessages(Int32 Count) : IDNSRequestHandler
        {

            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket Request, CancellationToken CancellationToken = default)
                => Task.FromResult<DNSResponse?>(Part(Request, 1, [ .. Enumerable.Range(2, Count - 1).Select(i => Part(Request, i, [])) ]));

            private static DNSResponse Part(DNSPacket Request, Int32 Number, IReadOnlyList<DNSResponse> Rest)

                => new (Request,
                        Request.TransactionId,
                        DNSQueryResponse.Response,
                        Request.Opcode,
                        true, false, false, false,
                        DNSResponseCodes.NoError,
                        Request.Questions,
                        [ new A(DomainName.Parse("parts.test."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse($"192.0.2.{Number}")) ],
                        [],
                        []) {

                       ContinuationResponses = Rest

                   };

        }

        private static Task<HermodServerFixture> ServerAsync(Int32 Messages, Boolean Signed = false)

            => HermodServerFixture.StartAsync(new HermodServerFixtureOptions {
                   EnableUdp  = false,
                   EnableTcp  = true,
                   Handler    = _ => new InMessages(Messages),
                   TSIGKeys   = Signed ? [ Key() ] : []
               });

        /// <summary>
        /// Send one query and read so many messages, and then the answer to a second
        /// query: it has to be the next thing on the stream, or there was one message
        /// too many.
        /// </summary>
        private static async Task<(Byte[][] Messages, RawDnsMessage Next)> AskAsync(HermodServerFixture Server, Byte[] Query, Int32 Messages, Byte[] Then)
        {

            using var cts    = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var client = new TcpClient();

            await client.ConnectAsync(System.Net.IPAddress.Loopback, Server.TcpPort, cts.Token);

            var stream = client.GetStream();

            async Task Send(Byte[] Message)
            {
                var frame = new Byte[2 + Message.Length];
                BinaryPrimitives.WriteUInt16BigEndian(frame, (UInt16) Message.Length);
                Message.CopyTo(frame, 2);
                await stream.WriteAsync(frame, cts.Token);
            }

            async Task<Byte[]> Receive()
            {
                var length = new Byte[2];
                await stream.ReadExactlyAsync(length, cts.Token);
                var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(message, cts.Token);
                return message;
            }

            await Send(Query);

            var received = new List<Byte[]>();

            for (var i = 0; i < Messages; i++)
                received.Add(await Receive());

            await Send(Then);

            return ([ .. received ], RawDnsReader.Parse(await Receive()));

        }

        private static Byte[] Query(UInt16 Id)
            => RawDnsWriter.Query(Id, "parts.test.", RawDnsType.A);

        private static Int32 NumberOf(Byte[] Message)
            => RawDnsReader.Parse(Message).Answers.Single().Rdata[3];

        #endregion


        #region The_Messages_Come_In_Order_And_Each_In_Its_Own_Frame(Messages)

        [Test]
        [TestCase(1)]
        [TestCase(2)]
        [TestCase(4)]
        public async Task The_Messages_Come_In_Order_And_Each_In_Its_Own_Frame(Int32 Messages)
        {

            await using var server = await ServerAsync(Messages);

            var (received, next)   = await AskAsync(server, Query(0x5101), Messages, Query(0x5102));

            Assert.Multiple(() => {
                Assert.That(received.Select(NumberOf),                              Is.EqualTo(Enumerable.Range(1, Messages)));
                Assert.That(received.Select(message => RawDnsReader.Parse(message).Id), Is.All.EqualTo(0x5101));
                Assert.That(next.Id,                                                Is.EqualTo(0x5102), "and nothing stands between them and the next answer");
            });

        }

        #endregion

        #region Every_Message_Is_Signed_Over_The_One_Before_It()

        [Test]
        [Property("RFC", "8945 §5.3.1")]
        public async Task Every_Message_Is_Signed_Over_The_One_Before_It()
        {

            // "The TSIG MUST be included on all DNS messages in the response."
            await using var server = await ServerAsync(4, Signed: true);

            var query            = TSIGSigner.Sign(Query(0x5103), Key());
            var requestMAC       = TSIGSigner.Verify(query, Key()).MAC!;

            var (received, _)    = await AskAsync(server, query, 4, TSIGSigner.Sign(Query(0x5104), Key()));

            var first            = TSIGSigner.Verify(received[0], Key(), RequestMAC: requestMAC);

            Assert.That(first.IsValid, Is.True, "the first is signed as every answer is: " + first.Description);

            var before           = first;

            foreach (var message in received[1..])
            {

                var result = TSIGSigner.VerifySubsequent(message, Key(), before.MAC!, before.Record!.TimeSigned);

                Assert.That(result.IsValid, Is.True, $"message {NumberOf(message)}: {result.Description}");

                before = result;

            }

            // The chain is what is checked, not that a signature is there: the third
            // message does not follow the first.
            Assert.That(TSIGSigner.VerifySubsequent(received[2], Key(), first.MAC!).IsValid, Is.False);

        }

        #endregion

        #region Unsigned_Query_Gets_Unsigned_Messages()

        [Test]
        [Property("RFC", "8945 §5.3")]
        public async Task Unsigned_Query_Gets_Unsigned_Messages()
        {

            await using var server = await ServerAsync(3, Signed: true);

            var (received, _)      = await AskAsync(server, Query(0x5105), 3, Query(0x5106));

            Assert.That(received.Select(message => RawDnsReader.Parse(message).Additionals.Count(record => record.Type == RawDnsType.TSIG)),
                        Is.All.Zero);

        }

        #endregion

    }

}
