using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core.RawDns;

namespace DNSConformance.Server.Tests
{

    /// <summary>
    /// <see cref="DNSBatchResponder"/> — DNS queries that came as messages of another
    /// protocol rather than over a socket, answered together: one DNS response for
    /// each, in their order, whatever went wrong with the others.
    /// </summary>
    /// <remarks>
    /// The queries are written, and the answers read, by the suite's own RawDns.
    /// </remarks>
    [TestFixture]
    [Property("RFC", "1035 §4.1.1")]
    public class ServerBatchResponderTests
    {

        #region Data

        private const String Origin         = "batch.test.";

        private const UInt16 PaddingOption  = 12;
        private const UInt16 ErrorOption    = 15;

        private const Int32  NoError        = 0;
        private const Int32  FormErr        = 1;
        private const Int32  ServFail       = 2;
        private const Int32  NotImp         = 4;
        private const Int32  Refused        = 5;

        private static readonly TimeSpan Enough = TimeSpan.FromSeconds(10);


        /// <summary>
        /// The zone, with a TXT record of every length from 380 to 480 octets.
        /// </summary>
        private static readonly Lazy<InMemoryDNSZone> Zone = new (() => new InMemoryDNSZone().Add(DNSZoneFile.Parse(
            $"""
            $ORIGIN {Origin}
            $TTL 300
            @     IN  SOA  ns1 hostmaster 2026122701 7200 3600 1209600 300
            @     IN  NS   ns1
            ns1   IN  A    192.0.2.53
            host  IN  A    192.0.2.10
            {String.Join('\n', Enumerable.Range(380, 101).Select(length => $"t{length} IN TXT \"{new String('a', 240)}\" \"{new String('b', length - 240)}\""))}
            """,
            DomainName.Parse(Origin)
        )));


        private static DNSBatchResponder Responder(UInt16? PaddingBlockSize = null)
            => new (new AuthoritativeDNSRequestHandler(Zone.Value), PaddingBlockSize);

        private static Byte[] Query(String Name, UInt16 Type = RawDnsType.A, UInt16 Id = 0x4E33, Boolean RD = true, UInt16? PayloadSize = 1232)
            => RawDnsWriter.Query(Id, Name, Type, recursionDesired: RD, ednsPayloadSize: PayloadSize);

        private static async Task<RawDnsMessage> Answer(Byte[] Query, DNSQuestionAdmission? Admit = null)
            => RawDnsReader.Parse((await Responder().AnswerAsync([ Query ], Enough, Admit)).Single());

        private static UInt16? ErrorOf(RawDnsMessage Response)
            => Response.Edns?.Options.Where (option => option.Code == ErrorOption).
                                      Select(option => (UInt16?) (option.Data[0] << 8 | option.Data[1])).
                                      SingleOrDefault();


        /// <summary>
        /// A handler that is as slow, as silent or as broken as the name it is asked for.
        /// </summary>
        private sealed class Moody : IDNSRequestHandler
        {
            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket Request, CancellationToken CancellationToken = default)
            {

                var name = Request.Questions.Single().DomainName.FullName;

                if (name.StartsWith("slow"))
                    await Task.Delay(Timeout.Infinite, CancellationToken);

                if (name.StartsWith("broken"))
                    throw new InvalidOperationException("broken");

                return name.StartsWith("silent")
                           ? null
                           : await new AuthoritativeDNSRequestHandler(Zone.Value).ProcessDNSRequest(Request, CancellationToken);

            }
        }

        #endregion


        #region Every_Query_Gets_Its_Answer_In_Its_Place()

        /// <summary>
        /// One that is slow, one that nobody answers and one whose answering breaks each
        /// get SERVFAIL, and the others what they asked for.
        /// </summary>
        [Test]
        public async Task Every_Query_Gets_Its_Answer_In_Its_Place()
        {

            var answers = (await new DNSBatchResponder(new Moody()).AnswerAsync(
                                     [ Query("host."    + Origin, Id: 1),
                                       Query("slow."    + Origin, Id: 2),
                                       Query("missing." + Origin, Id: 3),
                                       Query("broken."  + Origin, Id: 4),
                                       Query("silent."  + Origin, Id: 5),
                                       Query("ns1."     + Origin, Id: 6) ],
                                     TimeSpan.FromSeconds(2)
                                 )).Select(answer => RawDnsReader.Parse(answer)).ToArray();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(answers.Select(answer => answer.Id),              Is.EqualTo(new[] { 1, 2, 3, 4, 5, 6 }));
                Assert.That(answers.Select(answer => (Int32) answer.RCode),   Is.EqualTo(new[] { NoError, ServFail, 3, ServFail, ServFail, NoError }));
                Assert.That(answers.Select(answer => answer.Answers.Count),   Is.EqualTo(new[] { 1, 0, 0, 0, 0, 1 }));
                Assert.That(answers.All(answer => answer.QR),                 Is.True);
                Assert.That(ErrorOf(answers[1]),                              Is.EqualTo(22), "No Reachable Authority (RFC 8914 §4.23)");
            }

        }

        #endregion

        #region What_Is_No_Query_Is_Answered_FORMERR(Octets, WithoutAsking)

        /// <summary>
        /// RCODE 1: "Format error - The name server was unable to interpret the query."
        /// Over a socket nobody would answer these. Here each has its place among the
        /// answers, and gets a header with as much of an ID as there is.
        /// </summary>
        [TestCase(null,                          "0000", false)]
        [TestCase("",                            "0000", false)]
        [TestCase("4E",                          "4E00", false)]
        [TestCase("4E34",                        "4E34", false)]
        [TestCase("4E34010000010000000000",      "4E34", false)]
        [TestCase("4E34810000010000000000000161047465737400" + "00010001", "4E34", false)]
        [TestCase(null,                          "0000", true)]
        [TestCase("",                            "0000", true)]
        [TestCase("4E",                          "4E00", true)]
        [TestCase("4E34",                        "4E34", true)]
        [TestCase("4E34010000010000000000",      "4E34", true)]
        [TestCase("4E34810000010000000000000161047465737400" + "00010001", "4E34", true)]
        public async Task What_Is_No_Query_Is_Answered_FORMERR(String? Octets, String Id, Boolean WithoutAsking)
        {

            Byte[] query  = Octets is null ? null! : Convert.FromHexString(Octets);

            var answers   = WithoutAsking
                                ? Responder().FailAll([ query, Query("host." + Origin) ], DNSResponseCodes.ServerFailure)
                                : await Responder().AnswerAsync([ query, Query("host." + Origin) ], Enough);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(Convert.ToHexString(answers[0]),          Is.EqualTo(Id + "8001" + "0000000000000000"));
                Assert.That(RawDnsReader.Parse(answers[1]).RCode,     Is.EqualTo(WithoutAsking ? ServFail : NoError), "the query beside it is answered all the same");
            }

        }

        #endregion

        #region A_Header_Without_A_Question_Is_A_Query(WithoutAsking)

        /// <summary>
        /// Twelve octets are a whole header, so its RD bit is there to be copied: it "may
        /// be set in a query and is copied into the response".
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task A_Header_Without_A_Question_Is_A_Query(Boolean WithoutAsking)
        {

            var query     = new RawDnsWriter().Header(0x4E35, RawDnsFlags.RD, 0, 0, 0, 0).ToArray();

            var response  = RawDnsReader.Parse(WithoutAsking
                                                   ? Responder().FailAll([ query ], DNSResponseCodes.ServerFailure)[0]
                                                   : (await Responder().AnswerAsync([ query ], Enough))[0]);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.Id,     Is.EqualTo(0x4E35));
                Assert.That(response.RCode,  Is.EqualTo(WithoutAsking ? ServFail : FormErr));
                Assert.That(response.RD,     Is.True);
            }

        }

        #endregion

        #region An_Error_Has_The_Header_Of_A_Response(RecursionDesired)

        /// <summary>
        /// The header of an answer nobody was asked for: RD as it came, RA set - whoever
        /// answers batches answers for others -, neither AA nor TC, and no record.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task An_Error_Has_The_Header_Of_A_Response(Boolean RecursionDesired)
        {

            var response = await Answer(Query("host." + Origin, RD: RecursionDesired),
                                        question => ExtendedDNSErrorCode.Prohibited);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(response.QR,             Is.True);
                Assert.That(response.AA,             Is.False);
                Assert.That(response.TC,             Is.False);
                Assert.That(response.RD,             Is.EqualTo(RecursionDesired));
                Assert.That(response.RA,             Is.True);
                Assert.That(response.RCode,          Is.EqualTo(Refused));
                Assert.That(ErrorOf(response),       Is.EqualTo(18), "Prohibited (RFC 8914 §4.19)");
                Assert.That(response.Questions,      Has.Count.EqualTo(1));
                Assert.That(response.Answers,        Is.Empty);
            }

        }

        #endregion

        #region What_A_Batch_Does_Not_Do_Is_Said_In_DNS()

        /// <summary>
        /// Another opcode is NOTIMP. Two questions are FORMERR, RFC 9619 §4: "The value of
        /// the RCODE parameter in the response message MUST be set to 1 (FORMERR)." A zone
        /// transfer is refused.
        /// </summary>
        [Test]
        [Property("RFC", "9619 §4")]
        public async Task What_A_Batch_Does_Not_Do_Is_Said_In_DNS()
        {

            var notify    = new RawDnsWriter().Header(0x4E36, 4 << 11, 1, 0, 0, 0).
                                               Question(Origin, RawDnsType.SOA).
                                               ToArray();

            var two       = new RawDnsWriter().Header(0x4E37, RawDnsFlags.RD, 2, 0, 0, 0).
                                               Question("host." + Origin, RawDnsType.A).
                                               Question("ns1."  + Origin, RawDnsType.A).
                                               ToArray();

            var answers   = (await Responder().AnswerAsync([ notify, two, Query(Origin, 252), Query(Origin, 251) ], Enough)).
                                 Select(answer => RawDnsReader.Parse(answer)).ToArray();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(answers.Select(answer => (Int32) answer.RCode),  Is.EqualTo(new[] { NotImp, FormErr, Refused, Refused }));
                Assert.That(answers[0].Opcode,                               Is.EqualTo(4));
                Assert.That(ErrorOf(answers[2]),                             Is.EqualTo(21), "Not Supported (RFC 8914 §4.22)");
                Assert.That(ErrorOf(answers[3]),                             Is.EqualTo(21));
            }

        }

        #endregion

        #region An_Answer_Is_Padded_Within_The_Payload_Size(PayloadSize)

        /// <summary>
        /// RFC 8467 §4.1: a server "SHOULD pad the corresponding response to a multiple of
        /// 468 octets", and RFC 6891 §6.2.5 has it stay within the payload size of the
        /// query. An answer that fits without the option and not with it goes without, and
        /// one that does not fit at all is truncated. Asked for answers of a hundred and
        /// one lengths, so that every edge is met: 468 octets, the payload size, and an
        /// option of no octets.
        /// </summary>
        [TestCase(512)]
        [TestCase(1232)]
        [Property("RFC", "8467 §4.1")]
        public async Task An_Answer_Is_Padded_Within_The_Payload_Size(Int32 PayloadSize)
        {

            var queries   = Enumerable.Range(380, 101).Select(length => Query($"t{length}.{Origin}", RawDnsType.TXT, PayloadSize: (UInt16) PayloadSize)).ToArray();
            var plain     = await Responder(0).AnswerAsync(queries.Select(query => {
                                                               // The same query with room for every answer.
                                                               var roomy = (Byte[]) query.Clone();
                                                               roomy[^8] = 0x10;
                                                               return roomy;
                                                           }).ToArray(), Enough);
            var answers   = await Responder().AnswerAsync(queries, Enough);
            var exact     = 0;

            using (Assert.EnterMultipleScope())
            {
                for (var i = 0; i < queries.Length; i++)
                {

                    var bare      = plain[i].Length;
                    var response  = RawDnsReader.Parse(answers[i]);
                    var padding   = response.Edns!.Options.Where(option => option.Code == PaddingOption).ToArray();
                    var padded    = Math.Min((bare + 4 + 467) / 468 * 468, PayloadSize);

                    Assert.That(RawDnsReader.Parse(plain[i]).Edns!.Options, Is.Empty, "a block length of 0 pads nothing");

                    if (bare + 4 <= PayloadSize)
                    {

                        Assert.That(answers[i].Length,  Is.EqualTo(padded), $"{bare} octets unpadded");
                        Assert.That(padding,            Has.Length.EqualTo(1));
                        Assert.That(response.TC,        Is.False);

                        if (bare + 4 == padded)
                            exact++;

                    }

                    else
                    {
                        Assert.That(answers[i].Length,  Is.LessThanOrEqualTo(PayloadSize));
                        Assert.That(response.TC,        Is.EqualTo(bare > PayloadSize), $"{bare} octets unpadded");
                    }

                }
            }

            Assert.That(exact, Is.EqualTo(PayloadSize == 512 ? 2 : 1), "an answer that is as long as it is to be gets an empty option");

        }

        #endregion

        #region A_Query_Without_EDNS_Is_Answered_Without()

        /// <summary>
        /// RFC 6891 §7: "Lack of presence of an OPT record in a request MUST be taken as an
        /// indication that the requestor does not implement any part of this specification
        /// and that the responder MUST NOT include an OPT record in its response." So
        /// nothing is padded, and 512 octets are the limit (RFC 1035 §4.2.1).
        /// </summary>
        [Test]
        [Property("RFC", "6891 §7")]
        public async Task A_Query_Without_EDNS_Is_Answered_Without()
        {

            var answers = await Responder().AnswerAsync(
                                    [ Query("host." + Origin,                      PayloadSize: null),
                                      Query("t480." + Origin, RawDnsType.TXT,      PayloadSize: null) ],
                                    Enough,
                                    question => null
                                );

            var refused = await Answer(Query("host." + Origin, PayloadSize: null), question => ExtendedDNSErrorCode.Prohibited);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(RawDnsReader.Parse(answers[0]).Edns,            Is.Null);
                Assert.That(RawDnsReader.Parse(answers[0]).Answers,         Has.Count.EqualTo(1));
                Assert.That(RawDnsReader.Parse(answers[1]).Edns,            Is.Null);
                Assert.That(RawDnsReader.Parse(answers[1]).TC,              Is.True);
                Assert.That(answers[1].Length,                              Is.LessThanOrEqualTo(512));
                Assert.That(refused.Edns,                                   Is.Null);
                Assert.That(refused.RCode,                                  Is.EqualTo(Refused));
            }

        }

        #endregion

    }

}
