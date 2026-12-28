using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using DNSConformance.Core;
using DNSConformance.Core.RawDns;

namespace DNSConformance.Client.Tests;

/// <summary>
/// Answers handed out after their time to live because no name server answers:
/// serving stale data, RFC 8767, which <see cref="DNSClient.ServeStale"/> turns on.
/// </summary>
/// <remarks>
/// The name server is a delegate of this file, so that "down" is an exception and
/// not a wait. What it answers lives for a second and the tests wait that second
/// out: nothing here empties Hermod's cache to pretend that time has passed.
/// </remarks>
[TestFixture]
[Property("RFC", "8767")]
public class ServeStaleTests
{

    #region Data

    private const String Name = "host.example.";

    private static readonly DNSResourceRecordTypes[] TypeA     = [ DNSResourceRecordTypes.A ];
    private static readonly DNSResourceRecordTypes[] TypeAAAA  = [ DNSResourceRecordTypes.AAAA ];

    /// <summary>Longer than what the name server answers may be cached.</summary>
    private static Task ItsTimeToLiveIsOver() => Task.Delay(TimeSpan.FromSeconds(1.3));


    /// <summary>
    /// One name server, which answers what the test says at the moment, and counts.
    /// </summary>
    private sealed class NameServer
    {

        private Int32 asked;

        public Int32                 Asked    => Volatile.Read(ref asked);

        /// <summary>What it answers; null when it is down.</summary>
        public Func<Byte[], Byte[]>? Answers  { get; set; }

        private Task<IReadOnlyList<Byte[]>> Send(IReadOnlyList<Byte[]>  Queries,
                                                 TimeSpan               Timeout,
                                                 Object?                Context,
                                                 CancellationToken      Token)
        {
            Interlocked.Add(ref asked, Queries.Count);
            return Answers is { } answer
                       ? Task.FromResult<IReadOnlyList<Byte[]>>([.. Queries.Select(answer)])
                       : throw new InvalidOperationException("the name server is down");
        }

        public DNSClient NewClient(TimeSpan? ServeStale = null)
            => new ([ DNSServerConfig.Delegated("ns1", Send, TimeSpan.FromSeconds(5)) ], QueryTimeout: TimeSpan.FromSeconds(5)) {
                   MaxRetries = 0,
                   ServeStale = ServeStale ?? TimeSpan.FromHours(1)
               };

    }


    private static UInt16 Authoritative => (UInt16) (RawDnsResponder.DefaultFlags | RawDnsFlags.AA);

    /// <summary>The addresses 192.0.2.x, from the zone's own server.</summary>
    private static Func<Byte[], Byte[]> Addresses(UInt32 TimeToLive, params Byte[] Hosts)
        => query => RawDnsResponder.Build(query,
                                          Authoritative,
                                          [.. Hosts.Select(host => (Name, RawDnsType.A, TimeToLive, new Byte[] { 192, 0, 2, host }))]);

    /// <summary>"There is none", for a second, from the zone's own server.</summary>
    private static Func<Byte[], Byte[]> Denial(Int32 Rcode)
        => query => RawDnsResponder.Negative(query, Rcode, "example.", SoaMinimum: 1, SoaTtl: 1);

    private static Func<Byte[], Byte[]> Failure(Int32 Rcode)
        => query => RawDnsResponder.Rcode(query, Rcode);


    private static Task<DNSInfo> Ask(DNSClient Client, DNSResourceRecordTypes[]? Types = null)
        => Client.Query(DomainName.Parse(Name), Types ?? TypeA);

    private static String[] AddressesOf(DNSInfo Answer)
        => [.. Answer.Answers.OfType<A>().Select(a => a.IPv4Address.ToString()).Order()];

    #endregion


    #region What is served, and when

    /// <summary>
    /// "If the data is unable to be authoritatively refreshed when the TTL expires, the record MAY be used
    /// as though it is unexpired." A server that fails or refuses did not refresh it.
    /// </summary>
    [TestCase(null, TestName = "An_Expired_Answer_Is_Served_While(the server is down)")]
    [TestCase(2,    TestName = "An_Expired_Answer_Is_Served_While(it answers SERVFAIL)")]
    [TestCase(5,    TestName = "An_Expired_Answer_Is_Served_While(it answers REFUSED)")]
    [Property("RFC", "8767 §4")]
    public async Task An_Expired_Answer_Is_Served_While(Int32? Rcode)
    {

        var server = new NameServer { Answers = Addresses(1, 1) };
        using var client = server.NewClient();

        var fresh = await Ask(client);
        await ItsTimeToLiveIsOver();
        server.Answers = Rcode is { } rcode ? Failure(rcode) : null;
        var stale = await Ask(client);

        Assert.Multiple(() => {
            Assert.That(fresh.IsStale,          Is.False);
            Assert.That(server.Asked,           Is.GreaterThanOrEqualTo(2), "it is asked first: only an answer it does not give is replaced");
            Assert.That(AddressesOf(stale),     Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(stale.IsStale,          Is.True, "whoever asked is told");
            Assert.That(stale.ResponseCode,     Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(stale.Answers.Select(record => record.TimeToLive), Is.All.EqualTo(TimeSpan.FromSeconds(30)),
                        "\"MUST set the TTL of each expired record in the message to a value greater than 0, with a RECOMMENDED value of 30 seconds\"");
        });

    }


    /// <summary>
    /// The server is back: its answer is the one that counts, and the one kept from then on.
    /// </summary>
    [Test]
    [Property("RFC", "8767 §4")]
    public async Task What_The_Server_Answers_Next_Replaces_What_Was_Kept()
    {

        var server = new NameServer { Answers = Addresses(1, 1) };
        using var client = server.NewClient();

        await Ask(client);
        await ItsTimeToLiveIsOver();
        server.Answers = null;
        var whileDown = await Ask(client);

        server.Answers = Addresses(1, 2);
        var whenBack  = await Ask(client);
        await ItsTimeToLiveIsOver();
        server.Answers = null;
        var downAgain = await Ask(client);

        Assert.Multiple(() => {
            Assert.That(AddressesOf(whileDown),  Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(AddressesOf(whenBack),   Is.EqualTo(new[] { "192.0.2.2" }), "a stale answer is not cached: the server is asked at the next query");
            Assert.That(whenBack.IsStale,        Is.False);
            Assert.That(AddressesOf(downAgain),  Is.EqualTo(new[] { "192.0.2.2" }));
            Assert.That(downAgain.IsStale,       Is.True);
        });

    }


    /// <summary>
    /// The maximum stale timer "defines the length of time after a record expires that it should be retained",
    /// and zero, the default, retains nothing.
    /// </summary>
    [TestCase(0)]
    [TestCase(1)]
    [Property("RFC", "8767 §5")]
    public async Task No_Answer_Is_Served_Beyond_The_Maximum_Stale_Time(Int32 Seconds)
    {

        var server = new NameServer { Answers = Addresses(1, 1) };
        using var client = server.NewClient(TimeSpan.FromSeconds(Seconds));

        await Ask(client);
        await ItsTimeToLiveIsOver();
        server.Answers = null;

        if (Seconds > 0)
        {
            Assert.That(AddressesOf(await Ask(client)), Is.EqualTo(new[] { "192.0.2.1" }), "the control: within that second it is served");
            await ItsTimeToLiveIsOver();
        }

        var answer = await Ask(client);

        Assert.Multiple(() => {
            Assert.That(answer.Answers,  Is.Empty);
            Assert.That(answer.IsValid,  Is.False);
        });

    }

    #endregion

    #region What refreshes the data

    /// <summary>
    /// Finding 128: the zone's own server says there is no such name, or no such record, and then goes down. The
    /// address it took back is not served again. A SERVFAIL in the same place took nothing back.
    /// </summary>
    [TestCase(2, false, TestName = "What_Was_Served_Before_A(SERVFAIL)_Is_Still_Kept")]
    [TestCase(3, false, Category = TestCategories.KnownIssue, TestName = "What_Was_Served_Before_A(NXDOMAIN)_Is_Gone")]
    [TestCase(0, false, Category = TestCategories.KnownIssue, TestName = "What_Was_Served_Before_A(NODATA)_Is_Gone")]
    [TestCase(3, true,  Category = TestCategories.KnownIssue, TestName = "What_Was_Served_Before_A(NXDOMAIN to another type)_Is_Gone")]
    [Property("RFC", "8767 §4")]
    public async Task What_The_Server_Took_Back_Is_Not_Served(Int32 Rcode, Boolean AskingForAnotherType)
    {

        var server = new NameServer { Answers = Addresses(1, 1) };
        using var client = server.NewClient();

        await Ask(client);
        await ItsTimeToLiveIsOver();

        server.Answers = Rcode == 2 ? Failure(2) : Denial(Rcode);
        var between = await Ask(client, AskingForAnotherType ? TypeAAAA : TypeA);
        await ItsTimeToLiveIsOver();

        server.Answers = null;
        var answer  = await Ask(client);

        if (Rcode == 2)
        {
            Assert.That(AddressesOf(answer), Is.EqualTo(new[] { "192.0.2.1" }),
                        "\"any other response code SHOULD be considered a failure to refresh the data and therefore leave any previous state intact\"");
            return;
        }

        Assert.That(between.Answers, Is.Empty, "the denial arrived");

        Assert.That(AddressesOf(answer), Is.Empty,
                    "\"Answers from authoritative servers that have a DNS response code of either 0 (NoError) or 3 (NXDomain) and the Authoritative Answer (AA) bit set MUST be considered to have refreshed the data at the resolver.\"");

    }


    /// <summary>
    /// Finding 129: a part of a set is not kept, neither in the place of the whole set nor where there was none.
    /// </summary>
    /// <remarks>
    /// Whether the whole set stays is not asked: no RFC says what a truncated answer does to it.
    /// </remarks>
    [TestCase(true,  Category = TestCategories.KnownIssue)]
    [TestCase(false, Category = TestCategories.KnownIssue)]
    [Property("RFC", "1035 §7.4, 2181 §9")]
    public async Task A_Truncated_Answer_Is_Not_Kept(Boolean AfterAWholeOne)
    {

        var server = new NameServer { Answers = Addresses(1, 1, 2) };
        using var client = server.NewClient();

        if (AfterAWholeOne)
        {
            await Ask(client);
            await ItsTimeToLiveIsOver();
        }

        server.Answers = query => RawDnsResponder.Build(query, (UInt16) (Authoritative | RawDnsFlags.TC), (Name, RawDnsType.A, 1, [192, 0, 2, 1]));
        var part   = await Ask(client);
        await ItsTimeToLiveIsOver();

        server.Answers = null;
        var answer = await Ask(client);

        Assert.That(part.IsTruncated, Is.True, "a part arrived");

        Assert.That(AddressesOf(answer),
                    AfterAWholeOne
                        ? Is.Empty.Or.EqualTo(new[] { "192.0.2.1", "192.0.2.2" })
                        : Is.Empty,
                    "RFC 1035 §7.4: \"When a response is truncated, and a resolver doesn't know whether it has a complete set, it should not cache a possibly partial set of RRs.\"");

    }


    /// <summary>
    /// Finding 129: "Zero values are interpreted to mean that the RR can only be used for the transaction in
    /// progress, and should not be cached."
    /// </summary>
    [Test]
    [Category(TestCategories.KnownIssue)]
    [Property("RFC", "8767 §4, 1035 §3.2.1")]
    public async Task An_Answer_With_A_Time_To_Live_Of_Zero_Is_Not_Kept()
    {

        var server = new NameServer { Answers = Addresses(0, 1) };
        using var client = server.NewClient();

        var first  = await Ask(client);
        server.Answers = null;
        var second = await Ask(client);

        Assert.That(AddressesOf(first),   Is.EqualTo(new[] { "192.0.2.1" }));
        Assert.That(AddressesOf(second),  Is.Empty);

    }

    #endregion

}
