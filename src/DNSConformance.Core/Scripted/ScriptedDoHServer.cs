using System.Collections.Concurrent;
using System.Net;

namespace DNSConformance.Core.Scripted
{

    /// <summary>
    /// One recorded DoH exchange, capturing everything RFC 8484 cares about.
    /// </summary>
    public sealed record DoHExchange(
        String   Method,
        String   Path,
        String?  RawDnsParameter,   // the ?dns= value EXACTLY as sent (base64url padding checks!)
        String?  ContentType,
        String?  Accept,

        // Empty on the JSON path, which carries no DNS message at all — the question
        // is in the query string and the answer is a document. Empty rather than null
        // so that every reader here stays non-nullable: the twelve places that parse
        // this are all wire-mode exchanges, and a nullable field would cost each of
        // them a suppression to say something none of them has to worry about.
        Byte[]   DnsMessage,

        // The client's TCP port, which is what tells one connection from the next:
        // HttpListener has no connection object to compare, and a client that opened
        // a new connection had to bind a new local port to do it.
        Int32    ClientPort   = 0
    );


    /// <summary>
    /// A minimal RFC 8484 DoH endpoint on plain HTTP (loopback), backed by
    /// HttpListener. Decodes GET ?dns= (base64url) and POST bodies, hands the raw
    /// DNS message to the responder, returns application/dns-message.
    /// Plain HTTP is intentional: Hermod's DNSHTTPSClient offers HTTP_* test modes,
    /// and TLS would only obscure the RFC 8484 layer under test here.
    /// </summary>
    public sealed class ScriptedDoHServer : IAsyncDisposable
    {

        private readonly Func<Byte[], Byte[]?>    responder;
        private readonly HttpListener             http;
        private readonly CancellationTokenSource  cts   = new();
        private readonly Task                     loop;

        public ConcurrentQueue<DoHExchange>  Exchanges              { get; } = new();

        public Int32                         Port                   { get; }

        /// <summary>
        /// Reject POSTs whose Content-Type is not application/dns-message with 415 (RFC 8484 §4.1).
        /// </summary>
        public Boolean                       StrictContentType      { get; init; } = true;

        /// <summary>
        /// The RFC 8484 template URL of this server (path /dns-query).
        /// </summary>
        public String                        Url                    => $"http://127.0.0.1:{Port}/dns-query";

        /// <summary>
        /// When set, the server answers with this JSON body and the
        /// <c>application/dns-json</c> content type instead of a wire-format message.
        /// </summary>
        /// <remarks>
        /// The JSON API of Google and Cloudflare is not an IETF standard and has no
        /// header to put flags in, so everything a client can learn about a JSON
        /// answer it learns from named fields. Serving a fixed body is enough to ask
        /// whether the client reads them.
        /// </remarks>
        public String?                       JSONResponse           { get; init; }

        /// <summary>
        /// The status code of an otherwise successful answer (default: 200).
        /// </summary>
        /// <remarks>
        /// RFC 8484 §4.2.1 ties a DNS response to the status class rather than to one
        /// code: "A successful HTTP response with a 2xx status code [...] is used for
        /// any valid DNS response, regardless of the DNS response code." So where 2xx
        /// ends is a rule a client can get wrong in either direction — reading a
        /// redirect as an answer, or refusing a 2xx that is not 200 — and with only
        /// 200 on offer neither edge can be reached.
        /// </remarks>
        public Int32                         StatusCode             { get; init; } = 200;

        /// <summary>
        /// Send every answer with the chunked transfer coding instead of a Content-Length.
        /// </summary>
        /// <remarks>
        /// RFC 9112 §7.1: "A recipient MUST be able to parse and decode the chunked
        /// transfer coding." Nothing in RFC 8484 narrows that for DoH, and a server
        /// streaming its answer out of a proxy is exactly the one that uses it.
        /// </remarks>
        public Boolean                       Chunked                { get; init; }

        /// <summary>
        /// Answer every request with <c>Connection: close</c> and close the connection after it.
        /// </summary>
        /// <remarks>
        /// RFC 9112 §9.6: "A client that receives a "close" connection option MUST
        /// cease sending requests on that connection and close the connection after
        /// reading the response message containing the "close" connection option".
        /// </remarks>
        public Boolean                       CloseAfterEachResponse { get; init; }


        public ScriptedDoHServer(Func<Byte[], Byte[]?> Responder)
        {

            responder = Responder;

            // HttpListener cannot bind port 0 — probe for a free one.
            var random     = new Random();
            HttpListener?  candidate = null;
            var            port      = 0;

            for (var attempt = 0; attempt < 20; attempt++)
            {

                port      = random.Next(20000, 60000);
                candidate = new HttpListener();
                candidate.Prefixes.Add($"http://127.0.0.1:{port}/");

                try
                {
                    candidate.Start();
                    break;
                }
                catch (HttpListenerException)
                {
                    candidate.Close();
                    candidate = null;
                }

            }

            http  = candidate ?? throw new InvalidOperationException("Could not find a free port for the DoH test server!");
            Port  = port;
            loop  = Task.Run(HandleLoop);

        }


        private async Task HandleLoop()
        {

            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var context = await http.GetContextAsync().WaitAsync(cts.Token);
                    _ = Task.Run(() => HandleRequest(context));
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException)    { }
            catch (HttpListenerException)      { }

        }


        private async Task HandleRequest(HttpListenerContext context)
        {

            var request   = context.Request;
            var response  = context.Response;

            try
            {

                Byte[]?  dnsMessage    = null;
                String?  rawDnsParam   = null;

                // Before anything that assumes RFC 8484: the JSON API is a different
                // protocol wearing the same URL. Its query carries ?name= and ?type=
                // and no ?dns= at all, so the wire-format path below would answer it
                // with a 400 long before the body mattered.
                if (JSONResponse is not null)
                {

                    Exchanges.Enqueue(new DoHExchange(
                        request.HttpMethod,
                        request.Url?.AbsolutePath ?? "",
                        request.Url?.Query,
                        request.ContentType,
                        request.Headers["Accept"],
                        [],
                        request.RemoteEndPoint?.Port ?? 0
                    ));

                    await Send(response, "application/dns-json", System.Text.Encoding.UTF8.GetBytes(JSONResponse));
                    return;

                }

                if (request.HttpMethod == "GET")
                {

                    // Extract the raw ?dns= value ourselves — QueryString would already
                    // have URL-decoded it and we need to inspect the *literal* encoding.
                    var query = request.Url?.Query ?? "";

                    foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (pair.StartsWith("dns=", StringComparison.Ordinal))
                            rawDnsParam = pair[4..];
                    }

                    if (rawDnsParam is null)
                    {
                        response.StatusCode = 400;
                        response.Close();
                        return;
                    }

                    // RFC 4648 §5 base64url; RFC 8484 §6 forbids padding, but decode
                    // tolerantly and let tests assert on RawDnsParameter.
                    var padded = rawDnsParam.Replace('-', '+').Replace('_', '/');

                    if (padded.Length % 4 != 0)
                        padded += new String('=', 4 - padded.Length % 4);

                    dnsMessage = Convert.FromBase64String(padded);

                }
                else if (request.HttpMethod == "POST")
                {

                    using var ms = new MemoryStream();
                    await request.InputStream.CopyToAsync(ms, cts.Token);
                    dnsMessage = ms.ToArray();

                }
                else
                {
                    response.StatusCode = 405;
                    response.Close();
                    return;
                }

                // Record BEFORE any rejection, so tests can assert on what the
                // client actually sent even when the request is refused.
                Exchanges.Enqueue(new DoHExchange(
                    request.HttpMethod,
                    request.Url?.AbsolutePath ?? "",
                    rawDnsParam,
                    request.ContentType,
                    request.Headers["Accept"],
                    dnsMessage,
                    request.RemoteEndPoint?.Port ?? 0
                ));

                if (StrictContentType &&
                    request.HttpMethod == "POST" &&
                    !(request.ContentType?.StartsWith("application/dns-message", StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    response.StatusCode = 415;   // RFC 8484 §4.1
                    response.Close();
                    return;
                }

                var answer = responder(dnsMessage);

                if (answer is null)
                {
                    response.StatusCode = 500;
                    response.Close();
                    return;
                }

                await Send(response, "application/dns-message", answer);

            }
            catch
            {
                try
                {
                    response.StatusCode = 500;
                    response.Close();
                }
                catch { }
            }

        }


        /// <summary>
        /// The one place an answer leaves, so that the framing a test asked for applies
        /// to both protocols this server speaks.
        /// </summary>
        private async Task Send(HttpListenerResponse  Response,
                                String                ContentType,
                                Byte[]                Body)
        {

            Response.StatusCode   = StatusCode;
            Response.ContentType  = ContentType;
            Response.KeepAlive    = !CloseAfterEachResponse;

            // Two writes rather than one when chunked, so that the answer really is
            // more than one chunk: a single write would put the whole message in one,
            // and a client that only ever read the first chunk would look correct.
            if (Chunked)
            {
                Response.SendChunked = true;
                var half = Body.Length / 2;
                await Response.OutputStream.WriteAsync(Body.AsMemory(0, half),    cts.Token);
                await Response.OutputStream.FlushAsync(cts.Token);
                await Response.OutputStream.WriteAsync(Body.AsMemory(half),       cts.Token);
            }
            else
            {
                Response.ContentLength64 = Body.Length;
                await Response.OutputStream.WriteAsync(Body, cts.Token);
            }

            Response.Close();

        }


        public async ValueTask DisposeAsync()
        {

            await cts.CancelAsync();

            try
            {
                http.Stop();
                http.Close();
            }
            catch { }

            try
            {
                await loop.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch { }

            cts.Dispose();

        }

    }

}
