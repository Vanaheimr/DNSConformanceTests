# -*- coding: utf-8 -*-
"""The sweep, pointed at any folder of the DNS code.

`sweep.py` is kept as it ran: it produced the resource records' first
measurement, now `results/records-973fed31/records-pass1.tsv`, and MUTATION.md
describes it. This is the same harness with the folder, the judging test project
and the results file taken from a table instead of written into the source,
because the resource records were one of six places the DNS code lives and the
other five had never been measured. The resource records' second measurement
ran here.

The blocks are here rather than in a command line so that the map is readable in
one screen and each row can be run on its own:

    python build/mutation/sweep_folder.py core
    python build/mutation/sweep_folder.py core 50      # stop after 50 mutants

A block names one primary judge, which is the cheapest test project that
exercises it heavily. That is deliberately not the only judge: a survivor of
pass 1 is re-judged against the rest by `sweep_wide.py`, because a mutant that
one project cannot see is not yet a gap.

Results are appended as they happen, so a partial run is a readable one and a
rerun skips what is already recorded.
"""

import contextlib
import io
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import genmut

ROOT    = os.path.abspath(os.path.join(HERE, "..", ".."))
SRCROOT = os.path.join(ROOT, r"libs\Hermod\Hermod")

CONFORMANCE = os.path.join(ROOT, "conformance")


def project(name):
    return os.path.join(CONFORMANCE,
                        "DNSConformance.%s.Tests" % name,
                        "DNSConformance.%s.Tests.csproj" % name)


def assembly(name):
    return os.path.join(CONFORMANCE,
                        "DNSConformance.%s.Tests" % name,
                        r"bin\Debug\net11.0\org.GraphDefined.Vanaheimr.Hermod.dll")


# The lines of DNSClient.cs that serve stale, at b25cdb3c.
SERVE_STALE_LINES = ((1380, 1389), (1425, 1425), (1509, 1509), (1549, 1555), (1570, 1582), (1641, 1694))


# Every part of the DNS code, which folder it is, and the cheapest project that
# exercises it. "records" is the block the first sweep measured, with sweep.py.
BLOCKS = {

    # The code every query passes through, whatever its type: names, the message,
    # the zone file, the shared reading helpers.
    "core":      dict(root="DNS",
                      exclude=("ResourceRecords", "Client", "Server", "Multicast", "DNSSEC", "TSIG", "DSO"),
                      judge="ResourceRecords"),

    # Pass 1 asks every class but the socket tests, which need the machine's link to
    # themselves; pass 2 asks the whole judge first, them included.
    "multicast": dict(root=r"DNS\Multicast", exclude=(), judge="Multicast",
                      judge_classes=("MulticastBrowserConformanceTests", "MulticastConflictConformanceTests",
                                     "MulticastMessageConformanceTests", "MulticastQuerierConformanceTests",
                                     "MulticastResponderConformanceTests", "MulticastServiceDiscoveryConformanceTests",
                                     "MulticastWireConformanceTests")),
    "dnssec":    dict(root=r"DNS\DNSSEC",    exclude=(), judge="Dnssec"),
    "tsig":      dict(root=r"DNS\TSIG",      exclude=(), judge="SecureTransports"),
    # The client block without the four files of the streams slice below. They
    # were measured on their own at 0f595ac4 and are the same at d906af2d, where
    # the block was measured a second time; the rest of the folder had gained
    # 1533 lines and lost 306 in 23 commits since the first sweep's cc8323d5.
    "client":    dict(root=r"DNS\Client",    exclude=(), judge="Client",
                      skip=("DNSTCPClient.cs", "DNSTLSClient.cs",
                            "DNSStreamPipeline.cs", "DNSKeepalivePolicy.cs")),
    "server":    dict(root=r"DNS\Server",    exclude=(), judge="Server"),
    # The records block without the three files of the svcparam slice below, for
    # the same reason as the client's: they were measured on their own at
    # 4edc4c98 and are the same at 38f6a355, where the block was measured a
    # second time. The first sweep, at 973fed31, measured SVCB and HTTPS whole,
    # before Vanaheimr/Hermod#191 moved their presentation into a file of its own.
    "records":   dict(root=r"DNS\ResourceRecords", exclude=(), judge="ResourceRecords",
                      skip=("SVCB.cs", "HTTPS.cs", "SVCParameterPresentation.cs")),

    # Not blocks but slices of two: the files a fix rewrote after its block was
    # measured, swept again at the fix's revision. Re-sweeping the whole block
    # for them would cost ten hours for the client alone, and every other file in
    # it would give the verdicts it gave before. Vanaheimr/Hermod#191 moved the
    # SvcParam presentation out of SVCB and HTTPS into a reader of its own;
    # #192 put the TCP and TLS clients' queries on a pipeline.
    "svcparam":  dict(root=r"DNS\ResourceRecords", exclude=(), judge="ResourceRecords",
                      only=("SVCB.cs", "HTTPS.cs", "SVCParameterPresentation.cs")),
    "streams":   dict(root=r"DNS\Client", exclude=(), judge="Client",
                      only=("DNSTCPClient.cs", "DNSTLSClient.cs",
                            "DNSStreamPipeline.cs", "DNSKeepalivePolicy.cs")),

    # The five files of the resource records that Hermod cf1e9954 changed for
    # findings 98 to 100: the mnemonic lookup, URI's target as text, and one
    # reader for every character-string, which TXT and SPF share. The records
    # block was measured at 38f6a355, before any of it existed.
    "presentation": dict(root=r"DNS\ResourceRecords", exclude=(), judge="ResourceRecords",
                         only=("ADNSResourceRecord.cs", "RRSIG.cs", "SPF.cs", "TXT.cs", "URI.cs")),

    # The files Hermod's fixes for findings 101 to 109 changed, 56f2c957 to
    # 88540b71: the special-use names of RFC 6761, 7686, 6762 section 22.1 and
    # 8880 section 7.2. On the client's side a new file of their own, the
    # DNSClient that consults it, and NameResolution, which the client block's
    # third measurement at cf1e9954 found untested. On the server's, the new
    # special-use zones, the handler that answers from them, the zone that says
    # which names it holds below a name, and the listener that marks a multicast
    # request. DNSPacket's new property carries no mutant.
    # Measured at 3ec1d3ae on .NET 11, where finding 112 had grown the handler.
    "specialuse-client": dict(root=r"DNS\Client", exclude=(), judge="Client",
                              only=("SpecialUseNames.cs", "NameResolution.cs", "DNSClient.cs")),
    "specialuse-server": dict(root=r"DNS\Server", exclude=(), judge="Server",
                              only=("SpecialUseZones.cs", "AuthoritativeDNSRequestHandler.cs",
                                    "InMemoryDNSZone.cs", "IDNSZoneStore.cs", "DNSServer.cs")),

    # DNS Stateful Operations (RFC 8490) and DNS Push Notifications (RFC 8765),
    # all of it new since 3ec1d3ae: the wire form of DSO messages and TLVs in a
    # folder of its own, the client's DSO session and its push client, discovery
    # and watcher, and the server's stream session and push session. Measured
    # at 1cbbfbc2, after findings 114 and 115. The rest of what changed since
    # 3ec1d3ae - the SSH client, the stream clients, DNSClient, the server - is
    # left for a later slice.
    "dso-wire":   dict(root=r"DNS\DSO", exclude=(), judge="Server"),
    # Pass 2 of dso-client asks only the projects that can reach the code, and
    # only of the two files they can reach. DNSPushClient, DNSPushDiscovery and
    # DNSPushWatcher are built by the Client project's tests alone - the Server
    # project names their options, not them - so for those three the Client
    # project's verdict in pass 1 is the whole bench's. DNSStreamDSO and
    # DSOEstablishment lie under every TCP and TLS client, which the Server and
    # SecureTransports projects run. The full bench would have taken sixteen
    # hours, 246 survivors at four minutes each, to ask projects that cannot
    # construct the classes the mutants sit in.
    #
    # Measured again at 258364b4, with the files the delegated DSO session and
    # finding 117 brought. Pass 1 asks only the judge's DSO and push classes
    # (judge_classes): the whole Client project costs about seven minutes a
    # mutant, and 620 mutants would have kept the machine for three days. Every
    # survivor goes to the whole judge in pass 2, so what the other classes would
    # have killed is still counted, one pass later.
    "dso-client": dict(root=r"DNS\Client", exclude=(), judge="Client",
                       only=("DNSStreamDSO.cs", "DSOEstablishment.cs", "DNSPushClient.cs",
                             "DNSPushDiscovery.cs", "DNSPushWatcher.cs",
                             "DNSDelegatedDSO.cs", "DNSSubscribeHold.cs"),
                       judge_classes=("DsoClientTests", "DnsPushClientTests", "DnsPushDiscoveryTests",
                                      "DnsPushOverADelegateClientTests", "DnsPushAtTheNameServersTests"),
                       wide_bench=("Server", "SecureTransports"),
                       wide_only=("DNS/Client/DNSStreamDSO.cs", "DNS/Client/DSOEstablishment.cs"),
                       # The test classes that grew or arrived after the sweep's
                       # suite tree (845b77d): PR 140's tests and three new classes.
                       # A replay asks them alone (see sweep_wide_folder.REPLAY_CLASSES);
                       # at 1cbbfbc2 it was DsoClientTests, DnsPushClientTests and
                       # DnsPushDiscoveryTests.
                       replay_classes={
                           "DNS/Client/DNSStreamDSO.cs":      ("DsoClientTests", "DnsPushClientTests", "DnsPushAtTheNameServersTests",
                                                               "DnsPushServerChoiceTests", "DnsPushWithoutTheServerTests"),
                           "DNS/Client/DSOEstablishment.cs":  ("DsoClientTests", "DnsPushAtTheNameServersTests"),
                           "DNS/Client/DNSPushClient.cs":     ("DnsPushClientTests", "DnsPushOverADelegateClientTests", "DnsPushAtTheNameServersTests",
                                                               "DnsPushServerChoiceTests", "DnsPushValidatingClientTests", "DnsPushWithoutTheServerTests"),
                           "DNS/Client/DNSPushDiscovery.cs":  ("DnsPushAtTheNameServersTests", "DnsPushServerChoiceTests",
                                                               "DnsPushValidatingClientTests", "DnsPushWithoutTheServerTests"),
                           "DNS/Client/DNSPushWatcher.cs":    ("DnsPushAtTheNameServersTests", "DnsPushServerChoiceTests",
                                                               "DnsPushValidatingClientTests", "DnsPushWithoutTheServerTests"),
                           "DNS/Client/DNSDelegatedDSO.cs":   ("DnsPushOverADelegateClientTests",),
                           "DNS/Client/DNSSubscribeHold.cs":  ("DnsPushAtTheNameServersTests", "DnsPushServerChoiceTests",
                                                               "DnsPushWithoutTheServerTests"),
                       }),
    # Measured again at 258364b4 with the delegated session. The push proxy and
    # DNSPushClients had no tests then, and have a slice of their own below.
    "dso-server": dict(root=r"DNS\Server", exclude=(), judge="Server",
                       only=("DNSStreamSession.cs", "DNSPushSession.cs", "DNSDelegatedDSOSession.cs"),
                       judge_classes=("DsoServerTests", "DnsPushServerTests", "DnsPushOverADelegateServerTests"),
                       # DsoServerTests and DnsPushServerTests did not change since
                       # the sweep's suite tree; these grew or arrived.
                       replay_classes={
                           "DNS/Server/DNSStreamSession.cs":         ("DnsPushOverADelegateServerTests", "DnsPushProxyAndLimitsTests"),
                           "DNS/Server/DNSPushSession.cs":           ("DnsPushOverADelegateServerTests", "DnsPushProxyAndLimitsTests"),
                           "DNS/Server/DNSDelegatedDSOSession.cs":   ("DnsPushOverADelegateServerTests",),
                       }),
    # The push proxy and the count of a client's subscriptions (DNS Push for OCPP,
    # sections 5.2 and 5.3, T10 and T12), measured first at a69263c9. One class of
    # the suite builds a DNSPushProxy or sets a limit, and it is the one asked.
    # Every server that takes a SUBSCRIBE counts it in DNSPushClients, so pass 2
    # asks the whole Server project; no other project's tests run a push server
    # with a proxy or a limit.
    "push-proxy": dict(root=r"DNS\Server", exclude=(), judge="Server",
                       only=("DNSPushProxy.cs", "DNSPushClients.cs"),
                       judge_classes=("DnsPushProxyAndLimitsTests",),
                       wide_bench=()),

    # A server that forwards, and the responder for several queries in one message:
    # measured first at b63844fa, after findings 119 to 124. One class of the suite
    # builds either, and no other project does.
    "forwarding": dict(root=r"DNS\Server", exclude=(), judge="Server",
                       only=("ForwardingDNSRequestHandler.cs", "DNSBatchResponder.cs"),
                       judge_classes=("ServerForwardingTests", "ServerBatchResponderTests"),
                       wide_bench=()),
    # DNS over SSH, the client's side: measured first at b63844fa. These classes
    # of the Client project build a DNSSSHClient, four of them by name and the
    # others through StreamScriptServer, TransportPeers or a DNSServerConfig;
    # nothing else does but the interop lane. The first run asked only the four,
    # and its survivors were asked again of all.
    "ssh-client": dict(root=r"DNS\Client", exclude=(), judge="Client",
                       only=("DNSSSHClient.cs",),
                       judge_classes=("DnsOverSshTests", "FramedTransportQueryTests",
                                      "EncryptedClientConstructionTests", "ClientLifecycleTests",
                                      "ConnectionTeardownTests", "PipelinedKeepaliveTests",
                                      "AnswerHandoverTests", "TimeoutReportingTests",
                                      "DnsPushAtTheNameServersTests", "DnsPushServerChoiceTests",
                                      "NameResolutionTests", "SpecialUseNameTests"),
                       wide_bench=()),
    # A name server asked through another protocol, in batches: measured first at
    # 4cd6bd84. One class of the Client project builds one, by name and through
    # DNSServerConfig.Delegated, and no other project does.
    "delegated-client": dict(root=r"DNS\Client", exclude=(), judge="Client",
                             only=("DNSDelegatedClient.cs",),
                             judge_classes=("DelegatedClientTests",),
                             wide_bench=()),
    # Serving stale (RFC 8767), measured first with the fix of findings 130 and 131:
    # what is kept for it, a file of its own, and the lines of DNSClient.cs that
    # refresh it, ask it, and mark an answer put together of an alias and a stale
    # address. Lines and not the whole file, because the class that asks about it says
    # nothing about the rest of DNSClient. They are those of the revision measured.
    "serve-stale": dict(root=r"DNS\Client", exclude=(), judge="Client",
                        only=("DNSStaleRRsets.cs", "DNSClient.cs"),
                        lines={"DNSClient.cs": SERVE_STALE_LINES},
                        judge_classes=("ServeStaleTests",),
                        replay_classes=("ServeStaleTests",),
                        wide_bench=()),

    # What the DNS code gained after the last sweep of its file, and nothing else of
    # it: `since` names, for each file, the revision that measured it last, and only
    # the lines git calls new or changed after that are mutated, white space aside. A
    # file no revision measured is new in all its lines. The rest of each file has its
    # verdict in the block that measured it. Measured first at b25cdb3c.
    #
    # The tests for what pass 1 left were written before pass 2 ran, so pass 2 asks the
    # judge as well, and first (judge_again): a survivor the new tests catch needs no
    # other project, and a replay would ask the same question a second time.
    "client-changes": dict(root=r"DNS\Client", exclude=(), judge="Client", judge_again=True,
                           since={"DNSClient.cs":           "3ec1d3ae",
                                  "NameResolution.cs":      "3ec1d3ae",
                                  "DNSPushWatcher.cs":      "258364b4",
                                  "DNSPushClient.cs":       "258364b4",
                                  "DNSTCPClient.cs":        "0f595ac4",
                                  "DNSTLSClient.cs":        "0f595ac4",
                                  "DNSStreamPipeline.cs":   "0f595ac4",
                                  "DNSKeepalivePolicy.cs":  "0f595ac4",
                                  "DNSDelegatedClient.cs":  "4cd6bd84",
                                  "DNSServerConfig.cs":     "cf1e9954",
                                  "IDNSClient.cs":          "cf1e9954",
                                  "IDNSClientWithEDNS.cs":  "cf1e9954",
                                  "IDNSDSOChannel.cs":      "cf1e9954"},
                           # The serve-stale block has these.
                           not_lines={"DNSClient.cs": SERVE_STALE_LINES}),
    "server-changes": dict(root=r"DNS\Server", exclude=(), judge="Server", judge_again=True,
                           since={"DNSServer.cs":                      "3ec1d3ae",
                                  "InMemoryDNSZone.cs":                "3ec1d3ae",
                                  "AuthoritativeDNSRequestHandler.cs": "3ec1d3ae",
                                  "DNSStreamSession.cs":               "258364b4",
                                  "IDNSZoneChangeNotifier.cs":         "38f6a355",
                                  "DNSMessagePipeline.cs":             "38f6a355",
                                  "DNSServerOptions.cs":               "38f6a355",
                                  "DNSOverHTTPSResource.cs":           "38f6a355"}),
    # HIP, KX, LP, L32, L64 and NID came as typed records after the records block.
    "records-changes": dict(root="DNS", exclude=("Client", "Server", "Multicast", "DNSSEC", "TSIG", "DSO"),
                            judge="ResourceRecords", judge_again=True,
                            since={"HIP.cs":               "38f6a355",
                                   "KX.cs":                "38f6a355",
                                   "LP.cs":                "38f6a355",
                                   "L32.cs":               "38f6a355",
                                   "L64.cs":               "38f6a355",
                                   "NID.cs":               "38f6a355",
                                   "OPT.cs":               "38f6a355",
                                   "DNSSRVEndpoint.cs":    "38f6a355",
                                   "ADNSResourceRecord.cs": "cf1e9954",
                                   "DNSTools.cs":          "38f6a355",
                                   "DNSPacket.cs":         "38f6a355",
                                   "DNSInfo.cs":           "38f6a355"}),
    "dnssec-changes": dict(root=r"DNS\DNSSEC", exclude=(), judge="Dnssec", judge_again=True,
                           since={"DNSSECCanonical.cs":  "38f6a355",
                                  "DNSSECSigning.cs":    "38f6a355",
                                  "DNSSECSigningKey.cs": "38f6a355"}),
    "tsig-changes": dict(root=r"DNS\TSIG", exclude=(), judge="SecureTransports", judge_again=True,
                         since={"TSIGSigner.cs": "38f6a355"}),

}

FAILED = re.compile(r"(?:Fehler|Failed):\s*(\d+)")

# The one thing that tells "the compiler rejected this mutant" apart from "this
# machine could not build at all". Without it a locked output file, a wedged
# test host or a full disk is recorded as a property of the code - which is how
# 179 lines that had already built in pass 1 came to be filed as not viable.
COMPILER_ERROR = re.compile(r": error CS[0-9]+", re.IGNORECASE)


def not_the_mutants_fault(Result):
    """True when a build failed for a reason the mutation cannot explain."""
    return COMPILER_ERROR.search((Result.stdout or "") + (Result.stderr or "")) is None

TOTAL  = re.compile(r"(?:gesamt|total):\s*(\d+)", re.IGNORECASE)


# A verdict of its own, because a mutant can make the judge run forever rather
# than fail: DNSServer's bind loop is `for (var attempt = 1; ; attempt++)` and
# its only way out is a flag, so setting that flag true is a viable mutant that
# no amount of waiting will resolve.
TIMEOUT = object()

# A return code no build and no test run produces.
TIMED_OUT = -9


def kill_tree(ProcessId):
    """Windows does not take a process's children down with it, and `dotnet
    test` leaves a testhost behind that inherited the pipe. Killing only the
    child therefore leaves the wait afterwards blocked on a pipe nobody will
    close - which is how a thirty-minute timeout became five and a half hours."""

    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(ProcessId)],
                       capture_output=True)
    else:
        os.killpg(os.getpgid(ProcessId), signal.SIGKILL)


def run(cmd, timeout=1800):

    proc = subprocess.Popen(cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            encoding="utf-8",
                            errors="replace")

    try:
        out, err = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)

    except subprocess.TimeoutExpired:

        kill_tree(proc.pid)

        try:
            out, err = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            out, err = "", ""

        return subprocess.CompletedProcess(cmd, TIMED_OUT, out, err)


# -nodeReuse:false is not a speed setting. MSBuild's reusable nodes outlive the
# build that started them and keep handles on the assemblies they wrote, and a
# sweep runs hundreds of builds against the same output paths. One node that does
# not let go breaks every build after it.
BUILD_FLAGS = ["-v", "q", "--nologo", "-nodeReuse:false"]


def build(proj):
    return run(["dotnet", "build", proj] + BUILD_FLAGS)

# A test that is red for a documented reason cannot serve as a detector: it fails
# for the mutant and for the clean tree alike. TestCategories.KnownIssue marks
# exactly those - an RFC requirement Hermod is known to violate, with an entry in
# FINDINGS.md and the test left red as the tracking signal PLAN.md section 9 asks
# for. The sweep leaves them out so that a documented deviation and a broken
# bench do not look the same from here.
KNOWN_ISSUE = ["--filter", "TestCategory!=KnownIssue"]


# Projects whose tests mostly wait, and the groups of classes they are run in, side
# by side, each in a process of its own. What no group names runs in one more, so
# every test still runs exactly once: the counts are added up and compared with the
# baseline's like those of a single run.
GROUPS = {
    "Multicast": (("MulticastBrowserConformanceTests",),
                  ("MulticastSocketConformanceTests",)),
    # 439 s and 199 s of tests, nearly all of it in the DSO and Push classes, whose
    # cases wait for timers of the protocol: the longest group is what each costs.
    "Client":    (("DsoClientTests",),
                  ("DnsPushAtTheNameServersTests", "DnsPushWithoutTheServerTests", "FramedTransportQueryTests"),
                  ("DnsPushClientTests", "DnsPushDiscoveryTests"),
                  ("DnsPushOverADelegateClientTests", "ConnectionAttemptTests", "TimeoutReportingTests")),
    "Server":    (("DsoServerTests",),
                  ("DnsPushOverADelegateServerTests",),
                  ("DnsPushServerTests",),
                  ("DnsPushProxyAndLimitsTests",)),
}

# Classes that need the machine's real link to themselves: port 5353 and its groups
# are one for every process, and two sweeps' socket tests would hear each other.
EXCLUSIVE = ("MulticastSocketConformanceTests",)


@contextlib.contextmanager
def machine_wide(name):
    """Held by one process of this machine at a time, across worktrees. The system
    lets go of it when its holder dies."""

    with open(os.path.join(tempfile.gettempdir(), "dnsconformance-%s.lock" % name), "a+b") as f:

        if os.name != "nt":
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
            yield
            return

        import msvcrt
        while True:
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                time.sleep(0.5)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def expressions(name, classes=()):
    """The filters a project is run with, and whether each needs the link alone."""

    base = "TestCategory!=KnownIssue"
    if classes:
        base += "&(" + "|".join("FullyQualifiedName~." + c + "." for c in classes) + ")"

    groups = [g for g in GROUPS.get(name, ()) if not classes or set(g) & set(classes)]
    named  = [c for g in groups for c in g]
    out    = [(base + "&(" + "|".join("FullyQualifiedName~." + c + "." for c in g) + ")",
               any(c in EXCLUSIVE for c in g)) for g in groups]

    if not classes or set(classes) - set(named):
        out.append((base + "".join("&FullyQualifiedName!~." + c + "." for c in named), False))

    return out


# A test that failed, as the console logger names it: "  Fehler Its_Name(1) [23 ms]".
FAILED_TEST = re.compile(r"^\s+(?:Fehler|Failed)\s+(\S.*?)(?:\s+\[[^\]]*\])?\s*$", re.MULTILINE)


def failed_tests(printed):
    """The names of the tests that failed in what a run printed."""
    return sorted(set(FAILED_TEST.findall(printed)))


def failing_again(name, tests, timeout=1800):
    """Those of the tests named that fail once more, or None if none of them ran.

    On a machine other work keeps busy a test that waits for a timer can fail for want
    of a processor, and be taken for a kill: 24 of 54 kills by five tests or fewer were
    not repeatable when "client-changes" was measured. Cases are asked with their siblings:
    a filter cannot carry every argument."""

    methods = sorted({t.split("(")[0] for t in tests})
    alone   = any(c in EXCLUSIVE for g in GROUPS.get(name, ()) for c in g)

    with (machine_wide("link") if alone else contextlib.nullcontext()):
        r = run(["dotnet", "test", project(name), "--no-build", "--nologo",
                 "--logger", "console;verbosity=minimal", "--filter",
                 "TestCategory!=KnownIssue&(" + "|".join("Name~" + m for m in methods) + ")"], timeout=timeout)

    if not TOTAL.search(r.stdout or ""):
        return None

    return [t for t in failed_tests(r.stdout) if t in tests]


def run_groups(name, timeout=1800, classes=()):
    """(failed, total) over all of a project's groups, TIMEOUT or None, and what
    they printed."""

    def one(part):
        expression, alone = part
        with (machine_wide("link") if alone else contextlib.nullcontext()):
            return run(["dotnet", "test", project(name), "--no-build", "--nologo",
                        "--logger", "console;verbosity=minimal",
                        "--filter", expression], timeout=timeout)

    parts = expressions(name, classes)

    with ThreadPoolExecutor(len(parts)) as pool:
        results = list(pool.map(one, parts))

    printed = "\n".join(r.stdout or "" for r in results)

    if any(r.returncode == TIMED_OUT for r in results):
        return TIMEOUT, printed

    failed = total = 0
    for r in results:
        # The summary comes last, after what a failed test may have said.
        f, t = FAILED.findall(r.stdout or ""), TOTAL.findall(r.stdout or "")
        if not (f and t):
            return None, printed
        failed += int(f[-1])
        total  += int(t[-1])

    return (failed, total), printed


def run_tests(name, timeout=1800, classes=()):

    # A block may name the judge's classes that pass 1 asks (judge_classes);
    # pass 2 then asks the whole judge about every survivor.
    return run_groups(name, timeout, classes)[0]


def shard_of(argv):
    """`--shard=2/4`: the second of four parts of a sweep, each in a worktree of its
    own. merge_shards.py puts their results together."""

    for a in argv:
        if a.startswith("--shard="):
            i, n = (int(x) for x in a[len("--shard="):].split("/"))
            if not 1 <= i <= n:
                sys.exit("no such shard: " + a)
            return i - 1, n
    return 0, 1


def read(path):
    with open(path, "rb") as f:
        raw = f.read()
    bom  = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig" if bom else "utf-8")
    nl   = "\r\n" if "\r\n" in text else "\n"
    return text, nl, bom


def write(path, text, nl, bom):
    data = text.replace("\r\n", "\n").replace("\n", nl).encode("utf-8")
    if bom:
        data = b"\xef\xbb\xbf" + data
    with open(path, "wb") as f:
        f.write(data)


HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def changed_since(rel, revision):
    """The lines of a file that are new or changed after a revision, white space aside."""

    hermod = os.path.join(ROOT, "libs", "Hermod")
    diff   = subprocess.run(["git", "-C", hermod, "diff", "-U0", "-w", revision, "HEAD", "--", "Hermod/" + rel],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    if diff.returncode != 0:
        sys.exit("no diff of %s since %s: %s" % (rel, revision, diff.stderr))

    return {n for m in HUNK.finditer(diff.stdout)
              for n in range(int(m.group(1)), int(m.group(1)) + int(m.group(2) or 1))}


def mutants_in(block):
    """Every mutant in the block's folder, busiest file first — so a run cut
    short has covered the most-mutated file rather than the alphabetical one."""

    root = os.path.join(SRCROOT, block["root"])
    out  = []

    for dirpath, _, names in os.walk(root):

        if any(skip in os.path.relpath(dirpath, root).split(os.sep) for skip in block["exclude"]):
            continue

        for filename in sorted(names):
            if "only" in block and filename not in block["only"]:
                continue
            if "since" in block and filename not in block["since"]:
                continue
            if filename in block.get("skip", ()):
                continue
            if filename.endswith(".cs"):
                full = os.path.join(dirpath, filename)
                rel  = os.path.relpath(full, SRCROOT).replace("\\", "/")
                found = genmut.mutants_for(full, rel)
                if "since" in block:
                    fresh = changed_since(rel, block["since"][filename])
                    found = [m for m in found if m[1] in fresh]
                out.extend(found)

    # A block may take a file in part: ranges of lines, of the revision it measures.
    parts = block.get("lines", {})
    out   = [m for m in out if os.path.basename(m[0]) not in parts or
                               any(first <= m[1] <= last for first, last in parts[os.path.basename(m[0])])]

    apart = block.get("not_lines", {})
    out   = [m for m in out if not any(first <= m[1] <= last
                                       for first, last in apart.get(os.path.basename(m[0]), ()))]

    order = {}
    for rel, _, _, _, _ in out:
        order[rel] = order.get(rel, 0) + 1
    out.sort(key=lambda m: (-order[m[0]], m[0], m[1]))

    return out


def main():

    if len(sys.argv) < 2 or sys.argv[1] not in BLOCKS:
        sys.exit("usage: sweep_folder.py <%s> [limit] [--shard=i/n]" % "|".join(sorted(BLOCKS)))

    name    = sys.argv[1]
    numbers = [a for a in sys.argv[2:] if not a.startswith("--")]
    limit   = int(numbers[0]) if numbers else 0
    shard, shards = shard_of(sys.argv)
    block   = BLOCKS[name]
    proj    = project(block["judge"])
    dll     = assembly(block["judge"])
    results = os.path.join(HERE, "results", "%s-pass1.tsv" % name)

    if not os.path.exists(dll):
        sys.exit("guard is broken, no such assembly: " + dll)

    print("block   %s" % name)
    print("source  %s" % block["root"])
    print("judge   %s" % os.path.basename(proj))
    print("guard   %s" % dll)
    print()

    b = build(proj)
    if b.returncode != 0:
        sys.exit("baseline build failed:\n" + (b.stdout or "")[-2000:])

    classes  = tuple(block.get("judge_classes", ()))
    if classes:
        print("classes %s\n" % ", ".join(classes))

    measured = time.time()
    baseline = run_tests(block["judge"], classes=classes)
    seconds  = time.time() - measured

    if baseline is TIMEOUT:
        sys.exit("baseline: the judge did not finish at all")
    if baseline is None:
        sys.exit("baseline: could not parse the test summary")
    if baseline[0] != 0:
        sys.exit("baseline is not clean: %d of %d failed" % baseline)

    expected = baseline[1]

    # A mutant that hangs should cost a couple of minutes, not half an hour.
    # The clean run is the measure of what "far too long" means for this judge,
    # and ten times it leaves room for one that is merely slow.
    test_timeout = max(120, int(seconds * 10))

    print("baseline: %d tests, 0 failures in %.0f s (a mutant gets %d s)\n"
          % (expected, seconds, test_timeout), flush=True)

    mutants = mutants_in(block)

    def load_done(path):
        found, tally = set(), {}
        if not os.path.exists(path):
            return found
        for line in io.open(path, encoding="utf-8"):
            p = line.rstrip("\n").split("\t")
            if len(p) >= 3:
                key = (p[0], p[1], p[2])
                k   = p[5] if len(p) >= 6 else str(tally.get(key, 0))
                tally[key] = tally.get(key, 0) + 1
                found.add(key + (k,))
        return found

    done = load_done(results)

    print("%d mutants, %d already recorded\n" % (len(mutants), len(done)), flush=True)
    if shards > 1:
        print("shard %d of %d\n" % (shard + 1, shards), flush=True)

    # A line can carry the same operator more than once, so (file, line,
    # operator) names several mutants and not one. The occurrence index is what
    # tells them apart: pass 2 needs it to re-plant the one that survived, and a
    # resumed run needs it to tell the third occurrence from the first.
    nth = [0]

    def record(rel, line_no, op, verdict, detail):
        with io.open(results, "a", encoding="utf-8") as f:
            f.write("%s\t%s\t%s\t%s\t%s\t%d\n"
                    % (rel, line_no, op, verdict, detail, nth[0]))

    started = time.time()
    counts  = {}
    ran     = 0

    # Not "counted": the loop below already uses that name for what the test run
    # answered, and the second mutant then asks a tuple for .get. Which is what
    # happened, and what running the thing said and reading it had not.
    occurrences = {}

    for n, (rel, line_no, op, original, mutated) in enumerate(mutants, start=1):

        key               = (rel, str(line_no), op)
        nth[0]            = occurrences.get(key, 0)
        occurrences[key]  = nth[0] + 1

        if n % shards != shard or key + (str(nth[0]),) in done:
            continue

        if limit and ran >= limit:
            break

        # Counted here rather than after the verdict, so that a mutant the
        # harness refuses to run still uses up a place in a limited run — a
        # limit that silently skipped them would keep going.
        ran += 1

        path = os.path.join(SRCROOT, rel.replace("/", "\\"))
        text, nl, bom = read(path)
        lines = text.replace("\r\n", "\n").split("\n")

        if line_no > len(lines) or lines[line_no - 1] != original:
            record(rel, line_no, op, "SETUP-ERROR", "line moved or did not match")
            continue

        try:

            lines[line_no - 1] = mutated + "  /*MUTANT*/"
            write(path, "\n".join(lines), nl, bom)

            back, _, _ = read(path)
            if "/*MUTANT*/" not in back:
                record(rel, line_no, op, "SETUP-ERROR", "marker not on disk")
                continue

            before = os.path.getmtime(dll)

            built = build(proj)

            if built.returncode != 0:

                if not_the_mutants_fault(built):
                    sys.exit(("the build failed with no compiler error in it, so this "
                              "is the machine and not the mutant. Stopping rather than "
                              "recording %s:%d as not viable:" + chr(10) + chr(10) + "%s")
                             % (rel, line_no,
                                ((built.stdout or "") + (built.stderr or ""))[-3000:]))

                record(rel, line_no, op, "BUILD-FAILED", "not a viable mutant")
                counts["BUILD-FAILED"] = counts.get("BUILD-FAILED", 0) + 1
                continue

            if os.path.getmtime(dll) <= before:
                record(rel, line_no, op, "STALE-BINARY", "the loaded assembly was not rebuilt")
                counts["STALE-BINARY"] = counts.get("STALE-BINARY", 0) + 1
                continue

            counted = run_tests(block["judge"], timeout=test_timeout, classes=classes)

            if counted is TIMEOUT:
                record(rel, line_no, op, "TIMED-OUT",
                       "the judge was still running after %d s" % test_timeout)
                counts["TIMED-OUT"] = counts.get("TIMED-OUT", 0) + 1
                continue

            if counted is None:
                record(rel, line_no, op, "PARSE-ERROR", "no summary line")
                counts["PARSE-ERROR"] = counts.get("PARSE-ERROR", 0) + 1
                continue

            # A total that moved is a run that did not finish - a test host that
            # died, typically of a stack overflow - and pass 2 has always called
            # that a kill. This pass noted it and filed SURVIVED anyway: 0 of the
            # 41 tests that ran before the host died had failed. Two mutants of
            # the streams slice and two of the client block went to pass 2 as
            # survivors that way, every one of them a query recursing into itself.
            failed, total = counted
            verdict = "KILLED" if failed > 0 or total != expected else "SURVIVED"
            detail  = "%d of %d failed" % (failed, total)
            if total != expected:
                detail += " (total moved from %d)" % expected

            record(rel, line_no, op, verdict, detail)
            counts[verdict] = counts.get(verdict, 0) + 1

        finally:
            write(path, text, nl, bom)

        if ran % 10 == 0:
            done_so_far = sum(counts.values())
            rate = (time.time() - started) / ran
            left = (len(mutants) - len(done) - ran) * rate / 60.0
            print("  %4d/%d  %s  (%.1fs each, ~%.0f min left)"
                  % (ran, len(mutants) - len(done),
                     "  ".join("%s %d" % (k, v) for k, v in sorted(counts.items())),
                     rate, left), flush=True)

    build(proj)

    print("\nran %d in %.0f min" % (ran, (time.time() - started) / 60.0))
    for k, v in sorted(counts.items()):
        print("  %-14s %4d" % (k, v))
    print("sources restored and rebuilt")
    print("results: %s" % results)


if __name__ == "__main__":
    main()
