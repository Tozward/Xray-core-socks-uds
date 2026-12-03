# Upstream compatibility patches

Keep each correction separate from TUN APIs, dependency patches and performance
parameters. On upstream synchronization, prefer upstream's implementation after
the recorded regressions pass; remove the superseded local hunk and record its
replacement revision. Do not preserve a patch solely because it was once needed.

## XR-COMPAT-001 — incomplete plaintext TLS record classification

- Status: approved and applied on 2026-11-03. The user explicitly authorized
  this exception to avoiding upstream-internal changes:
  “允许合入这处修复并记录（推荐）”.
- Production location: `common/protocol/tls/sniff.go`, `SniffTLS`.
- Upstream reviewed: base7c8dbcb4 and main556767e4 retain the original behavior.
- Reproduction: a14459-byte ClientHello arrives as64 bytes, then its remainder.
  Sing can expose more TCP/read boundaries than the original TUN's queued
  multi-buffer reader. Returning ErrNoClue for each incomplete record consumes
  the dispatcher's two unknown-protocol attempts, losing the domain and its
  routing decision despite otherwise correct byte forwarding and preconnections.
- Correction: after recognizing the record header, return the existing
  ErrProtoNeedMoreData only while a declared plaintext record of at most16384
  bytes is incomplete. RFC8446 section5.1 and RFC5246 section6.2.1 establish
  that single-record bound. Larger incomplete declarations keep ErrNoClue.
  Complete records, fewer-than-five-byte prefixes and non-TLS retain their
  existing classifications. There is no new TLS parser, buffer, timer, goroutine
  or transport parameter in this patch.
- Scope: shared TCP sniffing in ordinary and native builds, not only Sing TUN.
  QUIC's separate ReadClientHello caller is unchanged. It does not reassemble a
  ClientHello split across multiple distinct TLS records.
- Bounds: a newly awaited record fits within16389 bytes including its header,
  below the existing32767-byte observation window. The correction does not
  create a global cache-size limit or absolute200ms deadline. Existing read-time
  budgeting, metadata fallback, invalid-SNI behavior and reader batch sizes
  remain in force. Legitimate additional fragments require additional existing
  read/timer work; zero performance cost is not claimed.
- Regressions: `TestFragmentedTLSNeedsMoreData` (short prefixes, every incomplete
  prefix of a valid record, exact16384/oversize bounds, complete and invalid
  records); `TestFragmentedTLSReadBudgetAndMalformedInput` (finite continuous
  oversized input, legal maximum malformed body, EOF, stall and cancellation);
  `TestFragmentedTLSWithSmallReads` (real Go ClientHello,32/128-byte chunks after
  the full record header, actual TimeoutWrapperReader); and mandatory privileged
  `TestNativeKernelLargeClientHelloDomainRoute` (verified TLS through a domain
  rule with rejecting fallback, original stack and actual native handoffs).
- Cancellation evidence: the malformed-input test's context-aware test reader
  is not a timing guarantee for real TUN cancellation. Native close/late-IO and
  half-close tests remain required separately.
- Prior evidence:20 strict phone repetitions of the final bounded overlay
  passed160 connections. See `preconnect-latency-study-20261103.md` for the
  failed adapter-only alternatives and the rejected unbounded one-line variant.
- Retirement: test an equivalent upstream classification/reassembly solution
  against these protocol, routing, resource-bound and cancellation regressions.
  Adopt it when equivalent; record the upstream revision and remove only this
  production hunk. Do not retain both implementations or tune NoClue retry
  counts to hide a regression.

The dependency's separate ST-FD/ST-API/ST-PERF ledger remains owned by the
sing-tun fork. XR-COMPAT-001 introduces no new dependency patch.

### Validation gate refinement

The first Linux CI run41662649266 exposed a race on the unchanged Vision
NumberOfPacketToFilter field in the synthetic node's two forwarding tasks:
XtlsFilterTls writes while VisionReader reads. These accesses match upstream7c;
the bounded TLS classification does not modify that state. The initial failing
job is retained as evidence and is not reported as a passing race check.

The mandatory domain-routing race regression now uses verified inner TLS over
the direct outbound, retaining the same fragmented ClientHello, rejecting
fallback, original-stack control and actual native bidirectional handoffs.
The additional TestVisionKernelLargeClientHelloDomainRoute runs the genuine
Vision path in the separately mandatory non-race protocol step alongside the
existing stock-preconnect controls. Existing adapter, cache, ownership and
native IO race tests remain enabled. This boundary does not certify upstream
Vision filter state as race-free and does not introduce a production workaround.

## XR-COMPAT-002 — FakeDNS pool lifecycle synchronization

- User authorized this upstream compatibility patch on 2026-12-02.
  Production scope is `app/dns/fakedns/fake.go` in both default and native builds.
- At startup, a UDP flow can query the pool while `Holder.Start` publishes the
  IP range and LRU, or before either is ready. The privileged Ubuntu run
  [46880002192](https://github.com/Tozward/Xray-core-socks-uds/actions/runs/46880002192/job/143456214792)
  reported this race in the Direct UDP splice and UDP/443 rejection regressions.
  During shutdown, a packet callback or dispatcher lookup may outlive feature
  closure. Lookups must tolerate the cleared pool and return no match or mapping.
- A holder lock protects setup, teardown, membership, forward allocation and
  reverse lookup. Start publishes the range and LRU together after validation.
  Close clears both under the same lock. Lookups before Start and after Close
  return empty results. Active pools keep the existing LRU and family selection.
  `HolderMulti` continues delegating to those holders.
- The Sing TUN adapter captures each inbound's FakeDNS sniffing opt-in before
  detaching its context. The memory fixture uses the JSON builder's FakeDNS-first
  order and the preconnect fixture swaps manager configs by protobuf type.
- Regression coverage includes `TestFakeDNSHolderConcurrentLifecycle` under
  `-race`, `TestNativeFakeDNSRequiresInboundSniffing`, the privileged UDP/443 and
  Direct UDP splice regressions, and the existing FakeDNS mapping/LRU tests.
- Retire the upstream hunk when an upstream revision provides synchronized
  pool publication and teardown, safe inactive lookups and equivalent active
  mapping behavior. Verify the lifecycle race and privileged UDP regressions
  on that revision, record its SHA and remove the superseded hunk. The inbound
  sniffing gate and fixture order are integration changes evaluated separately.

## NATIVE-HOST-001 — host-owned address-family admission

The optional Sing native integration exposes `ContextWithHostPolicy` with a
zero-default `HostPolicy{IPv4Only: false}`. The macOS single-process DNS host uses
`IPv4Only: true` to preserve its former sing-box order: TCP/UDP DNS on port53 is
admitted for interception, then IPv6 data is rejected by `JudgeFlow` before a
successful TCP handshake. A late Xray blackhole rule alone is not equivalent.

Only `proxy/singtun` integration files change. Policy is captured before context
detachment, copied into the stack owner, and read only at flow admission. There
is no new per-packet loop, timer, listener, route manager, forwarding hop or
change to Vision, VLESS preconnect, Xray routing/sniffing, or Sing stack IO.
Ordinary/Android callers do not set this context and retain their former policy.

Regressions cover zero/default and enabled TCP/UDP families, DNS ordering,
constructor propagation, actual in-memory IPv6 TCP refusal before handshake,
and successful IPv4 payload forwarding. The separate Mac host uses one retained
original FD and the existing supplied-FD duplicate path across core generations.

When upstream provides equivalent supported host admission in its native TUN
API, prefer it after these regressions and the Mac DNS-before-family contract
pass. This is an adapter API, not a patch to upstream stack/protocol algorithms.
The separate Darwin DNS raw-constructor/worker ownership proposal has its own
sing-box ledger under the Mac host project and must be updated independently.

## 2026-12-02 — Android native dependency refresh

The Android update integrates the AndroidLibXrayLite-declared core baseline
`676eaf66f8f0` (v26.11.9), not the later moving upstream main `919d0ae8`.
XR-COMPAT-001 remains necessary: upstream at this baseline retains the original
incomplete-record classification. Protocol-ready directional handoff, testpre,
RawUplink, and zero-default host admission remain intact. Sing is explicitly
replaced with `d8f209d2544f6d50d3fbfc51bc188d6469768e3c`, based on official
`f1dd9d4`; its separate ledger records the transplant and GSO capability fix.

Local final-module verification passes the seven-package native race suite,
scoped vet, and ordinary/native CLI builds. An Android arm64 standalone Linux
kernel test binary built with the same production tree and local exact Sing
source passed three repetitions in a private network namespace: actual native
FD/raw transfer, download EOF/upload independence, Vision raw handoff, UDP443
rejection feedback, bounded fragmented TLS domain routing, real Vision/REALITY
and testpre first-small-request controls. The optional latency study was not
requested and skipped; these checks do not establish battery or WAN performance.
The ordinary Android application was not replaced by these isolated tests.
Final hosted CI, APK source/pin/signature checks and Android app-level lifecycle
and DNS acceptance remain required before formal publication. Mac installed
binaries, running session and dependency adoption are unchanged.

The final Sing pin is `0b08edba31ccb46e7751283104fcab2b7e2c550b`.
It restores upstream MemoryIO software TCP segmentation when offload capability
is revoked after frame selection. The separate ledger and deterministic real
MemoryIO regression document the exact one-line correction; the producer still
prevents plain TUN local jumbo from acquiring GSO metadata. Android native Linux
capabilities are not dynamically revoked by this API. No Mac adoption is implied.
## Native data plane Phase 1 — UDP replies and raw upload fallback

Inbound UDP statistics account for one successful whole-buffer write instead
of splitting the batch. A failed write leaves the counter unchanged. Native
UDP replies retain the original synthetic address and port for FakeDNS
flows. A cross-family source on other flows falls back to the original
destination, while a valid same-family source retains full-cone behavior.
The FakeDNS check uses the configured engine before destination override.
The freedom single-IP fallback remains unchanged.

The raw uploader stops polling once the final socket type is incompatible
or the native device cannot hand off sockets. An unready protocol, a
sniffing cache, and a pending timed read can still clear and allow handoff.
The Vision uplink suppresses the outer close notification once, when the
final direct-padding write succeeds, without changing download readiness.
Regressions exercise the real UDP stats wrapper and native packet adapter,
reply tuples after non-route-only FakeDNS override, raw fallback and retry.

Phase 0 was skipped because the existing short-run fixture has no concurrent
pprof and per-flow telemetry. No evidence establishes duplicate polling as
the no-jumbo bottleneck. The 128 KiB batching limit remains in use and the
conditional full-duplex freedom TCP handoff remains deferred.

## Native data plane Phase 2 — packet batches and vector reads

The Sing UDP adapter uses a 32-packet native read waiter when available.
Fallback remains packet-based. The adapter releases all original buffers
and gives each copied packet independent endpoint metadata. Native writes
use the same 32-packet limit.

Freedom can hand a standard UDP socket to the existing Sing packet splice
API through the native TUN link. It keeps the single-outbound, socket type,
Noises, PROXY protocol, and final Block rule gates. Sniffed packets drain
through the regular outbound packet writer after native preflight succeeds
and before transfer. A pending
sniff read keeps the regular path. Native progress updates the activity timer
and the existing traffic counters for forwarded batches. Cancellation and
the NAT idle timer release the socket through the stack's completion callback.

The TCP adapter exposes up to four pooled 8 KiB buffers in one vector read
and releases unused buffers immediately. The legacy plain net.Conn benchmark
adapter still uses its existing read path. Native Vision uplink tracks TLS
record boundaries across reads and publishes raw readiness after the complete
record and its command-2 padding are written. The existing tunnel and protocol
gates still decide socket eligibility. The vector-only control reproduced
missing command-2 with both 16 KiB and 128 KiB first application writes.

## Native data plane Phase 3 — isolated Android candidate

Android migrated the saved `sing` key to `SING_NATIVE` after removing the
retired SOCKS bridge and its JNI controller. The combined AAR still carries
one Go runtime per ABI through the Xray binding. The candidate AAR was built
with the local Xray and Sing sources.

The six-round MTU 1500 comparison used 192 samples, including the no-jumbo
arm. Native Direct UDP reached 10.02 CPU s/GiB versus 9.95 for stock sing-box
1.15 alpha.16, with 0.219% versus zero median loss. Native Vision upload
measured 4.85 CPU s/GiB with local jumbo enabled. The no-jumbo Direct TCP
download remains behind the same-run stock control. The optional counter
build is reserved for diagnostics and was absent from the timed comparison.

## 2026-12-02 — Direct UDP receive queue and TCP batch decision

In two isolated Android runs, 1,074 and 1,310 missing Direct UDP replies
matched the outbound UDP socket's kernel receive drops and the namespace's
`Udp.RcvbufErrors` packet for packet. TUN and userspace send-drop counters
stayed at zero. The native handoff now requests 8 MiB receive and send
queue limits from the UDP socket after preflight and cached packet drain,
matching stock sing-box's requested size. These are best-effort requests.
Linux applies its own limits and allocates queue memory as packets arrive.

In the two 8-second, 25 kpps preflight runs, both socket limits took
effect at 16 MiB and the Xray outbound socket recorded zero drops in both
runs. Xray lost 0 of 182,875 packets in round one. In round two, it lost
7,669 of 172,900 packets: 5,086 were accounted for by the test TUN's TX
drop counter and 2,583 by the test client's receive socket. Stock sing-box
also recorded end-to-end loss in round two.

After 75 seconds with the screen off, Stage 1 repeated the matched
test in private mount and network namespaces. Xray received all 189,425
and 188,350 packets at 23.678 and 23.544 kpps. Stock sing-box received
all 190,775 and 191,675 packets at 23.847 and 23.959 kpps. Each run
measured 0.000% loss. Both Xray sockets had 16 MiB effective receive and
send limits. The Xray socket, TUN RX/TX, and userspace drop counters and
`Udp.RcvbufErrors` deltas were all zero. The two-round Stage 1 gate passed.

Retain Sing ST-PERF-002 at 128 KiB. On the MTU 1500 handset with Jumbo
disabled, 128 KiB delivered 150.3 and 179.2 MB/s versus 104.2 and
133.8 MB/s at 64 KiB. The smaller batch was 25%–31% slower relative to
128 KiB. Both sizes recorded zero TCP retransmissions and zero TUN data
frame drops. In the 128 KiB profile, `runtime.netpoll` accounted for
1.43% of cumulative CPU samples. The conditional Phase 2.4 Direct TCP
full-duplex splice is out of scope for this release.
## 2026-12-03 — Native Direct TCP and platform warnings

The Direct outbound can hand a plain TCP connection to the optional Sing
adapter as a full duplex splice. This is restricted to the single native
stream represented by both halves of the routed link. The timeout reader
declines ownership while a sniff read or its result is pending. The
dispatcher drains a completed sniff prefix through the counted outbound
writer before ownership transfers, so native counters begin after the
prefix. Preserve the outbound and inbound activity timers, stats and
ordinary copying fallback. Other outbounds continue to use their
existing handoffs, including separate Vision upload and download.

The Sing adapter surfaces the stack's startup warning for unavailable
local TCP jumbo frames. Windows and Darwin owned devices also warn when
GSO or multi-queue was explicitly requested and is ignored. Invalid or
host-owned external descriptor flags keep their existing error.
