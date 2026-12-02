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
