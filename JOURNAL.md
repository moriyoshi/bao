# Development journal

Development and verification notes, with recent work first. Markdown reports
were consolidated here before the generated `evidence/` directory was removed.
The outcomes, limits and historical context remain below; raw JSON exports,
logs and audits are no longer kept in the repository. Recorded scratch paths
and log filenames identify past runs, not permanent artifact locations.

## Generated bindings, optimized DWARF inference and stripping — 2026-11-08

Both consumer modes are implemented. Runtime mode keeps the purego address API.
Generated mode accepts an explicit scalar C ABI function manifest or infers one
from full debug DWARF, and emits typed Go plus assembly with no consumer module
dependencies. It bundles the licensed Apache/BSD fakecgo bootstrap from purego
v0.11.3 with original notices and source hashes; the call adapters are Bao-authored.
See [function bindings](README.md#bindings) for the format, compiler options and boundaries.

Final generated-binding checks pass on all five targets:

| Target | Result | Execution |
| --- | --- | --- |
| Darwin arm64 | PASS | Native macOS arm64, signed reruns |
| Darwin amd64 | PASS | Rosetta 2, signed reruns |
| Linux arm64 | PASS | Native arm64 Linux container |
| Linux loong64 | PASS | QEMU user-mode LP64D |
| Linux ppc64le | PASS | QEMU user-mode ELFv2 |

Optimized C with full DWARF exercises mixed/narrow scalar arguments, 18 floating
arguments (including actual stack spills on every target), opaque pointers,
uint32 extension, TLS and Go scheduler progress during a native blocking call
at GOMAXPROCS=1/4. Pointer arguments are pinned before encoding native addresses
and kept alive through the call. Go module/dependency checks confirm no purego
module in generated consumers. Full optimized Rust std inference and stripping
also preserve caught panic, two RAII drops, eight native threads and nine TLS
destructors with live=0/freed=9. Darwin's missing-registration negative control
still links but aborts during panic; all original native source inputs remain
unchanged.

`build`/`translate` strip native debug data by default after inference; EH frames,
compact unwind and exception tables remain. Apple's partial linker can replace
DWARF with STABS: Cargo inference therefore runs on original archive members,
and Bao removes the resulting debug symbol records (13,627 in the arm64 Rust
runtime check), even when no DWARF sections remain in the combined object.
`bao-debug.json` records removed sections/symbols and before/after hashes.
Unit fixtures include optimized C/C++/Rust Mach-O and ELF plus abstract-origin,
specification, missing-type, conflicting-type, variadic/aggregate/callback,
calling-convention and stripped-debug negative controls.

These function manifests describe C ABI types. They are distinct from signed
release envelopes. DWARF does not prove Rust `extern "C"`; selected exports assert
that ABI. External debug companion files, aggregates/variadics and generated Go
callbacks are outside the initial scalar profile. Use one bootstrap provider
per executable; mixing bundled providers with purego/runtime-cgo is unsupported.
Physical Intel/LoongArch/PowerPC hardware remains unverified.

`bazel test //...` passes all seven test packages; `go vet ./...` passes.
The runtime-purego regression suites also pass after these changes:
macOS arm64/TLS/native Linux arm64
and all eight macOS amd64 examples.
Final signature/cache controls
accept both consumer modes and count legitimately colliding 16-byte Go assembly
archive member names while rejecting extra/missing or substituted payloads.

## Additional architectures and independent verification — 2026-11-08

All new consumers use stock Go 1.26.5 with `CGO_ENABLED=0`. No Go toolchain
patch, runtime native extraction, or consumer native compiler is involved.

| Target | Execution evidence |
| --- | --- |
| macOS/amd64 | Eight independent framework/Rust libraries, Cargo/archive/object paths, unwind negative control, ad-hoc Hardened Runtime signing and reruns; Rosetta 2 on macOS/arm64 |
| macOS/amd64 TLV ABI | Concurrent TLS and register checks, full 128-bit XMM lanes, required GPRs, LIFO/reentrant destructors, broken SIMD-restoration negative control |
| Linux/loong64 | Full independent Rust std runtime, QEMU user-mode, GOMAXPROCS=1/4, unwind negative control, final section alignment and W^X audit |
| Linux/ppc64le | Full independent Rust std runtime, ELFv2, QEMU user-mode, GOMAXPROCS=1/4, unwind negative control, final section alignment and W^X audit |

Both new Linux legs catch a Rust panic, drop two RAII guards, join eight native
threads, run nine TLS destructors and free all nine blocks. They retain original
TLS state/address during late pthread cleanup and exercise constructors/argv,
libc callbacks, imported data and 128-byte static/TLS alignment. The LoongArch
path lowers checked CALL36 sequences to B26 plus a retained NOP, avoiding a
stock Go backward-call encoding problem without changing instruction span.
It also lowers unsupported relative metadata expressions to writable native
data fixups before unwind registration; executable code remains non-writable.
PowerPC handles checked GD/LD TLS and ELFv2 TOC/local entry behavior.
Physical Intel/LoongArch/PowerPC target hardware is not verified. Darwin amd64
AVX upper lanes and frameless compact unwind remain outside the checked profile.

The Bao-owned [signature facility](README.md#verification) authenticates complete generated
modules under consumer-pinned Ed25519 keys and exact release approvals. It uses
private source snapshots, a fresh private build cache per request and checks the
actual native members inside linker input archives. Its tests include native
byte changes with a warm shared cache, generated Go/assembly changes, extra
native inputs, bad signatures, wrong target/release, and substitution inside a
real cached Go archive while the source object stays unchanged. Consumer init
is absent during verification; the approved executable is run separately.
Local test keys establish no production publisher authority. Trusted host,
verifier, Go SDK, policy and ordinary unapproved Go dependencies remain explicit
assumptions; this is not a same-user hostile-process sandbox or a standalone
link-hook guarantee.

An additional complete amd64 Rust std consumer
also passes `verified-build` with its entire main module approved, then runs
separately under Rosetta with caught panic and all nine TLS blocks freed.
The complete existing macOS arm64/TLS/native Linux arm64 regression suite was
rerun after the architecture changes and
passes.

## Bazel and CLI migration — 2026-11-08

The primary workflow is Python-free. Bazel 8.4.2 with rules_go 0.65.0 builds the
CLI, verifier and native-helper generator using the pinned Go 1.26.5 SDK.
`bazel test //...` passes all five unit-test packages. The CLI provides Cargo,
archive and combined-object workflows, target selection, doctor, help/version,
JSON output, failure cleanup and refusal to overwrite existing output.

Verification fetches `github.com/ebitengine/purego@v0.11.3` with `go get`;
generated consumers use the normal module requirement and go.sum, without a
local replacement or `--purego-root`. The pinned module checksum is
`h1:OB+JLpdm7ioymhyA+6s5kbb/uOuYycAgL8NNTFc5MLg=`. Consumer builds then disable
module networking and use invalid native compiler paths.

```sh
bazel build //:bao
bazel test //...
bazel run //:verify -- -suite all
bazel run //:native
```

The Go verifier retains all eight Darwin framework/runtime cases, Cargo/archive/
object CLI paths, signed reruns, unwind-registration negative controls, full
SIMD/GPR TLS ABI checks, concurrent TLS/LIFO/reentrant destructor stress, and
actual native Linux arm64 Docker execution.
The optional headless GPUI integration is a separate `-suite gpui -gpui-root PATH`
check. Native framework SDKs and Rust/Cargo remain producer prerequisites;
Python is not required by the build or verification workflow.

## Historical verification — 2026-11-07

The commands below record the original runs. Their Python scripts and local
purego option have been retired; use the Bazel commands above to reproduce the
maintained checks. The original outcomes are summarized below.

The primary verification is independent of gpui-go: **eight self-contained Rust
static libraries translate, link with stock Go and `CGO_ENABLED=0`, and execute
on macOS/arm64**. Every executable passes ad-hoc Hardened Runtime signing,
strict signature verification and another execution. Native AppKit windows/input
and notarization are not verified. Linux arm64 also passes native execution through a separate ELF pipeline.

Final uncached Go tests with cgo disabled, Go vet, Rust formatting checks for
both workspaces, and Python syntax checks all passed. The run also recorded
tool versions and a source hash snapshot.

## Independent framework suite

Executed with Go 1.26.5, Rust 1.99.1 and macOS SDK 26.5:

```sh
python3 scripts/verify_examples.py \
  --purego-root /Users/moriyoshi/Source/gwigwi/build/go-mod/github.com/ebitengine/purego@v0.11.3
```

All eight Cargo packages have no third-party Rust dependencies and keep the
unwind panic strategy. The maintainer script compiles their static archives,
combines members using Apple's `ld -r`, translates with Bao, and builds fresh
consumer executables. Consumer `CC`, `CXX` and `RUSTC` deliberately point to
nonexistent paths; module networking is disabled. No GPUI source, archive,
package or build cache is required by this suite.

| Library | Executed native check | Result |
| --- | --- | --- |
| CoreFoundation | Unicode CFString -> binary property list -> equal decoded string | PASS |
| CoreGraphics | Draw rectangle and compare every RGBA pixel; native floating-point and CGRect arguments | PASS |
| CoreText | Map real Helvetica glyphs; sum individual glyph advances and compare total | PASS |
| Security | Fill native buffers through SecRandomCopyBytes/kSecRandomDefault | PASS |
| ImageIO | In-memory PNG encode/decode; correct dimensions and exact pixels after rendering | PASS |
| Foundation | Typed ObjC messages for NSString uppercase/UTF-8/length with an autorelease pool | PASS |
| Accelerate | Strided vDSP vector addition and dot product match scalar Rust | PASS |
| Rust runtime + CoreFoundation | Initializers, imports, pointer addend, alignment, panic cleanup, native threads and TLS lifecycle | PASS |

Each ran with `GOMAXPROCS=1` and `4`, then after ad-hoc Hardened Runtime signing.
The final Mach-O executable's retained native sections were audited against ELF
input section alignments: 21 sections in each framework case, 22 in the runtime
case. The latter retains actual 128-byte static storage and a 128-byte TLS
allocation; its checks use real runtime addresses rather than constant folding.

The standalone runtime archive contains 13 TLS descriptors, two initializers,
1,582 original FDEs, 1,301 synthesized compact unwind FDEs, 202 system imports and
one native data-pointer fixup. It verifies:

- Native initializer table order and startup-thread argc/argv/environ.
- Imported data address and an interior-pointer addend of seven bytes.
- Eight `std::thread` workers with initialized/zero-filled isolated TLS and Drop.
- Main-thread TLS finalization: nine destructors, nine released blocks, zero live.
- A Rust panic caught inside Rust with two RAII cleanup drops; no unwind crosses Go.
- A separate consumer with identical native objects but FDE registration disabled
  still links, then aborts at the panic. The test requires the expected unwind
  diagnostic and absence of a pass marker.

The normal panic hook prints the intentional panic before `catch_unwind` catches
it; this is expected in successful runtime logs. Random bytes are an API smoke
check, not a cryptographic quality assessment. The Foundation case uses existing
system classes; no custom ObjC image registration is claimed.

The run recorded executable/archive hashes, build information and native
alignment audits. Large generated archives, `.syso` packages and signed
executables were generated in
`.work/examples-verify-1omqyd6k/`. Each generated package has `bao-manifest.json`
with artifact hashes and its actual transformation plan.

## Native Linux arm64 / ELF

The separate `translate-elf` implementation passed the standalone
[Linux runtime library](examples/linux_runtime/README.md) on a native Linux
arm64 Docker daemon. This is actual target execution, not just a cross-link.
The producer uses the pinned Rust 1.99.1 Debian 12 image; stock Go 1.26.5 on the
host cross-builds the consumer with `CGO_ENABLED=0` and deliberately invalid
native compiler paths. Containers execute with a read-only filesystem and no
network, at `GOMAXPROCS=1` and `4`.

The native checks pass: caught panic with two RAII drops; eight std threads with
isolated initialized/zero-filled and 128-byte-aligned TLS; nine TLS destructors;
all nine image TLS blocks freed; zero live blocks; initializer numeric order and
argc/argv/environ; `std::env::args_os`; imported libc data and an interior pointer
addend; malloc/free; getpid; and a native Rust callback invoked by libc qsort.
An independent pthread key verifies that later cleanup still sees the original
TLS address, modified values and destroyed guard state.

The image has 11 TLS descriptors, 179 system imports, one imported-data fixup and
five initializers. All 6,693 retained native section addresses meet their input
alignment. The final Linux ELF has no writable/executable load segment. Removing
only unwind registration in a second consumer leaves it linkable but causes the
expected native panic failure.

The Linux resolver returns native TLS offsets relative to the thread pointer.
Its lifecycle uses libc scheduling for the image's compiler TLS destructor list,
then retains storage through POSIX key-destructor passes so later Rust cleanup
can use it. This ordering matters: Rust's
[thread cleanup guard](https://raw.githubusercontent.com/rust-lang/rust/master/library/std/src/sys/thread_local/guard/key.rs)
expects its pthread cleanup to follow compiler TLS destructors. An earlier
immediate-free implementation reinitialized storage during cleanup; the final
regression verifies preservation of the original storage and state.

The [Linux verification notes](#evidence-2026-11-07-linux) describe the native
execution and lifecycle regression. Full artifacts were generated under `.work/linux-verify-gjykg6nt/`. Reproduce with:

```sh
python3 scripts/verify_linux.py --purego-root /path/to/purego-v0.11.3
```

The profile is glibc/AArch64 and one combined native runtime image. Static musl,
other TLS models, TLS-template relocations, native IFUNC definitions, preinit/fini
arrays and arbitrary DSO loading/unloading are unsupported. Cross-image
TLS-destructor interleaving is unverified. Another key accessing or resurrecting
TLS after Bao's callback on the final allowed destructor pass is outside the
profile. Explicit main finalization leaves a small NULL-target libc hook record
and copied argv with process lifetime; zero live TLS blocks does not claim zero
process-lifetime native allocations.

## TLS ABI and destructor stress

The independent lower-level C/Rust TLS probe also passed: eight concurrent native
pthreads, initialized and zero-filled storage, 64-byte alignment, isolation,
24 LIFO/reentrant terminators, and nine released blocks. A native caller and a
lookup function that deliberately clobbers caller-saved state verify required
general registers and **all 128 bits of every SIMD register** across the TLV
thunk. Removing q0/q1 restoration is detected at execution. The executable also
passes signing/strict verification/rerun.

The original TLS verification run used `.work/tls-verify-i76gq2w3/`. The probe labels Rust Drop/panic and GPUI integration as separate checks;
the independent suite above and optional integration below establish those.

## Optional historical GPUI integration

The maintained Bazel reproduction command recorded on 2026-11-08 is:

```sh
bazel run //:verify -- -suite gpui -gpui-root /path/to/gpui-go
```

GPUI was the original reproduction, not a required dependency of Bao. The real
archive has already linked and executed through the full translator. This is
additional integration evidence, separate from the independent examples.

- Input archive SHA-256:
  `586e3366ab771326ec79a9847229ceb77baa5fab83a241670c9200eb92265af7`.
- 1,228 archive members; combined-object SHA-256:
  `a2674460c9ef00d049cbb53da13b1726470abfc81fed14c770b5ab8b68da6907`.
- 888 TLVP address relocations lowered; 36 TLS descriptors supported.
- 131,530 local definitions renamed to preserve symbol-table indexed identity;
  5,681 redundant same-address text aliases coalesced.
- 31,914 original FDEs, 13,495 synthesized compact unwind FDEs, 19 initializers,
  794 system imports, 19 imported-data fixups and 24 final native alignments checked.

The headless handshake, open/update/events, pending request cancellation,
close/quit and Sable shutdown/free pass with `GOMAXPROCS=1` and `4`, and after
signing. A second executable adds test-only entrypoints alongside the unmodified
archive to verify caught panics with two drops, eight std threads and TLS
teardown, imported data, pointer addends, 128-byte alignment and initializer ABI.
A no-unwind-registration negative control links and aborts as expected.

The isolated runtime fixture releases all nine TLS blocks. The GPUI headless
process reports remaining image TLS blocks after explicitly finalizing its
calling thread (the latest runs report one or two); process/background TLS is
not claimed to be fully drained.
Main-thread finalization does not synchronize other native threads.

The recorded integration run used `.work/runtime-verify-h5bwloqn/`. The optional
reproduction at the time was `scripts/verify_gpui.py`; it uses Bao's maintained headless
consumer and public GPUI Go packages, not handoff scratch probe source. GPUI
files were read-only and the input archive hash was unchanged after testing.
No GPL editor code was included.

## Scope and historical failures

The Darwin output uses ELF **input containers containing Darwin ABI code** so
Go preserves alignment; the final signed executable is Mach-O. This does not
establish Linux ABI support. There is no custom Go patch, panic=abort workaround,
code-page patch, runtime extraction or in-memory application loader. Native
helper objects are original Bao sources with checked provenance hashes.

The original TLVP failure and subsequent incomplete stages are retained in
[initial archive translator investigation](#evidence-2026-11-07).
Their failures are historical and have not been relabeled as successful runs.
Known unsupported inputs and platform boundaries are documented in
[README.md](README.md). No Git repository was initialized, and no changes were
committed, pushed or published.

## Detailed verification records

These notes were consolidated from the former evidence directories. Generated
raw artifacts have been removed; verification outcomes and findings retain
their recorded historical context. Current workflows are documented in
[README.md](README.md).

<a id="evidence-2026-11-08-ppc64le"></a>

### 2026-11-08 — PowerPC64LE ELFv2 and TLS register preservation

Verification record: `2026-11-08-ppc64le` (raw artifacts removed).

The maintained Bazel verifier passed for `linux/ppc64le` using the independent
Rust std library in `examples/linux_runtime`. This is actual QEMU 10.0.13 guest
execution on a Linux ARM64 Docker host. Physical PowerPC hardware remains
unverified. ELFv1 and function descriptors are outside this profile.

The producer used Rust 1.99.1, target GNU ld and a glibc sysroot. The consumer
used stock Go 1.26.5, checksum-verified downloaded purego v0.11.3,
`CGO_ENABLED=0`, disabled native compiler paths, and disabled module networking.
No native application shared library, runtime extraction, JIT mapping or
patched Go toolchain was introduced.

Both `GOMAXPROCS=1` and `4` passed: a caught Rust panic with two RAII drops,
eight Rust threads, initialized/zero/128-byte-aligned TLS, nine TLS destructors,
late pthread cleanup retaining the original TLS address and dropped/modified
state, constructors with argc/argv/environ, imported libc data, a native pointer
addend, 128-byte static alignment, allocation and libc qsort calling Rust.
Explicit main-thread finalization left zero live TLS blocks and nine freed.

All 3,342 retained native sections met their ELF alignment, and no PT_LOAD
segment was writable and executable. A separate consumer with the same native
bytes but no FDE registration still linked and then aborted when the Rust panic
executed. Native helper regeneration reproduced the embedded cross blobs byte
for byte.

An independent assembly caller seeded unique 128-bit patterns in every one of
the 64 VSX registers, called the TLS resolver, and compared both halves of every
register. It also checked ordinary TLS-call R2 preservation and an indirect
global-entry call with R2 deliberately set to `0x1357`. All passed. The authored
TLS thunk preserves full VSX state plus FPSCR, VSCR, VRSAVE, CR, XER and the
incoming R2 across both ELFv2 entry paths.

A separate helper copy simulated a C-conforming volatile VSR0 clobber at the
native lookup's return checkpoint. The complete runtime and register probe
still passed. Removing only its VSR0 restoration in another copy preserved
linking and made the probe reject the result. The
[initial integer-only run](#evidence-2026-11-08-ppc64le-integer-initial) is
superseded by this run.

The translation uses 12 TLS descriptors (including the ABI probe) and 484 native relative-data fixups.
The GD/LD resolver, local-dynamic TLS offsets, ELFv2 TOC and local-entry metadata
retain their ABI roles. Relative unwind data fields initialize in writable
native metadata before FDE registration; code pages are never patched at
runtime. Full ignored artifacts are in `.work/verify-linux-cross-4202748795/`.
The run recorded source/executable hashes and the tool/image identity. Common single-image/glibc/TLS lifecycle boundaries are documented in
`examples/linux_runtime/README.md` and `testdata/toolchains/README.md`.

```sh
.work/tools/bazel --output_user_root="$PWD/.work/bazel-root" run //:verify -- \
  -suite linux-cross -target linux/ppc64le \
  -image bao-cross-investigation:20261108 \
  -evidence .work/linux-ppc64le-new
```

<a id="evidence-2026-11-08-loong64"></a>

### 2026-11-08 — LoongArch64 ELF verification

Verification record: `2026-11-08-loong64` (raw artifacts removed).

The maintained Bazel verifier passed for `linux/loong64` with the standalone
dependency-free Rust std library in `examples/linux_runtime`. This is actual
QEMU 10.0.13 guest execution on a Linux ARM64 Docker host. Physical LoongArch
hardware remains unverified.

The producer built a Rust 1.99.1 static archive and ran `bao build` with the
target GNU linker and glibc sysroot. The consumer used stock Go 1.26.5,
checksum-verified downloaded purego v0.11.3, `CGO_ENABLED=0`, disabled native
compiler paths, and disabled module networking. No native application dylib,
runtime extraction, JIT mapping or custom Go linker was used.

Both `GOMAXPROCS=1` and `4` passed: a Rust panic caught with two RAII drops;
eight Rust threads; initialized, zero, and 128-byte-aligned TLS; nine TLS
destructors; original TLS address/state retained during later pthread cleanup;
constructor order/argc/argv/environ; imported libc data; an interior pointer;
128-byte static alignment; allocation; and a Rust callback called by libc qsort.
Explicit main TLS finalization left zero live blocks and nine freed blocks.

All 6,581 retained native sections met their actual ELF alignment, and no
PT_LOAD segment was both writable and executable. Removing only native FDE
registration in a separate consumer preserved linking and made the Rust panic
abort, confirming that the registered unwind data was necessary.

The translation uses 11 TLS descriptors and 6,716 native relative-data fixups.
Those writable metadata fields initialize before unwind registration; runtime
executable pages are never patched. Checked LoongArch CALL36 pairs become B26
plus a retained NOP slot to avoid the pinned Go linker's signed backward-call
encoding bug. LSDA ULEB differences are folded only within one section. Native
helper regeneration through the maintained Go tool reproduced both cross
helper blobs byte for byte.

Full ignored artifacts are in `.work/verify-linux-cross-1122680899/`. The result
records source, executable, tool and Docker image identity. The remaining
single-image/glibc/TLS lifecycle boundaries are documented in
`examples/linux_runtime/README.md` and `testdata/toolchains/README.md`.

```sh
.work/tools/bazel --output_user_root="$PWD/.work/bazel-root" run //:verify -- \
  -suite linux-cross -target linux/loong64 \
  -image bao-cross-investigation:20261108 \
  -evidence .work/linux-loong64-new
```

<a id="evidence-2026-11-08-ppc64le-integer-initial"></a>

### 2026-11-08 — Initial PowerPC64LE verification (integer-only; superseded)

Verification record: `2026-11-08-ppc64le-integer-initial` (raw artifacts removed).

This integer-only run predates the [full VSX/TOC verification](#evidence-2026-11-08-ppc64le). Its original results remain below as historical context.

The maintained Bazel verifier passed for `linux/ppc64le` using the independent
Rust std library in `examples/linux_runtime`. This is actual QEMU 10.0.13 guest
execution on a Linux ARM64 Docker host. Physical PowerPC hardware remains
unverified. ELFv1 and function descriptors are outside this profile.

The producer used Rust 1.99.1, target GNU ld and a glibc sysroot. The consumer
used stock Go 1.26.5, checksum-verified downloaded purego v0.11.3,
`CGO_ENABLED=0`, disabled native compiler paths, and disabled module networking.
No native application shared library, runtime extraction, JIT mapping or
patched Go toolchain was introduced.

Both `GOMAXPROCS=1` and `4` passed: a caught Rust panic with two RAII drops,
eight Rust threads, initialized/zero/128-byte-aligned TLS, nine TLS destructors,
late pthread cleanup retaining the original TLS address and dropped/modified
state, constructors with argc/argv/environ, imported libc data, a native pointer
addend, 128-byte static alignment, allocation and libc qsort calling Rust.
Explicit main-thread finalization left zero live TLS blocks and nine freed.

All 3,340 retained native sections met their ELF alignment, and no PT_LOAD
segment was writable and executable. A separate consumer with the same native
bytes but no FDE registration still linked and then aborted when the Rust panic
executed. Native helper regeneration reproduced the embedded cross blobs byte
for byte.

The translation uses 11 TLS descriptors and 484 native relative-data fixups.
The GD/LD resolver, local-dynamic TLS offsets, ELFv2 TOC and local-entry metadata
retain their ABI roles. Relative unwind data fields initialize in writable
native metadata before FDE registration; code pages are never patched at
runtime. Full ignored artifacts are in `.work/verify-linux-cross-4245801714/`.
The run recorded source/executable hashes and the tool/image identity. Common single-image/glibc/TLS lifecycle boundaries are documented in
`examples/linux_runtime/README.md` and `testdata/toolchains/README.md`.

```sh
.work/tools/bazel --output_user_root="$PWD/.work/bazel-root" run //:verify -- \
  -suite linux-cross -target linux/ppc64le \
  -image bao-cross-investigation:20261108 \
  -evidence .work/linux-ppc64le-new
```

<a id="evidence-2026-11-07-linux"></a>

### 2026-11-07 — Native Linux arm64 ELF verification

Verification record: `2026-11-07-linux` (raw artifacts removed).

`scripts/verify_linux.py` passed with the standalone dependency-free Rust
library in `examples/linux_runtime`. No GPUI source, archive or Go module was
used. Target execution ran on the existing native Linux/aarch64 Docker daemon,
using the pinned official Rust 1.99.1 Debian 12 image.
The Go consumer was cross-built by stock Go 1.26.5 with `CGO_ENABLED=0` and
deliberately invalid `CC`, `CXX` and `RUSTC`, with module networking disabled.

Both `GOMAXPROCS=1` and `4` runs passed. The ELF executable caught a Rust panic
with two RAII drops, joined eight Rust threads, verified their native TLS
destructors and isolated initialized/zero/128-byte-aligned TLS, then finalized
the locked main thread. All nine native TLS blocks were freed, with zero live.
An independent pthread key verified that cleanup after compiler TLS destructors
still observes the original native TLS address and its dropped/modified state.

Five native initializers ran in numeric priority order, with native copies of
argc/argv and libc environ; `std::env::args_os` worked. Native libc allocation,
an imported data pointer, an interior pointer addend, a Rust callback invoked by
libc qsort, and 128-byte static alignment passed. All 6,693 retained native
section addresses were checked against their actual ELF `sh_addralign` values;
the executable had no writable/executable PT_LOAD segment.

The sensitivity control used identical native objects with only DWARF
registration calls removed from a separate Go consumer. It still linked and
aborted when the Rust panic executed. Successful
cross-linking alone is therefore not treated as a runtime pass.

Source/input and artifact hashes, tool versions and target image digest were
recorded during the run. Full ignored artifacts, including both executables
and generated packages, were generated under `.work/linux-verify-gjykg6nt/`.
The earlier iteration `.work/linux-verify-j_emexpp/` exposed incorrect immediate
TLS storage reclamation: later Rust pthread cleanup reinitialized TLS and freed
17 blocks. That result is superseded by the lifecycle fix and the explicit late
cleanup regression in this successful run.

Scope is Linux AArch64/glibc, one translated runtime image, normal Go internal
linking, and the checked TLSDESC instruction form. Static musl, other TLS models,
native preinit/fini arrays, input IFUNC definitions, relocations in TLS templates,
arbitrary DSO loading/unloading, cross-image TLS destructor interleaving and
another pthread key resurrecting/accessing TLS after Bao's final allowed
destructor-pass callback remain unsupported or unverified. Main explicit
finalization leaves a small NULL-target libc hook record and copied argv with
process lifetime, because Go exit skips queued libc TLS-exit callbacks.

Reproduce from Bao:

```sh
python3 scripts/verify_linux.py --purego-root /path/to/purego-v0.11.3
```

<a id="evidence-2026-11-07"></a>

### 2026-11-07 — Initial archive translator investigation

Verification record: `2026-11-07` (raw artifacts removed).

This records the initial incomplete implementation and failures, superseded by the later successful verification entries above. Claims of unsupported behavior below describe that initial stage.

The translator is a working partial implementation; **full GPUI linkage and
execution remain unsupported**. This document separates transformed objects,
successful Go links and executed native behavior. No GPUI file was modified.
The Bao workspace initially contained no files or Git repository; no repository
was initialized and nothing was committed or published.

#### Inputs and tools

- Host: macOS/arm64.
- Go: `go version go1.26.5 darwin/arm64`.
- Rust: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`.
- SDK: macOS 26.5, discovered with `xcrun --show-sdk-version`.
- Archive: `/Users/moriyoshi/Source/gpui-go/target/release/libgpui_go_native.a`.
- Archive SHA-256:
  `586e3366ab771326ec79a9847229ceb77baa5fab83a241670c9200eb92265af7`.
- Combined object's SHA-256:
  `a2674460c9ef00d049cbb53da13b1726470abfc81fed14c770b5ab8b68da6907`.
- Headless consumer source:
  `/Users/moriyoshi/Source/gpui-go/.agents-workspace/tmp/static-nocgo-gpui-probe`.
- Local purego v0.11.3 source:
  `/Users/moriyoshi/Source/gwigwi/build/go-mod/github.com/ebitengine/purego@v0.11.3`.

The pure-Go archive reader inspected all 1,228 object members. Archive-wide
definition resolution leaves 797 unresolved symbols, including system functions,
framework functions/data and section-boundary pseudo-symbols. These are not
797 observed link errors: the linker stops after a limited number of diagnostics.
Weak symbols and other conservative rejections are reported separately.

#### Results

| Check | Result | What it establishes |
| --- | --- | --- |
| `CGO_ENABLED=0 go test ./...` | PASS | BSD/GNU archive parsing; simple-object acceptance; semantic rejection; symbol resolution; function density; checked TLVP rewriting and negative controls |
| `CGO_ENABLED=0 go vet ./...` | PASS | Maintained Go code passes vet |
| Rust leaf archive -> `bao pack` | PASS | Pure-Go packaging and generated address accessor |
| Packaged leaf -> Go link with cgo disabled | PASS | Supported native bytes link into executable |
| Leaf executes 20 + 22 | PASS, 42 | ABI-aware foreign call via purego |
| Ad hoc Hardened Runtime sign + strict signature verify + rerun | PASS, 42 | The leaf remains executable after signing |
| Actual compiler TLS, constructor, catch_unwind object fixtures | Correctly rejected | These required semantics are not silently discarded |
| Minimal lowered TLS plus public dynamic import | Link FAIL | Bootstrap pointer relocation is another independent linker boundary |
| Unmodified real archive combined object -> Go link | FAIL, TLVP | Reproduces the handoff failure |
| Real combined object -> checked TLVP lowering | PASS, 888 relocations | All observed TLVP address relocations are expressible as supported GOT address relocations |
| Lowered real object -> Go link | FAIL | TLS bootstrap, section boundaries, framework data, function density remain |
| `CGO_ENABLED=0` with external link mode | FAIL as expected | Stock Go rejects this alternative configuration |
| Full headless GPUI protocol, TLS, panic unwind, Sable teardown | NOT RUN | No linkable executable exists |
| Native AppKit/UI/input; Linux/ELF; notarization; ordinary go-get packaging | NOT VERIFIED | Outside the established result |

The initial results are summarized in the table above.
The complete last run, including binaries, before/after reports and the copied
read-only consumer, is under `.work/verify-epqejt5v/` (ignored scratch).
No log claiming a shared-library execution pass was produced by running GPUI:
the inherited headless probe never linked and was never executed here.

#### The TLVP translation

`LowerTLVP` in `internal/translate/translate.go` changes only the relocation
type nibbles:

```text
ARM64_RELOC_TLVP_LOAD_PAGE21    (8, PC relative) -> GOT_LOAD_PAGE21    (5)
ARM64_RELOC_TLVP_LOAD_PAGEOFF12 (9)              -> GOT_LOAD_PAGEOFF12 (6)
```

It requires a local descriptor in an S_THREAD_LOCAL_VARIABLES section, the
expected ADRP or 64-bit LDR instruction, valid bounds, external symbol addressing,
4-byte relocation width and the expected PC-relative bit. Unknown variants and
undefined descriptor targets are rejected. The original input is not mutated.

Go's ARM64 linker relaxes GOT loads of locally defined symbols into address
calculations (ADRP/LDR becomes ADRP/ADD). This supplies the address of the same
TLV descriptor; its resolver call remains in the native code. It does not turn
thread-local data into global data or implement the resolver. The unit test
compares every byte of the output against an independently constructed expected
file, including all TLS descriptor bytes. Wrong instruction, target and
PC-relative variants are negative controls.

The combined archive contains 444 PAGE21 and 444 PAGEOFF12 TLVP relocations.
After translation, neither type remains, and the original 2065/2066 diagnostics
disappear. The command still labels its output **INCOMPLETE** and emits a
before/after report with `packable: false`.

#### Remaining observed boundaries

The combined object has 36 TLS descriptors (`__thread_vars`, 0x360 bytes),
initialized and zero-fill thread templates, 19 initializer pointers,
`__eh_frame`, `__compact_unwind`, stronger alignments, weak definitions and native
startup text outside `__text`. Merely preserving their source bytes does not
preserve their executable-image semantics through the stock Go object reader.

The lowered real link reports, among others:

```text
main(__DATA/__thread_vars): relocation target _tlv_bootstrap not defined
too many functions in a findfunc bucket! 1106/4024 10 260
main(__DATA/__const): relocation target section$end$__DATA$_CTOR0_ISIZE_FN not defined
main(__DATA/__const): relocation target section$start$__DATA$_CTOR0_ISIZE_FN not defined
main(__DATA/__const): relocation target kCTFontPostScriptCIDNameKey not defined
```

The lowered-link diagnostics above were recorded during that initial run.
The inspector finds a maximum of 265 native symbols in a sliding 4 KiB window.
This is a conservative density warning; the actual Go link supplies the evidence
that its findfunc subbucket limit is hit for this placement. Removing source
symbols or code was not used to conceal that failure.

A separate tiny C TLS object isolates imports from the large archive. Its two
TLVP relocations lower successfully. Declaring this supported public directive:

```go
//go:cgo_import_dynamic _tlv_bootstrap _tlv_bootstrap "/usr/lib/libSystem.B.dylib"
```

changes the link failure to:

```text
main(__DATA/__thread_vars): unexpected reloc for dynamic symbol _tlv_bootstrap
```

The minimal import probe produced the diagnostic above.
The program only takes the native function address; it never executes incomplete
TLS. Even resolving that pointer would not arrange descriptor initialization,
per-thread storage, destructors or dyld's TLS image registration.

Local pinned Go sources substantiate these boundaries:

- `src/cmd/link/internal/loadmacho/ldmacho.go`, section import loop: imports only
  `__TEXT` and `__DATA`, skips `__eh_frame`, and marks only `__TEXT/__text` as
  STEXT. TLS/initializer section types are not assigned their native image roles.
- `src/cmd/link/internal/arm64/asm.go`, Mach-O relocation switch: no TLVP cases;
  UNSIGNED relocations to dynamic symbols produce `unexpected reloc for dynamic
  symbol`; GOT_LOAD supports local address relaxation.
- `src/cmd/link/internal/ld/pcln.go`, `findfunctab`: diagnoses differences >= 256
  before encoding subbucket offsets as uint8.

These sources were read locally, not copied into Bao. No global Go or Rust
installation was changed.

This demonstrates limitations of feeding native Mach-O semantics directly to
the current Go reader. It is not a proof that a sufficiently comprehensive
translator plus native ABI shims could never target stock Go. That larger
translation remains unimplemented, especially TLS/thread exit and Rust unwind
behavior. A linker/toolchain change must be explicit if it turns out necessary.

#### Reproduction

From this workspace:

```sh
mkdir -p .work
GOCACHE="$PWD/.work/go-build" CGO_ENABLED=0 go test ./...
GOCACHE="$PWD/.work/go-build" CGO_ENABLED=0 go vet ./...
python3 scripts/verify_darwin.py \
  --purego-root /Users/moriyoshi/Source/gwigwi/build/go-mod/github.com/ebitengine/purego@v0.11.3 \
  --gpui-root /Users/moriyoshi/Source/gpui-go
```

The script forces fresh package content when replacing `.syso` files and writes
new executable paths. It does not cite a cached executable as evidence. Module
network access is disabled. If the pinned tool versions, archive or the handoff
probe changes, a new result needs review rather than relabeling the old evidence.

The native combination performed by the maintainer script is:

```sh
/usr/bin/ld -r -arch arm64 -platform_version macos 11.0 26.5 \
  -all_load /Users/moriyoshi/Source/gpui-go/target/release/libgpui_go_native.a \
  -o .work/gpui-combined.o
```

This is maintainer preprocessing for the real diagnostic. `bao inspect` and
`bao pack` themselves do not invoke `ld`, `ar`, Rust or C. No runtime extraction,
native-code in-memory loader, source workaround, GPL editor code, commit or
external service was introduced.

## 2026-11-08: Journal naming and append-only protocol

Renamed the root journal to `JOURNAL.md`, updated its README link, and added
`AGENTS.md` with the journaling conventions adapted for Bao. Ordinary work now
appends dated findings, decisions, and verification outcomes at the end. Earlier
consolidated entries retain their existing order and content; corrections and
superseding findings belong in new entries. Raw scratch artifacts stay in
ignored `.work/`, and user workflows remain in `README.md`.

Validation confirmed the uppercase directory entry, preservation of all earlier
journal bytes, and the README and agent-guide journal links. Documentation-only
change; no runtime or build behavior changed.

## 2026-11-08: Bazel CLI release pipeline

Added `.github/workflows/release.yml` for SemVer `v*` tags and manual tag runs.
Pushed tags publish after the gates pass; manual runs default to a dry run and
require `publish=true` to publish. Metadata resolution rejects invalid SemVer,
numeric prerelease identifiers with leading zeros, branch runs, and a checkout
that does not match the tag's commit. The publication job dereferences the remote
tag again, including annotated tags, before creating a complete draft release
and publishing it. Existing releases/drafts are not overwritten. A failed upload
can leave a draft requiring inspection and removal before retrying.

Six Bazel release targets embed the existing Bao library with explicit pure Go
GOOS/GOARCH settings: Darwin arm64/amd64 and Linux amd64/arm64/loong64/ppc64le.
Linux amd64 is a CLI host, not a newly supported native translation target.
Stable workspace status keys stamp the version and full commit through rules_go
`x_defs`, so changing release identity invalidates cached link actions. Ordinary
development binaries keep their development version. The Go SDK remains 1.26.5
and Bazel remains 8.4.2; no native helpers are regenerated in this pipeline.

`release/build.sh` stages all six binaries and invokes the stdlib-only
`cmd/bao-release` packager through Bazel. It checks executable format,
architecture, ELF endianness/type and absence of a dynamic ELF interpreter,
normalizes archive ordering/ownership/modes/timestamps, and emits six tarballs,
release metadata and SHA256SUMS. Each archive carries Bao's Apache license and
the original Go/purego license texts and provenance for embedded bootstrap
templates. Existing output directories are refused. Local integration caught
Bazel run's changed working directory; output paths are now made absolute before
invoking the packager. No Python dependency was introduced.

The workflow pins checkout/upload/download/attest/setup-bazel actions to commits
resolved from their official tags (v6/v6/v7/v4/0.19.0), pins Bazelisk 1.27.0, and
uses the existing Bazel dependency lockfile with `--lockfile_mode=error`.
Only the publication job has contents-write permission and it executes no
checked-out scripts. The build job can issue GitHub/Sigstore attestations when
publication is requested; dry runs omit attestations. GitHub provenance depends
on repository/workflow/runner trust and is separate from Bao's independently
approved native-module signing policy. It is not a publisher trust root.

Release gates cover fresh Bazel tests, packaged CLI version checks, native
Darwin arm64/amd64 framework/TLS/bindings suites, the Darwin arm64 signature and
cache negative controls, native Linux arm64 runtime/bindings, and QEMU Linux
loong64/ppc64le runtime/bindings and CLI execution. On a native Linux arm64 host,
the verifier now copies and records the selected CLI artifact's hash as its
container producer, instead of recompiling a substitute. Other verifier hosts
retain their cross-built arm64 producer behavior. Workflow verification logs
are uploaded as short-lived artifacts; scratch data stays under `.work/`.

Local verification on macOS 26.5.2/arm64, SDK 26.5, Rust 1.99.1:

* `bazel test --lockfile_mode=error --nocache_test_results //:tests`: all eight
  Bazel test targets passed, including release metadata, deterministic archive
  and license preservation, complete checksums, wrong architecture, incomplete
  matrix and overwrite controls. `CGO_ENABLED=0 go test ./...` and `go vet ./...`
  passed with the workspace Go cache.
* `actionlint` 1.7.12 accepted the workflow and `bash -n release/*.sh` passed.
  Isolated Git fixtures under `.work/` passed lightweight/annotated tag
  resolution, invalid SemVer rejection and mismatched HEAD rejection. The root
  workspace remains a source export without Git metadata.
* `BAO_RELEASE_VERSION=v0.1.0-rc.1 BAO_RELEASE_COMMIT=<40 a characters>
  SOURCE_DATE_EPOCH=1770000000 bash release/build.sh .work/release-check-1`
  built and packaged all six hosts. The local Bazel binary and output root were
  supplied with BAZEL/BAO_BAZEL_ROOT. A second build into `release-check-2`
  produced identical SHA256SUMS. All seven entries verified. These are synthetic
  test identities, not actual releases or source-identity assertions.
* Both packaged Darwin CLIs passed version/commit/Go checks, targets and help;
  amd64 ran through Rosetta. Packaged Linux arm64 ran natively in the existing
  arm64 Colima Docker VM. Linux amd64/loong64/ppc64le CLI version checks passed
  under QEMU in `bao-cross-investigation:20261108` (image ID
  `sha256:24a552d0ae99460f8b786bd14a919e251b02d4a4f0c61660fa2db585e2828d3d`).
* Changing the warm-cache build to v0.1.0-rc.2, a 40-character b commit and epoch
  1770000001 produced the new metadata in the executable, rather than the old
  stamp. The packaged Darwin arm64 rc.1 binary passed `bazel run //:verify --
  -bao <extracted-binary> -suite bindings -target darwin/arm64 -evidence
  .work/results/release-bindings-arm64`, including C manifest/DWARF paths,
  optimized Rust std, native debug stripping, signing, scheduler progress,
  unwind negative control and TLS destructor cleanup.

GitHub-hosted execution, OIDC attestation issuance, upload failure recovery,
publication and the native-Linux-host artifact-copy branch have not been run in
this session. Full native suites beyond the Darwin arm64 bindings suite were
not rerun for this packaging change. Physical LoongArch/PowerPC hardware and
Apple Developer ID/notarization remain unverified. Hosted runner SDKs and the
existing pinned Debian cross-package recipe can change or become unavailable;
their failures block publication. README documents operation, dry runs,
verification and these boundaries. No release, remote workflow, commit or push
was performed.

## 2026-11-08: Public Go library packages

Moved the reusable `bindings`, `linuxelf`, `toolchain`, `translate` and `verify`
packages from `internal/` to the module root. External callers can now import
`github.com/moriyoshi/bao/<package>` directly. These are the same implementations
used by the CLI, with their existing types and function names; no forwarding
facade or duplicate implementation was added. The low-level archive parser
remains private in `internal/ar`. Public library Bazel targets have public
visibility, while the archive parser retains repository-local visibility.

Updated Go imports, Bazel dependencies/test targets, native helper regeneration
and TLS probe paths, release license/provenance input paths, and README commands.
README now documents the five library packages with an inference example and
explains the low-level translation and verified-build integration boundaries.
The `verify.Tool` comment explicitly identifies it as Build's subprocess hook,
not a standalone link-only verification entrypoint. Verification policy and
cache behavior are unchanged. Earlier journal paths remain historical records;
this entry supersedes their description of the current package layout.

All 71 moved native sources/objects, bootstrap templates, licenses, compiler
fixtures and provenance files (excluding Go/BUILD/Markdown files) matched the
existing Git index byte-for-byte after relocation. Native helpers were not
regenerated. An index was present in this session; it was neither staged nor
rewritten during this refactor, and unrelated user files were preserved.

Verification on macOS 26.5.2/arm64 with Go 1.26.5, Bazel 8.4.2, SDK 26.5 and
Rust 1.99.1:

* `CGO_ENABLED=0 go test ./...`, `go vet ./...`, and
  `bazel test --lockfile_mode=error --nocache_test_results //:tests` passed.
  All eight Bazel test targets executed successfully under the new labels.
* A separate module named `example.test/bao-client` under
  `.work/public-api-client`, using a local module replacement and disabled
  module networking, imported all five public packages. It executed optimized
  Mach-O/ELF DWARF inference, Darwin inspection, both native debug strippers,
  target detection, key generation, signing and policy authentication. Inference
  on stripped objects and authentication of a changed signature were rejected.
  A separate program importing `github.com/moriyoshi/bao/internal/ar` was rejected
  by Go with `use of internal package ... not allowed`.
* `bazel run //:verify -- -suite bindings -target darwin/arm64 -evidence
  .work/results/public-api-bindings-arm64` passed, including generated C
  manifest/DWARF consumers, optimized Rust std, native unwind negative control,
  native debug stripping, scheduler progress, signing and TLS teardown.
* `bazel run //:verify -- -suite tls -target darwin/arm64 -evidence
  .work/results/public-api-tls-arm64` passed using the relocated native helper
  source paths, including the disabled-SIMD-restoration negative control,
  eight threads, nine freed TLS blocks and signed executable reruns.
* `release/build.sh .work/release-public-api` built and packaged all six CLI
  hosts with synthetic version `v0.1.0-api-check`, a 40-character c commit and
  source epoch 1770000002. All checksum entries passed, the archive contained
  the original license/provenance payloads, and the extracted Darwin arm64 CLI
  passed version/commit, target listing and build-help smoke checks. Actionlint
  still accepted the release workflow.

Linux and Darwin amd64 integration suites and GitHub-hosted publication were not
rerun for this layout change. External Go importability was exercised; Bazel
visibility was configured and the repository targets tested, without claiming
a separate external Bazel workspace run. No release, commit or push was made.

## 2026-11-08: Comparing reusable Go ar parsers

Compared upstream erikgeiser/ar and please-build/ar for a possible replacement
of Bao's small archive parser. Neither was adopted and Bao's module/Bazel
dependencies are unchanged. Read-only upstream checkouts and the comparison
program/results are in ignored `.work/ar-comparison/`; no upstream report,
commit, push or publication was made.

The exact checked HEADs were erikgeiser/ar
`067aafdb81fc5bfefe34bf1e5bde609caae91c7f` (2026-07-18, padding fixes) and
please-build/ar `20fe5956df94b8944a6d16c3988c91494bf3946e` (2025-11-28, BSD
symbol-table name resolution). Neither remote advertised version tags. Both
declare Go 1.19 and MIT licensing, and their production packages use only the
standard library. Erik's module has no dependency requirements; Please's
test suite uses testify 1.11.1 and its transitive test dependencies. Both provide
streaming Next/Read APIs. Erik supports BSD output with optional automatic
member-size determination; Please writes BSD or GNU archives, with GNU long
names registered through its string-table API. These extra writer features
are not needed by Bao's current read-only parser.

On macOS 26.5.2/arm64 with CGO_ENABLED=0 and Go 1.26.5, both upstream
`go test ./...` suites passed. Please's tests initially required downloading
their declared test dependencies into the workspace module cache. The isolated
comparison module uses local replacements for both checkouts and Bao, so its
runtime comparisons run with module networking disabled:

```sh
CGO_ENABLED=0 GOCACHE="$PWD/.work/go-build" GOPROXY=off GOSUMDB=off \
  GOTOOLCHAIN=local GOWORK=off go -C .work/ar-comparison run .
```

The differential program uses Bao's existing parser as its reference for
11 valid synthetic archives and 12 malformed/unsupported inputs. It also
compares member names, order, sizes and payload SHA-256 values on four real
archives: the independent Darwin Rust runtime staticlib (393 members), native
Linux Rust runtime staticlib (426), a Linux cross runtime staticlib (326), and
a freshly compiled Go package archive (2). All four real archives matched with
both libraries after discarding conventional symbol-table records. Both also
preserved duplicate member names and handled Go NUL padding and GNU/BSD long
names in the ordinary cases.

Erik exposes symbol-table records as ordinary members (the GNU `/` record's
name becomes empty); Please automatically skips GNU `/` and three common BSD
symbol-table variants. The comparison adapter removes remaining known symbol
table names from both outputs, including `/SYM64/` and BSD sorted-64 variants.
That filtering is necessary to make the real-archive result comparable to Bao;
it is not a claim of identical behavior without an adapter.

Reproduced differences at those pinned revisions:

* Erik misaligns the next header after a BSD `#1/3` name (`a.o`) with a two-byte
  body. It computes padding after subtracting the name length, rather than
  from the original stored member size. Please reads the same two-member
  archive correctly. Padded even-length LLVM-style names work in both.
* Erik accepts a truncated four-byte member with only two body bytes through
  the conventional Next/io.ReadAll loop; Please returns unexpected EOF. A
  caller checking bytes read against Header.Size can detect this separately.
* Please accepts a header whose 60-byte trailer is `xx` instead of backtick/LF,
  and interprets nonnumeric size text `abc` as zero. Its reader ignores numeric
  parsing errors and does not validate that trailer. Erik rejects both.
* A size of -1 panics during Read in both libraries. A BSD name longer than its
  declared member size also panics in Erik in the tested input. A GNU name
  reference of /-1 and an empty GNU name-table entry panic in Please; Erik
  accepts these latter inputs instead of rejecting the malformed names.
* Both accept a missing final odd-byte pad through the conventional iteration
  loop (EOF while skipping it) and silently discard an invalid pad byte.
* Please rejects GNU `/SYM64/` symbol-table input and member names containing
  slashes. Bao treats names solely as metadata, so its `../escape.o` fixture is
  intentionally valid without extracting files. Erik can retain these names;
  its symbol-table records still require caller filtering.

The comparison favors Erik as a smaller dependency and a potential base for
upstream fixes, with stricter numeric/header parsing than Please. Neither is a
drop-in replacement for Bao's verifier as checked: Erik needs at least the BSD
padding and malformed-size/body handling corrected, plus an explicit adapter
for symbol records and Bao's strict framing. These are deterministic local
reproductions, not a fuzzing campaign, performance benchmark, exhaustive audit,
or a claim about later upstream revisions. Keep the current implementation
until a selected replacement passes the existing archive and signature-input
negative controls.

## 2026-11-08: Reusable archive parsing building block

Following the user's clarification, made Bao's own archive parser a reusable
public package at `github.com/moriyoshi/bao/ar`, rather than importing or copying
an upstream implementation. This supersedes the earlier proposed direction of
waiting for or vendoring erikgeiser/ar. The package is part of Bao's existing
module and Apache-2.0 licensing; no new Go dependency or separate repository was
introduced.

The generic API is `Parse([]byte) ([]Member, error)`. It preserves every member
in archive order and distinguishes regular entries, symbol tables and GNU name
tables with `Kind`. It resolves BSD/GNU extended filenames, preserves duplicate
names, exposes each header's byte offset, and returns capacity-limited payload
slices borrowing the original archive. GNU names share an immutable copy of
the filename table rather than copying a long name for every repeated reference.
`ParseError` carries an offset and wraps format, thin-archive or unexpected-EOF
errors for errors.Is/errors.As. No partial result is returned on failure.

The package remains a read-only structural parser. It does not extract files,
open member paths, invoke native tools, decode ownership/mode/timestamp fields
or interpret symbol-index payloads. Thin archives are explicitly rejected.
Stored member lengths, header trailers, BSD name lengths, GNU name references,
name emptiness/NULs, duplicate GNU name tables and final LF/NUL padding are
checked. Padding uses the original stored length before removing a BSD name
prefix. GNU references remain bounded byte offsets, including suffix references.
README and an executable Go example document ownership, supported formats,
errors and the difference between structural parsing and authentication.

`internal/ar` is now a small object-member adapter over the public package. It
filters bookkeeping records by Kind and preserves ordinary member ordering and
duplicates, including Go's __.PKGDEF. Existing translator, DWARF inference,
target detection and signature-verification callers use this adapter, keeping
their selection policy separate from the general parser. Both public and
adapter tests run in the root Bazel test suite.

The external Bazel consumer exposed a pre-existing reuse blocker: rules_go
rejects an explicitly named SDK in a non-root module. Removed Bao's SDK name
while retaining Go 1.26.5, and changed the verifier's data dependency to
`@rules_go//go`. The verifier locates that runner through its own runfiles,
queries its SDK root, then uses and hashes the actual SDK Go executable for
consumer builds. An initial check without the runner's runfiles failed; the
explicit runfiles environment fixed it. SDK declarations now work both when
Bao is the root workspace and when it is an external dependency. No pinned
tool version changed, and release builds continue using lockfile error mode.

Verification on macOS 26.5.2/arm64, Go 1.26.5 and Bazel 8.4.2:

* `CGO_ENABLED=0 go test ./...` and `go vet ./...` passed. The final
  `bazel test --lockfile_mode=error --nocache_test_results //:tests` executed and
  passed all nine targets. New tests cover all bookkeeping variants, odd/even
  BSD name-prefix padding, GNU suffix references, duplicate names, borrowing and
  append boundaries, stable resolved names, typed error locations and no partial
  results. They retain the malformed-input reproductions from the comparison.
* `go test ./ar -run='^$' -fuzz=FuzzParse -fuzztime=10s -parallel=4` on the final
  parser completed 2,290,417 executions without failure. Earlier development
  fuzz runs also passed; this is bounded fuzzing, not an exhaustive audit.
* `.work/ar-client` is an independent `example.test/ar-client` Go module. Its
  offline client passed using only the public parser, retaining symbol/name
  records and duplicate filenames, checking borrowed payloads and typed errors.
  `go list -deps` showed no other Bao package. The same program built and ran
  from a separate Bazel module using `@bao//ar` and a local Bao override, then
  passed again with the external workspace's lockfile error mode enabled.
* Reused the isolated differential harness against four existing real Rust/Go
  archives. Bao's adapter still produced the same member names, ordering,
  lengths and payload hashes as both comparison libraries after their symbol
  filtering (393, 426, 326 and 2 ordinary members respectively).
* `bazel run --lockfile_mode=error //:verify -- -suite signatures -evidence
  .work/results/public-ar-sdk-signatures` passed after SDK/runfiles resolution.
  It authenticated complete generated modules and actual Go linker archives,
  checked repeated requests and warm-cache/substituted-native-input negatives,
  and built/ran the approved dynamic and static-binding consumers. The fixture
  used local test keys and establishes no publisher authority.
* All six CLI hosts built and packaged with the corrected SDK registration and
  synthetic `v0.1.0-ar-check`/40-character d commit metadata. Checksums and the
  extracted Darwin arm64 version/targets/help smoke checks passed. Actionlint
  continued accepting the release workflow. Final build scratch output is in
  `.work/release-ar-final`; investigation clients and logs stay under `.work/`.

Native helper bytes/licenses were not regenerated or changed. Linux execution,
full framework suites, other SDKs and GitHub-hosted publication were not rerun
for this parser work. No upstream submission, release, Git commit or push was
performed.

## 2026-11-08: v0.0.0 release rehearsal and current Actions pins

The release-readiness review found an initial-rehearsal gap: any v-tag push
would publish after its gates, while manual dry runs skipped provenance. The
user selected v0.0.0 as the test tag and confirmed moriyoshi/bao as the intended
repository. Updated the workflow so a v0.0.0 push runs all build, verification
and attestation steps but skips release publication. An explicit manual run
with publish=true can publish v0.0.0 as a prerelease with --latest=false. Other
v-tags retain automatic publication after successful gates. Manual dry runs
now generate provenance as well, exercising the OIDC capability before release
publication. README describes this behavior and uses v0.0.0 for rehearsals.

Release metadata classifies v0.0.0 as a prerelease even though the tag has no
SemVer prerelease suffix. Added maintained Git-fixture tests for that exception,
stable and prerelease versions, annotated tags, invalid tags and a checkout
that differs from the tagged commit. Tests create temporary fixture commits;
no project commit was made. The fixture script is declared as Bazel test data.

While work was in progress, workflow runner labels were edited to Ubuntu 26.04
for metadata/publication and Ubuntu 26.04 arm64 for Linux verification. These
edits were preserved; the build job remains Ubuntu 24.04. GitHub's current
hosted-runner reference lists the new labels. Actionlint 1.7.12's built-in label
list predates them, so .github/actionlint.yaml filters only the exact unknown
label diagnostic for ubuntu-26.04 and ubuntu-26.04-arm. Other lint checks remain
active. No runner was declared to be self-hosted.

At the user's request, queried each action's official latest-release API and
resolved its release tag to a commit, dereferencing annotated tags. The current
workflow uses these exact released versions as checked on 2026-11-08:

* actions/checkout v7.0.1: 3d3c42e5aac5ba805825da76410c181273ba90b1
* actions/upload-artifact v7.0.2: cf430e030ddbb5b0abf93d22962f4752f3646cd9
* actions/download-artifact v8.0.2: 9000827ccba6bdab643e8b6fd33ac0654aef8333
* bazel-contrib/setup-bazel 0.19.1: 104e3eea9447cdaa4b00d0fb46191a3985d26ab3
* actions/attest v4.2.2: 1e69f48acb82d1966a394da916b4c1698aa569d6

All are still pinned to immutable commits with exact version comments. Attest's
existing commit was already the latest release's commit. Reviewed the action
metadata: these releases use Node 24, the configured inputs remain supported,
upload's archive default remains true, download's skip-decompress default is
false and its digest-mismatch default is error. No compiler/SDK version changed.
The action updates have been statically checked, not executed on GitHub yet.

Local verification on macOS 26.5.2/arm64 with Bazel 8.4.2 and Go 1.26.5:

* All nine Bazel targets passed with lockfile error mode and fresh test execution,
  including the new release metadata tests. CGO_ENABLED=0 go test ./... and
  go vet ./... passed. Actionlint, bash -n release/*.sh and git diff --check
  passed on the updated workflow/scripts.
* release/build.sh .work/release-v0.0.0 built six CLI archives stamped v0.0.0,
  a deliberately synthetic all-zero 40-character commit and epoch 1770000004.
  There was no project HEAD to stamp. All seven checksum entries passed. These
  artifacts test packaging and are not publishable source-identity evidence.
* Both Darwin CLI archives passed version/commit, targets and build-help checks;
  amd64 ran under Rosetta. The packaged Linux arm64 CLI passed in the existing
  native arm64 Docker VM. Linux amd64, loong64 and ppc64le version checks passed
  under QEMU in the existing cross-investigation image. No hosted native suites
  or real OIDC issuance were run by this local rehearsal.

Repository state changed externally during this work: initially no remote or
HEAD existed and the GitHub API returned 404 for the planned repository. The
public moriyoshi/bao repository and origin SSH remote were subsequently present,
and the initial source tree had been staged. It still had no project commit.
The active gh account was a different work profile. Verified the existing
personal moriyoshi profile through an ignored helper that captures its stored
credential in subprocess memory, uses it only for gh and never prints it;
global authentication settings were not switched. Read-only API calls confirmed
the personal account and public repository. No credentials were written to
source or logs. Hosted rehearsal still requires the initial project commit and
push; actual release publication remains unperformed.

## 2026-11-08: README status and documentation badges

Added GitHub Actions and pkg.go.dev badges below the README title. The Actions
badge links to the existing release workflow, which contains the CI gates; the
Go Reference badge links to the module's documentation page. The existing image
and introduction remain intact. Verified repository/module/workflow paths and
Markdown diff whitespace. Badge status depends on hosted workflow execution and
pkg.go.dev indexing; neither was triggered by this documentation edit.

## 2026-11-08: Consumer-focused CLI release documentation

Reduced README's CLI releases section to download locations, available hosts,
checksum/provenance verification, extraction, and relevant trust boundaries.
Removed maintainer instructions for rehearsals, publication, local packaging,
and CI gates. This supersedes the README coverage described in the earlier
release pipeline and v0.0.0 rehearsal entries; release behavior is unchanged.
Corrected the signature-verification section link and added --ignore-missing
so checksum verification supports downloading only the chosen host archive.

Verification on Darwin arm64: reviewed git diff -- README.md JOURNAL.md and ran
git diff --check -- README.md JOURNAL.md successfully. Compared platform/archive
names and the provenance bundle path with release/build.sh,
cmd/bao-release/main.go, and .github/workflows/release.yml. shasum --help
(shasum 6.02) confirms --ignore-missing support. Documentation-only change;
no builds, runtime tests, downloads, or hosted workflows were run.

## 2026-11-08: README consumer and developer instructions

Reorganized README into two audience sections. Consumer instructions cover using
Bao's CLI and public Go libraries, producing native Go packages, calling them
from applications, supported boundaries, and signature verification. Developer
instructions cover building Bao itself, translation internals, test and
integration suites, and native-helper regeneration. Licensing remains shared.
Application call/build examples and startup-thread TLS finalization now appear
in a dedicated generated-package usage section. Producer examples use the
released `bao` executable; Bazel source-build commands remain in the developer
section. Existing section fragments are preserved, with explicit aliases for
renamed headings. This continues the preceding consumer-focused CLI release
documentation change without restoring the removed release-maintenance content.

Verification on Darwin arm64 with Python 3.14.6:
`python3 .work/readme-audience-split/check.py` passed. It checked all 25 original
heading/explicit anchors, local README link targets, balanced code fences, and
preservation of all 20 original code examples after normalizing producer CLI
invocations. It also checked that source-build, verifier and helper-regeneration
commands are outside the consumer section and that the prior journal bytes
remain an unchanged prefix. `git diff --check -- README.md JOURNAL.md` passed.
Scratch snapshots and the checker remain under ignored `.work/`. This was a
documentation-only reorganization; no compilation, linkage, runtime execution,
signing checks, downloads, or hosted workflows were performed.

## 2026-11-08: Go 1.26.10 and the first hosted release rehearsal

Raised the downloaded Bazel SDK, go.mod toolchain directive, CLI doctor/version,
translation/link verification profiles, release metadata/smokes and maintained
documentation to Go 1.26.10. The minimum go directive remains 1.26.0. Existing
native helpers, generated binding templates and their licensing were preserved.
The LoongArch B26 lowering remains necessary: the new stock linker's CALL36
high-immediate sign extension still has the previously documented limitation.

Local verification used Bazel 8.4.2, Go 1.26.10, Rust 1.99.1, macOS 26.5.2/arm64
and SDK 26.5. All nine Bazel targets passed with --lockfile_mode=error and
--nocache_test_results. The maintained ci/check.sh unit entry point also passed
build/version consistency and SDK go vet ./... checks. Framework examples, TLS
register/destructor controls, scalar manifest/DWARF bindings, native debug
stripping and Rust panic/thread cleanup passed for Darwin arm64 natively and
Darwin amd64 under Rosetta. No Go 1.26.10 native Intel hosted execution is claimed.
Linux runtime and binding suites passed on native arm64 Docker, with loong64
and ppc64le executed under QEMU 10.0.13 in the maintained cross image. These
included unwind and PowerPC register/TOC negative controls, not just linkage.
Compact results are under .work/results/go12610-{darwin,linux}-*.

Reproduction uses bazel run //:verify -- -suite darwin|tls|bindings -target
darwin/arm64 or darwin/amd64; Linux uses -suite linux, -suite linux-cross
-target linux/loong64|linux/ppc64le -image bao-cross-investigation:20261108,
and -suite bindings with each corresponding target/image. Separate invocations
are required for each suite and target. The Docker cross recipe pins its base,
compilers, sysroots and QEMU in testdata/toolchains/linux-cross.Dockerfile.

release/build.sh .work/release-go12610 built all six CLI host archives with
BAO_RELEASE_VERSION=v0.0.0, an intentionally all-zero 40-character commit and
SOURCE_DATE_EPOCH=1794110194. All seven checksum entries passed. Packaged CLI
version/targets/help checks passed on native Darwin arm64, Rosetta Darwin amd64,
native Linux arm64 Docker and QEMU Linux amd64/loong64/ppc64le. Logs are under
.work/release-go12610-smoke and .work/results/go12610-release-smoke. The zero
commit explicitly makes these local packaging tests, not publishable evidence.

Read the completed public workflow supplied by the user:
https://github.com/moriyoshi/bao/actions/runs/42444863890. Its source was commit
62d239cddb0348c5ecca9ef0e79f36483e2e2829, tag v0.0.0, using Go 1.26.5. Metadata,
unit/build/package, native macOS arm64 and Intel amd64, Linux arm64 and QEMU
LoongArch/PowerPC gates all succeeded, including actual GitHub OIDC attestation.
Publication was skipped as designed for this rehearsal. Downloaded release-assets
to .work/hosted-run-42444863890; all seven SHA256SUMS entries passed. Also passed:

    gh attestation verify bao_v0.0.0_darwin_arm64.tar.gz --repo moriyoshi/bao \
      --signer-workflow moriyoshi/bao/.github/workflows/release.yml \
      --source-ref refs/tags/v0.0.0 --bundle provenance.sigstore.json

This supersedes earlier statements that hosted execution/OIDC and native Intel
execution had not occurred, for that exact old-toolchain source only. It does
not test the pending SDK, CI, scanning or Bazel backend changes. No project
commit, push, workflow dispatch or release publication was performed here.

## 2026-11-08: Independent CI with content-addressed success records

Added .github/workflows/ci.yml for branch pushes, pull requests, manual runs and
reuse by the release workflow. Four suites cover unit checks, both macOS
architectures, and native Linux arm64 plus QEMU loong64/ppc64le. ci/check.sh owns
the entry points; macOS arm64 also runs signature/source-scan and independent
Bazel consumer controls. Release publication requires this CI job in addition
to the existing fresh packaged-binary verification gates.

ci/cache.sh addresses a successful suite by a SHA-256 descriptor containing the
Git tree ID, suite, ImageOS, ImageVersion, RUNNER_OS and RUNNER_ARCH. Tracked
source, native blobs, toolchain pins, workflows and docs all affect the tree;
commit messages/timestamps/tag names do not. Unknown runner identity disables
reuse. A dirty tracked tree is refused before fingerprinting, recording or
validation. Exact-key restoration has no prefix fallback; success is recorded
only after every command passes, with the original run URL and source commit.
Restored metadata is parsed as bounded data, never executed. Cache hits report
the original passing run rather than claiming fresh native execution.

Pull requests do not restore/save success records. Only default-branch/tag runs
save them; manual force=true bypasses reuse. This assumes trusted GitHub cache
and workflow permissions, not an independent signing authority or proof that
external services stayed unchanged. Cache keys are immutable; force runs fresh
checks and uploads their results without replacing an existing cached record.
The latest actions/cache restore/save v6.1.0 is pinned to
55cc8345863c7cc4c66a329aec7e433d2d1c52a9, alongside the earlier current action pins.

Meaningful cmd/bao-release CI tests create temporary Git fixture commits and
show that identical trees across commits retain their key, changed source/suite/
runner images invalidate it, dirty inputs cannot record a pass, and missing,
partial, corrupt or foreign-run records fail validation. ci/check.sh unit passed
locally with the pinned SDK and fresh nine-target execution. Actionlint 1.7.12
and bash -n ci/*.sh release/*.sh passed. The narrow Ubuntu 26.04 runner-label
ignore now applies to both workflows. Actual new hosted CI/cache reuse remains
unperformed; the successful initial release run predates this workflow.

## 2026-11-08: Offline current-dependency scanning

Added bao verify and public verify.Scan. The user selected current module
dependencies as the default scope. Using the trusted stock Go 1.26.10 resolver,
Bao lists the module build list offline, runs go mod verify, scans downloaded
trees and authenticates complete modules against independently approved
envelopes. All .syso files in those trees count, including unused packages and
other targets. Unsigned native dependencies fail; ordinary nonnative modules
need no Bao policy. Main-module sources and unrelated global cache entries are
excluded. Local replacements are scanned but not covered by Go's cache check.
Undownloaded sources are reported explicitly; an approved missing module fails.
Missing module metadata can prevent offline resolution. No fetching, compiling,
consumer initialization or native execution occurs in this command.

Example: bao verify -C ./consumer -go /trusted/go1.26.10/bin/go -json. For native
dependencies, supply -policy POLICY and repeatable -manifest ENVELOPE together,
with the exact -target. The JSON source report is emitted even on rejection;
the process returns nonzero. A scan authenticates source bytes at scan time,
not subsequent build-cache contents or actual linker archives; verified-build
remains the enforcement entry point. Symlinks/special files are refused, and
module checksums alone do not establish independent native signing authority.

Unit controls cover scope, unsigned native files in an unused other-target
directory, local replacements, missing downloads, changed signed Go bytes and
the scrubbed resolver environment. The maintained signatures integration suite
constructs a real local file proxy and module cache, fetches setup dependencies,
then renames the proxy away before scanning. An approved downloaded module
passed without any compilable application. An unused unsigned native dependency
and a modified cache entry were rejected; a metadata-only dependency was
reported not-downloaded. These checks passed with CGO_ENABLED=0 and malicious
GOFLAGS ignored. Reproduction: bazel run //:verify -- -suite signatures;
evidence: .work/results/go12610-signatures-scan.

## 2026-11-08: Bounded Bazel consumer verified builds

Added verify.BazelBuild/BazelOptions and CLI verified-build -backend bazel.
Repeat -module importpath=workspace-relative/root for approved, nonoverlapping
local native module subdirectories; the workspace root '.' is deliberately
unsupported. Use -bazel /trusted/bin/bazel, one explicit //package:target,
-policy, repeatable -manifest, -target and a new -o output. For example:

    bao verified-build -backend bazel -bazel /trusted/bin/bazel -C ./consumer \
      -module example.org/native=native -policy /trusted/policy.json \
      -manifest /trusted/native.json -target darwin/arm64 -o ./app //:consumer

Consumer MODULE/BUILD/Starlark definitions, Bazel 8.4.2, rules_go 0.65.0, the
stock Go 1.26.10 SDK and the same-user host remain trusted. Native publisher
BUILD files must be inside the signed module tree. Bao copies and authenticates
these trees before invoking Bazel, seals the snapshot, ignores rc files and
uses new private output/repository/Go caches with disk/remote result reuse
disabled. Repository resolution can download the pinned toolchain/registry
inputs; this backend is not an offline module-cache scan. Bazelisk consumers
must pin 8.4.2 in their own .bazelversion, preserved in the private snapshot.

Preflight aquery allows a small set of ordinary pure-Go actions and validates
their actual trusted builder/packer/bootstrap commands, SDK/stdlib roots and
environments. A mnemonic alone is not executable authentication: explicit
controls reject substituted commands, GO_BINARY/LD_FLAGS overrides, foreign
source paths, and nested lookalike packer paths. Custom actions, external native
repositories, nogo, cgo, race/coverage/plugins, custom build tags and arbitrary
compiler/linker flags are outside this profile. The Go target allowlist is
Darwin arm64/amd64 and Linux arm64/loong64/ppc64le; actual independent consumer
integration here covers Darwin arm64 and Linux arm64 only.

Only compilation_outputs are materialized. rules_go stores export data in .x,
while actual linker .a files contain _go_.o, sN.o assembly and native members,
without __.PKGDEF. A separate archive profile checks native digests and repeated
truncated names, expected Go/assembly members and exact target/SDK headers.
The stock-Go archive checker still requires __.PKGDEF. The selected main/native
archives are copied privately and hashed, and all SDK stdlib archives, the
builder, linker and import metadata are copied for a checked GoLink replay.
Stdlib output is trusted SDK output, not independently publisher-approved;
even unused runtime/race.a may be present. Only after the replay succeeds is a
new executable published. Bao does not execute consumer init/main or native
payloads. This does not turn Bazel analysis into a hostile-Starlark sandbox.

An earlier scratch native-only checker accepted a poisoned _go_.o beside intact
signed native members. Go-object header checks cannot authenticate arbitrary
compiled Go code. The maintained backend therefore always compiles in fresh
private state; it cannot safely reuse ordinary action caches. This complements
the earlier warm stock-Go -toolexec cache-bypass finding rather than assuming
Bazel will invoke cmd/go's hooks.

Initial Darwin analysis failed because rules_cc tried to discover a C compiler
despite pure=on and Bao's invalid CC setting. BAZEL_DO_NOT_DETECT_CPP_TOOLCHAIN=1
selects the empty C toolchain and avoids probing it. Darwin's ordinary rules_go
profile also emits PIE/shared Go assembler/compiler flags; only those exact
Darwin defaults are accepted, not alternate external/shared-library modes.

Maintained integration reproduction on macOS 26.5.2/arm64, SDK 26.5,
Go 1.26.10, Rust 1.99.1 and Bazel 8.4.2:

    bazel run //:verify -- -suite bazel -bazel /path/to/bazel
    bazel run //:verify -- -suite signatures

The new Bazel fixture builds an independent typed-binding consumer without
purego, poisons a real warm shared native archive while signed source remains
unchanged, then successfully links and runs the approved private build natively.
Changed signed Go bytes fail before Bazel, and a reachable Genrule fails during
preflight; both controls check the specific rejection reason, no output and no
consumer initialization. The executable runs only afterward. Final compact
evidence: .work/results/go12610-bazel-consumer-final. The signature/source-scan
suite also passed final explicit rejection controls in
.work/results/go12610-signatures-final.

Concurrent Linux work tested the final CLI backend against an independent
Linux arm64 consumer with all 18 scalar C entries, TLS and scheduler progress.
Native Docker execution passed at GOMAXPROCS=1 and 4. It authenticated two real
native members, privately copied the main/native and 346 stdlib archives, and
produced SHA-256 0fb2aafb49f493414aeea50ba218a2c82c005062224790e182921e4405bb4582.
Logs: .work/bazel-backend-consumer/backend-cli-final.log and final-run-{1,4}.log.
Signed-source changes and reachable custom actions failed without output;
logs remain in .work/bazel-backend-consumer and .work/bazel-backend-bad-graph.
No Bazel amd64/LoongArch/PowerPC runtime pass is claimed.

All nine Bazel tests and ci/check.sh unit passed after backend hardening.
Final CGO_ENABLED=0 go test ./... and go vet ./... also passed using the pinned
SDK with GOENV=off, GOTOOLCHAIN=local and ambient GOROOT unset. An initial direct
SDK invocation inherited the shell's old Go 1.26.5 GOROOT and failed compiler
version checks; removing that environment override resolved it. Bao's scrubbed
verification environments already exclude GOROOT. A final scan unit also checks
that relative -go paths resolve from the caller rather than -C. Actionlint,
shell syntax and diff whitespace checks passed. README additions preserve the
other agent's consumer/developer reorganization. No project commit, push or
publication was performed.

## 2026-11-08: Separate the README's three actors

Corrected the audience model in the earlier "README consumer and developer
instructions" entry. That reorganization grouped library developers with
library consumers. README now has separate sections for consumers of a
Bao-built library, developers producing that library, and maintainers/developers
of Bao itself. Consumers get application calls/builds, runtime compatibility,
pointer lifetimes, TLS finalization, policy approval, dependency scans and
verified Go/Bazel builds. Library developers get CLI setup, native production,
binding generation, supported inputs, distribution, signing and public Bao APIs.
Bao maintainers get source builds, CI, implementation details, diagnostics,
verification suites and helper regeneration. Licensing remains shared.

Split producer signing and Bazel library definitions from consumer approval
and application definitions. Split two mixed build examples so library
production commands and application build commands appear with their respective
actors. Retained the dependency-scan, Bazel-backend and CI documentation added
since the earlier reorganization, and preserved existing section fragments with
aliases where needed. This supersedes the earlier two-audience classification;
no tool or runtime behavior changed.

Verification on Darwin arm64 with Python 3.14.6:
`python3 .work/readme-three-roles/check.py` passed, checking all 40 preexisting
anchors, local targets and fragments in 39 Markdown links, balanced code fences,
and preservation of 23 code examples with the two mixed examples split. It
also checked role-specific command placement and preservation of the prior
journal bytes as an unchanged prefix. `git diff --check -- README.md JOURNAL.md`
passed. Scratch snapshots and the checker are under ignored `.work/`. No
compilation, linkage, native or emulated execution, signing checks, downloads,
or hosted workflows were performed for this documentation change.

## 2026-11-08: Use README heading links without standalone anchors

Removed the README's standalone HTML anchor aliases. Updated maintained links
in README, the Linux runtime example README, and CLI signature-command help to
use fragments derived from the actual Markdown headings. Also corrected the
pointer-rules link to the current "compatibility and pointer lifetimes" heading.
All headings and fenced examples were preserved, including intervening user
edits. This supersedes the anchor-preservation approach in the earlier README
reorganization entries. Earlier journal entries remain unchanged historical
records: their old bindings and verification links now correspond to
[function bindings](README.md#function-bindings-and-native-debug-stripping) and
[consumer verification](README.md#consumer-controlled-signature-verification).

Verification on Darwin arm64 with Python 3.14.6:
`python3 .work/readme-heading-links/check.py` passed, checking 26 heading links
in maintained documentation and CLI help, absence of standalone anchors,
unchanged headings/code examples, and the unchanged prior journal prefix.
`git diff --check -- README.md JOURNAL.md examples/linux_runtime/README.md
cmd/bao/verified.go` passed. No compilation, linkage, runtime or signing checks
were run; the Go source change only updates help text. Scratch inputs and the
checker remain under ignored `.work/`.

## 2026-11-08: Explain optional purego usage for both library actors

Expanded the library-consumer and library-developer README sections to compare
generated typed bindings with runtime registration. Consumers now have separate
calling examples, module requirements and build instructions. Developers have
a mode-selection table covering flags, type information, generated call support
and packaging, plus distribution instructions for each mode. Clarified that
hiding registration behind a library's Go wrapper retains the runtime mode's
purego dependency, while typed generation replaces initialization adapters too.
Typed mode bundles adapted purego bootstrap sources and their notices without
requiring the purego module. Runtime compatibility, pointer ownership, scalar
signature limits and one-bootstrap-per-executable requirements still apply.

Updated the Darwin and Linux example READMEs to distinguish their default
purego consumers from typed calls, and corrected CLI overview help that said
all consumers need Go/purego. The documented behavior was checked against
cmd/bao/build.go, cmd/bao/bindings.go, cmd/bao/tls.go, cmd/bao/linuxelf.go and
bindings/generate.go, including purego-import removal, pointer pinning and
bootstrap emission. Reviewed the maintained bindings integration fixtures and
the earlier "Generated bindings, optimized DWARF inference and stripping"
entry; their historical runtime results were not rerun or claimed anew.

Verification on Darwin arm64 with Python 3.14.6:
`python3 .work/readme-binding-modes/check.py` passed, checking 52 local links,
26 shell snippets with `/bin/sh -n`, two JSON manifests, preservation of prior
headings, unchanged maintainer/verification sections, and the unchanged prior
journal prefix. `git diff --check -- README.md JOURNAL.md examples/README.md
examples/linux_runtime/README.md cmd/bao/cli.go` passed. Scratch inputs and the
checker remain under ignored `.work/`. Shell snippets were parsed, not executed;
no Go/native compilation, linkage, runtime execution, signing, dependency
downloads, or hosted workflows were performed. Generation/runtime behavior is
unchanged; the Go source edit only changes CLI help text.

## 2026-11-08: Runtime caveats with consumer code examples

Added examples directly alongside README's runtime caveats: an explicitly
unsupported mixed-bootstrap import graph, a synchronous byte-buffer call using
the manifest's typed Process function, the equivalent purego call with explicit
pinning and KeepAlive, and locked-thread TLS finalization for both calling
modes. The complete typed example defers finalization before unlocking and
uses the Rust runtime example, whose native workers join before it returns.
Explained that finalization in another goroutine does not select the original
OS thread and that os.Exit/log.Fatal bypass deferred cleanup. Pointer examples
assume the native function retains no buffer address; ownership of returned
native allocations still follows the library API's release contract.

Reviewed bindings/generate.go's pointer pinning, the generated TLS API in
cmd/bao/tls.go, examples/consumer/main.go.tmpl, and the Rust runtime worker joins
and maintained typed consumer. Changed only the Runtime caveats section of
README; headings and other actor instructions remain unchanged.

Verification on Darwin arm64 with Python 3.14.6 and gofmt from Go 1.27.3:
`python3 .work/readme-runtime-examples/check.py` passed, parsing/formatting five
Go snippets and checking 39 local README links, unchanged headings/content
outside the caveats, and preservation of prior journal bytes. Fragment examples
were wrapped in a temporary package/function for syntax parsing.
`git diff --check -- README.md JOURNAL.md` passed. This is syntax/documentation
verification only: no examples were type-checked, compiled, linked, or executed,
and no native or signing checks ran. The mixed-bootstrap snippet is deliberately
unsupported, not a runnable consumer recommendation. The documented Go 1.26.10
runtime profile is unchanged; Go 1.27.3 was used only for syntax formatting.
Scratch inputs and the checker remain under ignored `.work/`.

## 2026-11-08: C++ exception, TLS and static-lifetime probes

The user requested C++ counterparts of the Rust examples, clarifying that the
purpose was to check stack unwinding, TLS, static initialization and finalizers.
Added focused, independent C++20 probes in examples/cpp, with native_control.cpp
as an ordinary C++ executable baseline and a new maintained -suite cpp. The
combined runtime.cpp follows the Rust CoreFoundation/std-thread/exception/TLS
case; isolated unwind.cpp, tls.cpp, static_initializers.cpp and
static_lifetime.cpp prevent one unsupported feature from hiding the others.
All exports retain a C ABI; intentional exceptions are caught inside C++.

Final verification used macOS 26.5.2/arm64, SDK 26.5, Apple Clang
21.0.0 (clang-2100.1.1.101), Bazel 8.4.2, Go 1.26.10 and purego v0.11.3 for
runtime registration. C++ producer flags were -std=c++20 -O2 -g
-fno-omit-frame-pointer -mno-omit-leaf-frame-pointer and an explicit
arm64-apple-macos11 or x86_64-apple-macos11 target. Final supported fixtures
keep normal exception-enabled compilation; an early -fno-exceptions isolation
experiment was superseded and is not the final support claim. The only
diagnostic preprocessor variant removes the nontrivial TLS destructor to isolate
trivial TLS. No Rust sources, embedded helpers or exception-safety checks were
weakened. This work does not add general C++ exception support.

Reproduction from the Bao root:

    bazel run //:verify -- -suite cpp -target darwin/arm64
    bazel run //:verify -- -suite cpp -target darwin/amd64

Compact final evidence: .work/results/cpp-checked-darwin-arm64 and
.work/results/cpp-checked-darwin-amd64. Scratch directories are
.work/verify-cpp-2335594032 and .work/verify-cpp-3630308361, respectively.
The Arm run executed natively; the amd64 run executed through Rosetta 2 on
the Arm host, not native Intel hardware. Linux C++ was not tested.

| Behavior | Bao result on both tested Darwin targets |
| --- | --- |
| Initialized/zero TLS, actual 128-byte TLS address, eight pthread workers plus the caller | PASS |
| Real C++ TLS destructor, access to still-live TLS during destruction, nine drops and nine released blocks | PASS with producer-provided DSO identity and explicit caller-thread TLS finalization |
| C++ global constructor order and startup-thread execution; local static construction once | PASS |
| Compiler-generated global/local static destruction in reverse order 3/2/1 | PASS with a private DSO identity and explicit __cxa_finalize call |
| Repeated static finalization | PASS: no repeated destructor execution |
| Automatic static destruction/libc atexit callbacks when Go main returns | Does not occur; normal native C++ exit controls do execute them |
| Exception crossing two C++ RAII scopes and caught inside C++ | Native C++ controls pass, but Bao rejects the exception metadata |

The DSO identity is the small, separately compiled dso_handle.cpp adapter:
an opaque image-private __dso_handle that a native executable linker ordinarily
supplies. The unsupported unadapted TLS/static cases explicitly reject with
"system SDK does not export ___dso_handle" and publish no generated package.
With the adapter, compiler-generated _tlv_atexit calls use Bao's existing TLS
destructor support. Static destruction uses __cxa_atexit registrations and an
explicit fixture-owned __cxa_finalize(&__dso_handle), not a terminator-table
loader or Go-exit hook. Stop workers and complete their TLS cleanup before
destroying static resources. One native image and no unloading are assumed;
this is an example producer contract, not automatic DSO/runtime management.

For process-exit controls, static_lifetime.cpp registers a C observer before
its first global destructor. A normal C++ return from main then destroys the
local static and globals, and the observer sees 3/2/1. In Go, the same fixture
returns without that observer or those destructors running. Its explicit
shutdown entry point checks the three real destructors and reports once;
repeated calls check idempotence. static_initializers.cpp independently proves
that a registered libc atexit callback runs in the native executable and is
absent when the Go consumer returns. No after-exit in-process assertion was
mistaken for an actual process-exit test.

The stack-unwind and combined runtime controls catch a typed C++ exception and
observe two RAII drops in ordinary native executables. Bao's Arm producer
rejects "compact frame with personality/LSDA needs a dedicated augmented CIE".
The amd64 producer rejects "duplicate compact relocation" in its compact
exception metadata. Both failures occur before Go linkage/execution, with no
published output. Source DWARF used for function-signature inference does not
imply native EH support. Investigated full-DWARF compiler options described in
https://clang.llvm.org/docs/UsersManual.html: the local Apple compiler rejects
dwarf-only, and always did not remove these compact-table boundaries in the
probes. No unsupported flag or discarded exception metadata is presented as a
working C++ unwinding configuration. Scratch investigations remain under
.work/cpp-probe.

The actual TLS-address audit revealed a separate native-control limitation.
An empty inline-assembly barrier prevents the compiler folding an alignas(128)
address check into true. Native Darwin TLS allocations in the destructor
controls failed the 128-byte check on both tested targets while all nine
destructor counters passed (CPP_NATIVE_RESULT:128; TLS_FINALIZED:42). The
trivial native control failed alignment on Arm and passed on Rosetta amd64 in
the final runs. These are recorded as native-control failures, not native
passes or a universal claim about every Darwin allocation. Bao's translated
versions independently passed the actual address and lifecycle checks.

Supported cases each produced fresh Go consumers in runtime registration and
DWARF-inferred fixed-assembly modes, with CGO_ENABLED=0, unavailable CC/CXX/RUSTC
and module networking disabled after setup. Each executable ran at
GOMAXPROCS=1 and 4, then after ad-hoc Hardened Runtime signing and strict
verification. Typed consumers had no purego module in their dependency list.
Input/output hashes, flags, alignment audits and per-case support status are
recorded. Negative controls omit constructor calls, caller-thread TLS cleanup
or explicit static cleanup and require the corresponding state-check failure
and absence of a pass marker. Ordinary native controls link their own CRT
identity, never the Bao-side adapter.

The suite reports CHECKED_WITH_LIMITATIONS, with distinct PASS, UNSUPPORTED and
native-control failure fields. Exit success means the supported checks and
expected boundaries matched, not that C++ unwinding passed. Added the suite to
both Darwin source-CI and packaged-release checks. The new hosted checks have
not been dispatched or claimed as run.

The amd64 constructor probes also found a 13-byte alignment gap between
__text and __StaticInit that the old mergeExecutableText rejected. Updated the
merge to accept exactly section-alignment padding while retaining every symbol
address, instruction byte and relocation offset. Intervening sections, overlap,
non-alignment gaps, oversized alignments and out-of-range merged offsets remain
rejected. Added meaningful layout/relocation and rejection tests. This is a
layout fix, not permission to discard unsupported exception metadata.

After that fix, existing C/Rust binding suites passed on native Darwin Arm and
Rosetta amd64, including Rust std panic cleanup, native threads/TLS teardown,
debug stripping, signing and unwind-negative controls. Evidence is under
.work/results/cpp-regression-bindings-{arm64,amd64}. The translator unit target
passed fresh. README and examples/README now link the C++ scope and producer
recipe; existing actor-oriented edits and user files were preserved.

Final ci/check.sh unit completed with all nine Bazel targets freshly executed,
CLI/verifier/helper/release-tool builds, Go-version consistency and SDK
go vet ./... passing. Actionlint 1.7.12, bash -n ci/*.sh release/*.sh and
git diff --check passed. No commit, push, workflow dispatch or publication was
performed for the C++ work.

## 2026-11-08: Linux amd64 ELF backend and pinned Clang compiler image

The user explicitly expanded the Linux C++ work to support amd64. Added the
Linux amd64 translator path in linuxelf/amd64.go and the ELF machine, sysroot
and native-helper routing needed by the existing pipeline. Inputs remain
little-endian ELF64 relocatable objects. Go 1.26.10's stock internal linker
handles the retained PC32, PC64, PLT32, absolute 64-bit and GOTPCREL relocation
forms. Imported absolute pointers use the existing writable native-data fixup
mechanism before constructors and unwind registration. Executable pages are
never patched. Missing optional weak addresses stay NULL; a required import in
another object overrides a weak declaration.

Checked GCC/Clang general-dynamic and local-dynamic TLS sequences now address
image-private 16-byte descriptors through ordinary RIP-relative PC32 LEAs.
The original RDI argument setup, call instructions and GCC relaxation padding
are preserved. GD descriptors select the symbol's template offset; LD
descriptors select the block base, with DTPOFF32/64 references folded to checked
template offsets. The local symbols are bounds-checked before offset addition.
The native resolver uses the original shared tls.c implementation and ordinary
SysV C calling convention. LLVM's TLS_addr64/TLS_base_addr64 definitions model
the C caller-save GPRs and FP/SIMD registers as clobbered:
https://github.com/llvm/llvm-project/blob/release/19.x/llvm/lib/Target/X86/X86InstrCompiler.td.
No additional amd64 resolver assembly was required. The existing private DSO,
C++ TLS destructor ordering, explicit current-thread finalization and retained
pthread-cleanup storage contracts remain in force.

Clang emits .eh_frame as SHT_X86_64_UNWIND (0x70000001). The backend accepts that
processor-specific type only for bounded .eh_frame data without executable,
TLS or compressed flags, then retains its bytes as ordinary unwind data.
Other processor-specific sections remain unsupported. The GCC ARM64 TLSDESC
resolver-register recognition added during the C++ investigation was preserved.

The initial amd64 profile requires the checked direct-PLT GD/LD access forms.
Initial-exec, local-exec, GNU2 TLSDESC, indirect-GOT TLS calls, relocations in TLS
templates and external-image TLS remain outside this profile. Native IFUNC
definitions and arbitrary DSO load/unload behavior retain their earlier
boundaries. These restrictions are explicit errors rather than TLS references
being passed through to Go's own TLS model.

The original native helper was compiled with GCC 14.4.0 using
`-O2 -fPIC -fno-omit-frame-pointer -c`. The maintained cmd/bao-native generator
now accepts linux/amd64 and reproduced its embedded runtime.bin byte-for-byte:
SHA256 a13ae5de96aa775116854346fbd3e726b80d536b04777a752ba9d33d60c4c3f8.
The shared tls.c source hash remains
50b516922dd08c77a52e9490117cae19275b982a2c98c3ea614df0a817d1a7df.
The generator was cross-built with Go 1.26.10 and run in the pinned GCC amd64
container through QEMU 7.0.0 on the ARM64 Colima VM. Its clean staged root and
log are under .work/linux-amd64-backend/regenerated and helper-regeneration.log.
The actual regeneration command was:

    docker run --rm --pull=never --platform linux/amd64 --network none \
      --read-only --tmpfs /tmp:rw -v "$PWD/.work/linux-amd64-backend:/work" \
      bao-linux-cpp-gcc:20261108-amd64 /work/bao-native-linux-amd64 \
      -root /work/regenerated -target linux/amd64

With the pinned Go 1.26.10 SDK, `CGO_ENABLED=0 go test ./linuxelf` and
`go vet ./linuxelf` passed. New semantic tests cover GD/LD offsets and retained
instruction bytes, unsupported TLS models, malformed sequences, symbol-value
overflow, missing-weak GOT semantics, strong-over-weak imports, writable dynamic
pointer fixups and the narrow Clang unwind-section normalization. Provenance
tests now include the amd64 helper. These backend checks are separate from the
complete consumer execution evidence recorded by the integration suite.

Added testdata/toolchains/linux-cpp-clang.Dockerfile for both Linux architectures.
It derives from official GCC index
sha256:a257536c9b7a0ee193c1880f2d691358d2c9760ef0ede3ee741aa243789743c7
and installs clang-19=1:19.1.7-3+b1 from the fixed Debian snapshot
20261108T000000Z, without recommended packages. The clang++ command is a symlink
to Debian Clang 19.1.7; producer flags explicitly select
`--gcc-toolchain=/usr/local -stdlib=libstdc++`. This adds no Python workflow
dependency. Both architecture images built successfully, and all five ordinary
C++ controls passed with Clang and libstdc++: ARM64 executed natively in the
Linux VM; amd64 executed through its registered QEMU 7.0 interpreter.
Compiler/control logs and source hashes are under
.work/cpp-linux-clang/{arm64,amd64}. Full Bao execution results follow in the
integration evidence.

## 2026-11-08: Linux C++ GCC/Clang execution on arm64 and amd64

Added the self-contained examples/cpp_linux/runtime.cpp counterpart and portable
support for the focused examples/cpp exception, TLS and static-lifetime sources.
The complete fixture checks argc/argv/environ constructor arguments and numeric
priority, startup-thread construction, imported glibc data, pointer addends,
actual 128-byte storage/TLS alignment, allocation, a native qsort callback,
eight C++ threads, initialized/zero TLS, nine C++ thread-local destructors,
later pthread cleanup with retained TLS addresses, a typed exception through
two RAII cleanup scopes, and explicit reverse-order static destruction 3/2/1.
Exceptions remain entirely inside C++; no exception crosses a Go frame.

All four GCC/Clang and arm64/amd64 combinations passed actual Bao translation,
stock Go internal linkage and execution, with both purego runtime registration
and DWARF-inferred fixed assembly bindings. This supersedes the earlier release
entry's statement that Linux amd64 is only a CLI host (near line 753), and the
intermediate amd64 preflight's expected unsupported-target result. Those older
logs describe the implementation before the user authorized the amd64 backend.
The new result covers the checked C++ profile; it does not establish Linux
amd64 Rust std, libc++, or arbitrary compiler/TLS-model compatibility.

Execution used a macOS arm64 host, native aarch64 Colima Linux Docker VM and
Go 1.26.10 darwin/arm64. Linux arm64 executables ran natively in that VM. Linux
amd64 executables actually ran under its registered QEMU 7.0.0 interpreter,
including the Linux producer CLI; no physical amd64 Linux run is claimed here.
Compiler versions were g++ 14.4.0 and Debian Clang 19.1.7 (3+b1), GNU ld 2.44,
glibc 2.41-12+deb13u4 and GCC's libstdc++ runtime. Both Clang producer commands
explicitly used --gcc-toolchain=/usr/local -stdlib=libstdc++.

Reproduction from the source root (Bazel 8.4.2; preparation requires network):

    for arch in arm64 amd64; do
      docker build --platform "linux/$arch" \
        -f testdata/toolchains/linux-cpp.Dockerfile -t "bao-cpp-gcc:$arch" .
      docker build --platform "linux/$arch" \
        -f testdata/toolchains/linux-cpp-clang.Dockerfile -t "bao-cpp-clang:$arch" .
      bazel run //:verify -- -suite cpp -target "linux/$arch" \
        -cxx g++ -image "bao-cpp-gcc:$arch"
      bazel run //:verify -- -suite cpp -target "linux/$arch" \
        -cxx clang++ -image "bao-cpp-clang:$arch"
    done

Producer flags were -std=c++20 -O2 -g -fPIC -fno-omit-frame-pointer -pthread,
plus -mno-outline-atomics and GCC -mtls-dialect=desc on arm64, or
-march=x86-64 -mtune=generic on amd64. Scalar C controls used -std=gnu11 -x c:
strict c11 hides usleep in glibc and failed the original compile control, so
that failure was corrected rather than ignored. GCC outline atomics were
disabled on arm64 because their private static libgcc helpers are outside the
dynamic system-export profile. The ARM TLSDESC recognizer now accepts a checked
matching LDR/BLR resolver register instead of assuming x1; GCC also emits x2/x3.
Tests reject mismatched registers, wrong bases and nonconsecutive sequences.

Final compact results and logs are under
.work/results/cpp-linux-{gcc,clang}-{arm64,amd64}-final. All five independent
ordinary C++ executable controls passed in each run. Fresh Go consumers used
CGO_ENABLED=0, invalid native compiler paths and offline module resolution
after checksum-verified purego setup, and ran read-only/network-disabled at
GOMAXPROCS=1 and 4. Each typed consumer had no purego module dependency; native
source debug sections were stripped while runtime unwind data was retained.
Source/archive hashes, compiler flags, image identities, executable hashes and
native section-alignment audits are recorded. The full fixture source hash is
32da9c0d0b0a2e560ce52a16811b42c5e732a15b4a2e2555859ab657b08ca62e.

Meaningful negative controls omitted unwind registration (native termination),
constructor calls (native-state failure), caller-thread TLS finalization and
explicit static finalization (their respective state-check failures). Each
required nonzero exit and no PASS marker. Ordinary C++ return-from-main controls
ran their static finalizers/exit callback; the Go exit controls omitted those
markers. Explicit finalization ran static destructors once in 3/2/1 order,
and a repeated call remained idempotent. Scalar C ABI controls independently
passed integer/FP register exhaustion, mixed/narrow stack arguments, pointer
results, uint32 extension, TLS and Go scheduler-progress checks on all four
compiler/architecture combinations.

Linux uses Bao's existing private image DSO identity, not the Darwin producer
adapter. The portable exit observer directly uses __cxa_atexit on Linux because
glibc's atexit wrapper is supplied by libc_nonshared.a rather than its dynamic
symbol table. The imported-data control uses glibc's global __environ definition
instead of its weak environ alias, which the ordinary GNU native link control
rejected for this absolute relocation. Neither workaround removes the lifecycle
checks. The native control resolves libstdc++ and libgcc_s from /usr/local/lib64;
the translator's symbol lookup indexes the image's distribution shared-library
exports. Symbol-version equivalence across other runtime versions is unverified.
The verifier also records native-control ldd and translated-Go readelf -d
diagnostics. These commands were checked on both architectures after adding
them; the four complete runs above preceded that diagnostic-only addition.
ldd trace mode on the emulated Go ELF exited 139, although direct execution
passed, so it is not used as a required Go-executable runtime check.

The existing Linux arm64 typed C/Rust suite passed fresh:
`bazel run //:verify -- -suite bindings -target linux/arm64`, results under
.work/results/cpp-linux-rust-arm64-regression. This reran optimized-debug scalar
C and Rust 1.99.1 std consumers, caught panic/RAII cleanup, eight native threads,
nine TLS destructors and stripping checks. The shared C++ source changes also
passed the documented Darwin suites on native Arm and Rosetta amd64, including
signing checks, under .work/results/cpp-darwin-{arm64,amd64}-portable. Their
CHECKED_WITH_LIMITATIONS status preserves the prior Darwin compact-exception
metadata and native TLS-alignment boundaries; Linux success does not erase them.

Source CI now has distinct Linux arm64 and amd64 jobs, each testing GCC and
Clang on a matching native hosted runner. Packaged-release checks likewise use
both Linux architectures and the selected packaged CLI. Exact CI result keys
include the new suite identity; its architecture-isolation unit test passed.
Hosted workflows were edited and linted, not dispatched or claimed as executed.
All nine Bazel unit targets passed freshly, source builds and go vet ./... passed,
and actionlint 1.7.12, shell syntax and git diff --check passed. No commit, push,
workflow dispatch or publication was performed. Scratch artifacts remain in
ignored .work/ and all earlier journal entries remain intact.

## 2026-11-08: C++ on loong64/ppc64le, gated by the Rust examples

Extended the maintained Linux C++ verifier to loong64 and ppc64le ELFv2. The
cross compiler and Bao producer run on the arm64 Linux Docker VM; ordinary
C++ controls and translated Go consumers run explicitly through QEMU with
-L /usr/<target-triple>. This separates producer-image architecture from guest
architecture and records the emulator version. Both existing cross backends
handled the new C++ inputs without further translator or native-helper changes.

The user required the Rust examples to gate this work. Source CI and packaged
release checks now require the independent Rust std runtime suite and typed
C/Rust binding suite to pass for each target, in the same cross image, before
running either C++ compiler. A failed Rust command prevents a successful job
and release publication. Standalone -suite cpp still measures C++ only; it
does not stand in for those separate mandatory Rust gates.

The maintained linux-cross.Dockerfile retains Rust 1.99.1, both installed Rust
standard-library targets and QEMU 10.0.13. It adds matching GCC cross C++
compilers (14.2.0-19cross1) and Clang 19.1.7 (1:19.1.7-3+b1), and fixes all
APT resolution to snapshot.debian.org at 20261108T000000Z. Target glibc sysroot
packages are 2.41-11cross1, libstdc++ is 14.2.0-19cross1, binutils is 2.44-3,
and QEMU is 1:10.0.13+ds-0+deb13u1. The actual ARM image used for every gate was
sha256:65eb3617183d17bb3d73b83ff220cf3f9336ef5b061d87d0d949eb85b68ebb7f.
The Dockerfile's original pinned Rust base digest is unchanged.

Local checks used macOS 26.5.2 arm64, a native aarch64 Colima Linux VM, Bazel
8.4.2 and stock Go 1.26.10. Both Rust runtime gates and both typed-binding gates
passed freshly in this image before launching C++ verification. They exercised
actual guest panic unwinding with two RAII drops, eight Rust threads, nine TLS
destructors, later pthread cleanup, constructors, data fixups, alignment and
libc callbacks at GOMAXPROCS=1/4. Removing unwind registration still linked and
then failed as expected. PowerPC's full VSX/TOC preservation and missing-register
restoration negative controls also passed. Typed C/Rust checks retained native
unwind metadata after source debug stripping and required no purego module.

GCC and Clang then passed all five C++ cases on both architectures: caught
exception/RAII unwinding, initialized/zero/128-byte TLS and nine destructors,
static construction, explicit reverse-order static destruction, and the complete
runtime counterpart including later pthread cleanup. All twenty ordinary C++
controls passed independently. Each Bao case passed both runtime registration
and DWARF-inferred assembly bindings, with CGO_ENABLED=0 and GOMAXPROCS=1/4.
Negative controls for FDE registration, constructors, TLS finalization and static
finalization failed their expected checks without a PASS marker. Additional
scalar ABI controls passed integer/FP spills, mixed/narrow arguments, pointers,
uint32 extension, TLS and Go scheduler progress for all four compiler/target
combinations. Input/source hashes, section alignment, no-RWX checks, debug
stripping and executable/image hashes are recorded in the compact results.

Cross producer flags were -std=c++20 -O2 -g -fPIC -fno-omit-frame-pointer -pthread.
GCC uses <target-triple>-g++; Clang uses --target=<target-triple>
--gcc-toolchain=/usr -stdlib=libstdc++, selecting the matching cross libstdc++.
No extra --sysroot or manually supplied header/linker paths were needed for
Clang. GNU target ld combines the archive and the Bao sysroot is
/usr/loongarch64-linux-gnu or /usr/powerpc64le-linux-gnu. Compilation/execution
containers disable networking; execution mounts are read-only with invalid
native compiler paths. Consumers do not extract/load an application DSO.

Reproduction from Bao (build preparation needs network):

    docker build --platform linux/arm64 -f testdata/toolchains/linux-cross.Dockerfile \
      -t bao-cpp-cross:20261108 .
    for arch in loong64 ppc64le; do
      bazel run //:verify -- -suite linux-cross -target "linux/$arch" -image bao-cpp-cross:20261108
      bazel run //:verify -- -suite bindings -target "linux/$arch" -image bao-cpp-cross:20261108
      for cxx in g++ clang++; do
        bazel run //:verify -- -suite cpp -target "linux/$arch" -cxx "$cxx" -image bao-cpp-cross:20261108
      done
    done

Results/logs are under .work/results/cpp-cross-rust-{runtime,bindings}-{loong64,ppc64le}
and .work/results/cpp-cross-{gcc,clang}-{loong64,ppc64le}; independent ordinary
control results are under .work/cpp-cross/{loong64,ppc64le}-{gcc,clang}.
These are successful linkage and actual QEMU 10.0.13 guest execution, not
physical LoongArch/PowerPC hardware tests. The existing experimental status,
ELFv2-only PowerPC ABI, checked GD/LD TLS forms and single-image/process-lifetime
boundaries remain. Explicit TLS/static finalization is required, exceptions
stay inside C++, and libc++/LLVM libunwind and arbitrary TLS/DSO models remain
unverified or rejected. The prior arm64/amd64 results are unchanged historical
evidence; this entry extends the C++ matrix to the two additional profiles.

All nine Bazel unit targets passed freshly. The verifier built successfully,
actionlint 1.7.12, shell syntax and git diff --check passed. CI/release YAML was
updated and linted; no hosted workflow was dispatched or claimed as executed.
No commit, push or publication was performed. No earlier journal entry or
unrelated user edit was rewritten.

## 2026-11-08: Reuse source CI and remove duplicate release test suites

The user observed duplicate CI/release execution and ineffective result reuse,
then requested invoking the CI part from release. Release already used the
reusable ci.yml, but also repeated unit and full native integration suites in
its build/platform jobs. The standalone branch CI and release's called CI also
started concurrently on a cold result cache. Downloaded logs from successful
source run 42458725026 and release run 42458725002 for commit
785cc5d40b633f39dfbc8d60ef1ce6e86fe07ad7 demonstrate identical result keys:
Darwin arm64 restored at 07:25:23 UTC in source CI and 07:25:24 in release CI,
both before either run saved success. These were concurrent cold misses, not
different content keys. Both workflows eventually succeeded and publish was
skipped. This supersedes earlier statements that this source's hosted CI had
not run, while not claiming the refactored workflow below has run on GitHub.
Raw logs are .work/ci-cache-{source,release}-hosted.log.

Kept ci.yml as release's sole full-test gate. Added ci/await-source.sh and a
small read-only coordination job before the reusable call. It waits for the
matching default-branch push CI for the exact candidate commit to finish and
populate its cache, accounting for a short workflow-creation race. A failed,
cancelled, mismatched or timed-out source run fails the coordination step. No
matching branch run falls back to normal reusable CI after the grace period.
API errors fail closed. The helper only queries the constrained CI workflow,
candidate SHA, default branch and push event; it does not dispatch or alter runs.

A successful source run is not itself treated as an exact cache hit. Each
called CI runner still computes and validates its original Git-tree/suite/
runner-image key, with the existing bounded success-record parsing and trusted
ref restrictions. Missing/evicted records, changed image versions and unknown
runner identities continue to execute fresh checks. GitHub allows tag runs to
restore default-branch caches, while sibling refs remain isolated:
https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching.
Read-only cache inventory confirmed the matching keys had been saved on main.
The live completed-run lookup returned the expected source run; no new hosted
workflow was dispatched to demonstrate the revised cache-hit path.

Removed repeated unit, Rust/framework, C++, binding and signature suites from
release build/platform jobs. Source CI still includes all of them, including
the same-image Rust runtime/typed-binding gates before cross C++ checks. This
supersedes the preceding C++ entries' choice to rerun those full suites against
packaged CLIs. Release continues to require every reusable CI job, its archive
checksums, metadata and attestation, and all fresh packaged smoke checks before
publication. It does not run full integration a second time after accepting a
validated source CI result.

Added -suite release-smoke and testdata/release_smoke.c for fresh selected-CLI
coverage. The selected executable itself builds a native archive into typed
bindings, then a stock Go 1.26.10 consumer links with CGO_ENABLED=0 and executes
the native constructor, C call, initialized TLS and explicit cleanup. Exactly
one native TLS block must be freed. The suite records selected-CLI, fixture and
consumer hashes and has no purego module dependency. It checks the CLI machine
matches the selected target and never rebuilds a substitute. For cross Linux,
both the LoongArch/PowerPC CLI and consumer execute under explicit QEMU -L,
with an explicit target -ld to avoid the emulated CLI selecting the host's ld.
Consumer containers are read-only/network-disabled with invalid compiler paths.
Darwin additionally signs the consumer ad hoc with Hardened Runtime options,
verifies the signature strictly and runs it again. Full exception, destructor,
register-preservation and negative-control coverage remains in source CI.

Verification used macOS 26.5.2 arm64, SDK 26.5/Apple Clang 21, Bazel 8.4.2,
Go 1.26.10, native arm64 Colima Docker, GCC 14.4 native compiler images and the
maintained GCC 14.2/QEMU 10.0.13 cross image. Local amd64 Linux execution used
QEMU 7.0.0 and Darwin amd64 used Rosetta. No physical LoongArch/PowerPC execution
is claimed. Unit tests with a fake read-only gh executable cover running-to-
success, delayed creation, no-run fallback, failure/cancellation, timeout,
foreign commit/branch/URL, unknown status and API errors. The existing cache
identity/corruption/dirty-source controls remain intact and passed.

Built all six distribution targets, then exercised real archives with:

    env -u GOROOT BAZEL="$PWD/.work/tools/bazel" \
      BAO_BAZEL_ROOT="$PWD/.work/bazel-root" \
      BAO_RELEASE_VERSION=v0.0.0 \
      BAO_RELEASE_COMMIT=0000000000000000000000000000000000000000 \
      SOURCE_DATE_EPOCH=1794110194 \
      bash release/build.sh .work/release-refactor-dist

These are local test artifacts built from the working tree with deliberately
all-zero commit metadata, not publishable source attestations. All seven
SHA256SUMS entries passed. Extracted all six archives and ran:

    bazel run //:verify -- -suite release-smoke -target <os>/<arch> \
      -bao "$PWD/.work/release-refactor-extracted/bao_v0.0.0_<os>_<arch>/bao" \
      -image <matching-compiler-image>

Omit -image on Darwin; native Linux used bao-smoke-gcc:arm64/amd64 from the
pinned GCC Dockerfile, and cross Linux used bao-smoke-cross:20261108 from the
maintained cross Dockerfile. Every extracted-archive smoke passed, with records
under .work/results/release-refactor-archive-<os>-<arch>. Supplying the arm64 CLI
for a loong64 smoke failed before translation with the required selected-target
error. All nine Bazel targets passed freshly via ci/check.sh unit, builds and
go vet ./... passed, and actionlint 1.7.12, shell syntax and git diff --check
passed. No commit, push, workflow dispatch or publication was performed.

## 2026-11-08: Experimental Windows COFF and real MSVC under Wine

The user requested Windows amd64/arm64 support using Sable's strategy, separate
VC++, Clang and MinGW checks, and actual downloaded Microsoft tools under Wine.
Read Sable at c171bd8596481864a103bbb3269e36cb98dba5e1: its local Wine aid and
native Windows CI are useful validation precedents, but its cgo/external-linker
implementation does not establish Bao's CGO_ENABLED=0 behavior. Kept Bao's
internal-linking requirement and added an independent bounded COFF backend.

The public pecoff package parses ordinary amd64/ARM64 COFF with debug/pe, selects
archive members by exported-function roots and undefined-reference closure,
namespaces native globals, strips debug information without changing the source,
and returns import, initializer, alignment and unwind plans. The CLI builds
Windows packages without a native partial linker and rejects -ld on this path.
inspect reports structural COFF object/archive information; targets and doctor
describe the experimental profile. Windows SDK/sysroot flags are rejected.
DLL imports use private IAT symbols and explicit function tail stubs. Additional
system DLL function mappings require -windows-import Function=system.dll.

Original fixed-signature assembly uses Win64's ordinal register slots, 32-byte
shadow space and stack arguments, or Windows ARM64's fixed scalar register
banks. Go's Windows runtime.cgocall supplies the system-stack transition without
a fakecgo bootstrap. Explicit manifests and runtime PureGo registration both
work; optimized GNU-flavor Clang COFF with DWARF can infer signatures before
stripping. CodeView emitted by MSVC/clang-cl is deliberately not interpreted as
DWARF; those fixtures use independently maintained signature manifests.

Several real compiler/linker failures shaped this implementation:

* Bare Go dynamic imports did not satisfy __imp_ relocations. Naming the IAT
  cell itself privately avoids unresolved references and an external-linker
  fallback. No consumer C compiler participates in the successful builds.
* On amd64, registering a dynamic function table for code inside Go's PE image
  did not make RtlLookupFunctionEntry find it: the image's static exception
  directory takes precedence. Keeping canonical .pdata/.xdata lets stock Go
  merge the native records. ARM64 retains image-relative records in private
  sections and registers them with RtlAddFunctionTable.
* Freestanding Clang requires explicit -funwind-tables for these nonleaf
  fixtures. Omitting it did not provide meaningful unwind-lookup evidence.
  MSVC fragments .pdata/.xdata and repeats section names/COMDAT associations;
  the backend merges SEH fragments, preserves symbol/relocation offsets, and
  makes other selected sections private after rejecting duplicate definitions.
* MSVC has decorated local symbols, REL32_1..5 addends, .chks64/.voltbl metadata,
  and @comp.id/@vol.md absolute metadata symbols which stock Go cannot load as
  native data. These are normalized or stripped explicitly; @feat.00 remains
  recognizable to Go. Keeping debug payloads still removes incompatible
  compiler identity symbols. Data alignment is checked at actual runtime
  addresses; end padding supports Go's size-inferred alignment up to 32 bytes.
  Text alignment beyond 16 and data alignment beyond 32 fail explicitly.
* MSVC 17.14+ outlines ARM64 atomics by default, introducing CRT helpers such
  as _InterlockedExchange. The no-CRT fixture explicitly compiles with
  /forceInterlockedFunctions-. This is not implicit CRT support. Microsoft's
  explanation: https://devblogs.microsoft.com/cppblog/introducing-the-forceinterlockedfunctions-switch-for-arm64/.

Added examples/windows_runtime: independent Cargo no_std staticlib with a real
atomic RAII drop and Win32 call, C initialized data/constructor/native unwind
lookup, C++ static initialization and normal-scope destruction, scalar ABI
fixtures and unsupported TLS/throw-catch inputs. These do not exercise native
TLS, full Rust std, exception propagation or process finalization successfully.
The tests require explicit rejection of those boundary fixtures without an
output package. Also reject weak externals, common symbols, duplicate selected
global definitions, unsupported initializer families/priorities, malformed
initializer pointer tables and unsupported relocations. MinGW GCC -m32 really
produces i386 COFF, which must fail with the Windows/386 unsupported error.

Downloaded Microsoft packages through HTTPS installer catalogs into ignored
.work/msvc, extracted VSIX ZIP payloads with a scratch standard-library Go
program, and retained the original packages and Microsoft notices/license pages.
No Python was used to download, extract, translate or test. The msvc-wine Python
script was read as reference only. This is a local toolchain installation, not
a Bao-distributed compiler or SDK. Build Tools license URLs from the catalogs:
https://go.microsoft.com/fwlink/?LinkId=2179911 (2022) and
https://go.microsoft.com/fwlink/?LinkId=2327714 (2026).

Download trust limitation: the VS 18 stable channel advertised a catalog of
31,256,199 bytes with SHA-256 6feafaf09375b7a7534a79845739c8af4a61041fa2cf4b2d86b56a764c734b7f,
but the official HTTPS URL repeatedly delivered 18,407,518 bytes with SHA-256
417b8d3fee577bdb0e192835692446de51b4626526e4b555162fd9c2fca7dff1.
Whitespace/line-ending reconstruction did not resolve this mismatch. The
compiler payloads were checked against the hashes in that downloaded HTTPS
catalog, but this is not a validated channel-to-catalog hash chain or an
Authenticode/signing check. No automatic catalog downloader that silently
accepts the mismatch was added to Bao. Raw catalogs/headers remain in
.work/windows-probe. The production compiler payload checksums are:

    Microsoft.VC.14.44.17.14.Tools.HostX64.TargetX64.base.vsix
      f4ad3cee4ef18e9f36382399261de27be6910ab3467178d7e687377ec841306d
    Microsoft.VC.14.44.17.14.Tools.HostX64.TargetARM64.base.vsix
      ea6756748c60943b99235806bb74b8d878efe5d7ab1194fd3d17213df60c2d91
    Microsoft.VC.14.44.17.14.CRT.Headers.base.vsix
      852382a9aa73502b7849c1bcadfb603ba7175c4e8b60e6aba03c7de711d4ece5

English compiler-resource payloads were also hash-checked. A preliminary
19.52.36815 PREVIEW compiler was run and its ARM64 suite passed, but the final
production matrix below uses 19.44.35229 (installed directory 14.44.35207).
The user's visible vctip.exe error dialog came from the Microsoft helper under
Wine. Renamed only this task's extracted vctip.exe copies to vctip.exe.disabled;
this matches the upstream workaround at
https://github.com/mstorsjo/msvc-wine/blob/master/install.sh#L92-L97.
ci/msvc-wine.sh now refuses to launch an installation with that helper enabled,
then adapts Unix source/output/include paths without mutating the installation.
No successful test result is inferred from a crashed compiler-helper dialog.

Final verification environment: macOS 26.5.2 arm64, Apple Clang 21.0.0
(clang-2100.1.1.101), MSVC 19.44.35229 x64-hosted x64/ARM64 compilers,
MinGW-w64 GCC/G++ 16.1.0, Rust 1.99.1, Go 1.26.10 and Bazel 8.4.2.
Windows amd64 executables ran through Wine 11.21 on Apple Silicon/Rosetta.
Windows ARM64 executables ran in native arm64 Colima Linux with Wine
10.0~repack-6, from the GCC image pinned at
sha256:2bafb163aaa91eef7856f17ff0abf69144ebe3218a4eea75c043bb3043b9ecfa
and Debian snapshot 20261108T000000Z. These are Wine execution results, not
native Windows execution. The task-owned image-hold container was removed;
unrelated containers, images and installations were preserved.

Seven final fresh producer/consumer legs passed: Clang GNU and clang-cl on both
architectures, real MSVC on both architectures, and MinGW GCC/G++ on amd64.
Each compiled the changed native inputs and built CGO_ENABLED=0 consumers at
GOMAXPROCS=1 and 4. Typed modes checked integer/FP/mixed/narrow register and
stack arguments, pointers, return values and scheduler progress during a native
blocking call. Runtime registration checked integer C/C++ calls. Every leg also
built and executed the Cargo no_std fixture. Disabling constructors must still
link and then fail; disabling ARM64 table registration or removing amd64
exception-directory participation must still link and fail native lookup.
Unit tests also check section/symbol remapping, SEH merge/addends, source-byte
immutability, archive dependency selection and duplicate-definition rejection.

Reproduction for the real MSVC x64 leg (substitute the downloaded installation
and an available arch-neutral ar; ci/msvc-wine.sh requires the helper rename):

    export MSVC_TOOLS="$PWD/.work/msvc/root/VC/Tools/MSVC/14.44.35207"
    export MSVC_ARCH=x64
    export WINE="$PWD/.work/tools/wine/Wine Devel.app/Contents/Resources/wine/bin/wine"
    export WINEPREFIX="$PWD/.work/windows-wine/prefix-amd64"
    env -u GOROOT .work/tools/bazel --output_user_root="$PWD/.work/bazel-root" \
      run //:verify -- -suite windows -target windows/amd64 \
      -windows-driver msvc -windows-cc "$PWD/ci/msvc-wine.sh" \
      -windows-cxx "$PWD/ci/msvc-wine.sh" -windows-ar x86_64-w64-mingw32-ar \
      -windows-runner "$PWD/.work/windows-wine/run-amd64.sh"

ARM64 uses MSVC_ARCH=arm64, windows/arm64 and the scratch Docker Wine ARM64
runner. Clang/clang-cl use -windows-driver clang or clang-cl and host clang/
clang++; MinGW uses -windows-driver mingw and x86_64-w64-mingw32-gcc/g++.
Compact final records and logs are .work/results/windows-<arch>-<driver>-final.
For example, original MSVC x64/ARM64 archives have SHA-256
66f8a0393b567bfd2ba329b87103396100716ed8f59120d72f428f735403f633 and
07d21055cd757345deb632996cd3387ac4b36ef8f5546ef665d0fc7ff50492e6.

All ten Bazel unit targets passed freshly; go vet ./..., actionlint 1.7.12,
shell syntax and diff whitespace checks passed. The shared scalar fixture's
Darwin arm64 binding suite passed freshly. Linux arm64 initially completed its
C checks in the GCC/Wine image, then stopped because rustc was absent: that
attempt was not a suite pass. Restored the pinned Rust image
sha256:f2c004e3d2d8b547e8cf7ffbc29205385f4e71d23e53e4e383065db5e9f822cd
and reran -suite bindings -target linux/arm64 completely. Native Linux C and
Rust execution passed, including caught panic, two RAII drops, eight threads,
nine TLS destructor calls, zero live TLS blocks and stripped-debug negative
controls. Records: .work/results/windows-regression-darwin-bindings and
.work/results/windows-regression-linux-bindings-complete.

Source CI now has separate native Windows amd64/arm64 compiler gates using the
matching VC developer environment, pinned Go setup and Rust component; x64 also
requires the real MinGW leg. These participate in the existing exact source/
suite/runner-image result cache and reusable release CI gate. The new native
Windows jobs have not run or been dispatched locally, so all Windows support
remains experimental. Release archives still cover six Darwin/Linux CLI hosts;
Windows CLI source builds are distinct from publishing Windows distributions.
Full Rust std, CRT/TLS/finalizer support and C++ exception execution on Windows
remain unsupported. No commit, push, workflow dispatch or publication occurred.

Final CLI checks also cross-compiled cmd/bao with CGO_ENABLED=0 for both
windows/amd64 and windows/arm64 using Go 1.26.10; file identified PE32+
x86-64 and AArch64 executables respectively. This establishes compilation,
not native Windows execution of those CLIs. COFF inspect was exercised against
the real MSVC archive with its absolute scratch path. The Wine helper guard's
negative control used a disposable installation containing only a vctip.exe
sentinel and WINE=/bao-must-not-launch: it exited 2 before starting Wine.

## 2026-11-08: Native Windows CI integration clarification

The user clarified that CI should use native Windows VMs, while Wine remains a
local aid. No MSVC downloader, Wine job or Wine-specific vctip workaround was
added to hosted CI. Confirmed the existing native matrix uses windows-2025
(amd64) and windows-11-vs2026-arm (ARM64), with installed Visual Studio/LLVM,
Go 1.26.10 and Rust 1.99.1. Native VC developer environments are selected with
vswhere/VsDevCmd for the matching host/target architecture. Both jobs run the
Clang, clang-cl and actual cl.exe profiles; amd64 also runs MinGW GCC/G++ and
the real 32-bit object rejection control. Executables run directly with no
-windows-runner option. Native checks retain constructors, unwind lookup and
negative controls, scalar ABI, runtime registration and Cargo no_std coverage.
The existing exact source-tree/suite/runner-image cache covers both native jobs,
and release requires their reusable source CI result.

Review found a native Windows portability bug: os.Environ commonly supplies
Path, while the verifier inserted PATH into a case-sensitive map. Iterating
that map could unpredictably discard the VC/Cargo search paths in child
processes. Canonicalize Windows environment keys before applying overrides;
preserve Unix case sensitivity. Added a regression test with mixed-case Path,
GoRoot and SystemRoot, included it in both Bazel's test suite and native CI,
and added an explicit native Windows Go host/architecture check in ci/check.sh.
The runner labels and installed compiler inventories were verified against
https://docs.github.com/en/actions/reference/runners/github-hosted-runners and
https://github.com/actions/runner-images/blob/main/images/windows/Windows11-VS2026-Arm64-Readme.md.
Hosted execution is still pending; checking configuration does not establish a
passed native Windows run. No commit, push or workflow dispatch was authorized.

Local verification on macOS arm64 with Go 1.26.10/Bazel 8.4.2: all eleven
unit targets passed freshly, including the Windows environment regression;
go vet ./..., actionlint 1.7.12, shell syntax and git diff --check passed.
The verifier's test binary also compiled for windows/arm64 with CGO_ENABLED=0;
it was not executed on Windows here. Logs are .work/windows-native-ci-*.log.

## 2026-11-08: Windows per-platform documentation

Added a Windows amd64/ARM64 subsection under README's Per-platform details,
alongside Darwin and Linux. It describes COFF archive selection, IAT imports,
Windows ABI adapters/runtime transitions, initializer and unwind handling,
DWARF versus CodeView, and the experimental runtime boundaries. Linked the
existing Windows producer section for commands and full scope. Preserved the
distinction between local Wine evidence and pending native Windows VM results.
Checked the description against pecoff, the Windows generator, binding adapters
and CI configuration; documentation-only changes were checked with
git diff --check and the local heading/link target. No execution test was run
for this documentation change.

## 2026-11-08: Fix native Windows CI developer-shell quoting

Investigated the actual failure reported at
https://github.com/moriyoshi/bao/actions/runs/42470298292/job/128699252660.
The linked amd64 job ran source f9e2cd3d43aa104ebfb821187fb81e150c21f628
on Windows Server 2025 10.0.26100, runner image windows-2025-vs2026
20261103.298.1, with Go 1.26.10 setup successful. It failed in
ci/windows-env.ps1 before Execute CI: PowerShell's native argument binding
re-quoted the already quoted cmd.exe command, which tried to execute
'""C:\Program' instead of the Visual Studio batch file. The ARM64 job
128700963214 in the same run reproduced that setup failure. No native
compilation, linkage or runtime suite passed in these jobs. This supersedes
earlier entries saying the new Windows jobs had not run; the jobs ran, but
their compiler/runtime gates were never reached. Raw downloaded logs remain
.work/windows-ci-failure-job.log and .work/windows-ci-arm64-failure.log.

Replaced the manually constructed cmd.exe/VsDevCmd command with direct
PowerShell invocation of Microsoft's Launch-VsDevShell.ps1 using explicit
-Arch, -HostArch and -SkipAutomaticLocation. This avoids the failing native
command-line quoting boundary and keeps the workspace current directory.
Installation discovery still uses vswhere and the target VC component;
failed discovery or missing Developer PowerShell stops setup. The next step
receives only the existing PATH/INCLUDE/LIB/LIBPATH/toolset/SDK allowlist via
GITHUB_ENV, rather than a full environment dump. Microsoft's recommended
automation entry point and flags are documented at
https://learn.microsoft.com/en-us/visualstudio/ide/reference/command-prompt-powershell?view=vs-2022.

Added ci/windows-env-test.ps1 and run it before actual initialization in both
native Windows CI jobs. The dependency-free fixture invokes the real Bao
setup script against a mock developer-shell script in a Program Files-style
path containing spaces and parentheses. It checks amd64 and ARM64 host/target
arguments, suppression of automatic location changes, propagation of tool
paths/INCLUDE, and exclusion of an unrelated environment variable from the
export. A throwing developer shell must fail without creating GITHUB_ENV.
The explicit InstallationPath parameter is used to isolate this fixture;
normal CI continues to discover the installed Visual Studio toolset.

Local verification used official portable PowerShell 7.6.9 on macOS arm64.
The GitHub release download returned 504 repeatedly, so fetched the identical
asset through its official API endpoint, asset 675638480, and checked SHA-256
a1c7e98ac403da4be5ba75c1c5855af272de7787a91d478c4267466fe58fc1af
before extraction under ignored .work/tools/powershell. Command:

    .work/tools/powershell/pwsh -NoLogo -NoProfile -NonInteractive \
      -File ci/windows-env-test.ps1

All fixture checks passed (log .work/windows-env-regression.log).
actionlint 1.7.12 and git diff --check passed. This is actual PowerShell
fixture execution on macOS, not native Visual Studio initialization or
Windows runtime execution. The fix has not been pushed or rerun on hosted
Windows. README now states that successful native compiler/runtime validation
is pending instead of incorrectly saying no Windows job has run. No Go/native
translator inputs changed, and no unrelated runtime suites were rerun.

## 2026-11-08: README FAQ

Added a shared FAQ and an introductory navigation link. The answers cover
consumer toolchains, native-call transitions, optional purego, dynamic system
libraries, input and platform boundaries, cross-building, Darwin's ELF object
containers, and opt-in signature verification. Each answer links to the detailed
workflow or support profile. Checked these summaries against the current README
and binding generator; no new runtime or platform support is claimed. Preserved
the existing Windows documentation edits and all earlier journal entries.

Verification on Darwin arm64 with Python 3.14.6:
`python3 .work/readme-faq/check.py` passed, checking all 14 FAQ heading links,
the navigation target, balanced code fences, unchanged README content outside
the additions, and the unchanged prior journal prefix.
`git diff --check -- README.md JOURNAL.md` passed. Snapshots and the checker
remain in ignored `.work/readme-faq/`. This documentation-only change ran no
compilation, linkage, native/emulated execution or signing checks.

## 2026-11-08: Bao name origin

Added the first FAQ entry explaining the name's two references: the steamed bun
and Baryon Acoustic Oscillations (BAO), as confirmed by the project author.
Verification on Darwin arm64: `git diff --check -- README.md JOURNAL.md` passed.
This prose-only addition required no compilation, linkage, runtime or signing
checks.

## 2026-11-08: Cosmology parallels in the name FAQ

Expanded the Bao name FAQ with the requested analogies between the lasting
acoustic imprint and build-time translation, a cosmic standard ruler and
section alignment, and photon-baryon coupling and Go/native transitions.
Linked NASA's explanation of the physical phenomenon and described the
comparisons as analogies. Verification on Darwin arm64:
`git diff --check -- README.md JOURNAL.md` passed. No compilation, linkage,
runtime execution or signing checks were needed for this prose-only change.

## 2026-11-08: Preserve provenance bytes in Windows checkouts

Investigated both native Windows failures in run
https://github.com/moriyoshi/bao/actions/runs/42472424422:
amd64 job 128706116458 and ARM64 job 128706116402, source
fb2fcabffb3812af84e1dff050e07d0c58ab4fb7. Both successfully ran the
developer-shell regression fixture and Visual Studio 2026 Developer PowerShell
18.11.3, confirming the preceding quoting fix reached actual initialization.
The amd64 runner was Windows Server 2025 10.0.26100, image
windows-2025-vs2026 20261103.298.1; ARM64 was Windows 11 10.0.26200,
image windows-11-vs2026-arm64 20261101.203.1. Both installed Go 1.26.10
and Rust 1.99.1 and passed pecoff tests, then stopped in bindings at
TestCompilerFixtureProvenance and TestBundledBootstrapSourceProvenance.
Compiler/runtime integration suites were not reached. Raw logs are ignored
.work/windows-ci-128706116458.log and .work/windows-ci-128706116402.log.

Reproduced the failures on macOS arm64 by exporting the existing Git index
with Windows-style line-ending conversion, without modifying the index:

    mkdir -p .work/windows-checkout-before
    git -c core.autocrlf=true checkout-index --all \
      --prefix="$PWD/.work/windows-checkout-before/"

The exported Rust source and bundled bootstrap text had CRLF endings. For
example, infer.rs changed from SHA-256
612c255cb4ff82e0a1344abfe18121b8d96a2377a6537cc9f71fc8aa70dd4aec
to 89e430888a301c8f275a2062951ec1b795cba2d802a39db040e6ea4a6be23177.
Running the two provenance tests in that exported module failed as expected
(negative control, .work/windows-provenance-before.log).

Added .gitattributes with text=auto eol=lf for consistent text checkouts and
an explicit binary rule for *.bin fixtures. Existing provenance hashes and
byte-exact verification remain unchanged. Exported the same index again into
.work/windows-checkout-after with core.autocrlf=true while the new working-tree
attributes were active. Text and binary files in that export matched the
original checkout byte for byte. The existing provenance tests cover the
embedded sources and compiler fixtures without weakening the checks for
Windows or normalizing bytes during hashing.

Verification used the Bazel-downloaded Go 1.26.10 SDK on macOS arm64, with
GOROOT unset and CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off GOWORK=off.
From the before export, go test -count=1 -run
'^(TestCompilerFixtureProvenance|TestBundledBootstrapSourceProvenance)$'
./bindings failed both expected checks. From the after export,
go test -count=1 ./pecoff ./bindings ./cmd/bao-verify passed all three packages
(.work/windows-provenance-after.log). git diff --check passed. These are
native macOS Go test executions against simulated Windows checkouts; they
do not establish native Windows compiler/runtime success. No hosted workflow
was dispatched and no changes were committed or pushed.

## 2026-11-08: Windows dynamic CRT, compiler TLS, C++ exceptions and weak externals

Implemented the requested Windows amd64/ARM64 lifecycle features. This supersedes
the unsupported CRT/TLS/throw-catch/finalizer/weak-external boundaries recorded in
the earlier experimental Windows entry and README, within the dynamic release
CRT profile described below. The archive is still translated directly into
namespaced COFF .syso inputs for stock Go 1.26.10 with CGO_ENABLED=0: no native
partial linker, runtime extraction or consumer compiler was added.

The original authored pecoff/native/runtime.c is compiled ahead of time for
both architectures and selected into the archive closure only when needed.
It supplies per-image atexit/_onexit/__cxa_atexit lists, MSVC function-local
static epoch guards, native/compiler TLS services and thread-local destructors.
Windows loads the dynamic CRT DLLs normally. Generated Go initializes the
helper, sends TLS process-attach callbacks, runs sorted .CRT$XI C initializers
with a nonzero-return failure check, then runs .CRT$XC C++ constructors.
Shutdown() requires quiescent native callers, runs caller-thread TLS cleanup,
registered exits in reverse registration order, .CRT$XP/.CRT$XT terminators,
TLS process-detach callbacks, and releases its FLS key. It is idempotent.
Go process exit does not invoke this API. Native OS thread exits run FLS cleanup;
a Go caller uses LockOSThread and TLSFinalizeCurrentThread before releasing an
OS thread whose native TLS needs cleanup. Live/destroyed counters are exposed.

MSVC/Clang TLS sections are combined into a sorted, aligned template. Checked
amd64 GS:0x58 and ARM64 X18+0x58 array loads become register/flags-preserving
thunks to private FLS storage; section-relative offsets are applied at build
time, including external references to the helper's TLS guard/epoch symbols.
The private TLS index is zero in this private one-slot array. GCC's Windows
emulated TLS gets separately aligned blocks with the same FLS lifetime.
Template relocations, unrecognized accesses, alignment over 8192 and templates
over 64 MiB are explicit errors. Nonlocal TLS initialization/destruction and
lifecycle callbacks must not throw across the adapter boundary.

Two actual exception-linking issues required changes. Go's special .xdata
placement did not give every compiler RTTI/EH interior symbol an address,
producing an amd64 REL32 overflow to a symbol effectively at zero. Retain
native unwind/RTTI bytes as ordinary private data; canonical amd64 .pdata
still contributes to Go's PE exception directory. This corrects the earlier
claim that native .xdata must also remain canonical. A later independent TLS
address probe changed code layout and exposed a separate GCC amd64 issue:
GCC's cold .pdata contributions preceded its hot function record even though
the linked hot text came first. The linked PE table contained starts 0x1600,
0x1639, 0x1672 followed by 0x1580, and native unwind lookup failed. Earlier
intermediate passes depended on layout and are superseded. Go's loadpe/ld code
does not sort these records. Sort complete amd64 records by text section/value
before emission, preserving record labels and references/addends; reject
malformed or incomplete relocation triplets. A whole-PE assertion then found
another previously masked failure: Go marks native .pdata relocations weak,
and can replace an unused native function address with runtime.unreachableMethod.
An MSVC table contained that Go function at 0x18b60 before native code at 0x1740.
Added an ordinary data array with strong absolute references to every native
function-table relocation target and keep its address live at package init.
This also retains end labels and unwind payloads, and may retain otherwise
unused functions in a selected member. Added a hot/cold/reference-remapping
regression test and a whole-PE assertion in the verifier. The final executable's
entire static exception directory must have ordered starts and valid extents
before any positive example runs; a lucky runtime lookup is no longer sufficient.
ARM64 runtime-function records are merged across objects, sorted by final
function RVA, copied into
native process-heap storage and registered once with RtlAddFunctionTable.
An initial MSVC ARM64 exception probe timed out with per-object tables and
Wine's built-in CRT. The sorted merged table and matching Microsoft runtime
DLLs passed; this does not isolate a single cause for that initial timeout.

Exception imports include MSVC FH3/FH4 and GNU SEH C++ helpers. Fundamental GNU
RTTI objects also come from the matching C++ DLL; a separate int throw/catch
example checks this path in both LLVM-MinGW targets and MinGW GCC. GNU RTTI vtable
pointers are resolved in writable data before native initialization. MSVC's
type_info vftable is a static-library definition, not a vcruntime140 DLL export;
the authored helper provides its deleting-destructor slot. The generated
package depends on installed runtime DLLs, not bundled copies.
-windows-cxx-runtime libc++ selects LLVM-MinGW's libc++.dll/libunwind.dll;
the default GNU mapping uses libstdc++-6.dll/libgcc_s_seh-1.dll. Additional
supported function dependencies can use explicit -windows-import mappings.

COFF weak records implement NOLIBRARY, LIBRARY and ALIAS policies, with ordinary
strong-reference closure considered before fallback resolution. Strong selected
definitions win. /ALTERNATENAME fallbacks, /INCLUDE roots, release dynamic CRT
/DEFAULTLIB requests and matching /FAILIFMISMATCH records are interpreted.
Invalid/cyclic weak records and anti-dependency records remain errors. Missing
GNU weak function addresses stay null: absolute pointer relocations retain zero,
checked address materialization preserves flags, and unreachable direct calls
use a private null tail jump to avoid an out-of-range PC-relative link to zero.
An unused absolute-zero fallback is also removed when a strong definition wins.
Real weak_optional.c/weak_override.c controls return 42 without the definition
and 7 with a selected strong definition. MSVC C tentative/common definitions
coalesce to maximum size while initialized strong definitions take precedence.
BSS-only emitted objects are padded before the symbol table because Go's
debug/pe probes a 96-byte DOS header even for COFF.

Added independent lifecycle.c/lifecycle.cpp/exceptions.cpp/weak.c examples and
a signature manifest. They check C initialization before C++ construction,
CRT malloc/free, typed throw/catch/rethrow through two RAII frames, initialized
and zero TLS, a Go-side check of the actual 128-byte-aligned native TLS address,
eight OS-created threads, nine C++ TLS destructors, zero remaining TLS blocks,
TLS process/thread notifications, and global/function-local static finalization.
Shutdown runs the local static destructor, two explicit exits, global destructor,
pre-terminator and terminator exactly once in order 6/2/1/3/4/5. Negative controls
omit C initialization, native unwind registration/directory participation,
caller TLS finalization and shutdown; each links and then fails its intended
state check without a PASS marker. The alignment probe originally used the
reserved TLS binding prefix; renamed its Go binding AlignedAddress. Those
failed intermediate attempts are not counted as successful verification.

The full Windows verifier invokes these checks after the existing scalar ABI,
constructor/unwind, runtime-registration and Cargo no_std gates. It also checks
the real GNU null-weak and strong-override examples. Native CI continues to use
Windows VMs, never Wine. ci/windows-llvm.ps1 installs LLVM-MinGW release 20261104
with pinned release SHA-256 digests (x64 ZIP
552191b5754c49a5a20723276a6fc56541ea1922c4c50b7b669022333fc1b40f,
ARM64 ZIP 7d7f8387a8706639b0b47a629d6e23f8b3ef9acce67e9832b8cd4c5bb2816eab).
GNU Clang uses that matched compiler/runtime set; installed VC++/clang-cl and
actual MinGW-w64 GCC remain separate gates. No automated MSVC downloader or
MSVC redistribution was added to Bao.

Final local verification used macOS arm64, Go 1.26.10, Rust 1.99.1, MSVC
19.44.35229 for x64 and ARM64, Apple clang 21.0.0 for clang-cl, LLVM-MinGW
20261104 clang 23.1.5 for GNU Clang, and MinGW GCC/G++ 16.1.0 on amd64.
All seven compiler legs compiled fresh native inputs, linked fresh consumers
with CGO_ENABLED=0 and invalid CC/CXX paths, and executed at GOMAXPROCS=1 and 4.
The GNU legs additionally executed missing-weak/strong-override controls and
fundamental int exceptions with DLL-provided RTTI.
Logs and compact results for MSVC/clang-cl are
.work/results/windows-lifecycle-arm64-<driver>-v4 and
.work/results/windows-lifecycle-amd64-<driver>-v6; the GNU compiler legs with
the additional fundamental-type exception check are
.work/results/windows-lifecycle-<arch>-<driver>-v7;
all are labeled CHECKED_WITH_LIMITATIONS and Wine, not native Windows execution.
amd64 execution used Wine 11.21 on macOS/Rosetta. ARM64 used Wine
10.0~repack-6 in the task-owned arm64 Docker container, based on GCC image
sha256:2bafb163aaa91eef7856f17ff0abf69144ebe3218a4eea75c043bb3043b9ecfa
and Debian snapshot 20261108T000000Z. The image was restored after external
pruning and retained by an owned container during testing.

The GNU toolchain was downloaded from the official LLVM-MinGW release API and
its macOS universal tar.xz SHA-256 verified as
66cbd5178c4a71b0d473e68ede172f8eb7d15d023e67f39201d0a69e21f6bf3c.
For local MSVC exception execution, downloaded the matching official 14.44
runtime VSIX payloads and checked their catalog hashes: ARM64
fc8f37250188509818258582758a3b704810c77b6d25845486d583ea99d9aa1f,
x64 4aaf54db0bfc9435f7c3660e1a00237a4b556042bfeea64bde44c2e0194e6ee5.
They unpack to VC/Redist/MSVC/14.44.35112. Their DLL SHA-256 values are recorded
in each result.json. The prior installer catalog/channel hash-chain limitation
still applies: these checks are payload integrity against that HTTPS catalog,
not a new validated installer trust chain or Authenticode verification.
Original packages, licenses and notices remain under ignored .work/msvc.

Reproduction for the real MSVC amd64 leg (use the corresponding ARM64 runtime
directory, MSVC_ARCH=arm64, target and Wine runner for the ARM64 leg):

    export MSVC_TOOLS="$PWD/.work/msvc/root/VC/Tools/MSVC/14.44.35207"
    export MSVC_ARCH=x64
    export WINE="$PWD/.work/tools/wine/Wine Devel.app/Contents/Resources/wine/bin/wine"
    export WINEPREFIX="$PWD/.work/windows-wine/prefix-amd64"
    export WINEDLLOVERRIDES='vcruntime140=n,b;vcruntime140_1=n,b;winedbg.exe=d'
    bazel run //:verify -- -suite windows -target windows/amd64 \
      -windows-driver msvc -windows-cc "$PWD/ci/msvc-wine.sh" \
      -windows-cxx "$PWD/ci/msvc-wine.sh" -windows-ar x86_64-w64-mingw32-ar \
      -windows-dll-dir "$PWD/.work/msvc/root/VC/Redist/MSVC/14.44.35112/x64/Microsoft.VC143.CRT" \
      -windows-runner "$PWD/.work/windows-wine/run-amd64.sh"

For GNU Clang use -windows-driver clang, the LLVM-MinGW target-prefixed clang/
clang++ executables and that target's bin directory for -windows-dll-dir. For
MinGW GCC use -windows-driver mingw and its matching C++/unwind/pthread DLLs.
ci/windows-env.ps1 still selects the native installed VC environment in CI.
The vctip workaround remains limited to the disposable local compiler copy.

Native helper regeneration is available through bao-native -target windows/amd64
or windows/arm64. Both are built with clang -O2 -ffreestanding -fno-builtin
-fno-stack-protector -funwind-tables; ARM64 also uses -mno-outline-atomics.
Manifests retain compiler/version/flags and SHA-256 for source and object.
Source runtime.c SHA-256 is
d729b34769f5c286ec55c8f19db36a4de5b5ba5be69c1b79ffdd66569e6d31d3;
amd64 runtime.bin is 62f3cefa0821cc2ef5c9b74ded7e7cff00bafea815c09969aaa838175fe7596e;
ARM64 runtime.bin is b0128da7b19013a54c6fb713043d2cf6f203310e73856afe4117d0e152c4d1a5.
Generated lifecycle packages retain Bao's Apache-2.0 license and native-helper
notice. No third-party DLL is included in those packages. Documentation now
describes lifecycle APIs, compiler flags, runtime selection and the boundaries.

Retranslating all seven final native archives with the current CLI produced
byte-identical Go, assembly and COFF artifacts, including ARM64 after the
amd64-only sorting correction and the reserved Shutdown binding-name check.
The license/notice files were checked against the source license. This is an
artifact identity check, not reuse of an executable for changed native inputs.

All 11 Bazel unit targets passed with --nocache_test_results, including helper
provenance, TLS access validation, common storage, weak policies, null pointers,
cycles/indices and directive rejection. go vet ./..., actionlint 1.7.12,
PowerShell 7.6.9 parsing of windows-llvm.ps1, shell syntax and git diff --check
passed. The CLI cross-compiled for both Windows architectures; this is compilation,
not execution of those Windows CLI binaries. Native Windows VM runs, signing
and release publication were not performed. Static/debug CRTs, full Rust std,
duplicate selected COMDAT definitions, bigobj, ARM64EC, Windows/386 and arbitrary
unrecognized TLS models remain outside the profile. No changes were committed
or pushed. The earlier unrelated line-ending fix and existing user edits were
preserved. The task-owned Wine container/server were cleaned up after verification.

## 2026-11-08: Windows COFF COMDAT selection and multi-file C++ verification

Implemented COMDAT selection for the requested Windows amd64/ARM64 profile.
This supersedes the duplicate-selected-COMDAT exclusion in the preceding
Windows dynamic CRT entry. Previously Bao cleared COMDAT flags after archive
selection and rejected duplicate external definitions, so the earlier seven
compiler legs did not establish support for shared inline/template definitions.

pecoff/comdat.go reads section-definition auxiliary records before TLS layout,
SEH merging or symbol renaming. NODUPLICATES rejects extracted duplicates;
ANY retains the first selected contribution in archive order; SAME_SIZE checks
sizes; EXACT_MATCH compares bytes and relocation identities independently of
symbol-table indices; LARGEST chooses the largest selected contribution.
NEWEST uses the greatest ordinary COFF header timestamp, which the parser and
encoder now preserve. Equal-size/time choices retain archive order. These
policy choices have synthetic COFF unit coverage; the compiler examples cover
the policies their actual objects emit, rather than claiming native examples
for every policy. The format reference is Microsoft's
[PE/COFF specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#comdat-sections-object-only).

ASSOCIATIVE chains are validated for missing/non-COMDAT parents and cycles,
including chains subsequently discarded. Children follow their parent's
selection before .pdata/.xdata aggregation, CRT table collection or TLS layout.
References into discarded definitions become undefined externals naming the
winning definition. Referenced local/section symbols use winning-section
anchors with their symbol offsets retained. Associated metadata counterparts
are matched by parent, full section name and sibling occurrence; absent or
out-of-range counterparts are rejected when needed. Redirected section symbols
lose their section auxiliary records, and compaction remaps relocations and
weak-alias TagIndex references. Ordinary duplicate definitions and conflicting
COMDAT policies still fail. EXACT_MATCH conservatively rejects cross-contribution
local targets whose equivalence cannot be proved.

Archive extraction repeats from pristine object copies when the selected member
set grows. COMDAT selection is reapplied before scanning newly extracted members,
and DLL-import validation is deferred until extraction stabilizes. Discarded
copies therefore do not contribute their own unresolved imports, TLS storage or
associated initializers/unwind records. Already extracted archive members remain
selected, as in the existing archive closure. Selection considers extracted
members, not every unused alternative in the archive. Local MSVC leaders retain
object scope. GNU named .pdata$/ .xdata$ contributions without external leaders
use their full names; GCC private debug-frame COMDATs do not participate in
runtime definition selection. Mixed compiler/ABI archives were not verified.

Real MSVC ARM64 input exposed repeated function-scoped $LN labels within one
object. Go scopes locals by object, so these previously collapsed to one address
and generated duplicate function-table entries. Bao now gives local symbols,
including class-6 labels, identities based on object and symbol indices while
preserving section-symbol treatment. This corrected the real ARM64 function
table failure; the generated duplicate-entry guard was retained. Unit coverage
also checks local-label identity, nested associations, discarded unknown imports,
unextracted NODUPLICATES alternatives, exact-match relocation differences,
weak-alias compaction, and removal of losing unwind records before aggregation.

The maintained examples/windows_runtime/comdat.h, comdat_a.cpp and comdat_b.cpp
emit real duplicate inline functions, a template instantiation, vtables, inline
static objects/guards and compiler TLS. cmd/bao-verify/windowscomdat.go requires
actual duplicate external COMDAT symbols in both compiler outputs, then builds
and executes a fresh CGO_ENABLED=0 typed Go consumer. It checks five shared
addresses across translation units, two initializations, two RAII drops, typed
throw/catch, native unwind lookup and two finalizations after idempotent Shutdown.
The state is 202 before shutdown and 222 afterward. Positives run at
GOMAXPROCS=1 and 4. A separately built negative removes native unwind metadata
and must produce the expected COMDAT failure without a PASS marker. Lookup runs
before throwing so the negative does not attempt an invalid unwind. An early
negative that did throw without metadata hung under ARM64 Wine and was stopped;
that interrupted attempt is not a passing negative-control result.

This check is called by the existing Windows suite after its Rust and lifecycle
gates, so the native Windows CI jobs automatically require it for every compiler
leg. No CI workflow was dispatched here. The final seven full-suite executions
used newly compiled native objects and newly linked consumers, with invalid
consumer CC/CXX paths, and left input archive hashes unchanged. Each also passed
the earlier scalar ABI/scheduler, Cargo no_std, constructor, lifecycle, weak and
exception checks applicable to its driver. The amd64 harness checked the linked
PE exception-directory ordering. Results are CHECKED_WITH_LIMITATIONS, not native
Windows passes:

| Target | Producer | Duplicate external COMDAT symbols | Final COMDAT archive SHA-256 |
| --- | --- | ---: | --- |
| windows/amd64 | MSVC 19.44.35229 | 18 | 933b1fb09d50a2f59cca5703a907bb4e81fc8c948bf0301b11113235ad56e4f8 |
| windows/arm64 | MSVC 19.44.35229 | 18 | 81f0d1dbee2470fbc18f82f7112bdadf172bed15a13bef05d351bab659466814 |
| windows/amd64 | Apple clang-cl 21.0.0 | 15 | 93d7617190073d7f2f5a476ceb6b79b5c37a541affb0a25833f08b989bd20191 |
| windows/arm64 | Apple clang-cl 21.0.0 | 15 | 8782e50f2115c9466783e82d300a9a4c98dfc8ec4c6aacb012e492835766f2c7 |
| windows/amd64 | LLVM-MinGW Clang 23.1.5 | 15 | 20278e11392a51e7b1d9c1d769d8410392e0a138a05dcd5895182f049c2fbf00 |
| windows/arm64 | LLVM-MinGW Clang 23.1.5 | 15 | fe90431bda1aa2d1420749d7309a400e9fee136b1fc8c86f500f88b72e494e87 |
| windows/amd64 | MinGW-w64 GCC 16.1.0 | 16 | 3407c8c9de27d230792e190c0685cca484db2ac8c81c843bcf379308999d4af2 |

Execution environment was this macOS/arm64 host: amd64 used Wine 11.21 with
Rosetta; ARM64 used Wine 10.0 (Debian 10.0~repack-6) in the existing pinned
Linux arm64 Docker image. These are Windows-compatible Wine executions, not
native Windows VM runs. The MSVC ABI legs loaded Microsoft's matching native
runtime DLLs using WINEDLLOVERRIDES=vcruntime140=n,b;vcruntime140_1=n,b.
GNU Clang used the pinned LLVM-MinGW 20261104 kit and its matching libc++/unwind
DLLs; GCC used its matching libstdc++/libgcc/pthread DLLs. Compiler/runtime
license and signing limitations remain as recorded in the preceding entry.

Reproduction uses Go 1.26.10, Rust 1.99.1, Bazel 8.4.2 and the producer/runner
paths documented in the preceding Windows entry. MSVC C++ flags are /O2 /Z7
/MD /GS- /std:c++20 /EHsc /GR-, plus /forceInterlockedFunctions- for ARM64.
clang-cl adds its MSVC target, /clang:-ffreestanding and /clang:-funwind-tables.
GNU flags are -O2 -g -ffreestanding -funwind-tables -fno-omit-frame-pointer
-std=c++20 with the matching target compiler. Representative harness invocation:

```sh
bao-verify -root "$PWD" -bao /absolute/path/to/bao -go /path/to/go1.26.10 \
  -suite windows -target windows/arm64 -windows-driver clang \
  -windows-cc /path/to/aarch64-w64-mingw32-clang \
  -windows-cxx /path/to/aarch64-w64-mingw32-clang++ -windows-ar llvm-ar \
  -windows-dll-dir /path/to/llvm-mingw/aarch64-w64-mingw32/bin \
  -windows-runner /path/to/arm64-wine-wrapper \
  -evidence .work/results/windows-comdat-arm64-clang
bazel test --lockfile_mode=error --nocache_test_results //:tests
CGO_ENABLED=0 go vet ./...
```

Final compact results are .work/results/windows-comdat-<arch>-<driver>-v6/;
raw root logs are .work/comdat/<arch>-<driver>-v6.log, each naming its fresh
.work/verify-windows-* artifact directory. All 11 Bazel targets passed without
cached test results, go vet and git diff --check passed, and the CLI compiled
for Windows amd64 and ARM64. Those Windows CLI binaries were not executed.

An additional source pattern is outside this verification claim: returning a
native template-call result directly from an ARM64 clang-cl catch block. Apple
Clang 21 and LLVM-MinGW Clang 23 targeting the MSVC ABI both emitted an apparent
result clobber in the original, untranslated object: after bl template, adrp/add
overwrite x0 with the catch continuation, then stur x0 writes that address into
the parent frame's return slot. The translated consumer returned that image
address while identity and RAII counts passed. The instruction sequence is
evidence for a producer-code issue; a separately linked native PE control was
not run, so this is not a complete upstream compiler diagnosis. Raw probes are
.work/comdat/clang-arm-a.dis and 23-arm-msvc-a.dis. The maintained example calls
the template inside the throwing frame and returns the captured scalar from
catch, preserving template, RAII and exception coverage. No machine-code repair
or broad compiler-support claim was added for the failing pattern.

README now documents COMDAT behavior, the two-file example and its CI gate.
Full Rust std, static/debug CRTs, bigobj, ARM64EC, Windows/386, arbitrary TLS
forms and exception propagation across Go frames retain their earlier boundaries.
Native Windows execution, signing and release publication remain pending.
No changes were committed or pushed; unrelated edits and the README editor swap
file were preserved. Scratch probes and downloaded tools remain under .work/.
The task-owned ARM64 Wine container was removed, and no task Wine/keepalive or
verification processes remained after cleanup.

## 2026-11-09: Linux static language runtimes, explicit fini arrays and full-static boundaries

Implemented and checked bundling GNU C++ and Rust language-runtime code for
Linux arm64, amd64, loong64 and ppc64le while retaining dynamic OS libraries.
This supersedes the earlier Linux exclusions for ELF fini arrays and the
unverified Linux amd64 Rust std statement. It does not establish fully static
Bao executables, musl support, arbitrary static archive compatibility or physical
hardware execution on the three emulated targets.

The common producer accepts repeated -link-archive and -link-notice options.
For ELF it whole-loads the primary archive and searches dependency archives in
an ld --start-group/--end-group. C++ checks select libstdc++.a, libgcc_eh.a and
libgcc.a; Rust staticlibs already contain std and add the latter two archives.
Primary input, dependency archives and notice bytes are captured before linking.
The linker/generator use private snapshots, while bao-build.json records the
original paths and captured SHA-256 values. Explicit notices are copied without
rewriting. This preserves provenance when caller-owned files change during a
producer invocation; it is not an assertion that producer tools or native code
are untrusted-code sandboxes.

Linux translation now identifies a bundled STT_FUNC __register_frame and emits
an address accessor for local FDE registration instead of requiring a shared
libgcc_s registration function. Strong unresolved imports can still require
shared libraries; final dependency audits determine the actual result. Retained
SHT_FINI_ARRAY sections become addressable native data, with descending numeric
priority, reverse table order and reverse entry order. FinalizeRuntime() runs
these tables through sync.Once. Stop native work, finish explicit library C++
shutdown and caller TLS cleanup before calling it. It is not automatic process
exit, a replacement for library shutdown, or an image-unloading API. ELF init/fini
priority suffixes are checked in 0..65535. A real two-entry AMD64 fini table used
16-byte section alignment, so the former artificial maximum of eight was removed;
normal section alignment validation and preservation remain in force.

Partial linking coalesces GNU unique C++ objects before translation. Defined
STB_GNU_UNIQUE objects become ordinary global objects with the same identity
inside the supported single native image; undefined or non-object unique forms
are rejected. This does not provide DSO interposition or cross-image uniqueness.
PPC64 TOC16_DS uses the relocation already supported by stock Go. The sysroot
catalog additionally reads target loader exports: the static GCC PPC CPU helper
uses the public GLIBC_2.23 export __parse_hwcap_and_convert_at_platform from
ld64.so.2. No private substitute was introduced.

Undefined weak imports no longer select a shared provider by themselves. A weak
reference binds to a catalog provider only when a strong import or required
unwind registration already needs that provider; otherwise its address remains
NULL. This matters for the weak __cxa_pure_virtual reference in libstdc++.a,
which previously reintroduced the shared C++ runtime despite static archive
selection. Unit checks cover weak-only and strongly required provider behavior
through all four architecture binders, plus GNU unique identity and rejection.
Linux native helper source/blobs/manifests were unchanged by this work.

The maintained cmd/bao-verify/staticlinux.go suite compiles independent
examples/cpp_linux/runtime.cpp and examples/linux_runtime/src/lib.rs inputs.
A new testdata/linux_static_fini.cpp observes fini priority and reverse entry
order as 321; repeated FinalizeRuntime calls must leave 321 unchanged. The C++
fixture checks caught exceptions and two RAII drops, eight native workers, nine
TLS destructors, 128-byte alignment, late pthread cleanup, constructors, imported
data and three explicit static destructors. The Rust fixture checks the
corresponding std panic/unwind, thread, TLS and native import behavior. Its libc
environ foreign static now uses link_name="__environ", matching glibc's GLOBAL
alias already used by the C++ fixture. The ordinary LoongArch BFD control
initially returned 4 for weak environ ABS64/GOT address inequality, including
with -fPIC/-pie; the global alias fixed that native control without instruction
patching. Final Rust source SHA-256 is
8032e810ce3f2ca6dc1055261666ad47c443896bda544b341a221e84ff5b743b.

Verification used stock Go 1.26.10, Rust 1.99.1 (58cf8f9c3), Debian GCC
14.2.0-19, target GCC 14.2.0-19cross1, GNU Binutils 2.44 and glibc 2.41.
The extended testdata/toolchains/linux-cross.Dockerfile pins its Rust ARM64 base,
dated Debian snapshot and package versions, and now includes x86_64 cross GCC/G++
and the x86_64 Rust std target alongside LoongArch and PPC. The local image was
bao-static-linux:all, digest
sha256:b944f3b104b0dc573035bdbe610c07aa5671da4a76934b8a8b9d5d046809dd11.
Execution used the macOS/arm64 host's Colima Linux/aarch64 daemon. Linux arm64 ran
natively in Docker. amd64, loong64 and ppc64le used explicit QEMU user-mode
10.0.13 with their matching /usr/<triple> sysroots. These are emulated execution
passes, not physical target hardware passes. All consumers ran in read-only,
network-disabled containers with unavailable CC/CXX/RUSTC paths.

All four targets passed fresh C++ and Rust consumers in both runtime-registration
(PureGo v0.11.3) and typed assembly-binding modes (standard library only), for
16 separately built consumers. Each ran at GOMAXPROCS=1 and 4. Original native
archives remained unchanged. Actual final DT_NEEDED entries were libc.so.6,
libpthread.so.0 and libdl.so.2; none required libstdc++, libgcc_s, libc++ or
libunwind. PT_INTERP remained present. Omitting caller TLS cleanup or fini
execution produced the expected lifecycle failure in each consumer. Removing
FDE registration left the native bytes unchanged and still linked, but native
throw/panic aborted instead of passing. Fifteen GCC/Rust copyright and license
files, including Rust's library copyright inventory and all bundled license
texts, were retained byte-identically. Their inclusion does not replace the
distributor's obligation to identify and carry all applicable input notices.

Each target also built and executed ordinary compiler-produced C++ and Rust
controls in two modes: static language runtimes with dynamic OS libraries, and
-static executables with no DT_NEEDED or PT_INTERP. testdata/linux_rust_control.c
uses a real pthread so native CRT/glibc own its thread teardown. The fully static
Rust control explicitly roots __cxa_thread_atexit_impl using
-Wl,-u,__cxa_thread_atexit_impl. Without this root, Rust std's weak probe did not
extract glibc's static implementation, fell back to pthread-key TLS cleanup and
violated the fixture's required Cxa-before-pthread ordering (the initial ARM64
control returned 9). Extracting the actual glibc implementation restored the
required ordering and all four controls passed. Static Rust linkage emitted
glibc warnings about getaddrinfo/getpwuid_r needing matching shared libraries
when used. These fixtures do not exercise DNS/NSS/plugin behavior and do not
establish universal runtime hermeticity. Compiler controls are separate from
Bao support.

Bao fully static linkage remains unsupported by the present Go/native
bootstrap, which uses dynamic glibc, pthreads and symbol lookup. With cgo
disabled, -ldflags='-linkmode=external -extldflags=-static' failed exactly with
"-linkmode=external requires external (cgo) linking, but cgo is not enabled".
The internal-link counterpart succeeded but retained PT_INTERP and OS DT_NEEDED
entries, as independently audited. Passing -extldflags=-static to the internal
linker is not a fully static Bao pass. These probes and their resulting files
are retained separately from successful static-language-runtime consumers.

Final execution records are .work/static-linux/result-<arch>-v4/ for arm64,
amd64, loong64 and ppc64le. Their artifacts.json files name the fresh
.work/static-linux/verify-static-* directories; raw root logs are
.work/static-linux/suite-<arch>-v4.log. The host CLI snapshot bao-v3 SHA-256 was
f692aeeca18c228059cd5dbef7bae0460f4710029da7bdc9fc12f42cb94cf260.
The actually used Linux producer, rebuilt with the pinned SDK, was
71bcd0cee639e15fe51861fd92a69000ed7e7643d80ead586df146c261b24025.
After the passes, only verification ordering changed to run Rust controls and
consumers before C++, preserving the requested Rust gate. Linux ARM CI now runs
all four static target suites after the earlier Rust/C++ gates. No remote CI
workflow or Linux signing check was performed for these static artifacts.

The later common -require-static-runtime flag rejects recognized shared
C++/Rust/unwind runtime names in the native manifest and generated Go dynamic
import directives, including implicit libgcc_s registration imports. Successful
bao-build.json provenance records require_static_runtime=true. This is an audit
of declared known library imports, not arbitrary dlopen/LoadLibrary behavior or
a claim of fully static OS linkage. New portable regressions use real COFF
translation to establish ordinary shared C++/unwind imports, then require strict
build rejection without output/staging or source mutation. A separate empty
manifest plus generated blank libgcc_s.so.1 import must also reject; libc.so.6
remains allowed. A strict runtime-free CLI build records the positive contract.

The current producer retranslates all 16 Linux packages with the strict flag.
Every generated Go, assembly and .syso file is byte-identical to the already
executed v4 packages: 58 files per architecture, 232 total. The strict Linux
producer SHA-256 is
b3006b46324cc147d02ec3d717c599dc8b964805b30cae3010603c82a167bfd9.
Proofs are .work/static-linux/identity-strict-<arch>.json, raw logs are
identity-strict-<arch>-<language>-<mode>.log, and the exact reconstruction from
saved bao-build.json files is .work/static-linux/check-strict-identity.py.
Consumer execution was not repeated for these byte-identical artifacts. Earlier
post-snapshot identity proofs are identity-<arch>.json in the same directory.

Additional unit tests cover repeated dependency order/multiplicity, ELF group
search, Darwin primary force-load/dependency search, mismatched/mixed/raw or
malformed dependencies, notice bytes/digests, rollback and reserved binding
names. A Unix FIFO notice provides a deterministic snapshot barrier: replacing
the original primary, dependency and notice during production still yields the
original digests and byte-identical Go/assembly/native output. No compiler/SDK
is needed for these producer regressions. go test ./cmd/bao ./toolchain
./linuxelf and relevant bindings/verification tests, go vet for the changed
packages, shell syntax and git diff --check passed with Go 1.26.10.

Reproduction from the source checkout on an ARM64 Docker daemon, with the pinned
Go SDK selected by Bazel:

```sh
docker build --platform linux/arm64 \
  -f testdata/toolchains/linux-cross.Dockerfile -t bao-static-linux:all .
for arch in arm64 amd64 loong64 ppc64le; do
  bazel run //:verify -- -suite static -target "linux/$arch" \
    -image bao-static-linux:all -evidence ".work/static-linux/recheck-$arch"
done
bazel test //cmd/bao:bao_test //toolchain:toolchain_test //linuxelf:linuxelf_test
```

The Docker build prepares compiler dependencies with network access; verification
uses the prepared image without network. The reproduction commands are maintained
entry points, not a claim that a new Bazel or remote CI run occurred for this
journal append. Remaining limits include one native runtime image, glibc ABI
compatibility, supported TLS/relocation forms, no image unloading/interposition,
no exception propagation through Go frames and unverified target hardware outside
ARM64. No source or native library is extracted at consumer runtime. No changes
were committed or staged by this task, and unrelated user/platform edits remain
preserved.

## 2026-11-09: Static language runtimes on Darwin and Windows, CI gates and full-static limits

The static-linking request covers both bundled language runtimes with dynamic
OS libraries and executables without shared-library dependencies. The preceding
Linux entry records the four ELF targets. This entry adds Darwin arm64/amd64
and Windows arm64/amd64 verification. Static language-runtime profiles now have
execution evidence on all eight targets. Fully static Bao executables remain
unsupported on all targets: native compiler full-static Linux controls are not
Bao passes. This supersedes broad earlier statements that bundling language
runtimes was unverified, within the exact compiler profiles below. It does not
supersede the C++ exception limitation on Darwin, the Windows Rust std limit,
or the static/debug Microsoft CRT limits.

The common build frontend provides repeatable -link-archive and -link-notice,
and -require-static-runtime. Before linking it captures the primary input,
every dependency archive and every notice. Linkers consume private snapshots;
bao-build.json records original paths and hashes of the bytes actually used.
Notice copies retain their original bytes. Linux uses grouped archive searches;
Darwin force-loads the primary archive and ordinarily searches dependencies;
Windows combines COFF members and selects their referenced closure in Bao.
Single-input COFF combination preserves its original bytes and namespace hash.
No new consumer compiler, runtime extraction or executable-memory loader is used.
The strict flag checks manifest imports plus generated dynamic-import directives,
including an otherwise implicit shared unwind registration dependency. It rejects
known language-runtime library names before publication and rolls back staging.
It does not authenticate inputs, infer license obligations or detect arbitrary
native dynamic loading, renamed libraries or transitive system dependencies.
Portable tests cover shared C++ and unwind rejection, allowed OS libraries,
notice/hash preservation, mutation after snapshot, target/archive mismatch,
argument ordering and failed-output rollback.

Darwin translation recognizes a bundled __register_frame definition and binds
FDE registration to it rather than importing libSystem's registration function.
The new ci/darwin-static-runtime.sh builds static LLVM libc++, libc++abi and
libunwind from llvmorg-23.1.5, exact commit
392dfff97d29b59d77e5cac6d4b6ef2585fe7117. C/C++ frames retain frame pointers;
libc++ and libc++abi C++ exceptions are disabled, and their static libraries
include the ABI/unwinder rather than requiring libc++.dylib. The script verifies
the source revision, installs all three component notices and records target,
SDK version and the no-C++-exceptions setting. This is a producer/CI tool using
Git, CMake and Make, separate from Bao's Go/Bazel build and generated consumers.
Both script invocations completed locally, reusing a revision-checked source
checkout and per-architecture build directories. Both resulting installations
then passed the maintained suite; earlier manually built archives were not
substituted as evidence for these changed builder outputs.

Darwin verification used macOS 26.5.2 arm64, SDK 26.5, Apple Clang 21.0.0
(clang-2100.1.1.101), Go 1.26.10 and Rust 1.99.1
(58cf8f9c3 2026-10-13). arm64 execution was native; amd64 used Rosetta 2.
Fresh Rust std/catch-unwind inputs gate the C++ fixture. The latter allocates
strings/vectors in global and function-local statics, runs eight pthread workers,
uses 128-byte-aligned TLS with nine destructor calls and checks two explicit
static finalizers with idempotent shutdown. These static Darwin consumers use
generated typed bindings and the standard library only. Both GOMAXPROCS=1 and 4
passed, as did ad-hoc hardened-runtime signing, strict signature verification
and signed execution. Missing caller TLS cleanup fails both languages; omitted
FDE registration links but aborts Rust unwinding; omitted C++ finalizer calls
fail the separate finalized-state observation. The no-FDE mutation initially
left a typed local unused and failed compilation, so it was corrected before
accepting the linked-and-executed negative result. That failed compilation is
not the unwind negative pass.

Each Darwin C++ package preserves all three LLVM notices. Each Rust package
also preserves Rust COPYRIGHT-library.html and every installed Rust library
license, for 16 notices total. The suite compares every copied notice hash.
Final Mach-O imports are libSystem/libresolv, with CoreFoundation additionally
for Rust; no libc++/unwinder dylib remains. A C++-exceptions-enabled initial
runtime probe still failed on the known compact personality/LSDA boundary;
no claim of static C++ throw/catch on macOS is made. The supported macOS SDK
and stock Go require dynamic OS libraries, so a no-shared-library Darwin Bao
executable is not available.

Final builder verification records are
.work/results/static-darwin-{arm64,amd64}-builder/, with raw
.work/static-darwin/verify-<arch>-builder.log and builder-<arch>.log.
The resulting runtime archive hashes were:

| Target | libc++.a SHA-256 | libunwind.a SHA-256 |
| --- | --- | --- |
| Darwin arm64 | d134be25df24c1c4ab145c4d8189e88ca932bf491f1747d2053460bbc3c3e474 | 0201ce4056556076872e8bdfc329ec561a3e9ac60b76aefa3d4ae3a8ccb6978f |
| Darwin amd64 | 564742a6d3c5d387cd0f13b14245de02d06e1648b7d72ae6251e6a11920323e5 | 25f393068b457175ea8437fee1c7257a43ac14582349010081d87bddd4026f9f |

Windows static LLVM-MinGW inputs required concrete archive and backend changes:

- The reusable ar parser accepts Microsoft's NUL-terminated long names and
  retains /<ECSYMBOLS>/ as opaque symbol-table bookkeeping. Its generic view
  preserves all ordinary object members, including alternate ABI objects.
- The internal COFF dependency view selects the requested ordinary AMD64/ARM64
  plane only when the archive has an explicit EC index. ARM64EC/ARM64X objects
  remain unsupported. Ordinary mixed-architecture archives still fail a target
  mismatch. Actual ARM64 libmingwex contains both ordinary architectures in
  addition to alternate ABI objects; merely dropping ARM64EC was insufficient.
- Mixed CRT import libraries contain real compatibility wrappers as well as
  import declarations. The dependency view retains native wrappers and skips
  short import records and .idata thunks. An import-only dependency has no native
  members and fails; no new DLL authority is inferred. Direct .idata native
  inputs are rejected instead of treating zero import cells as implementations.
- Archive weak aliases with same-member native fallback implementations become
  providers, with real strong definitions preferred. Separate local IAT cells
  satisfy __imp_Foo when a native Foo exists; extracting one cell does not pull
  unrelated providers. Authored lifecycle-helper fallbacks stay local when an
  explicitly linked native definition already exists.
- GNU .ctors.N/.dtors.N priorities are checked and ordered; .ctors arrays run in
  reverse. Standard OS exports needed by the static libraries are catalogued,
  including canonical UCRT export aliases for __msvcrt_assert and fileno.
- Stock Go does not consume ARM64 REL32. LLVM's same-object read-only constant
  pointer tables are resolved at build time by retaining their .rdata sections
  together, preserving alignment, other relocations and symbol offsets. Code,
  writable, external-target, overlapping, overflowing and out-of-bounds forms
  are rejected. Microsoft's PE format and LLVM COFF relocation implementation
  specify target minus the address following the four-byte relocation.
- MinGW winpthreads has a private, unread _include_tls_used pointer whose sole
  purpose is requesting a PE TLS directory. Only that const linker anchor is
  lowered; actual reads of _tls_used remain unsupported. The existing private
  FLS implementation still delivers retained CRT callbacks. This does not add
  general loader-managed PE TLS directories or arbitrary TLS loader semantics.

Windows static verification used LLVM-MinGW 20261104 UCRT, Clang 23.1.5 at the
same LLVM commit, and Rust 1.99.1 no_std as the preceding execution gate. C++
links libc++.a, libc++abi.a, libunwind.a, libmingwex.a, target compiler builtins
and libucrt.a compatibility wrappers. The current GCC 16.1.0 / MinGW-w64 14
Homebrew producer also targets UCRT, as confirmed by its _UCRT preprocessing
macro; it must not be assumed to use legacy MSVCRT. The -windows-crt ucrt|msvcrt
option selects matching system CRT import names and defaults to UCRT. It does
not implement a static CRT startup routine.

Both LLVM static legs freshly compiled, translated, linked and ran lifecycle,
COMDAT and fundamental int throw/catch consumers. The checks include CRT C/C++
startup, real allocation, typed catch/rethrow with RAII, eight native workers,
nine TLS destructors, weak fallback/override, explicit idempotent shutdown and
static exit order 621345. COMDAT checks include duplicate inline/template/vtable
identity, TLS identity, associated unwind lookup and static finalizers.
GOMAXPROCS=1 and 4 passed. Separate C initialization, caller TLS cleanup, static
shutdown and native unwind-metadata negatives failed as intended. Eleven
package manifests per target (including negative copies) and final PE imports
were audited: kernel32/ucrtbase remain, without shared C++/ABI/unwinder DLLs.
The Wine environment explicitly disabled libc++, libunwind, libstdc++-6,
libgcc_s_seh-1, vcruntime140/vcruntime140_1 and msvcp140 to detect fallback.
The LLVM and MinGW notice copies in all three positive C++ packages were also
compared byte-for-byte. The maintained harness now makes that notice comparison
explicit. Its older fundamental-exception result label said 'runtime DLL RTTI';
the static import audit proves this run used bundled RTTI, and the current label
has been corrected to 'matching native runtime RTTI'. Raw old results were not
rewritten.

Execution was Wine, not native Windows: amd64 used Wine 11.21 under Rosetta on
this Mac; arm64 used Wine 10.0 in Linux arm64 Docker. Results are explicitly
CHECKED_WITH_LIMITATIONS. The amd64 static unwinder emitted a 'pc not in table'
message for a Go-side frame after successful checks; native exception handling
and the lookup-before-throw negative controls passed. This is not evidence for
exception propagation through Go. Windows signing was not performed.
Final compact records are .work/results/static-windows-<arch>-clang-final/;
raw logs are .work/static-windows/<arch>-clang-final.log. Lifecycle executable
SHA-256 values are b678202beb7967b0f822cbd8472a19cb429ab2aa96cece097303cc75b48087a6
(arm64) and b80bc97a14421df01e1921b0bcba61568c20ce2a0feaefe00437be27ef8707ff
(amd64). Archive identities and actual scratch roots are in their provenance
and artifacts.json files.

Additional Windows static compiler boundaries were investigated rather than
silently bypassed. Matching Microsoft static CRT libraries/source were obtained
from official VS payload URLs and checked against their catalog SHA-256 values;
this is an HTTPS/catalog-hash check, not an Authenticode validation. An actual
MSVC amd64 /MT /Zl exception object with libvcruntime/libcpmt failed on
/GUARDSYM:__CxxFrameHandler3,S. Bao does not discard that suppression/security
metadata. No /MT execution or complete static UCRT initialization is claimed.
The GCC amd64 static probe progressed through real libucrt wrappers and native
runtime symbol selection but rejected a .text section requiring 64-byte
alignment, beyond Go's checked 16-byte text profile. Source logs are
.work/static-windows/msvc-mt-producer.log and gcc-amd64-v8-producer.log.
Neither static compiler profile is a pass. Fully static Windows executables
also remain unavailable because stock Go imports OS DLLs.

Existing dynamic Windows profiles were checked for regressions without claiming
old executables covered changed native inputs. A scratch retranslation retained
all original source archive hashes for the seven previously executed compiler
legs. Of 47 positive packages, 32 packages (197 Go/assembly/syso files) remained
byte-identical. Fifteen GNU-profile packages changed, including reverse GNU
constructor traversal and binding-name hashes. Every changed package was freshly
linked with the new generated package and executed at GOMAXPROCS=1 and 4 using
its matching runtime DLLs. All 30 runs passed, including GCC amd64. The helper
notice wording now accommodates explicitly bundled third-party archives.
Proofs are .work/static-windows/dynamic-identity/result.json and
.work/static-windows/dynamic-regression.log; scratch Go drivers are in that
same static-windows directory. The checked producer bao-stable SHA-256 is
8b893704982a35a63c3ead070fc81b66429f5c2afe4a8572931a73c1c8758b81.
A first scratch wrapper waited on Wine service-inherited output pipes; it was
stopped with no consumer left running, and the successful rerun writes directly
to log files and checks each executable's exit status. This does not mask a
consumer error or count an interrupted wrapper as a pass.

ci/check.sh now invokes static suites after the Rust gates: all four ELF targets
in the pinned cross image, both Darwin targets with freshly built bounded LLVM
runtimes, and both native Windows LLVM-MinGW targets without the runtime DLL
search-directory argument. The existing CI source-tree cache and reusable
release-to-CI call cover these tracked inputs. No CI dispatch, hosted native
Windows execution, release publication, commit or push was performed here.
Final validation passed all 11 Bazel suites with --nocache_test_results,
Go vet, actionlint, shell syntax checks and git diff --check.

Representative reproduction (Go 1.26.10, Rust 1.99.1, Bazel 8.4.2):

```sh
ci/darwin-static-runtime.sh arm64
bazel run //:verify -- -suite static -target darwin/arm64 \
  -static-runtime-root "$PWD/.work/static-runtimes/darwin-arm64" \
  -evidence .work/results/recheck-static-darwin-arm64
# Repeat with amd64; native Intel or Rosetta execution must be available.
bao-verify -root "$PWD" -bao /absolute/path/to/bao -go /path/to/go1.26.10 \
  -suite static -target windows/arm64 -windows-driver clang \
  -windows-cc /path/to/aarch64-w64-mingw32-clang \
  -windows-cxx /path/to/aarch64-w64-mingw32-clang++ -windows-ar llvm-ar \
  -static-runtime-root /path/to/llvm-mingw/aarch64-w64-mingw32 \
  -windows-runner /path/to/arm64-wine-wrapper \
  -evidence .work/results/recheck-static-windows-arm64
# Native matching Windows hosts omit -windows-runner. CI uses native hosts.
bazel test --lockfile_mode=error --nocache_test_results //:tests
CGO_ENABLED=0 GOTOOLCHAIN=local go vet ./...
```

README contains the public archive/notice flags, static runtime matrix, platform
recipes and full-static/compiler boundaries. Earlier journal entries are retained;
all tools, source downloads, raw logs and generated artifacts stay under .work/.
Unrelated staged edits and user files were preserved.
After verification, the task-owned bao-windows-lifecycle-hold and
bao-static-linux-all sleep containers were removed, and the task Wine server
for .work/windows-wine/prefix-amd64 was stopped. No verification consumer was
running at cleanup. Downloaded tools and durable scratch evidence were retained.

## 2026-11-09: GNU Rust std on Windows amd64/arm64 and coordinated FLS teardown

Implemented and executed a Windows GNU Rust std staticlib profile on amd64 and
arm64. This supersedes the Windows Rust std exclusions in the preceding Windows
entries and the Windows no_std-only row in the previous static-runtime matrix,
within the exact GNU targets and runtime profile below. MSVC Rust targets,
Microsoft static/debug CRT startup, bigobj, ARM64EC, arbitrary Rust std API
coverage and exceptions through Go remain outside this result. OS libraries
remain dynamic; this does not establish fully static executables.

The new independent examples/windows_std crate uses Rust 1.99.1, edition 2024,
release optimization, debug=2, codegen-units=1 and panic=unwind. Its targets are
x86_64-pc-windows-gnu and aarch64-pc-windows-gnullvm. It checks an actual CRT
constructor; String/Vec allocation and OnceLock; a randomized HashMap; command
arguments/current directory; SystemTime and exclusive temporary-file creation,
write/seek/read/removal; eight std::thread workers synchronized by a Barrier and
Mutex; initialized/zero TLS and a 128-byte-aligned guard; eight worker TLS
Drop calls plus the calling thread's ninth; FLS allocation/get/set/clear/free,
null callbacks and key reuse; and catch_unwind across two RAII frames with two
Drop calls. The panic hook is restored after the caught panic. Native unwind
lookup runs before raising the panic so an omitted-metadata control cannot
attempt an invalid unwind through Go frames.

The first archive failed before translation because Rust embeds raw-dylib import
records, including bcryptprimitives.dll, among native members. The internal COFF
view now skips validated short import records and .idata declaration/thunk
objects for primary archives as well as dependency archives. It retains native
members, checks import-declaration machine types against the native architecture,
and does not derive DLL bindings from those records. The generic ar view used
for archive inspection/authentication still preserves every ordinary member.
Tests show a fabricated embedded DLL declaration cannot grant a binding; an
explicit selected mapping still wins. Mixed import/native architectures and
malformed short records remain errors rather than hidden native inputs.

Prebuilt std also exports __imp_ aliases for TLS data. A bounded, zero-addend,
eight-byte compiler alias cell now retains its ordinary address relocation to
the retained image template, matching a native linker's template address. It is
not converted into a pointer to an arbitrary thread's private storage. TLS
instructions continue through the private template-offset/TEB lowering. Other
TLS absolute pointers, code sites, extra definitions, addends and out-of-bounds
alias shapes are not accepted by this rule. Rust's embedded .llvmbc/.llvmcmd
payloads carry IMAGE_SCN_LNK_REMOVE. They are now removed even when retaining
debug information; runtime references into removed metadata fail. Previously,
alignment accessors were emitted for bitcode with no runtime address, causing
Go undefined-symbol link errors. Native EH/unwind payloads remain retained.
The OS import catalog was extended from actual matching toolchain import
libraries. It includes the synchronization API-set, ProcessPrng, filesystem,
thread, ntdll and related std references; it does not emulate those APIs.

Execution exposed a real TLS lifetime bug. The initial ARM64 translated fixture
reported zero Rust TLS drops, eight completed worker locks, nine live Bao TLS
blocks and eight destroyed blocks. Bao's FLS destructor could free a worker's
private TLS before Rust's separate FLS destructor ran. Rust then observed a new
template instead of the destructor list it had registered, and late accesses
reallocated storage during thread exit. Translation/link success was insufficient.

The authored helper now coordinates native-image FLS callbacks with that TLS
lifetime. Undefined image calls to FlsAlloc/GetValue/SetValue/Free use namespaced
adapters, except when an explicit native definition already supplies the API.
The helper's own OS imports stay direct. Registered values have private records
and real OS FLS slots. The OS callback or the image TLS destructor can drain a
record first; clearing its active state prevents a second callback. Image
cleanup drains these callbacks while its TLS slot remains available, runs native
TLS/CRT cleanup and only then releases the template/records. Registry metadata
survives key reuse until explicit quiescent Shutdown. Null-callback and explicit
FlsFree round trips are executed by the fixture. Destructor re-registration is
bounded to four rounds and persistent rearming fails fast. Managed FLS keys
cannot be passed to code outside this image: external DLL/Go FLS calls would
observe the adapter's private records. These restrictions are in README.

Both helper binaries and their provenance were regenerated with Apple Clang
21.0.0 (clang-2100.1.1.101), the maintained freestanding/unwind-table flags,
MSVC ABI targets and inline ARM64 atomics. Authored runtime.c SHA-256 is
090820a7f1ad325d229e326f8290a09e35e1808d748cd5dcf1fa16e5c35fe0b9.
The new runtime.bin hashes are
0926c8d39081db9b446733146afd996c946abfb291faacf80ad6ca54448997df (amd64)
and 4cdb9b9ae47fce9dd7a71e81dd84328ead28a2c00b314ebd319b22550186838d
(arm64). No third-party lifecycle source was copied into this helper.

cmd/bao-verify/windowsstd.go now runs after the no_std gate and before C++ in
both Windows static CI legs. Each target builds a fresh std archive and tests
both manifest-generated typed bindings and pinned PureGo v0.11.3 registration.
Each positive executable runs at GOMAXPROCS=1 and 4 with CGO_ENABLED=0 and
invalid consumer CC/CXX/RUSTC paths. All four consumers pass with nine TLS drops,
two unwind drops, eight lock updates, no TLS failure bits, the expected FLS
callback values, zero live Bao blocks and nine destroyed blocks. Explicit
Shutdown is idempotent. For each binding mode, separately linked omission
controls disable caller TLS cleanup, constructors or unwind metadata; all twelve
target/mode/control executions fail with the expected fixture failure rather
than a PASS marker. The source archive hash remains unchanged during checks.

Each std package carries byte-identical LLVM/MinGW notices plus the installed
Rust COPYRIGHT-library.html and every Rust library license (15 notices total).
The typed consumer uses only the standard library. Runtime registration uses
PureGo with its pinned checksum and offline consumer builds. The static Windows
suite's metadata now retains that PureGo dependency information instead of
incorrectly labelling the entire suite as standard-library-only.

Correction to the preceding static-runtime entry: the maintained PE executable
import audit used debug/pe.ImportedLibraries, which is an unimplemented stub in
Go 1.26.10. Its empty result did not audit executable imports. Manifest checks
and disabled runtime-DLL controls did run, and earlier standalone tool probes
remain separate evidence, but that harness check was incomplete. The verifier
now reads the actual import directory through ImportedSymbols, requires a
nonempty result and extracts its DLL names. Final consumers import only
api-ms-win-core-synch-l1-2-0.dll, bcryptprimitives.dll, kernel32.dll, ntdll.dll,
ucrtbase.dll, userenv.dll and ws2_32.dll. There are no shared language-runtime
DLLs. Windows data imports resolved with NewLazyDLL are now included explicitly
in bao-manifest.json and in -require-static-runtime checks. A data-only
libstdc++ import is a failing negative; an OS data import remains allowed.
This does not inspect arbitrary dynamic native loading or transitive OS imports.

The independent testdata/windows_std_control.c uses the ordinary native linker,
the same Rust archive and OS TLS rather than Bao's helper. It creates a caller
thread so the caller's TLS destruction can be observed after joining it. The
amd64 native control passes, including nine TLS drops and two unwind drops.
ARM64's native PE links but fails under Wine 10 with exactly:

```text
native result=3 tls=8 unwind=0 lock=8 failures=2 fls=2
```

The failure bit identifies only 128-byte TLS alignment; visitation and template
bytes pass. The PE TLS directory requests IMAGE_SCN_ALIGN_128BYTES (0x800000),
confirmed independently with llvm-readobj --coff-tls-directory and by the
maintained PE reader. Wine 10's [alloc_thread_tls implementation](https://github.com/wine-mirror/wine/blob/wine-10.0/dlls/ntdll/loader.c)
uses ordinary heap allocation without honoring that alignment. The native
control result is explicitly FAIL_ALIGNMENT_UNDER_WINE, not a native execution
pass. Only this exact diagnostic on an explicit ARM64 Wine runner, with a
verified 128-byte PE request, can proceed to Bao checks. Native Windows CI has
no such exception and must pass the native control. Bao's private ARM64 TLS
passes the same alignment and data checks under Wine, along with all subsequent
unwind/cleanup checks. This is neither a hosted Windows result nor a claim that
Rust's native control completed its later unwind phase under ARM64 Wine.

Execution environment was macOS 26.5.2 arm64, Go 1.26.10, Rust 1.99.1
(58cf8f9c3 2026-10-13), LLVM-MinGW 20261104 UCRT / Clang 23.1.5, LLVM commit
392dfff97d29b59d77e5cac6d4b6ef2585fe7117. amd64 executed with Wine 11.21 under
Rosetta; arm64 used Wine 10.0 (Debian 10.0~repack-6) in Linux arm64 Docker.
The original idle Wine image was externally pruned after the preceding cleanup,
so its pinned Dockerfile was rebuilt. This run's held image was
sha256:bbdff71a51d72531716d7688f9cebe0e12468f069aa77cafb7fd1dc7c2a91d7d.
Language DLL fallbacks were explicitly disabled for static execution. The
unwinder sometimes prints 'pc not in table' for a Go-side frame; native catches,
RAII counts and lookup-before-throw controls pass. Unwinding through Go is not
supported. No Windows signing, hosted native VM or remote CI run was performed.

Final results are .work/results/static-windows-<arch>-clang-std-audit/ with raw
.work/static-windows/<arch>-clang-std-audit.log. Scratch roots are
.work/verify-static-2494447659 (amd64) and .work/verify-static-3050001498 (arm64).
The final std archive and consumer identities are:

| Target | std archive SHA-256 | Typed executable SHA-256 | PureGo executable SHA-256 |
| --- | --- | --- | --- |
| amd64 | 3a40c5eedf0046b061ef6d7c89f8f6fa0d2ac86c66fa43a97876b12d4b5947b6 | b1123bb441c6e4ac8017cb104c5f4077f43cc8e9a88dcf1e3a0f0b301d0be8b4 | 533b18c34132c0ed4096913a6e1f428b6c0fe58e616f24f003cbe3a2bd1541fe |
| arm64 | d2c50720a35123f86f645cc99836937ba89e3c6b26009039836719853951b941 | 5982a335947f5f593dafcf9f04e948fc60c88793d5b44d02d9b1247bc9397f99 | 7195f784b4b4e160f8ff1d51c09af2d1d39a2b7c7baae02593df2ae44f3c4efd |

The same suites freshly rebuild and run the static C++ lifecycle, fundamental
throw/catch, weak and multi-file COMDAT checks after the new std gates, with
all prior lifecycle/unwind negatives. Those also passed on both architectures.
Regenerated helper changes were additionally checked against all seven existing
dynamic Windows compiler legs. Of 47 positive packages, 13 (72 Go/assembly/syso
files) remain identical to the earlier executions. All 34 changed packages were
freshly linked and ran at GOMAXPROCS=1 and 4 with the matching DLLs (68 passing
executions). An initial MSVC scratch attempt selected Wine's builtin runtime
and exited with status 5; the successful run restored the required matching
native vcruntime140/vcruntime140_1 overrides. This was not counted as a pass.
Final producer retranslation preserves all 302 native build-input files across
the 47 packages byte-for-byte against the checked inputs. Proofs and scratch
Go drivers are .work/windows-std/dynamic-{final-,}identity/, dynamic-regression.log
and final-byte-identity.log. The final producer bao-final SHA-256 is
a7717335842f047f5aeb1d3c92020e328349d7c0376565465c15290172e561ae.

Validation passed all 11 Bazel suites with --nocache_test_results, Go vet,
actionlint, shell syntax checks and git diff --check. CI already invokes the
static suite on native Windows amd64/arm64, so those jobs now require std's
native control, both binding modes and omission negatives before static C++.
No workflow dispatch, release publication, commit or push occurred. README now
contains the public GNU std recipe, notice requirements, FLS lifetime/key scope
and native-versus-Wine boundaries. Unrelated staged work and the README swap file
were preserved; scratch artifacts remain under .work/.

Representative reproduction (matching native Windows hosts omit the runner):

```sh
rustup toolchain install 1.99.1 --profile minimal \
  --target aarch64-pc-windows-gnullvm --target x86_64-pc-windows-gnu
bao-verify -root "$PWD" -bao /absolute/path/to/bao -go /path/to/go1.26.10 \
  -suite static -target windows/arm64 -windows-driver clang \
  -windows-cc /path/to/llvm-mingw/bin/aarch64-w64-mingw32-clang \
  -windows-cxx /path/to/llvm-mingw/bin/aarch64-w64-mingw32-clang++ \
  -windows-ar llvm-ar \
  -static-runtime-root /path/to/llvm-mingw/aarch64-w64-mingw32 \
  -windows-runner /path/to/arm64-wine-wrapper \
  -evidence .work/results/recheck-windows-std-arm64
# Repeat for windows/amd64 and the x86_64-w64-mingw32 prefix.
bazel test --lockfile_mode=error --nocache_test_results //:tests
CGO_ENABLED=0 GOTOOLCHAIN=local go vet ./...
```
The task-owned ARM64 Wine holder was removed after verification. No native
consumer or task Wine server remained active at cleanup; raw artifacts and
source/provenance records were retained for review.

## 2026-11-09: Classify the documented Windows profiles as supported

At the user's request, removed the experimental classification from Windows
amd64/arm64 in README, CLI help, target descriptors, generated package profile
metadata and the Windows verification suite's profile text. Updated README
heading links and corrected the verifier's stale blanket Rust std exclusion to
refer to its separate GNU std static suite. This supersedes the experimental
status wording in earlier Windows entries for the currently documented profiles.

Support covers the compiler/runtime combinations and boundaries established by
the preceding execution records. MSVC Rust targets, Microsoft static/debug CRTs,
bigobj, ARM64EC, Windows/386 and unwinding through Go retain their documented
limits. README still distinguishes Wine execution from pending native Windows
CI verification; this classification change does not claim a new native run,
signing check or release result. The existing CI gates remain required.

Validation on macOS 26.5.2 arm64 with Go 1.26.10, CGO_ENABLED=0,
GOTOOLCHAIN=local, GOENV=off and GOWORK=off:

```sh
go test ./toolchain ./cmd/bao ./cmd/bao-verify
git diff --check
```

All three test packages and the diff check passed. The affected Go files are
gofmt-clean; a source scan leaves experimental labels only on the separate Linux
profiles and unrelated Darwin implementation boundaries. Changes affect support
labels and metadata; Windows native inputs were not rebuilt or executed again.
Unrelated staged work was preserved. No commit, push or publication occurred.

## 2026-11-09: Native Windows CI startup paths and a shorter consumer overview

Investigated the reported [Windows amd64 job](https://github.com/moriyoshi/bao/actions/runs/42505080131/job/128805864595)
from run 42505080131, commit ed614b87ccdd4f6b5254be9b02f25fb81ec46a2a.
The user committed the earlier work while this review was underway; unlike the
older run inspected at the start of the release-readiness check, this run does
include the current Windows implementation. Its Windows Server 2025 image was
windows-2025-vs2026 20261103.298.1, with VS Developer PowerShell 18.11.3,
MSVC 14.51.36231, Go 1.26.10 and Rust 1.99.1. VC setup tests, toolchain setup
and Go unit tests passed. The first bao-verify invocation then failed with:

```text
bao-verify: The system cannot find the path specified.
```

No Evidence line or verifier artifacts were produced. The failure is before
native fixture compilation/execution. The original uncontextualized error does
not identify which startup path failed; this investigation does not claim an
exact failing junction/path was reproduced on a native Windows VM. Raw logs
and the formatting-stripped copy are in .work/ci-42505080131/.

ci/check.sh now explicitly converts the workspace, built Bao executable and
selected Go executable to absolute Windows paths with cygpath. Every native
verifier invocation sets MSYS2_ARG_CONV_EXCL=* so Git Bash cannot reinterpret
its already prepared paths or target arguments. The verifier normalizes path
separators and distinguishes bare PATH lookups from qualified paths. On Windows
it keeps the existing absolute executable path instead of an additional
EvalSymlinks filesystem walk; execution and file hashing use that same path.
Unix/Bazel symlink resolution is retained. Root and tool resolution failures
now identify their input path. These changes apply only to the integration
harness; consumer signature/trust-policy checks in package verify were not
relaxed. A hosted rerun is still required to establish that this fixes the
specific reported startup failure.

Added maintained regression coverage for absolute paths, paths with spaces,
Windows forward slashes, PATH lookup, symlinked tools and logical Bazel runfiles.
Using the pinned Go 1.26.10 SDK with CGO_ENABLED=0, GOTOOLCHAIN=local, GOENV=off
and GOWORK=off, go test ./cmd/bao-verify passed on macOS 26.5.2 arm64. The Windows
amd64 test executable was separately cross-compiled and the path regressions
executed under Wine 11.21/Rosetta; all five subtests passed without skips.
This is Windows-code execution under Wine, not a native Windows VM check.
The maintained Bazel verifier test target, shell syntax, actionlint and
whitespace checks also passed. Reproduction:

```sh
go test ./cmd/bao-verify
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c \
  -o .work/ci-42505080131/verify-test-windows-amd64.exe ./cmd/bao-verify
# On matching Windows, execute the .exe directly; locally this used Wine:
.work/windows-std/run-amd64.sh \
  "$PWD/.work/ci-42505080131/verify-test-windows-amd64.exe" \
  -test.v -test.run TestResolveRunfileToolPaths
bazel test --lockfile_mode=error --nocache_test_results //cmd/bao-verify:verify_test
bash -n ci/check.sh
```

At the user's request, shortened README's Windows overview from 198 to 27 lines
and placed it under Library consumers. It now covers application builds,
required DLL deployment, TLS/thread affinity, Shutdown and supported boundaries.
The compiler and Rust std build recipes are retained in a separate 66-line
Windows producer reference under Library developers, together with compiler
flags, archive/notice requirements and input limits. Corrected the generic
archive instructions to distinguish Darwin/Linux partial linking from Bao's
own Windows COFF member selection. Distribution instructions retain Windows
helper and linked-runtime notices. Detailed COMDAT, lowering and FLS findings
remain in the preceding journal entries and the maintainer section.

The removed consumer overview also contained a local-only Microsoft toolchain
under Wine recipe. Its operational details remain here rather than in the
application workflow. Keep Microsoft's notices with a disposable toolchain,
disable its vctip.exe helpers as described by the upstream msvc-wine workaround,
and use the existing ci/msvc-wine.sh path adapter:

```sh
export MSVC_TOOLS=/absolute/path/to/VC/Tools/MSVC/14.44.35207
export MSVC_ARCH=x64 WINE=wine WINEPREFIX=/absolute/path/to/disposable-prefix
export WINEDLLOVERRIDES='vcruntime140=n,b;vcruntime140_1=n,b'
bazel run //:verify -- -suite windows -target windows/amd64 \
  -windows-driver msvc -windows-cc "$PWD/ci/msvc-wine.sh" \
  -windows-cxx "$PWD/ci/msvc-wine.sh" -windows-ar llvm-ar \
  -windows-runner "$PWD/ci/wine-run.sh"
```

ARM64 needs MSVC_ARCH=arm64 and a matching ARM64 Wine runner. GNU compiler legs
need their matching runtime DLL directories. Hosted CI uses native installed
compilers and native Windows execution, rather than this Wine procedure.
No compiler or runtime redistribution is authorized by this recipe.

The v0.1.0 readiness review remains gated on successful hosted checks for the
release source. In run 42505080131, unit, Darwin arm64 and both Linux jobs passed;
both Windows jobs failed, and Darwin amd64 was still running when inspected.
The older successful v0.0.0 rehearsals do not validate this changed tree. Release
assets currently cover the six documented Darwin/Linux CLI hosts. No release,
tag, commit, push or workflow dispatch was performed by this agent. The existing
README swap file and user changes were preserved.

## 2026-11-09 Windows package publication after successful DWARF translation

The next user-reported Windows CI failure reached translation successfully:
three COFF objects, three system imports, two initializer tables and three native
unwind tables. Publication then failed with "Cannot create a file when that file
already exists." This is a separate failure from the preceding startup-path
investigation: the new log establishes that the verifier now starts the producer.

The shared publisher created an empty destination reservation with os.Mkdir,
then renamed the staged package over it. That works on the supported Unix hosts.
In pinned Go 1.26.10, Windows syscall.Rename uses MoveFileW, which refuses an
existing destination, including an empty directory. Microsoft's API contract is
documented at https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefilew.
The original Windows toolchain test executable reproduced this failure under
Wine before changing the publisher; its log reports "File already exists."

Split publication by host. Unix keeps its existing implementation; Windows
checks that the source is a directory and directly uses the non-replacing move.
The producer already stages beside the destination, keeping the move on one
volume. No destination is deleted or replaced. An existing file or directory,
or another producer winning the publication race, leaves the losing stage
intact. Windows errors now identify both publication paths. Added regression
tests for those preservation properties, racing producers, invalid sources and
the actual build/translate CLI paths with runtime/generated bindings and spaces
in the output path. The Windows CI unit-test step now includes toolchain and
cmd/bao before integration fixtures. Moved the existing POSIX shell linker
failure fixture into the existing !windows test file; its Unix coverage remains.

Verification used macOS 26.5.2 arm64, pinned Go 1.26.10 with CGO_ENABLED=0,
GOTOOLCHAIN=local, GOENV=off and GOWORK=off, and Bazel 8.4.2. macOS tests for
toolchain and cmd/bao, go vet for those packages, all 11 uncached Bazel test
targets, bash syntax, actionlint and git diff --check passed. Complete applicable
Windows amd64 toolchain and cmd/bao test executables passed without skips under
Wine 11.21/Rosetta. Windows arm64 test executables for both packages compiled;
they were not executed in this investigation. This is not a native Windows VM
verification. Reproduction with the pinned SDK selected as go:

```sh
go test ./toolchain ./cmd/bao
go vet ./toolchain ./cmd/bao
GOOS=windows GOARCH=amd64 go test -c \
  -o .work/ci-windows-publish/toolchain-after.exe ./toolchain
GOOS=windows GOARCH=amd64 go test -c \
  -o .work/ci-windows-publish/bao-tests.exe ./cmd/bao
.work/windows-std/run-amd64.sh \
  "$PWD/.work/ci-windows-publish/toolchain-after.exe" -test.v
.work/windows-std/run-amd64.sh \
  "$PWD/.work/ci-windows-publish/bao-tests.exe" -test.v
bazel test --lockfile_mode=error --nocache_test_results //:tests
```

Also freshly compiled examples/windows_runtime/native.c, native.cpp and
testdata/bindings_integration.c for x86_64 Windows using LLVM-MinGW 20261104
UCRT Clang 23.1.5. Each used -O2 -g -ffreestanding -funwind-tables
-fno-omit-frame-pointer; the C++ source additionally used -std=c++20. Packed
the three objects with llvm-ar rcS. A freshly built Windows Bao executable ran
under Wine with native Windows paths and the exact failing nine-symbol command:

```sh
bao.exe build -target windows/amd64 -o dwarf-native -bindings dwarf \
  -symbol bao_windows_run -symbol bao_windows_cpp_run \
  -symbol bao_scalar_ints -symbol bao_scalar_floats -symbol bao_scalar_mixed \
  -symbol bao_scalar_narrow -symbol bao_scalar_pointer -symbol bao_scalar_wait \
  -symbol bao_scalar_u32 library.a
```

It reported the same 3/3/2/3 translation counts and successfully published the
typed package. Copied that package into a scratch module with the exact maintained
typed consumer from cmd/bao-verify/windows.go, then freshly linked it with Go
for windows/amd64, CGO_ENABLED=0 and CC/CXX/RUSTC pointing to unavailable tools.
The resulting executable passed under Wine: scalar integer/FP/mixed/spilled
arguments, pointers, scheduler transition, constructor, native unwind lookup and
C++ scope cleanup. No cached consumer executable was used to validate changed
inputs. This fixture does not establish every compiler/runtime combination;
the complete native Windows CI matrices still need to run on the updated tree.

Raw baseline/fixed test logs, fresh native objects/archive, Windows producer,
published package, consumer and execution log are in .work/ci-windows-publish/.
The input archive SHA-256 is
93671cc8cfb46b7a429a993d9c9fb743dbadf2a61be39a77f2612a24b551e4c9;
the Windows producer is
6dcaaabaa655a738e915e505ed7c5f99ea018680b7ca1276dbbcd3155100f02a;
the executed consumer is
ed987017bcf5d100ae00e6391179c0e4322bf5532a0dcf3185a1e3732dd7312c.
No commit, push, tag, release or workflow dispatch was performed.

## 2026-11-09 Host-native compiler guards in consumer verification

The next native Windows CI log passed pecoff, bindings, toolchain, cmd/bao and
cmd/bao-verify unit tests, then failed the DWARF consumer build with
"CC environment variable is relative; must be absolute path: /bao-no-cc".
Windows Go validates CC, CXX and FC before building, even with CGO_ENABLED=0.
Unlike Unix Go, Windows Go does not consider a drive-less /bao-no-cc absolute.
This corrects the verification scope of the preceding publication entry: its
consumer was cross-linked with macOS Go and then executed under Wine. That
established publication and consumer runtime behavior, but did not exercise
the Windows Go executable's environment validation.

Added one consumerEnv helper for all host-side compiler-disabled build paths.
It derives unavailable compiler paths from the host's absolute scratch path,
sets CGO_ENABLED=0 and preserves target overrides. CC, CXX and FC are quoted
using Go's argument-list convention without escaping backslashes; RUSTC remains
a single unquoted executable path. This handles scratch paths containing spaces.
Applied it across Windows DWARF/manifest/runtime, Rust no_std/std, lifecycle,
exceptions, weak externals, COMDAT and static-runtime checks, and shared consumer,
signature and release checks. Other host cross-builds use the same helper.
Docker command strings retain Linux paths, since those are interpreted inside
the Linux container. Producer compiler settings remain available for compilation.

Added maintained tests for host-absolute unavailable guards, target overrides
and paths with spaces. A real host Go subprocess builds a fresh pure Go consumer;
the negative control changes its source to import C and enables CGO, requiring
failure specifically on the unavailable compiler path. Native Windows CI's
existing cmd/bao-verify test step runs this test. Bazel declares its pinned SDK
runner as test data and supplies BAO_VERIFY_TEST_GO; the test supplies writable
cache and GOPATH directories when the sandbox does not provide absolute ones.
An initial Bazel run exposed the missing cache default in the new test; after
fixing the test environment, the maintained target passed with the declared SDK.

Verification used macOS 26.5.2 arm64, Go 1.26.10, Bazel 8.4.2 and Wine 11.21
under Rosetta. Downloaded the official Go 1.26.10 windows-amd64 SDK into
.work/ci-windows-compiler-env/ and executed its go.exe under Wine. The original
environment reproduced the exact reported CC error (exit 1). Corrected absolute,
quoted CC/CXX/FC values allowed Windows Go to freshly link the exact maintained
typed Windows consumer in a scratch directory containing spaces. The native
package bytes came from the preceding publication investigation's freshly
compiled Clang archive; no native inputs changed in this guard-only fix. The
new executable passed under Wine, reporting scalar ABI/FP/mixed/spills/pointers/
scheduler, constructor, native unwind lookup and C++ scope cleanup. Its SHA-256
is d48be251d4cefb0dbf882e21511fbe8270b2f606dadec6974dc98d69b0c2fc27.
This time Windows Go performed the linkage; no prior consumer executable was
used as evidence. Baseline/fixed command files, logs and executable remain in
that scratch directory. These are emulated Windows checks, not native VM checks.

macOS verifier tests passed, including the real Go build and CGO negative
control. All applicable Windows amd64 verifier tests passed without skips under
Wine with the Windows SDK on WINEPATH, including the same positive/negative
build test. Windows arm64 verifier tests compiled but were not executed.
The maintained Bazel verifier target, go vet ./cmd/bao-verify, formatting and
git diff --check passed. Reproduction with the pinned SDK selected as go:

```sh
CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off GOWORK=off go test -count=1 -v ./cmd/bao-verify
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c \
  -o .work/ci-windows-compiler-env/verify-tests.exe ./cmd/bao-verify
# WINEPATH contains the downloaded Windows SDK's bin directory, as a Windows path.
WINEPATH='Z:\Users\moriyoshi\Source\bao\.work\ci-windows-compiler-env\go\bin' \
  .work/windows-std/run-amd64.sh \
  "$PWD/.work/ci-windows-compiler-env/verify-tests.exe" -test.v
bazel test --lockfile_mode=error --nocache_test_results //cmd/bao-verify:verify_test
go vet ./cmd/bao-verify
```

The full native Windows compiler/runtime matrices still require a hosted rerun;
this investigation does not establish their complete success. This agent did
not commit, push, tag, publish or dispatch workflows; the user updated HEAD
independently while the work was in progress.

## 2026-11-09 Linux CI sandbox defaults and source revision check

Read both reported run 42510210430 logs through the GitHub API. Job
128821514007 (linux-arm64) and job 128821513787 (unit on linux-amd64) both failed
TestConsumerBuildWithGo: "build cache is required, but could not be located:
GOCACHE is not defined and neither $XDG_CACHE_HOME nor $HOME are defined".
Each ran source 8a6ae36256732a8d9965954a692d39398cc0a5b1. Inspection of that
revision confirms that the test used /usr/bin/go from PATH and omitted its own
cache fallback. This was the intermediate revision before the preceding entry's
explicit Bazel SDK dependency and GOCACHE/GOPATH fallback were included. Both
fixes are already present in the current checkout at df7c946592cdbb65472231ba23e2a123ee7a01ff.
Both reported jobs missed the successful-result cache and actually ran tests;
this failure is not stale cached success or a Windows compiler-guard regression.

Strengthened the maintained test to explicitly clear HOME, XDG_CACHE_HOME,
GOCACHE and GOPATH before constructing the consumer harness. This forces the
sandbox case even when a developer's shell supplies working defaults. Kept
the real Go subprocess and the CGO-enabled unavailable-compiler negative control.

With Go 1.26.10 and Bazel 8.4.2 on macOS 26.5.2 arm64, all 11 uncached Bazel
test targets passed, including the strengthened verifier test with its declared
SDK. Cross-compiled the current verifier tests for Linux arm64 and amd64, and
downloaded the official matching Go 1.26.10 SDKs into .work/ci-42510210430/.
Ran them in existing bao-static-linux:arm64/amd64 Docker images with network
disabled, a read-only root and scratch mount, and an executable /tmp tmpfs.
The images' ordinary go command is gccgo 14.4.0, so BAO_VERIFY_TEST_GO explicitly
selected the downloaded SDK. Linux arm64 executed in the local Colima arm64 VM;
all verifier tests passed without skips, including both build controls.

The amd64 Docker attempt under the local foreign-architecture emulator failed
inside the Go SDK with corrupted compiler arguments. A serial retry with
GOMAXPROCS=1, GOFLAGS=-p=1 and GODEBUG=asyncpreemptoff=1 instead faulted in
os.(*File).readdir. An independent, plain Go hello-world build with a minimal
environment and no Bao code also crashed. No amd64 execution pass is claimed;
native amd64 CI remains required. No workaround for this local emulator failure
was added to the project or CI. Raw job metadata/logs are .work/job-128821*.json
and .log; local verification logs and SDKs are .work/ci-42510210430/.
Reproduction from the workspace with the pinned SDK selected as go:

```sh
bazel test --lockfile_mode=error --nocache_test_results //:tests
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c \
  -o .work/ci-42510210430/verify-tests-linux-arm64 ./cmd/bao-verify
docker run --rm --pull=never --platform linux/arm64 --network none \
  --read-only --tmpfs /tmp:exec -v "$PWD/.work/ci-42510210430:/work:ro" \
  -e BAO_VERIFY_TEST_GO=/work/sdk-arm64/go/bin/go bao-static-linux:arm64 \
  /usr/bin/env -u HOME -u XDG_CACHE_HOME -u GOCACHE -u GOPATH -u GOROOT \
  /work/verify-tests-linux-arm64 -test.v
```

Formatting and git diff --check passed. No commit, push, workflow rerun or
release was performed. Rerunning old source would retain the old failure;
hosted checks must use the revision containing the SDK/cache fixes.
## 2026-11-09: Darwin typed bindings with cgo and internal linking

Generated Darwin typed adapters now compile when cgo is enabled. They import
runtime/cgo in that mode and exclude the bundled fakecgo bootstrap, including
the previously untagged assembly defining crosscall2. The cgo-disabled path
still uses the existing bundled bootstrap. This allows a real cgo dependency
in the same application when Go's internal linker is selected. Other target
profiles and PureGo runtime registration were not changed. Generated packages
must be regenerated to receive the new files and constraints.

Verification used macOS 26.5.2 arm64, stock Go 1.26.10, Apple clang 21.0.0,
Rust 1.99.1 and Cargo 1.99.1. With GOROOT unset, built fresh CLI and verifier
from source using `go build -o .work/cgo-investigation/bao ./cmd/bao` and
`go build -o .work/cgo-investigation/verify ./cmd/bao-verify`, then ran:

    .work/cgo-investigation/verify -suite bindings -target darwin/arm64 \
      -bao "$PWD/.work/cgo-investigation/bao" \
      -go /Users/moriyoshi/.local/share/mise/installs/go/1.26.10/bin/go \
      -evidence "$PWD/.work/cgo-investigation/results-release"

The suite freshly compiled native C and Rust, generated manifest and DWARF
bindings, linked and executed cgo-disabled consumers, and checked their ad-hoc
Hardened Runtime signatures. It separately linked and executed cgo-enabled
consumers with `-ldflags=-linkmode=internal`, first with no application cgo
dependency and then with a real package calling a C function. Both binding
modes and the Rust std fixture ran; the latter exercises panic/RAII and TLS
destruction. The cgo-dependent variants ran at GOMAXPROCS=1 and 4. Cgo-enabled
executables were not separately signed. `go test ./bindings ./cmd/bao-verify`
passed with Go 1.26.10. The existing Rust unwind negative control passed.

For a negative control, a default cgo-enabled build of the newly generated
bindings-dwarf fixture failed at link time with missing-section errors; Bao's
Darwin ELF containers are incompatible with the default external link path.
Consequently plain `go build` with cgo enabled remains unsupported unless the
consumer selects internal linking, and cgo dependencies requiring external
linking remain unsupported. Darwin amd64 and other Go versions were not tested
for this path. Scratch inputs and logs are under .work/cgo-investigation and
.work/verify-bindings-1094443838. This entry supersedes the earlier blanket
statement that typed Darwin bindings cannot be combined with runtime/cgo.

## 2026-11-09: Linux and Windows typed bindings with cgo

Extended the generated typed adapters to Linux and Windows when cgo is enabled.
Linux excludes the fakecgo bootstrap and imports runtime/cgo; its generated
binding requires Go's internal linker. Windows retains Go's native Windows
runtime transition. With cgo enabled, an initial Windows test crashed in a
native imported function because Go represented a dynamic import as a code
thunk where the COFF code expected a pointer slot. Windows generation now
allocates image-private function pointer slots and initializes them from the
named DLLs before native initializers, for both binding modes and cgo settings.
This also changes the earlier Windows dynamic-import implementation; the native
runtime behavior and broader platform matrix need their normal CI verification.

Added `ci/cgo-linux.sh` to build a fresh C/TLS scalar fixture and a real separate
cgo package, and expanded the Windows suite's LLVM-MinGW typed legs with cgo
controls. Generated artifacts must be regenerated. The CLI and README now
describe the internal-linker requirement; PureGo mode remains unchanged.

On macOS 26.5.2 arm64, Go 1.26.10, `go test -count=1 ./bindings ./pecoff
./cmd/bao ./cmd/bao-verify` and `go vet` for those packages passed. With the
Linux arm64 Go 1.26.10 SDK and GCC 14.4.0/binutils 2.44 in the local native
Colima Linux arm64 VM, the following built fresh producer and native objects,
then linked and executed cgo-enabled consumers with and without a separate cgo
dependency and a cgo-disabled control. The separate dependency variants ran
at GOMAXPROCS=1 and 4. The fixture checked scalar ABI, pointer lifetime,
scheduler progress and native TLS finalization:

    docker run --rm --pull=never --network none --platform linux/arm64 \
      -v "$PWD:/repo" -v "$PWD/.work/ci-42510210430/sdk-arm64/go:/sdk:ro" \
      -w /repo -e PATH=/sdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      -e GOTOOLCHAIN=local -e GOPROXY=off -e GOWORK=off \
      -e GOCACHE=/repo/.work/cgo-other/linux-cache \
      -e GOPATH=/repo/.work/cgo-other/linux-gopath \
      --entrypoint /bin/sh bao-static-linux:arm64 ci/cgo-linux.sh

Go's default external linking failed on the Linux fixture with unsupported
relocations and missing native sections; internal linking passed. The Linux
amd64 Docker emulator was killed before completing its build, so no amd64
execution is claimed. Linux loong64 and ppc64le cgo execution was not checked.

Windows amd64 was cross-compiled with Go 1.26.10 and LLVM-MinGW 20261104 and
executed under local Wine on macOS arm64, not native Windows. Fresh manifest
and DWARF C/C++ fixture consumers passed at GOMAXPROCS=1 and 4 with cgo and
internal linking, including a real cgo call, native constructors, imported
functions, unwind lookup and scalar ABI. Cgo-disabled controls and constructor
and unwind negative controls also passed. The cgo-enabled no-other-dependency
control passed separately. Default external linking of the broader fixture
failed with undefined import slots. A Windows arm64 scalar cgo consumer compiled
and linked with internal linking, but was not executed. Windows CI's new cgo
controls have not run on native Windows. Raw artifacts are in
.work/cgo-linux-Lc7KxN, .work/cgo-other and .work/verify-windows-960459213.

Separately added a real cgo dependency to the freshly generated Windows amd64
lifecycle fixture, linked with Go's internal linker and executed it under Wine
at GOMAXPROCS=1 and 4. Both runs passed C/C++ initialization, CRT allocation,
throw/catch/rethrow, native threads, TLS destructors and explicit shutdown.
Wine's libunwind printed a `pc not in table` diagnostic; the fixture's checks
still passed. The Windows verifier now includes this cgo lifecycle case for its
LLVM-MinGW leg; the expanded verifier itself still needs native CI execution.

The broader Windows amd64 verifier using Wine completed with
`CHECKED_WITH_LIMITATIONS`, including cgo-disabled Rust, PureGo and C++ lifecycle
checks and their negative controls, plus the new cgo scalar checks. It used the
verifier built before the later no-other-cgo-dependency and lifecycle checks
were added; those two checks were run separately as described above. The ARM64
cross-link check was repeated using a fresh native C object with two system
imports, one initializer table and unwind metadata; linkage succeeded, but the
result was not executed. No Windows signing or native Windows CI was run.

## 2026-11-09: Explain cgo-enabled builds in the FAQ

Added a FAQ answer for applications with third-party cgo dependencies, covering
regeneration, the internal linker, tested targets and remaining limitations.
Updated the compiler answers to distinguish cgo-disabled consumer builds from
cgo-enabled applications. This summarizes the preceding cgo verification and
does not add a platform support claim.

Verification on macOS arm64: `git diff --check -- README.md JOURNAL.md` passed;
the new FAQ links were checked against the current README headings. No code,
compilation, linkage, native execution or signing checks were involved.

## 2026-11-09: Library author and consumer walkthrough

Added a self-contained README walkthrough based on the sibling `bao-test`
example's C `add` archive, DWARF-inferred typed binding and Go consumer. The
walkthrough separates the author and application into two modules with a local
replacement, explains distribution, and shows cgo-disabled and cgo-enabled
internal-link builds. It does not depend on files or paths in the sibling
checkout. Existing README and journal edits were preserved.

On macOS 26.5.2 arm64, used Go 1.26.10, Apple clang 21.0.0, SDK 26.5 and a
fresh Bao CLI built from the current workspace. Extracted the four shell blocks
from the README into `.work/readme-walkthrough/replay/commands.sh` and ran them
in a new `.work/readme-walkthrough/replay` directory with GOROOT unset,
GOTOOLCHAIN=local, GOWORK=off, GOPROXY=off and an isolated workspace GOCACHE.
The commands compiled the C source, generated the archive and typed package,
linked fresh cgo-disabled and cgo-enabled Go executables, and executed both
natively; each printed `3`. The cgo-enabled example contains no separate cgo
dependency. Reproduction from the replay directory, after placing the fresh Bao
CLI and Go SDK on PATH:

    env -u GOROOT GOTOOLCHAIN=local GOWORK=off GOPROXY=off \
      GOCACHE="$PWD/../../cgo-investigation/cache" sh commands.sh

The replay requires a fresh directory because Bao refuses an existing output
directory. No signing or cross-platform execution was performed. Scratch files
remain under `.work/readme-walkthrough/`.

## 2026-11-09: Rename the walkthrough package

Changed the author/consumer walkthrough's generated package directory and Go
package name from `bin` to `native`, including the build command, distribution
instructions, import and call. The sibling reference and other files were not
changed.

Replayed all four README shell blocks in the fresh
`.work/readme-walkthrough/native-replay` directory on macOS 26.5.2 arm64 with
Go 1.26.10, Apple clang 21.0.0 and SDK 26.5. The current Bao CLI compiled the
C archive and generated the typed package; both cgo-disabled and cgo-enabled
internal-link applications linked and ran natively, each printing `3`. The
cgo-enabled example has no separate cgo dependency. The replay command is in
`.work/readme-walkthrough/native-replay/commands.sh`; it requires a fresh
working directory and Bao/Go on PATH. No signing or cross-platform execution
was performed. `git diff --check -- README.md JOURNAL.md` passed.

## 2026-11-09: gpui-go handoff: amd64 GOT binds, Windows imports, Linux libraries, diagnostics

Handoff input: gpui-go `.agents-workspace/tmp/release-pipeline/bao-handoff/HANDOFF.md`,
issues 1, 2 and 4, then a requested diagnostics feature. Inputs were the real
GPUI archives from that evidence directory and hosted run 42562229131. Toolchain:
Go 1.26.10, Rust 1.99.1 archives, LLVM-MinGW 20261104, macOS 26.5.2 arm64 host.

Issue 1, darwin/amd64 launch abort. The handoff's theory of a missing section was
wrong: the boundary symbols were already defined. Go's amd64 adddynrel rewrites
GOTPCREL to LEA only for a MOV. Other forms (CMP, ADD) reach AddGotSym, which on
Darwin binds the defined symbol by name, and dyld aborts. The binary had four
such flat-namespace binds, including two bytes crate vtables, so a fix limited to
boundary symbols would have moved the abort. New pass
`localizeAMD64GOTReferences` gives X86_64_RELOC_GOT references to native-defined
symbols a private slot in `__bao_local_got`. `__eh_frame` personality fields and
undefined imports are unchanged.

Verification, regenerated from the real archive and overlaid on a scratch copy of
the evidence module, so gpui-go's Darwin import rewrite stayed in place:
- Negative control, pre-fix binary: native execution on an Intel i9-9880H, macOS
  26.6.2 (macbook-pro-2.local): dyld abort, exit 134. Same abort under Rosetta.
- Fixed binary: zero flat-namespace binds. `-smoke` exit 0 under Rosetta, and
  natively on the Intel Mac at GOMAXPROCS 1 and 4.
- darwin/arm64 regeneration: all three .syso byte-identical to the evidence.
Hosted macos-15-intel was not run.

Issue 2, Windows translation. Three separate causes:
- `SysFreeString` was reached by `jne` (0F 85 rel32), which the direct-branch
  check missed. Jcc now counts; a RIP-relative ModRM cannot be 0x80-0x8f, so the
  guard against data references holds. LEA and MOV remain rejected.
- The handoff's 40 names were an undercount, since errors arrived one at a time.
  Collecting them showed 237 on amd64 and 238 on arm64. A catalog was rejected.
  `-windows-import-library` takes producer-named short-import libraries. This
  keeps the earlier decision that import records in native inputs grant nothing;
  `TestEmbeddedImportDoesNotAuthorizeDLL` still passes.
- Go reported findfunc bucket overflow (344 and 261 functions). New
  `foldTextAliases` folds Rust/Itanium and local aliases, like the Darwin pass,
  leaving 15 aliases from about 6,900.

STILL BLOCKED in the repository: three read-only sections per architecture
request 64-byte alignment, above the recorded 32-byte limit, and Go's PE path
cannot request more. The limit was not changed. Only a scratch copy with the
limit lowered got further: translation and successful linkage of the gpui-go
counter for windows/amd64 and windows/arm64. Neither binary was executed; no
Windows host or Wine was available. Issue 2's completion criterion
(release:smoke on windows-2025 and windows-11-arm) is not met.

Library set used for that link, for both architectures: kernel32 user32 gdi32
ole32 oleaut32 shell32 shcore dwmapi imm32 propsys uxtheme advapi32 ws2_32
userenv bcrypt ntdll d3d11 dxgi d3dcompiler_47 dwrite dcomp comctl32 ktmw32
uiautomationcore windowsapp ucrtbase.

Issue 4, `-linux-system-library`. Native execution in an Ubuntu 24.04 arm64
container, using the evidence prelinked object (pl/combined.o): `-smoke` exit 0 at
GOMAXPROCS 1 and 4. Controls: no flag gives 43 unresolved names; a nonexistent
library gives `missing target library`. linux/amd64 was not run. Of the five
libraries in gpui-go's patch, the object directly needs three: libxcb.so.1,
libxkbcommon.so.0 and libxkbcommon-x11.so.0.

Diagnostics. `-v`, `-vv`, `-trace`, `-report` and `-assume-consumer` on build,
translate, inspect and doctor, in `cmd/bao/diagnostics.go`. Checks:
- Plain and -v builds of the darwin/amd64 archive: 36 of 38 files byte-identical.
  bao-build.json and bao-debug.json differ the same way between two plain runs
  (random temp paths in the linker commands), which predates this work.
  Plain and -v Windows failure: both exit 1, no package.
- `inspect -v` on the pre-fix amd64 binary reports 4 flat-namespace binds. The
  fixed binary reports none, with 792 manifest imports compared.
- Ordinal corruption, true positive: an unconsolidated darwin/arm64 package with
  a consumer importing net has 16 dylibs. Native execution aborts in dyld, and
  `inspect -vv` names 53 binds, for example `_class_addIvar` at ordinal 0.
- An early version compared the wrong manifest keys and reported a false OK with
  1 import. It now reads the published keys, and an empty comparison is SKIPPED.

Not implemented: `verified-build -v` findfunc classification; relocation tracing
for COFF objects; final-bind checks for ELF and PE executables. `-trace` reads
artifacts between stages rather than hooks inside each translator pass, so
boundary synthesis and alias folding are labeled inferences. Handoff issues 3,
5 and 6 were not addressed.

Commands: `go test ./...`; scratch reproduction under `.work/handoff-20261109/`.

## 2026-11-09: Opt-in Windows data alignment cap

Supersedes the "STILL BLOCKED" result in the earlier 2026-11-09 gpui-go handoff
entry. The 32-byte data limit and the recorded decision to fail above it remain the
default. At the user's direction, `-windows-max-data-alignment 32` links read-only
data sections requesting more at 32 bytes. Writable data, code and other values
still fail. The generated runtime check uses the applied value. Capped sections
appear in `windows_capped_alignments` in bao-manifest.json, on stderr, and as
`BAO-COFF-ALIGNMENT-CAPPED` (WARN) in diagnostics.

GPUI has three such sections on each architecture, all 64-byte requests. On arm64
they are the pxfm EXP2FT table, zmij STATIC_DATA and utf_types UTF8_DATA; the
amd64 archive merges them under `.rdata`. Whether any code relies on 64-byte
alignment was not audited; the expected purpose is cache behavior.

Verification on macOS 26.5.2 arm64 with Go 1.26.10, LLVM-MinGW 20261104 and the
hosted archives from run 42562229131, using the 26 import libraries listed in the
earlier entry plus the handoff's -link-archive set:
- Negative control, no flag: exit 1 on both architectures, no package.
- With the flag: translation exit 0; 677 amd64 and 663 arm64 objects. They are
  byte-identical to the earlier scratch probe.
- Successful linkage of gpui-go examples/counter (gpui, gpui_prebuilt,
  gpui_headless, CGO_ENABLED=0): PE32+ x86-64 and PE32+ AArch64 executables.

No Windows execution occurred. Neither the arm64 host nor the Intel Mac has Wine.
Issue 2's completion criterion, release:smoke on windows-2025 and windows-11-arm,
remains unmet until those hosted runners execute it.

## 2026-11-09: Settings file for build and translate

`bao build` command lines had grown large (gpui-go's Windows build needs 26
import libraries plus link inputs and notices). Added `-settings FILE` to `build`
and `translate`, in `cmd/bao/settings.go`. Decisions:

- JSON with `schema: 1`, decoded with `verify.Decode`, so unknown keys, duplicate
  keys and trailing values fail. There is no auto-discovery: a file changes what
  is built, so it must be named.
- Settings go through the existing flags with `flag.Set`, so validation stays in
  one place. A flag given on the command line replaces that whole setting, even
  for repeatable flags, because order matters (first import library wins).
- `bindings` is a manifest path, `dwarf`, or an inline manifest. Inline manifests
  use the same `bindings.Parse` as files.
- Paths are relative to the settings file. `${VAR}` expands in paths and an unset
  variable fails. `darwin`, `linux` and `windows` sections apply only to their
  target, and each section's link inputs follow the common ones. A setting a
  command cannot use is an error rather than being ignored.
- `-o` and the diagnostics flags stay on the command line.

Verification on macOS 26.5.2 arm64, Go 1.26.10, LLVM-MinGW 20261104 and the hosted
archives from run 42562229131. One 3.3 KB settings file, with inline bindings and
`${MINGW}` for the per-architecture prefix, was used for both Windows targets:
translation exit 0, and all 688 amd64 and 674 arm64 generated files byte-identical
to the earlier flag-driven builds, including bao-build.json. Negative control: an
unset variable fails before translation. This is translation only; the Windows
smoke remains unrun, as recorded in the previous entry. `go test ./...` passed.

The README was open in an editor during this work, so its settings section is
not yet written.

## 2026-11-09: README settings section

Added the "Settings files" section to README.md, which the previous entry recorded
as not yet written. Documentation only; no behavior changed.

## 2026-11-09: Default settings file

Supersedes the "no auto-discovery" decision in the settings file entry, at the
user's request. Without `-settings`, `bao build` and `bao translate` use
`.bao.config.json` from the working directory if it exists. Parent directories
are not searched. A stderr line names the file because it changes the build, and
`-settings ''` opts out. An unreadable or invalid default file is an error rather
than being skipped.

A settings file can set `ld`, so building in an untrusted checkout with an
explicit archive input can now run a linker that checkout names. Previously only
Cargo inputs ran code from the checkout. `go test ./...` passed; the behavior is
covered by `TestDefaultSettingsFile`.

## 2026-11-09: Rename -settings to -config

Renamed the flag to `-config` to match the `.bao.config.json` default. It was
unreleased, so no `-settings` alias exists. Earlier entries keep the old name.
`bao build` and `bao translate` behavior is otherwise unchanged.

## 2026-11-09: Target variables in config files

Added `${BAO_GOOS}`, `${BAO_GOARCH}` and `${BAO_CPU}` to config-file paths, so a
file can name per-architecture toolchain directories without a caller-set
variable. They take precedence over the environment. `BAO_CPU` is the first field
of the target's Rust triple. They are rejected in `input`, because an `auto` target
is detected from that file.

Chose this over per-architecture override sections, which would need merge rules
that nothing requires yet: gpui-go's only per-architecture difference is a path.

## 2026-11-09: Correction: Windows checks under Wine, and rooted config paths

Corrects the two earlier 2026-11-09 entries that say no Wine was available and that
no Windows binary ran. That was wrong: only `which wine` was checked. A Wine 11.21
install and an arm64 Wine image recipe already existed under `.work/`, as recorded
in the 2026-11-08 Windows entries. These are Wine results, not native Windows.

CI run 42585174002 failed on windows-amd64 and windows-arm64 in four config tests.
On Windows `filepath.IsAbs("/root")` is false, so a rooted path was joined onto the
config file's directory. `applyConfig` now leaves rooted paths alone, and the
linker path check also recognizes `/`. Negative control under Wine 11.21 on
macOS/Rosetta: a windows/amd64 test binary from 46e719e fails the same four tests.
With the fix, the config tests and all of cmd/bao pass under Wine.

GPUI headless smoke under Wine, windows/amd64 (Wine 11.21) and windows/arm64 (Wine
10.0~repack-6, image bao-wine-arm64:20261108 rebuilt from the recorded Dockerfile
and left in place), from the flag-built packages:
- Unmodified: exit 2 on both. Generated init panics resolving
  RegOpenKeyTransactedW, because it resolves every import eagerly.
- An import probe found 2 of 421 amd64 imports unresolved (RegOpenKeyTransactedW,
  TaskDialogIndirect) and 2 of 395 arm64 imports (RegOpenKeyTransactedW,
  icu.dll u_strlen).
- With only those names stubbed to zero in a scratch copy of the generated package:
  `-smoke` exit 0 at GOMAXPROCS 1 and 4 on both architectures.

The stubs were never in the repository. RegOpenKeyTransactedW and icu.dll are
expected to exist on current Windows, so those are Wine gaps. TaskDialogIndirect
is documented as requiring comctl32 v6, which needs an application manifest that a
plain Go executable lacks, so eager resolution may panic on native Windows too.
This was not tested natively. Unresolved: whether a missing export should fail
at startup or only when called.

## 2026-11-09: Wine export tables for the two unresolved GPUI imports

Refines the previous entry. Under Wine 11.21 x86_64-windows, both DLLs load, and
the export tables of its builtin DLLs show:

- advapi32.dll (589 exports) has RegCreateKeyTransactedW but no
  RegOpenKeyTransactedW, so that lookup fails regardless of activation context.
- comctl32.dll (114 exports, default v5 assembly) has no TaskDialogIndirect. With
  an external Common-Controls 6.0 manifest beside the probe executable, the
  import resolves and only RegOpenKeyTransactedW remains unresolved. Without the
  manifest both fail again. This is the same manifest dependence native Windows
  documents; native Windows itself was not tested.

The arm64 export tables were not read: bao-wine-arm64:20261108 was no longer in
the local Docker image store when this check ran.

## 2026-11-09: Windows function imports fail when called

Resolves the question left open two entries back, at the user's direction.
Generated Windows init looked up every function import eagerly and panicked on the
first missing one, so an import a program never calls could stop it from starting.
`baoResolveImport` now stores a `syscall.NewCallback` fallback when a function or
its DLL is missing. A call prints the name to stderr and exits with status 2. It
is not a Go panic, because Go cannot unwind native frames. Data imports still
resolve at startup; a code stub cannot stand in for data.

A missing import cannot be reported at build time, because what is missing depends
on the system running the program.

Wine results, not native Windows. windows/amd64 used Wine 11.21 on macOS/Rosetta;
windows/arm64 used Wine 10.0~repack-6 in bao-wine-arm64:20261108, rebuilt from the
recorded Dockerfile. Go 1.26.10:
- Unmodified GPUI package from the hosted archives, without the scratch stubs of
  the earlier entry: `-smoke` exit 0 at GOMAXPROCS 1 and 4 on both architectures.
  The negative control is the earlier eager package, which exits 2 in init.
- Fixture from a clang-compiled library, linked and run on both architectures: no
  call, exit 0; a present import returns normally; a missing export and a missing
  DLL each print the import's name and exit 2.

The `bao_fixed_` names in the bindings assembly change with the generated source
and are stable between runs. Native windows-2025 and windows-11-arm runs remain
pending.

## 2026-11-10: CI runs on pull requests only

The CI workflow ran on `push` to every branch as well as on `pull_request`, so
each push to a branch with an open pull request started two identical runs. The
`push` trigger is removed; CI now starts on `pull_request`, `workflow_dispatch`
and `workflow_call`. Branches without a pull request get no automatic run and
can be checked with a manual dispatch. Commits landing on main are no longer
built after merge; they are covered by the pull request run that preceded them.

## 2026-11-10: Table-driven generated init for large native libraries

gpui-go native-release run 42748259431 (bao 18c47c8, Go 1.26.10, windows-11-arm)
failed in the smoke `go build` of the generated windows/arm64 package: "VirtualAlloc
of 9193357312 bytes failed" in cmd/compile ssa prove (poset.aliasnodes) while
compiling one function. The Windows generator wrote a straight-line init with one
statement or if+panic per import, data import, section alignment and unwind root,
one append per ARM64 unwind table, and one loop per initializer table. The prove
pass is superlinear in the branches of one function. The Linux ELF generator
(fixups, local fixups with an overflow check, FDE registration, init/fini tables)
and the Darwin TLS generator (fixups, per-section FDE loops, constructor tables)
had the same pattern.

Change: per-entry native addresses are now file-local assembler tables
(`DATA name<>+off(SB)/8, $symbol(SB)` plus one accessor), and constants (DLL and
import names, alignments, counts, addends, .ctors reversal, FDE offsets) are
package-level Go arrays. Init walks each kind with one loop and one panic site;
ARM64 functionRecords is sized up front. Error messages, init order and the
source spellings that bao-verify negative controls patch (`callConstructor(p)`,
`callConstructor(fn)`, `registerFunctionTable(unwindAddress`,
`registerFrame(unwindAddress`, `registerFrame(`) are kept. A Go table of
accessor func values was rejected: each asm function referenced as a value gets
a compiler ABI wrapper, and a 200,000-entry prototype peaked at 4.3 GB RSS
against 40 MB for the data-table form (windows/arm64, go1.27.3).
Darwin dynamic-import addresses stay accessor functions (one per distinct
import), since they resolve through the linker's GOT. Generated Windows source
generation moved to `windowsSource`, Linux to `linuxSource`, Darwin to
`darwinSource`, so tests can feed synthetic plans.

Tests (cmd/bao/tables_test.go): TestGeneratedCodeDoesNotGrowWithTables checks,
for windows amd64/arm64, Linux and Darwin, that function bodies (statements and
calls) and assembler TEXT counts are identical for 3 and 1000 entries per table,
and that output is deterministic. Negative control: re-unrolling only the Windows
alignment check makes it fail (IfStmt 13 vs 1010). TestLargeGeneratedPackagesCompile
(skipped with -short) compiles 40,000 entries per table against a stub purego
module and bounds go build peak RSS at 1.5 GiB; measured on macOS 26.5.2 arm64,
go1.27.3: windows/amd64 368 MiB, windows/arm64 405 MiB, linux/amd64 171 MiB,
darwin/arm64 147 MiB (cross builds, compile and asm only, no link).

Real library, macOS 26.5.2 arm64, Go 1.26.10, LLVM-MinGW 20261104 aarch64 prefix,
the gpui-native-v0.0.0-windows-arm64.lib artifact of run 42748259431 and
dist/bao.config.json at gpui-go 0ef32f4:
- New bao: 664 objects, 395 imports, 45,204 alignment entries, 652 unwind
  tables, 3 constructor tables; 3,072-line Go file, 49,155-line assembler file.
  Compile of the package from a cold cache: 2 s, 253 MB summed compile RSS
  (watchdog script .work/large-tables/watch.sh). Linking a CGO_ENABLED=0 main
  that imports it: 1.9 s, 425 MB peak; PE32+ AArch64.
- Negative control, bao 18c47c8 on the same input: byte-identical syso objects,
  183,056-line Go file; compile passed 8.1 GB RSS within 8 s and was killed.
- That executable's init (imports, 45,204 alignment checks, unwind registration,
  constructors) exited 0 under arm64 Wine 10.0~repack-6 (image
  bao-wine-arm64:20261108 rebuilt from .work/windows-wine/Dockerfile). Negative
  control: one alignment entry set to 1 << 40 panics "native COFF section
  alignment". Emulated, not native Windows.

bao-verify with bao and bao-verify built by Go 1.26.10 (artifacts under
.work/large-tables/):
- windows suite, clang driver, LLVM-MinGW 20261104: windows/amd64 under Wine
  11.21 on macOS/Rosetta and windows/arm64 under the arm64 Wine image: PASS,
  including constructor and unwind negative controls.
- darwin/arm64 native: tls, cpp and darwin suites PASS.
- linux/arm64 in Docker: linux and cpp suites PASS (cpp after pulling its pinned
  gcc image, which the first attempt lacked).
- `go test ./...` (go1.27.3), `CGO_ENABLED=0 go vet ./...`, Windows amd64/arm64
  test compiles of cmd/bao, and git diff --check passed. Bazel was not run.

Not checked: native windows-2025 and windows-11-arm execution, Linux amd64,
loong64 and ppc64le execution, darwin/amd64. gpui-go must bump BAO_REVISION.

## 2026-11-10: Large-table compile test under Bazel

Follows the previous entry, which did not run Bazel. CI run for PR 1 failed
TestLargeGeneratedPackagesCompile on the Bazel unit, linux-amd64 and linux-arm64
jobs: the test action has no HOME, so the nested go build had no build cache.
The test now sets GOCACHE and GOPATH under its temporary directory when neither
GOCACHE nor HOME is set. On macOS 26.5.2 arm64 with go1.27.3, the test binary
run with HOME, GOCACHE and XDG_CACHE_HOME unset passed (17 s from a cold cache,
peaks 142-402 MiB), and `bazel test //cmd/bao:bao_test` (Bazel 8.4.2, with
-test.v and -test.run=LargeGenerated) passed with peaks 148-402 MiB.

## 2026-11-10: Drop embedded LLVM bitcode during translation

Problem, reported from gpui-go v0.0.1 (built with bao 4ca57fa): the
darwin/arm64 module carried 59.1 MB of .syso, of which 9.8 MB was the
unallocated ELF section `.bao.<ns>.__LLVM.__bitcode.19`. It was copied from the
Mach-O `__LLVM,__bitcode` sections of Rust's precompiled std, which survive
`ld -r`. ELFContainer emits every Mach-O section, and the debug strip only
matched `__DWARF`/`__debug_*`. A Rust staticlib built with `lto = "fat"` and
`codegen-units = 1` embeds bitcode in every crate (98.4 MB). Go's linker never
loads these sections, so only the download and module cache paid for them.
`xcrun bitcode_strip -r` failed on that archive. Since the 2026-11-09 entry
"GNU Rust std on Windows amd64/arm64 and coordinated FLS teardown", COFF has
already dropped `IMAGE_SCN_LNK_REMOVE` payloads, including `.llvmbc`.

Change:
- translate.StripBitcode drops the whole Mach-O `__LLVM` segment (`__bitcode`,
  `__cmdline`, `__asm`), its relocations and the symbols defined in it. It shares
  stripSections with StripDebug, which is unchanged except for error text.
- linuxelf.StripBitcode drops `.llvmbc`/`.llvmcmd` with their REL/RELA sections
  and symbols. Unlike StripDebug, it keeps STT_FILE symbols. It also refuses
  SHF_ALLOC sections.
- On COFF, `.llvmbc`/`.llvmcmd` are now dropped by name even without
  `IMAGE_SCN_LNK_REMOVE`. They are counted in Plan.RemovedBitcodeSections and
  RemovedBitcodeBytes instead of RemovedDebugSections.
- In every format, a retained relocation that targets a dropped section or
  symbol fails translation and names the bitcode.
- `build`/`translate` take `-strip-bitcode` (default true; config
  `strip_bitcode`), applied before and independently of `-strip-debug`.
  `-strip-bitcode=false` is a usage error for Windows, which always drops these
  sections. The build log prints "Dropped N bytes of embedded LLVM bitcode from
  M sections". `bao-debug.json` adds `bitcode_stripped`,
  `removed_bitcode_sections` and `removed_bitcode_bytes`.

Verification on macOS 26.5.2 arm64, go1.27.3 for bao and tests, ld-1267,
rustc 1.99.1 (gpui-go's archives). Baseline bao was built from 4ca57fa in
.work/bitcode/base, and new bao from this working tree. Each ran
`bao build -config gpui-go/dist/bao.config.json -target darwin/ARCH -o OUT ARCHIVE`
(scratch in .work/bitcode/):

| input | base .syso | new .syso | dropped |
| --- | --- | --- | --- |
| gpui-go target/size-lto aarch64 libgpui_go_native.a (fat LTO, 144.9 MB) | 139,866,872 | 41,435,048 | 98,431,621 |
| gpui-native-v0.0.1-darwin-arm64.a (release asset, sha256 verified) | 59,152,408 | 49,330,104 | 9,822,103 |
| gpui-native-v0.0.1-darwin-amd64.a (release asset, sha256 verified) | 62,349,512 | 52,424,728 | 9,924,575 |

- For the LTO package, `zip -9 -r` gave 47,728,214 bytes for base and
  12,104,861 bytes for new.
- Base .syso contained 501/247/255 "BC\xc0\xde" signatures; new ones contained 0.
- Apart from the content-derived namespace, generated Go/assembly and the
  bindings were unchanged.
- The manifest renamed 1,002 fewer local symbols on LTO (97,929 base, 96,927
  new). These were locals in the dropped sections.
- `-strip-bitcode=false` on the v0.0.1 arm64 archive reproduced the
  59,152,408-byte baseline.

Linkage and execution: gpui-go's dist/native-smoke/main.go.tmpl was linked
against each package with Go 1.26.10, GOTOOLCHAIN=local and CGO_ENABLED=0. It
calls GPUIInit, creates and shuts down a Sable runtime, and finalizes TLS. Every
build printed PASS with "TLS live=0 freed=2" and exited 0. darwin/arm64 (LTO and
v0.0.1) ran natively. darwin/amd64 (v0.0.1) ran under Rosetta, which is emulated
execution. Base and new executables have equal sizes: 36,098,066 bytes for LTO
arm64, 42,840,962 for v0.0.1 arm64 and 46,684,368 for v0.0.1 amd64. None
contains a bitcode signature, which confirms Go's linker already discarded the
payload. Code signing was not checked separately.

Unit tests cover:
- Removal, remapping, idempotence, retained debug sections and STT_FILE symbols.
- Rejection of extern and section relocations into `__LLVM`, and of an ELF
  `.data` relocation to a symbol in `.llvmbc`.
- COFF name-based removal and separate accounting.
`go test ./...` and `go vet ./...` (go1.27.3) passed. Bazel was not run: no
bazel or bazelisk is on PATH in this environment.

Not checked:
- An LTO darwin/amd64 archive (none was available).
- Linux or Windows archives that actually carry `.llvmbc` (unit fixtures only;
  gpui-go v0.0.1 linux/windows modules carry none).
- The bao-verify suites.

## 2026-11-11: Spike: cgo hook thunks so plain go build works with cgo enabled

Problem: generated Darwin typed packages import runtime/cgo when cgo is
enabled. Go's linker then sees runtime/cgo plus a non-internal host object (the
.syso) and selects external linking (cmd/link/internal/ld/config.go:208 in Go
1.26.10), which cannot consume Bao's Darwin ELF containers. A plain `go build`
on a macOS machine with Xcode therefore fails unless the consumer passes
`CGO_ENABLED=0` or `-ldflags=-linkmode=internal`. Darwin's standard library does
not link runtime/cgo with cgo enabled (`go list -deps net/http os/user
crypto/x509` found it 0 times on darwin/arm64, once on linux/arm64), so the
bundled bootstrap could serve cgo-enabled builds if it coexisted with a real
runtime/cgo when one is present.

Idea tested: an import-slot style thunk. The runtime's `_cgo_init` slot points
to a Bao-owned C-ABI thunk. On its single-threaded first call from rt0_go, the
thunk reads `runtime.iscgo` (initialized to true only by runtime/cgo) and either
forwards to runtime/cgo's `x_cgo_init` or takes the bundled path (here: returns).
`x_cgo_init` is declared in Go as a 1-byte BSS fallback so the reference
resolves when runtime/cgo is absent; runtime/cgo's TEXT replaces it otherwise.
No Bao generator or bootstrap code was changed.

Findings:
- Defining the slot in the .syso fails when runtime/cgo is linked: the ELF
  loader panics with "unexpected non-empty interior symbol"
  (loader.AddInteriorSym) because runtime/cgo's `_cgo_init` is Go DATA. A host
  object may only take over an empty Go symbol. Without runtime/cgo the
  takeover of the runtime's BSS slot worked.
- Defining the slot in Go assembly as `GLOBL _cgo_init(SB), DUPOK|NOPTR, $16`
  wins in every tested case. The loader keeps the larger symbol when one side
  is DUPOK, so 16 bytes beats both the runtime's 8-byte BSS and runtime/cgo's
  8-byte DATA. Two library orders were tested: runtime/cgo loaded after the
  thunk package (layout A) and before it (layout B, via wrapper packages).
- The thunk ran exactly once in every positive build; `go tool nm -size` showed
  a 16-byte `_cgo_init`, and `x_cgo_init` as 1-byte BSS without runtime/cgo and
  as runtime/cgo's TEXT with it.

Results (macOS 26.5.2 arm64, native execution, stock Go 1.26.10 with GOROOT
unset, GOTOOLCHAIN=local GOENV=off GOWORK=off, Apple clang 21.0.0 producing the
aarch64 ELF .syso with `-target aarch64-linux-gnu`; each binary ran at
GOMAXPROCS=1 and 4; the cgo-dependency app made 64 cgo calls from goroutines
locked to OS threads):

| Build | Result |
| --- | --- |
| `CGO_ENABLED=0 go build` | Linked and ran; thunk called, iscgo=false |
| `CGO_ENABLED=1 go build`, no cgo dependency | Linked internally with no flags and ran; thunk called, iscgo=false |
| `CGO_ENABLED=1`, real cgo dependency, `-linkmode=internal`, layouts A and B | Linked and ran; thunk forwarded, cgo results correct |
| Negative: thunk without forwarding, cgo dependency | Hung; killed after 10s at both GOMAXPROCS values |
| Negative: 8-byte DUPOK slot, no cgo and both cgo layouts | Linked and ran, but the thunk was never installed |
| Negative: cgo dependency with default link mode | External link failed, `ld: unknown file type` on the ELF .syso |

Reproduce with `.work/cgo-thunk-spike/run.sh` (sources and log in that
directory; the Go cache path is local to it).

Limitations: only `_cgo_init` was thunked, and the bundled path was a no-op
rather than the real bootstrap. The bundled branch must still set `iscgo`
(safe at that single-threaded point) and the other hooks (`_cgo_thread_start`,
`_cgo_notify_runtime_init_done`, `_cgo_bindm`, `_cgo_pthread_key_created`,
setenv/unsetenv, `set_crosscall2`); `crosscall2` is defined by both bootstraps.
`runtime.iscgo` gets a merged symbol size (2 bytes BSS without runtime/cgo);
this was harmless here but is unexplained. The DUPOK size rule is
linker-internal behavior of Go 1.26.10 and could change. Apps with a real cgo
dependency still need `-ldflags=-linkmode=internal`. Darwin amd64, Linux,
Windows, `-race`, and signing were not checked.

## 2026-11-11: cgo hook-thunk spike on Linux arm64 and Windows amd64 link modes

Follows the Darwin spike entry of the same date.

Linux arm64: the same thunk (`_cgo_init` as a 16-byte DUPOK Go-assembly slot
pointing at a C-ABI thunk in an ELF .syso) was built with the pinned Linux
arm64 Go 1.26.10 SDK and GCC 14.4.0 in the native Colima Linux arm64 VM
(Docker image bao-static-linux:arm64, `--network none`). The .syso was
assembled on the macOS host with Apple clang 21.0.0
`-target aarch64-linux-gnu`. Reproduce from the repository root:

    docker run --rm --pull=never --network none --platform linux/arm64 \
      -v "$PWD:/repo" -v "$PWD/.work/ci-42510210430/sdk-arm64/go:/sdk:ro" \
      -w /repo/.work/cgo-thunk-spike/linux \
      -e PATH=/sdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      --entrypoint /bin/sh bao-static-linux:arm64 ./run.sh

The first run segfaulted at startup in every build without runtime/cgo. Cause:
the spike had no dynamic imports, so Go's linker produced a static (-d)
executable (cmd/link/internal/ld/lib.go:841-844) and skipped dynreloc
(data.go:1003), which is where host-object ELF relocations are converted. The
thunk's ADRP/ADD/B relocations were left as zeros and its first store hit
read-only text. No link error was reported. Real Bao Linux packages always
import libc dynamically. After adding one libc dynamic import
(`//go:cgo_import_dynamic ... "libc.so.6"`) to the spike packages, the
binaries had NEEDED libc.so.6 and the results matched Darwin. Each binary ran
natively at GOMAXPROCS=1 and 4 (log: .work/cgo-thunk-spike/linux/run-dyn.log;
the static-executable run is run.log):

| Build | Result |
| --- | --- |
| `CGO_ENABLED=0 go build` | Linked and ran; thunk called, iscgo=false |
| `CGO_ENABLED=1 go build`, no cgo dependency | Linked internally with no flags and ran |
| Real cgo dependency, `-linkmode=internal`, layouts A and B | Linked and ran; thunk forwarded, cgo results correct |
| net/http import, `-linkmode=internal` | Linked and ran; runtime/cgo linked via net, thunk forwarded |
| net/http or cgo dependency, default link mode | External link failed: `undefined reference to runtime.iscgo` from the .syso |
| Negative: thunk without forwarding, cgo dependency | Segfault at both GOMAXPROCS values |
| Negative: 8-byte DUPOK slot | Ran, but the thunk was never installed |

The external-link failure is specific to the spike's reference to a Go symbol
name. Bao's real objects already fail external linking. On Linux, net/http
pulls in runtime/cgo when cgo is enabled, so such applications still need
`-ldflags=-linkmode=internal` even with thunks.

Windows amd64: generated packages already omit both the runtime/cgo import and
the bundled bootstrap, so no thunk was tried. A fresh typed package was
generated by `bao build -target windows/amd64 -bindings dwarf` from a C object
built with LLVM-MinGW 20261104 (clang 23.1.5) and cross-built with Go 1.26.10
on macOS arm64. It runs under local Wine Devel on macOS arm64; this is emulated
execution, not native Windows. Reproduce with `.work/cgo-thunk-spike/win/run.sh`.
With `add` plus a function calling kernel32 GetCurrentProcessId (one system
import, one unwind table), each binary ran at GOMAXPROCS=1 and 4 (log:
run-dllimport.log):

| Build | Result |
| --- | --- |
| `CGO_ENABLED=0 go build` | Ran; add=42, pid check passed |
| `CGO_ENABLED=1 go build`, no cgo dependency, no flags | Linked internally (no host link with `-ldflags=-v`), no runtime/cgo symbols; ran |
| Real cgo dependency, default link mode | External link failed: `relocation target bao_win_..._unwind_roots_0 not defined` and alignment symbols |
| Real cgo dependency, `-linkmode=internal` | Ran; cgo call correct |

So Windows typed consumers with cgo enabled and no cgo dependency already need
no flags; the README's cgo instructions are stricter than necessary for that
case. An earlier `add`-only fixture did link externally through LLVM-MinGW with
a cgo dependency and ran (log: run.log), but it is not representative.

Limitations: as in the Darwin spike, only `_cgo_init` was thunked and the
bundled branch was a no-op; on Linux the bundled branch must also complete
thread setup inside that call because Linux threads use clone without cgo
hooks. Linux amd64, loong64, ppc64le, Windows arm64, native Windows, `-race`,
and signing were not checked. No Bao code or README text was changed.

## 2026-11-11: Typed bindings build with default go build flags on Darwin and Linux

Implements the hook-thunk design from the two spike entries of the same date.
Previously, generated Darwin and Linux typed packages imported runtime/cgo
when cgo was enabled, so a plain `go build` on a machine with a C compiler
selected external linking and failed. Consumers had to pass `CGO_ENABLED=0` or
`-ldflags=-linkmode=internal`.

Change (bindings/hooks.go, bindings/generate.go):
- The `bao_cgo_<goos>_<arch>.go` file importing runtime/cgo is no longer
  generated. The bundled bootstrap is emitted for cgo-enabled and -disabled
  builds: `!cgo` build constraints are removed at emission, except on the
  upstream crosscall2 assembly, which runtime/cgo also defines and neither
  runtime calls.
- Upstream static hook definitions are rewritten at emission into plain
  declarations (`_cgo_init`, `_cgo_thread_start`,
  `_cgo_notify_runtime_init_done`, `_cgo_pthread_key_created`, `_cgo_bindm`,
  `runtime.set_crosscall2`, `runtime.iscgo`, `runtime._cgo_setenv`,
  `runtime._cgo_unsetenv`). The rewrite count is checked against the hook list,
  so an upstream change fails generation. The embedded `.txt` sources and their
  provenance hashes are unchanged.
- New Bao-authored `bao_bootstrap_hooks.go` and
  `bao_bootstrap_hooks_<goos>_<arch>.s` define `_cgo_init` as a 16-byte
  `DUPOK|NOPTR` slot pointing at `bao_cgo_init_thunk`. From rt0_go, the thunk
  tail-calls runtime/cgo's `x_cgo_init` if runtime/cgo set `runtime.iscgo`;
  otherwise it installs the bundled hooks, sets `iscgo` and tail-calls the
  bundled `x_cgo_init_trampoline`. Thunks exist for arm64, amd64, loong64 and
  ppc64le.
- Linux `syscall.cgo_libc_*` hooks: syscall does not push these names, so Go
  1.26.10's linkname check rejects references from other packages, from Go
  and from assembly alike ("invalid reference to syscall.cgo_libc_setegid").
  Bao instead defines each as a 16-byte DUPOK slot holding the bundled
  trampoline (definitions are allowed), and the runtime/cgo branch of the thunk
  points each back at runtime/cgo's `_cgo_libc_*` C function. References to a
  symbol whose winning definition is in the referencing package pass the check.
- ppc64x rt0_go calls save_g before `_cgo_init`; the ppc64le thunk calls
  runtime·save_g after setting iscgo. A negative control without this step
  still passed the scalar fixture under QEMU (below): systemstack, gogo, mcall
  and asmcgocall all call save_g, so the step only covers the window before the
  runtime's next save_g. It is kept to match the static bootstrap's state.
- CLI hint, NOTICE text, bao-bindings.json runtime text, README,
  examples/README.md, ci/cgo-linux.sh and bao-verify updated. The Darwin
  verifier now builds the no-dependency cgo case with default flags at
  GOMAXPROCS 1 and 4 and adds a negative control requiring the default link of
  a real cgo dependency to fail. The Linux bindings verifier adds a CGO_ENABLED=1
  default-flag build, with unavailable native compiler paths, run at GOMAXPROCS
  1 and 4. The Windows verifier's no-dependency cgo build drops
  `-linkmode=internal`.

Combinations: two generated typed packages in one executable still fail at
link time (`duplicated definition of symbol crosscall2` with cgo disabled,
`bao_cgo_init_thunk` with cgo enabled), so the one-bootstrap rule remains
enforced. Combination with PureGo's own fakecgo was not tested. With a cgo
dependency, the default external link now fails on the bootstrap's dynamic
import relocations (`unhandled relocation for purego_sigfillset ...
R_CALLARM64` on Linux arm64) and, on Darwin, on missing native sections, as
before; `-ldflags=-linkmode=internal` is still required.

Verification, macOS 26.5.2 arm64 host, stock Go 1.26.10 (GOROOT unset,
GOTOOLCHAIN=local GOENV=off GOWORK=off), Apple clang 21.0.0, Rust 1.99.1. Fresh
CLI and verifier were built from this tree into .work/cgo-thunk-impl/verify and
run by `.work/cgo-thunk-impl/verify/run-all.sh` (logs and evidence directories
alongside):

    verify -suite bindings -target T [-image bao-static-linux:cross] \
      -bao .work/cgo-thunk-impl/verify/bao -go <go1.26.10> -evidence ...

- darwin/arm64 (native) and darwin/amd64 (Rosetta 2): PASS. Manifest, DWARF and
  Rust std fixtures each ran with CGO_ENABLED=0 (ad-hoc Hardened Runtime signing
  and signed execution of the cgo-disabled Rust executable), CGO_ENABLED=1 with
  default flags and no cgo dependency, and a real cgo dependency with
  `-linkmode=internal`, at GOMAXPROCS 1 and 4. The default-link negative
  failed as required. Cgo-enabled executables were not separately signed.
- linux/arm64 (native Docker), linux/loong64 and linux/ppc64le (QEMU guest
  execution in bao-static-linux:cross, image sha256:e1b1ecf3b7d7...): PASS,
  including C scalar and Rust std fixtures with CGO_ENABLED=0, and the new
  CGO_ENABLED=1 default-flag scalar build at GOMAXPROCS 1 and 4.
- `sh ci/cgo-linux.sh` in the native Linux arm64 VM (bao-static-linux:arm64,
  Linux arm64 Go 1.26.10 SDK, GCC 14.4.0): fresh producer and fixture; plain
  CGO_ENABLED=1 build ran at GOMAXPROCS 1 and 4; the default link with a real
  cgo dependency failed; the internal-link cgo dependency build ran at 1 and 4;
  the cgo-disabled control ran. Log: .work/cgo-thunk-impl/cgo-linux.log.
- Real cgo dependency on loong64 and ppc64le: the verifier-generated scalar
  consumers plus a cgo package were built inside bao-static-linux:cross with the
  Linux arm64 Go SDK and Debian GCC 14.2.0 cross compilers
  (`.work/cgo-thunk-impl/crossdep/run.sh`) and run under qemu-loongarch64 and
  qemu-ppc64le at GOMAXPROCS 1 and 4: PASS, with runtime/cgo's x_cgo_init and
  x_cgo_thread_start linked and the default link failing.
- ppc64le negative control: removing the save_g call from the generated hook
  assembly still passed the cgo-disabled scalar fixture at GOMAXPROCS 1 and 4
  under QEMU (.work/cgo-thunk-impl/ppc-nosaveg).
- Bootstrap-only link matrix (`.work/cgo-thunk-impl/xlink/link.sh`): a trivial
  main calling os.Setenv linked for darwin/{arm64,amd64} and
  linux/{arm64,amd64,loong64,ppc64le} with CGO_ENABLED 0 and 1. The Darwin
  binaries ran natively and under Rosetta; linux/amd64 ran under Docker's
  x86_64 emulation (bao-static-linux:amd64) at GOMAXPROCS 1 and 4. No
  translated native library was executed on linux/amd64.
- On darwin/arm64, `go tool nm -size` confirmed a 16-byte `_cgo_init`, the
  placeholder `x_cgo_init` without runtime/cgo and runtime/cgo's TEXT
  `x_cgo_init`/`x_cgo_thread_start` with a cgo dependency.
- `go test ./...` and `go vet ./...` passed; new
  `TestBootstrapServesCgoBuilds` checks emitted constraints, removed static
  hooks and generated installs for all six targets. With Bazel 8.4.2 from
  .work/tools, `bazel test //bindings:bindings_test` passed and
  `bazel build //cmd/... //bindings/...` succeeded.
- windows/amd64 under local Wine Devel on macOS arm64 (emulated, not native
  Windows), LLVM-MinGW 20261104 clang driver (`.work/cgo-thunk-impl/verify/
  run-windows.sh`): `CHECKED_WITH_LIMITATIONS`, as before. The manifest, DWARF
  and lifecycle cgo-enabled no-dependency consumers now build with default
  flags and passed; the cgo-dependency legs still use `-linkmode=internal`.
  Windows generation code was not changed.

Not checked: native Windows, Windows arm64 execution, a translated native
library on linux/amd64, combination with PureGo's fakecgo, `-race`, and
signing of cgo-enabled Darwin executables.

## 2026-11-11: Pin Go 1.26.11

Go 1.26.11 addresses build-toolchain vulnerabilities. Bao's Go pins (go.mod
toolchain, MODULE.bazel SDK, CI and release workflows, ci/check.sh,
release/smoke.sh, bao doctor, verified-build and scan profiles, the Bazel
profile, bao-verify, bao-release metadata and translate.LinkerProfile) now
require go1.26.11. Comments citing Go linker/assembler behavior were renumbered
after confirming that cmd/link/internal/ld/macho.go and data.go,
cmd/internal/obj/loong64 and cmd/link/internal/loader and loadelf are
unchanged between 1.26.10 and 1.26.11. README statements that record
verification were changed only where the corresponding check reran with
1.26.11 (below); the Linux C++ profile still records 1.26.10 and says it has
not been rechecked.

Toolchain: darwin/arm64 1.26.11 installed by `mise install go@1.26.11`;
linux/arm64 go1.26.11.linux-arm64.tar.gz downloaded from go.dev and matched
the published SHA-256
6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e
(.work/go1.26.11/sdk-arm64). Bazel's rules_go fetched go1.26.11 for
darwin/arm64.

Relevant 1.26.11 changes, from diffing the two SDK source trees: cgo
directives reject commas and the compiler checks every character of
cgo_import_dynamic library names; cmd/go runs a format check on every .syso
(rejecting LLVM/GCC LTO and bitcode sections such as `.llvmbc` and `__LLVM`,
ELF embedded linker options, and validating COFF `.drectve`); cmd/link rejects
unrecognized .syso formats; and cmd/go and cmd/pack now keep the `.syso`
suffix when truncating long archive member names to 16 bytes. Bao's Darwin and
Linux ELF and Windows COFF objects pass the format check; Bao already drops
`.drectve` from translated COFF, and the base branch drops embedded bitcode.

Regression found and fixed: with 1.26.11, `bao verified-build` (signatures
suite) failed with `unexpected or substituted archive member
"native_0000.syso"`, because verify.memberName still truncated every member to
16 bytes. It now mirrors the 1.26.11 rule (first 11 bytes plus `.syso` for long
.syso names; generated names are ASCII, so cmd/go's byte truncation and
cmd/pack's rune truncation agree). rules_go 0.65.0 packs through `go tool
pack`, so the Bazel profile uses the same names. TestArchiveMemberNames covers
the rule.

Verification on macOS 26.5.2 arm64 with stock Go 1.26.11 (GOROOT unset,
GOTOOLCHAIN=local GOENV=off GOWORK=off), Apple clang 21.0.0, Rust 1.99.1:
- `go test ./...` and `go vet ./...` passed; `bazel test //...` with Bazel 8.4.2
  from .work/tools ran 11 tests, all passing.
- Before the pin bump, from a copy of the tree whose only change was the
  bao-verify version gate (.work/go1.26.11/tree,
  `.work/go1.26.11/verify/run-all.sh`): bindings suite PASS on darwin/arm64,
  darwin/amd64 (Rosetta 2), linux/arm64 (native Docker), linux/loong64 and
  linux/ppc64le (QEMU, bao-static-linux:cross), including the cgo-enabled
  default-flag and cgo-dependency legs; windows suite for windows/amd64 with
  LLVM-MinGW 20261104 under local Wine (emulated, not native Windows):
  `CHECKED_WITH_LIMITATIONS`, as with 1.26.10.
- From the bumped tree (`.work/go1.26.11/verify-main/run-all.sh` and
  rerun.sh): darwin, tls and cpp suites on darwin/arm64 and darwin/amd64
  (Rosetta 2) passed (cpp: `CHECKED_WITH_LIMITATIONS` with its recorded
  `UNSUPPORTED` entries, as before); linux suite on linux/arm64 with
  bao-static-linux:cross passed; static suite on linux/arm64, loong64 and
  ppc64le with bao-static-linux:cross passed; signatures suite on darwin/arm64
  and darwin/amd64 passed after the memberName fix (it failed before it).
- In containers with the Linux arm64 1.26.11 SDK: `sh ci/cgo-linux.sh`
  (bao-static-linux:arm64, GCC 14.4.0) passed, including the default-link
  negative; the loong64/ppc64le cgo-dependency consumers
  (`.work/cgo-thunk-impl/crossdep/run.sh`, Debian GCC 14.2.0 cross compilers)
  passed under QEMU at GOMAXPROCS 1 and 4.
- The bootstrap-only linux/amd64 binaries linked with 1.26.11 for cgo 0 and 1
  and ran under Docker's x86_64 emulation at GOMAXPROCS 1 and 4.

Not rerun with 1.26.11: the Darwin static suite (no prebuilt static
runtime root under .work/static-runtimes), the Linux cpp and linux-cross
suites (their images are not present locally), the bazel and release-smoke
suites, gpui, native Windows, Windows arm64 and hosted CI. The bindings and
windows suite results above came from the pre-bump copy, which differs from
the committed tree only in version pins and the memberName fix; neither
suite uses verified-build.

## 2026-11-11: Drop empty LLVM linker-option sections from Linux ELF output

Follows the "Pin Go 1.26.11" entry. Hosted CI run 42983197798 (PR #4) failed
in the Linux C++ clang++ unwind leg on linux/amd64 and linux/arm64:

    bao-cpp-check/native: disallowed ELF embedded linker options section in
    .syso: .../native/native_0_linux_<arch>.syso

Cause: Clang 19 emits an empty `.linker-options` section
(SHT_LLVM_LINKER_OPTIONS, 0x6fff4c01, SHF_EXCLUDE) with `-std=c++20`, and the
Linux translator copied it into the .syso. Go's linker never applied it, but
cmd/go 1.26.11 rejects .syso files containing SHT_LLVM_LINKER_OPTIONS or
SHT_LLVM_DEPENDENT_LIBRARIES (0x6fff4c04) regardless of size. The local
1.26.11 runs did not cover this because the Linux C++ suites were not run
locally (their images are absent).

Change: linuxelf's encoder replaces empty sections of either type with the
existing empty `.bao.discard.N` placeholder, preserving section indices, and
rejects non-empty ones with an error asking for explicit libraries, since
neither Go's linker nor Bao applies those directives.
TestEncodeDropsEmptyLinkerOptions covers both cases.

Reproduction on macOS 26.5.2 arm64: in bao-static-linux:cross (Debian clang
19.1.7), `clang++ -std=c++20 -O2 -g -fPIC -fno-omit-frame-pointer -pthread
-mno-outline-atomics -stdlib=libstdc++ -c examples/cpp/unwind.cpp` produced
`.linker-options` (and `.llvm_addrsig`); without `-std=c++20` only
`.llvm_addrsig` appeared. A linux/arm64 `bao build -bindings dwarf -symbol
bao_example_run` of that archive with the previous CLI kept one
LLVM_LINKER_OPTIONS section, and a typed consumer cross-built with Go 1.26.11
failed with the CI error (negative control). With the fixed CLI the section
was gone, the consumer linked, and the executable ran natively in the
container with exit 0. `go test ./...` and `go vet ./...` passed with Go
1.26.11. Scratch files are in .work/go1.26.11/llvmopt. The Linux C++ suites
themselves were not run locally; hosted CI is the check for them.

## 2026-11-14: Linux TLS template pointers, AArch64 short branches and unused absolute symbols

Problem: the pythago project (CPython 3.13 from python-build-standalone 20261110,
embedded through Bao on linux/arm64) reported three translator rejections. It
works around each of them.
1. mimalloc's `__thread mi_heap_t *_mi_heap_default = &_mi_heap_empty` leaves
   an `R_AARCH64_ABS64` in `.tdata`: "relocations in ELF TLS templates require
   additional support". The workaround zeroes the initializer in IR, which is
   safe only for pymalloc builds.
2. OpenSSL perlasm `chacha-armv8-sve.o` defines an unreferenced local SHN_ABS
   `mixin`: "unsupported absolute/common/extended symbol mixin".
3. OpenSSL `poly1305-armv8.o` branches with `b.ne poly1305_emit` to a global
   symbol in the same section: "unsupported allocated ELF relocation
   R_AARCH64_CONDBR19".

Change (`linuxelf`):
- `moveTemplateRelocs` moves each absolute 64-bit pointer relocation from a TLS
  section onto `.bao.tls_template`, at the section's template offset. This
  covers arm64 `lowerTLS` and the amd64/loong64/ppc64le `lowerDynamicTLS`. Go's
  linker resolves image-local targets. Imports become ordinary data fixups,
  which the generated init applies before constructors and before any native
  code copies the template (`bao_tls_configure` only records the pointer).
  Other relocation types and pointers into TLS are rejected.
- `resolveShortBranch` patches `R_AARCH64_CONDBR19` (B.cond, CBZ/CBNZ) and
  `R_AARCH64_TSTBR14` (TBZ/TBNZ) in place when the target is in the same
  executable section. It checks the opcode, alignment and range (±1 MiB /
  ±32 KiB) and drops the relocation. Other targets fail with a message naming
  the relocation and target.
- The symbol pass moved into `normalizeSymbols`. It now retires local SHN_ABS
  symbols that no allocated relocation references. A referenced absolute
  symbol fails with "unsupported relocation against absolute symbol"; global
  absolute symbols are still rejected.

Verification. Host: Linux 7.0.0 aarch64 (SVE2 CPU), Ubuntu GCC 13.3.0,
GNU ld 2.42, glibc 2.39, Go 1.27.4 (not the pinned 1.26.11). Producer and
consumers ran natively; there was no emulation.
- `go test ./...` and `go vet ./...` passed. New unit tests cover template
  offsets, import fixups on the template, amd64 template pointers, five
  rejected template forms, absolute-symbol retirement (including a debug-only
  reference), forward and backward branch encoding, and six rejected branch
  forms. Each rejection was checked against its intended message.
- Fixture (.work/arm64-gaps/src): `__thread` pointers to a static object and
  to glibc `environ`, checked and modified in 8 threads plus main, and an
  assembly function with CBZ/TBNZ/B.EQ to global labels and `.set mixin`.
  Unmodified Bao (6ba2de6) reproduced all three reported messages on the
  fixture and on branch-only archives. The patched producer
  (`bao build -target linux/arm64 -sysroot /`) built a CGO_ENABLED=0 purego
  consumer that passed at GOMAXPROCS 1 and 4, freeing 9 TLS blocks with 0
  live.
- Negative controls: a producer that drops moved template relocations returned
  result 2 (the zeroing-workaround symptom). A producer that drops branch
  relocations without patching hung in a branch-to-self until a 120 s timeout.
- Real input: unpatched PBS `libcrypto.a` (sha256 prefix f0e320293189e22d)
  through `-link-archive`, with a C glue that runs ChaCha20-Poly1305. It
  checked the RFC 8439 2.8.2 tag and ciphertext, a 4 KiB round trip and a
  forged-tag rejection. Unmodified Bao failed on `mixin`. With the patch the
  first remaining error was 10 unresolved outline-atomics helpers plus
  `atexit`. Adding `-link-archive $(gcc -print-libgcc-file-name)` and an
  `atexit` wrapper in the glue, the consumer passed at GOMAXPROCS 1 and 4. A
  gcc-linked native control also passed. The image contains SVE code; whether
  the SVE ChaCha path ran was not determined.
- Finding: glibc 2.39 `libc_nonshared.a` `atexit` loads the value of
  `__dso_handle` with an 8-byte LDR. Bao maps `__dso_handle` to the runtime's
  one-byte `char bao_dso_handle`, so Go's linker rejected the misaligned
  `R_AARCH64_LDST64_ABS_LO12_NC`. Compiler-generated C++ uses only
  `&__dso_handle`. Making the runtime identity a pointer-sized self-pointer
  would need `tls.c` changes and regenerating all four Linux helpers. This
  was not done; the README documents the wrapper instead.
- Not run: loong64/ppc64le/amd64 execution of template pointers (amd64 is
  unit-tested only), the Linux cpp/cross suites, Bazel, and pythago's full
  libpython build.

## 2026-11-14: GNU2 TLSDESC on Linux amd64

Problem: the linux/amd64 translator accepted only GD/LD TLS through
`__tls_get_addr` and rejected `R_X86_64_GOTPC32_TLSDESC` and
`R_X86_64_TLSDESC_CALL`, so any object built with `-mtls-dialect=gnu2`
(GCC or Clang) failed, although linux/arm64 already lowers TLSDESC. Unmodified
Bao (6ba2de6) rejected all three fixture archives below with
`unsupported AMD64 TLS model/relocation R_X86_64_GOTPC32_TLSDESC; requires GD/LD`.

Change:
- `linuxelf/cross.go`: the amd64 dynamic-TLS pass retargets each
  `lea x@tlsdesc(%rip), %reg` (REX.W 8D /r, RIP-relative, -4 bias) to a private
  16-byte descriptor with a PC32 relocation and leaves the instruction bytes
  unchanged. The descriptor's first word is an ABS64 relocation to the runtime
  thunk, and its second word is the template offset. The `@tlscall` marker is
  validated as `CALL *(%rax)` (FF 10) and dropped. Local-dynamic TLSDESC uses
  the undefined `_TLS_MODULE_BASE_` with offset 0; DTPOFF32/64 folding was
  already in place. That symbol is retired after lowering, so it is never bound
  as a system import, and any other reference fails as an undefined local.
  GD and TLSDESC descriptors for the same symbol stay separate.
- `linuxelf/native/amd64/thunk.S` (new) implements the TLSDESC ABI: the
  descriptor arrives in RAX and the offset from `%fs:0` returns in RAX. It
  saves the other GPRs and flags, then XSAVE (mask 0xE7: x87, SSE, AVX, opmask,
  ZMM_Hi256, Hi16_ZMM, never AMX tile data) into a 64-byte-aligned stack area
  sized from CPUID leaf 0xD. It falls back to FXSAVE without OSXSAVE. The size
  is probed once and cached. It then calls `bao_tls_lookup` and subtracts
  `%fs:0`. On Linux the `_cgo_init` hook makes Go skip `settls` and starts Ms
  through pthread_create (bindings/hooks.go), so `%fs` is a glibc TCB in native
  code. `tls.c` is unchanged.
- `cmd/bao-native` assembles and partially links the amd64 thunk, as for
  ppc64le. The amd64 helper was regenerated in bao-cpp-cross:20261108 with
  Debian x86_64-linux-gnu-gcc 14.2.0-19 and binutils 2.44. It was previously
  built with GCC 14.4.0, so `tls.c` object code changed too. runtime.bin
  sha256 is 44bd90db...acd6.
- Initial/local exec stay rejected. Both bake a fixed thread-pointer offset
  into code (a GOT constant or an immediate), but Bao's per-thread blocks are
  heap allocations at a different offset on every thread. Supporting them
  would need instruction rewriting, not relocation lowering.

Verification. Host: Linux 7.0.0 aarch64. Docker daemon: linux/arm64; this
daemon cannot run linux/amd64 containers. Go 1.27.4 from the host toolchain,
not the pinned 1.26.11. Producer: linux/arm64 bao. Cross toolchain:
bao-cpp-cross:20261108, built locally from testdata/toolchains/linux-cross.Dockerfile.
- `go test ./...` and `go vet ./...` passed. New linuxelf unit tests cover
  instruction preservation, descriptor and thunk relocations, module-base
  folding and retirement, descriptor sharing and GD/TLSDESC separation, and
  eleven rejected variants. Each rejection was checked against its intended
  error message. Bazel was not available locally and was not run.
- Fixture (scratch, .work/tlsdesc/src): global GD TLS, two static LD
  variables, a 128-byte-aligned 512-byte initialized block, 8 pthreads plus
  the main thread, and an assembly probe. The probe loads patterns into
  RBX..R15 and XMM/YMM0-15, makes the first TLSDESC access of a new thread
  (allocation and template copy), and compares every value. It was built
  three ways: GCC 14.2 `-mtls-dialect=gnu2`, GCC default GD with the
  hand-written TLSDESC probe linked in, and Clang 19.1.7 `-mtls-dialect=gnu2`.
  Relocation inventories confirmed `_TLS_MODULE_BASE_` TLSDESC in both gnu2
  builds. `bao build -target linux/amd64 -sysroot /usr/x86_64-linux-gnu` was
  run in the container. CGO_ENABLED=0 purego consumers ran under emulated
  qemu-x86_64 10.0.13 with `QEMU_CPU=max` (AVX2, no AVX-512) and `qemu64`
  (no OSXSAVE, so the FXSAVE path), at GOMAXPROCS 1 and 4. All 12 runs
  passed, with 10 TLS blocks freed and 0 live after explicit main-thread
  finalization. Driver: .work/tlsdesc/run.sh.
- Negative controls (helper rebuilt the same way): a thunk that does not
  restore R11 failed with failure mask 0x100 on both CPU models. A thunk that
  forces `vzeroupper` after the lookup on the FXSAVE path failed with
  0xffff0000 (all YMM upper lanes). The same forced `vzeroupper` on the XSAVE
  path passed.
- Limitation found: a thunk using only FXSAVE also passed under QEMU `max`.
  An all-assembly check showed that glibc 2.41's `memcpy` there clobbers the
  lower 128 bits of XMM0-8 but leaves the YMM upper lanes alone (it picked a
  legacy-SSE variant). So this environment never exercised the real lookup
  path clobbering upper lanes; only the forced control above shows XRSTOR
  restoring them. AVX-512 state, native amd64 hardware, the Linux cpp suite on
  linux/amd64 (native Docker, hosted CI) and the rebuilt helper's GD path on
  native hardware were not run. The verifier's amd64 C++ flags still select
  GD; no hosted check builds TLSDESC on amd64 yet.

## 2026-11-14: Investigate PR #5 conflict after PR #6

PR #6 (merge dabf36c) and PR #5 (head a992112) both descend from 6ba2de6.
`git merge-tree 6ba2de6 a992112 dabf36c` reports textual conflicts in
README.md and JOURNAL.md. Both journal entries should be retained. The README
needs the GNU2 TLSDESC description from PR #5 and the TLS-template pointer
support from PR #6; PR #5's statement that TLS-template relocations remain
unsupported is now too broad. Both branches change linuxelf/cross.go, but its
changes merge without conflict.

For an integration check, an archive of a992112 in .work/pr5-integration/tree
was combined with the clean three-way merge of linuxelf/cross.go and the
linuxelf/translate.go and linuxelf/translate_test.go files from dabf36c. On
macOS Darwin arm64 with Go 1.27.3, `GOTOOLCHAIN=local
GOCACHE=/Users/moriyoshi/Source/bao/.work/pr5-integration/gocache go test ./...`
passed in that scratch tree. This checks the combined source through the Go
test suite, not a completed Git merge or native linux/amd64 execution. The
pinned Go 1.26.11 was not used. No branch was merged or pushed.

## 2026-11-14: Resolve PR #5 after PR #6

Rebased the GNU2 TLSDESC change onto PR #6, retaining both journal entries and
updating the amd64 README to reflect TLS-template pointer support. The code
merged without textual conflicts. On macOS Darwin arm64 with Go 1.27.3,
`GOTOOLCHAIN=local GOCACHE=/Users/moriyoshi/Source/bao/.work/pr5-integration/gocache go test ./...`
passed on the resolved working tree. This does not verify native Linux amd64
execution or the pinned Go 1.26.11 toolchain.

## 2026-11-14: Linux text alignment beyond 4 KiB corrupts Go interface dispatch

Problem: the pythago session reported that a CGO_ENABLED=0 binary linking its
Bao-generated linux/arm64 CPython package misdispatched interface method calls
before any explicit native call. In its 25-line repro, `fs.ReadFile(fs.Sub(...))`
crashed in `fmt.(*pp).printArg` with a garbage type word. In a larger program
the call landed in `time.Duration.String`. It reproduced with packages from both
main 6ba2de6 and the arm64-translator-gaps branch.

Investigation (.work/statrepro, .work/textalign):
- Bisecting the generated init(), returning before TLS configuration, fixups,
  unwind registration or constructors still crashed. Native code was not
  writing Go memory; the linked image itself was wrong.
- The per-site `TypeAssert` records were intact in the file, and a hardware
  watchpoint on `runtime.emptyTypeAssertCache` never fired.
- `runtime.text` was 0x11000, but the ELF `.text` section and the first symbol
  were at 0x14000. The first text section came from libffi's AArch64 `sysv.o`,
  which is 16 KiB-aligned for `trampoline_code_table` (static trampolines).
- In Go 1.26.11 `cmd/link/internal/ld/data.go`, `textaddress()` assigns
  absolute text symbol addresses starting at `-T` (0x11000 on linux/arm64,
  only 4 KiB-aligned) and sets `runtime.text` to that start. `address()` then
  rounds the `.text` section's Vaddr up to the largest symbol alignment
  (0x14000). `R_METHODOFF` and text `R_ADDROFF` are encoded relative to the
  section Vaddr, but the runtime adds them to `runtime.text`. Every itab built
  at run time therefore uses method pointers 0x3000 too low. Statically emitted
  itabs use direct addresses, which is why most calls worked.
- Minimal reproduction: a C function with `__attribute__((aligned(16384)))`
  translated with `bao build -target linux/arm64 -sysroot /` and linked into the
  same `fs.Sub`/`fs.ReadFile` program faulted. With `aligned(4096)` it printed
  the file. Go assembly cannot request this much alignment, so only host
  objects reach this path. It has not been reported upstream.

Change: `linuxelf` rejects executable sections aligned beyond 4096 bytes on
every Linux target (`MaxSafeTextAlignment`), with an error that names the
section and the opt-in. `-linux-max-text-alignment 4096` (config
`linux.max_text_alignment`) links them at 4096 bytes and records them in
`linux_capped_text_alignments` in bao-manifest.json. It also prints a notice and
reports `BAO-ELF-TEXT-ALIGNMENT-CAPPED` (WARN) in diagnostics, following the
Windows `-windows-max-data-alignment` precedent. The safe limit assumes Go's
default `-T`, which is 4 KiB-aligned on the Linux targets; a custom `-T` is
outside the profile. Darwin's ELF-encoded path goes through the same Go linker
code and was not changed or checked. Windows code is already limited to 16
bytes.

Verification. Host: Linux 7.0.0 aarch64, Ubuntu GCC 13.3.0, glibc 2.39. Go
1.27.4 for Bao, Go 1.26.11 (GOTOOLCHAIN) for consumers. Everything ran natively.
- `go test ./...` and `go vet ./...` passed. New tests cover the rejection, the
  cap and its record, sections at or below 4096 and non-executable sections,
  an unsupported cap value, and the config key.
- Minimal repro: the default now fails translation with the explanatory error.
  With the cap the manifest records `.text` 16384 -> 4096, `.text` and
  `runtime.text` are both 0x11000, and the program prints the file.
- pythago's package: rebuilt from the recorded inputs (all source and
  `-link-archive` hashes matched bao-build.json) with this change applied onto
  arm64-translator-gaps in a scratch worktree, plus the cap. The producer
  reported 4 TLS descriptors, 551 imports and 2 initializer tables, and capped
  one `.text` (ld -r merges libffi's 16 KiB section into it). The original
  repro, with full native init, printed the file through `fs.Sub` on three
  runs; it crashed with the previous package.
- Not run: libffi closures (ctypes callbacks) under the cap. On this 4 KiB-page
  host the trampoline table stays page-aligned in the file, but kernels with
  16/64 KiB pages are unverified. The Linux cpp/cross suites, Bazel and
  non-arm64 targets were also not run.

Rebased onto main after PR #5 and PR #6 merged. `linuxelf/translate.go`,
`linuxelf/translate_test.go` and this journal had additive conflicts; both
sides were kept. On the linux/arm64 host, `go vet ./...` and `go test ./...`
passed with Go 1.26.11 and Go 1.27.4. With a CLI built from the rebased tree
(Go 1.26.11), the 16 KiB repro (.work/textalign/rebased) was rejected without
the cap and, with `-linux-max-text-alignment 4096`, recorded the capped
`.text` in bao-manifest.json and printed the file natively on three runs.
The pythago session separately reported, on the same 4 KiB-page host and
with this branch before the rebase, that ctypes `CFUNCTYPE` callbacks and libc
`qsort` with a Python comparator work under the cap; that was not rerun here.

## 2026-11-14: Linux arm64 shared-object input

Problem: pythago asked Bao to accept python-build-standalone's
`libpython3.13.so.1.0` (PGO+LTO, with OpenSSL, sqlite, libffi, mimalloc and
HACL statically linked) as input, so its producer would not need the LLVM
bitcode archives and LTO lowering. A linked PIC shared object reaches its code,
data and GOT through PC-relative instructions that no longer carry
relocations, so its segments cannot become ordinary relocatable sections
without disassembly. A spike earlier today (.work/so-delink) showed that one
contiguous executable section works if the data pages are made writable at run
time; without that `mprotect` the first `.data` write faulted.

Decision (user): keep the whole load image as one section, linux/arm64 first,
with an export address table, an optional relocatable glue input and
per-function symbols in the first change.

Change (`linuxelf/sharedobject.go`, wired through `TranslateWithOptions`):
- Input forms: a shared object as the whole input, or relocatable input plus
  `-linux-shared-object` (config `linux.shared_object`). The library's
  sections come first, so its constructors run before the glue's.
  `toolchain.Detect` accepts top-level AArch64 `ET_DYN`; `bao build` rejects
  `-link-archive` with a shared-object input and skips debug and bitcode
  stripping for it. bao-build.json records the library's path and hash.
- Image: the `PT_LOAD` range [0, end) plus 64 KiB of padding, as one
  4 KiB-aligned `SHF_ALLOC|SHF_EXECINSTR` section. 4 KiB keeps ADRP arithmetic
  exact and stays within Go's safe text alignment (the earlier text alignment
  entry today); the spike's 64 KiB alignment would have hit that Go linker bug.
- Relocations: RELATIVE (and RELR) and ABS64/GLOB_DAT/JUMP_SLOT against
  definitions become link-time ABS64 against the image; against imports they
  become init-time fixups addressed as base symbol plus offset. A symbol per
  GOT slot would exceed Go's findfunctab limit of 255 functions per 4 KiB,
  because the image is text to Go's linker. TLSDESC slots become Bao
  descriptors in place (`lowerTLS` writes the template offset and points word
  0 at the thunk), and relocations inside the TLS initializer are repeated on a
  `.tdata` template section. DTPMOD64/DTPREL64/TPREL64, IRELATIVE, COPY,
  relocations outside writable segments, PIEs and files without section
  headers are rejected (debug/elf returns no dynamic tags at all without
  section headers).
- Versioned imports: a first check that each required version was the same
  code as the default failed for libpython on `exp`, `exp2`, `log`, `log2`,
  `pow`, `fmod`, `hypot` (GLIBC_2.17 vs the 2.29 defaults without SVID error
  handling) and `pthread_kill` (vs GLIBC_2.34). Fixups now bind versioned
  imports with `dlvsym`; translation fails if the sysroot lacks a version.
- Page protection: the generated init makes the writable segments read-write
  (not executable) first, and makes `PT_GNU_RELRO` read-only after fixups. The
  largest supported page size is the smallest gap between a writable segment
  and executable code (including Go's code beyond the image), at most 64 KiB;
  the package panics on a kernel with larger pages.
- Constructors: `DT_INIT` then `DT_INIT_ARRAY`; `FinalizeRuntime` runs
  `DT_FINI_ARRAY` backwards then `DT_FINI`. `.eh_frame` (found through
  `PT_GNU_EH_FRAME`, which must be terminated) is registered in place.
- Exports: default-version exported functions and data become native symbols,
  plus a generated `SharedObjectExport(name)` / `SharedObjectExports()` table.
  `.symtab` functions become local symbols, capped at 192 per 4 KiB bucket.
- `-buildmode=pie` linked the fixture but crashed in init on an unrelocated
  text pointer. The image now carries one self-pointer in its padding, and the
  generated init panics with a build-mode message when it does not match.
- General fix: the generated Linux package now requests every import library
  with `//go:cgo_import_dynamic _ _ "lib"`. Go's linker records `DT_NEEDED`
  only for libraries whose symbols code references, and a library reached only
  through pointer fixups was not loaded: the fixture's first run panicked with
  `undefined symbol: _ZNSt13runtime_errorC1EPKc` (libstdc++).

Verification, native on Linux 7.0.0 aarch64 (4 KiB pages), Ubuntu GCC 13.3.0,
GNU ld 2.42, glibc 2.39, Go 1.26.11 for Bao and consumers, purego v0.11.3,
CGO_ENABLED=0. Scratch inputs are in .work/so-e2e.
- `go test ./...` and `go vet ./...` pass. New unit tests build a synthetic
  ET_DYN fixture: image layout and relocations, constructor and TLS template
  relocation, exports, protection ranges, page-size limits (16 KiB gap gives
  16 KiB; 2 KiB is rejected), seven rejections, TLS and fixup lowering, glue
  merging, and generated-package compile/size tests for the shared-object
  variant.
- Fixture `libfix.so` (lib.c and cxx.cc; `gcc -shared -fPIC -O2
  -Wl,-z,relro,-z,now ... -lstdc++ -lpthread`) plus glue `libglue.a`, built with
  `bao build -target linux/arm64 -sysroot / -package fix -symbol glue_call
  -symbol lib_threads -linux-shared-object ../libfix.so -o fix ../libglue.a`.
  The consumer printed `ops=35 format=hello/7/5 env=1 threads=85 throw=24
  glue=22 ctor=42`, identical to the native control linked against the .so,
  then `fini=99` after `FinalizeRuntime`, on three runs. This covers function
  and data imports, a RELRO function table, TLS with a pointer initializer
  across 8 threads, a C++ exception thrown and caught in the image, a
  constructor, a finalizer, and glue calling exports.
- libpython3.13.so.1.0 from PBS 20261110, CPython 3.13.18 (sha256
  91c5bd6cbea2b6a9...): `bao build -target linux/arm64 -sysroot / -package py
  -o pkg libpython3.13.so.1.0` reported 4 TLS descriptors, 593 imports (589
  versioned, 652 fixups), 1758 exports, 27674 function names and none dropped.
  The relocation counts match pythago's (53400 RELATIVE, 5314 ABS64, 1323
  JUMP_SLOT, 346 GLOB_DAT, 4 TLSDESC). A Go program calling `Py_Initialize`,
  `PyRun_SimpleString` and `Py_FinalizeEx` through `SharedObjectExport` ran
  smoke.py (ssl/OpenSSL 3.5.9, sqlite 3.53.1, lzma, bz2, decimal, asyncio, 16
  threads, a traceback, versioned libm calls, ctypes `CFUNCTYPE` through libc
  `qsort`) with exit 0 on 3 runs each for the default allocator and
  `PYTHONMALLOC=mimalloc` at GOMAXPROCS 1 and 4. The same with a C glue
  archive (an `atexit` wrapper and `glue_run` calling libpython) passed. The
  executable's `DT_NEEDED` list has no libpython; `/proc/self/maps` showed
  RELRO `r--p`, `.data`/`.bss` `rw-p` and no writable executable mapping;
  `runtime.text` and `.text` are both 0x11000.
- Negative controls: removing the writable `mprotect` from the generated
  package faulted at the first fixup write (SIGSEGV in `tls_patch_pointer`);
  removing the RELRO step left RELRO `rw-p`; `-buildmode=pie` panics with the
  build-mode message.
- Not run: kernels with 16/64 KiB pages, `perf` (`perf_event_paranoid` is 4
  here; `go tool nm` shows the function names), pythago's own glue and test
  suite, other architectures, the Linux cpp/cross suites and Bazel. Loading the
  library's own extension modules with `dlopen` is unsupported: the executable
  does not export the library's symbols dynamically.

## 2026-11-14: Linux shared objects on amd64, loong64 and ppc64le

Problem: the user asked for shared-object input on every supported target,
following the linux/arm64 entry above. This entry covers the other Linux
targets; Darwin and Windows are not done.

Change:
- `delink` takes a per-machine table of dynamic relocation kinds (relative,
  absolute, TLS module, TLS offset, TLS descriptor, static TLS, IFUNC, copy)
  and emits each machine's own 64-bit absolute relocation for the image
  (`R_X86_64_64`, `R_LARCH_64`, `R_PPC64_ADDR64`). PPC64 must be ELFv2 and
  LoongArch LP64D object ABI v1, as for relocatable input.
- TLS slots become marker relocations that `lowerImageTLS` resolves from both
  TLS passes once the template layout is known. A `__tls_get_addr` pair's
  module word is zeroed (Bao's resolver reads only the offset) and its offset
  word gets the template offset; the image's `__tls_get_addr` import is
  already redirected to Bao's resolver on these targets. Descriptors are
  supported where the helper has a thunk (arm64, amd64). loong64 TLS
  descriptors, `__tls_get_addr_opt` on ppc64le, and initial-exec TLS are
  rejected with specific errors. Both kinds of slot now count as TLS
  descriptors in the plan.
- The three `bind` paths share `importFixup`, which addresses image slots
  from the base symbol.
- On ppc64le, a direct call (`R_PPC64_REL24`/`REL24_NOTOC`/`REL14`) from
  relocatable input into the image is rejected: the image's functions derive
  their TOC from r12 at the global entry point, which a direct branch does not
  set, and Go's linker has no cross-TOC stubs. Calls through function pointers
  work.
- `toolchain.Detect` maps shared objects for all four Linux machines.

Verification (`.work/so-cross/run.sh .work/so-cross/bao .work/so-cross/out`):
the arm64 entry's fixture (lib.c, cxx.cc, glue, control) cross-built in
bao-cpp-cross:20261108 with Debian GCC 14.2.0 (`-O2 -fPIC -pthread`,
`-Wl,-z,relro,-z,now`), translated by a linux/arm64 Bao built with Go 1.26.11
against the container's `/usr/<triple>` sysroots, consumers cross-built with
Go 1.26.11 and CGO_ENABLED=0, all run with QEMU user mode in the container on
the arm64 host. This is emulated execution, not native.
- amd64 default (2 DTPMOD64, 2 DTPOFF64), amd64 `-mtls-dialect=gnu2` (2
  TLSDESC), loong64 (2 TLS_DTPMOD64, 2 TLS_DTPREL64) and ppc64le with
  `-Wl,--no-tls-get-addr-optimize` (2 DTPMOD64, 2 DTPREL64) each printed the
  native control's `ops=35 format=hello/7/5 env=1 threads=85 throw=24 glue=22
  ctor=42`, then `fini=99`, on three runs each at GOMAXPROCS 1 and 4. ppc64le
  glue called the image through a function pointer. Page limits: 8 KiB for
  the amd64 objects (GNU ld 4 KiB default) and 64 KiB for loong64 and ppc64le.
- Negative controls: ppc64le glue with a direct call is rejected, and with the
  check disabled the same consumer faulted with a garbage PC on all three
  runs. A ppc64le library linked with the default `__tls_get_addr_opt` and a
  loong64 library built with `-mtls-dialect=desc` are rejected.
- arm64 regressions after the refactor: `.work/so-e2e/run.sh` passed again
  (fixture and four libpython runs). `go test ./...` and `go vet ./...` pass;
  the synthetic shared-object tests now run for all four machines.
- Not run: native (non-emulated) amd64, loong64 or ppc64le execution, real
  libraries other than the fixture on those targets, and kernels with pages
  larger than the host's.

CI correction: the linux-arm64 and linux-amd64 suites of PR #8 failed in the
Linux C++ typed-binding check with `bao: unhandled dynamic runtime adapter`.
The generated `lookupVersion` helper (emitted for every Linux package) called
`purego.SyscallN`, which the typed-bindings rewriter cannot replace; it only
rewrites `purego.RegisterFunc` on function-typed variables. The helper now
uses that form. `TestLinuxSourcesAcceptTypedBindings` generates typed bindings
over both generated Linux variants; it failed with the same message before the
fix. Locally, a shared-object package with `-bindings dwarf` built and ran
with CGO_ENABLED=0 and 1, and `.work/so-e2e/run.sh` passed again.

## 2026-11-14: Windows DLL input

Problem: the user asked for shared-object input on every supported platform;
this entry covers Windows (Darwin follows separately). The Linux approach, the
whole image as one section of Go's text, does not carry over: Go 1.26.11's PE
reader ignores COFF section alignment flags (`cmd/link/internal/loadpe` gives
host text only function alignment), while ARM64 ADRP needs the image's 4 KiB
page offsets; a COFF section holds at most 65535 relocations, and Go's reader
lacks the overflow form; and on amd64 a function table registered for code
inside Go's image is not consulted (the 2026-11-12 Windows entry), so a DLL's
unwind and handler data would need every image-relative address rebased.

Decision (user): Windows first; TLS by patching TEB TLS-array loads with
evidence; handler formats SEH, MSVC EH3 and EH4, and MinGW. Loading the image
into private memory (below) needs no handler-format rewriting at all, so all
four are covered without parsing them.

Change:
- `pecoff.TranslateDLL` prepares the DLL's image (headers and sections at their
  RVAs) and plans the Windows loader's steps; the generated package embeds the
  image (`dll_windows_<arch>.bin`) and `dllLoad` runs them at initialization:
  `VirtualAlloc` (64 KiB-aligned, read-write), copy, DIR64 base relocations
  (other types are rejected), imports by name or ordinal through `LoadLibrary`
  and `GetProcAddress` (a missing import panics, as loading would fail),
  TLS thunks, per-section `VirtualProtect`, `FlushInstructionCache`, and
  `RtlAddFunctionTable` with the DLL's base. Then the helper's TLS
  initialization (the DLL's TLS callbacks receive its base) and `DllMain`.
  `Shutdown` calls `DllMain(DLL_PROCESS_DETACH)` before the helper's finish.
- RtlPcToFileHeader reports no image for private memory; vcruntime's
  `_CxxThrowException` uses it for the thrown ThrowInfo's image base. The
  helper (pecoff/native/runtime.c) gains `bao_winrt_pc_to_file_header` and
  `bao_winrt_cxx_throw`, bound in place of the DLL's imports of
  `RtlPcToFileHeader` and `_CxxThrowException`; the throw replica raises
  0xE06D7363 with EH_MAGIC_NUMBER1 (EH_PURE_MAGIC_NUMBER1 for TI_IsPure) and
  the DLL's base, and passes WinRT exceptions and rethrows to the original.
  Both helper objects were regenerated with `cmd/bao-native` using Debian clang
  19.1.7 in bao-cpp-cross:20261108 (previously Apple clang 21).
- TLS: the DLL's `_tls_index` is set to 0, the slot of the helper's one-slot TLS
  array. Its initializer becomes a `.tls` contribution of a small anchor object
  that selects the helper through the ordinary COFF translation; `.tls` sorts
  before the helper's `.tls$`, so the DLL's data stays at template offset 0.
  The relocated initializer is copied into the template at load. Each TEB
  TLS-array load must have a RIP-relative (amd64) or ADRP+LDR (arm64)
  reference decoding to `_tls_index` within 64 bytes; thunks reuse the COFF
  path's register-preserving code, calling the helper through an address slot
  because private memory may be out of direct-branch range.
- `toolchain.Detect` accepts PE DLLs; exports become `SharedObjectExport` and
  `-symbol` accessors returning load-time addresses (typed bindings work).
- `bao-verify`'s Windows suite gains a DLL leg (testdata/windows_dll.cpp:
  DllMain, a static constructor, `thread_local` with dynamic initialization
  over 8 threads, a C++ throw/catch inside the DLL, CRT/Win32 imports and an
  exported datum), linked by MSVC (`/LD /MD`), LLVM-MinGW and MinGW GCC
  (`-shared -static`), with negative controls that drop the function table and
  the TLS patches.

Verification so far, on the Linux arm64 host with Go 1.26.11: `go test ./...`
and `go vet ./...` pass. Unit tests build a synthetic PE32+ DLL for amd64 and
arm64 (base relocations, imports by name and ordinal, exports with a
forwarder, a TLS directory with a callback and a pointer initializer, one
function-table entry) and check the plan, the TLS thunk branches, the helper
link and the template offset, plus eight rejections. Packages generated from
those DLLs, including one with typed bindings, cross-compiled and linked into
windows/amd64 and windows/arm64 executables. Nothing has executed on Windows
yet; the Windows CI legs are the first execution check.

Windows CI iterations (PR #9, GitHub windows-2025 and windows-11-arm runners,
Go 1.26.11):
- Run 1: the generated package copied the DLL's TLS initializer into the
  helper's template, which the helper emits read-only (`.bao.tpl`); the amd64
  consumer faulted in Go code. The copy now happens only when base
  relocations fall inside the initializer, under VirtualProtect. On arm64 the
  LLVM-MinGW DLL's TLS-array load at 0x1600 was rejected: clang had hoisted
  `ADRP x19, page(_tls_index)` to the function's start, leaving only
  `ldr w9, [x19, #0x18]` near the load (decoded from the error's code dump).
  The evidence now takes that LDR within 64 bytes and its base register's
  ADRP up to 4 KiB earlier; a fixture reproduces the layout.
- Run 2: the LLVM-MinGW (`-shared -static`) DLL leg passed natively on amd64,
  both negative controls included. The MSVC (`/LD /MD`) consumer exited with
  0xC0000602 (fail-fast) with no output then.
- Run 3: LLVM-MinGW passed on amd64 and arm64. MSVC printed the expected
  `threads=85 throw=17 state=142 format=v7 ok=1 value=7` on both, then failed
  fast in `Shutdown`: the helper's finish runs TLS callbacks for process
  detach, and vcruntime's TLS destructor callback reads the caller's TLS,
  recreating the block shutdown had released, so the live-block check fails.
  Finish now releases that block before checking; both helper objects were
  regenerated (Debian clang 19.1.7). `DllMain` detach also now runs before the
  helper's TLS teardown, as FreeLibrary orders it.
- Run 4 (759433a): both Windows suites passed. The DLL leg (testdata/
  windows_dll.cpp; 8 threads, C++ throw/catch, DllMain, static construction,
  imports, exported data, run at GOMAXPROCS 1 and 4, then Shutdown) passed
  natively with LLVM-MinGW 23.1.5, MSVC and MinGW GCC on windows/amd64, and
  with LLVM-MinGW and MSVC on windows/arm64, each with the negative controls
  failing as expected: without the function table registration, and (where
  TLS array loads were patched) without the TLS patches. The existing Windows
  COFF suites passed with the regenerated helper. Not run: Wine, other DLLs
  (no real-world library such as python313.dll yet), and clang-cl-built DLLs.
- Run 5 (journal commit): the LLVM-MinGW amd64 consumer printed the expected
  results, then Shutdown refused with "native Windows shutdown requires
  quiescent native threads". The fixture consumer did not lock its OS thread,
  so Go could run the DLL calls on several OS threads; each kept a TLS block,
  and Shutdown correctly refused. Run 4 passed by scheduling. The consumer now
  calls runtime.LockOSThread, as Bao's other Windows consumers do.

## 2026-11-14: macOS dylib input

Problem: the user asked for shared-object input on every platform; this entry
covers Darwin (Linux is PR #8, Windows PR #9). The Linux approach, the image
as one section of Go's text, fails here: a dylib's segments are contiguous,
arm64 macOS pages are 16 KiB, and Go starts Darwin text at 0x100001000, so a
16 KiB-aligned image would trigger the text-alignment bug of the earlier
2026-11-14 entry, while 4 KiB alignment would put data on code pages. And
arm64 macOS executes only signed pages, or MAP_JIT memory.

Decision: as for Windows, load the prepared image at initialization into
private memory: on arm64, MAP_JIT for the whole range, with every
non-executable segment remapped MAP_FIXED as ordinary anonymous memory so its
data stays writable while code runs; code is copied with
`pthread_jit_write_protect_np(0)`, then the icache is invalidated. On x86_64,
plain anonymous memory with mprotect.

Change (`translate/dylib.go`, `translate/dylibunwind.go`, `cmd/bao/dylib.go`):
- Parse: segments (no `__PAGEZERO`; `__TEXT` must map the header), chained
  fixups for `DYLD_CHAINED_PTR_64`/`_64_OFFSET` with all three import
  formats, or LC_DYLD_INFO rebase/bind/lazy-bind opcodes (weak binds keep the
  dylib's own definitions), the export trie (re-exports and resolvers
  skipped), TLV sections, `__mod_init_func`/`__init_offsets`. ObjC, Swift and
  arm64e are rejected.
- Unwind: libunwind uses compact unwind only through dyld's image list. The
  two-level `__unwind_info` (regular and compressed pages, LSDA index,
  personalities) is decoded and converted to DWARF appended after the image:
  arm64 FRAME/FRAMELESS (factored from the object path), x86_64 RBP_FRAME,
  STACK_IMMD and STACK_IND with ld64's register permutation, plus a zPLR CIE
  per personality (indirect through the dylib's bound slot) and LSDA pointers;
  absolute pointers are rebases. DWARF-mode entries and `__eh_frame`-only FDEs
  register the dylib's own records.
- TLS: an anchor Mach-O object carries the dylib's TLV template (and one
  descriptor, which the object pipeline requires) through `LowerTLSKeeping`,
  which links Bao's TLS runtime with the dylib's template at offset 0; the
  loader points every dylib TLV descriptor at Bao's thunk.
- Generated package: `dylibLoad` runs after TLS configuration and before
  initializers; `SharedObjectExport`/`SharedObjectExports` and `-symbol`
  accessors use load-time addresses. `toolchain.Detect` accepts dylibs, and
  debug/bitcode stripping is skipped for them.
- `bao-verify`'s Darwin suite gains a dylib leg (testdata/darwin_dylib.cpp,
  linked with `xcrun clang++ -dynamiclib`) with negative controls that drop FDE
  registration and the TLV descriptor setup.

Verification so far, on the Linux arm64 host with Go 1.26.11: `go test ./...`
and `go vet ./...` pass. Unit tests check the anchor through the ordinary
pipeline for arm64 and amd64 (template at offset 0), arm64 compact CFI,
x86_64 permutations against ld64's encoder for six register sets plus
STACK_IND, and the export trie. No dylib has been loaded yet: no Apple linker
or macOS host is available here, so the macOS CI legs are the first check.

Superseding design, after review. CI run 2 of PR #10 (19789c1, the MAP_JIT
loader above) passed the dylib leg on native macOS arm64 (macos-26) and on the
Intel runner (macos-26-intel), Xcode 26.6 clang, Go 1.26.11, both negative
controls included. It showed that the parsing, fixups, compact-unwind
conversion and TLV redirection work on a real clang-built dylib, but the
design was rejected on review: the dylib's code ran as unsigned JIT memory,
which hardened-runtime apps may use only with the allow-jit entitlement, and
code review found three defects the fixture did not exercise. Dependent
libraries were never opened, binds ignored the two-level namespace, and the
TLS template was copied from the image after its fixup slots were zeroed, so a
thread-local initialized with an address became null. The user chose to keep
the image inside the executable's signed text instead. A blog post on
restoring dyld memory loading (patching dyld in-process and spoofing its
code-signing checks; it needs allow-unsigned-executable-memory) was reviewed
and rejected for the same reasons.

New design: Go's Darwin linker places a read-only, non-executable host section
in `__TEXT,__rodata`, inside the r-x, signed `__TEXT` segment (maxprot rwx).
Checked here by cross-linking darwin/arm64 with Go 1.26.11 against an ELF
object whose read-only section asks for 16 KiB alignment: the section landed in
`__TEXT,__rodata` at 0x1000b0000, aligned, while `runtime.text` stayed at
0x100001000. `.text` alignment beyond 4 KiB is what misplaces runtime.text, so
the image avoids that bug. The anchor object now carries the prepared image
as that section, with a per-dylib base symbol and no relocations. At load the
generated package makes only the dylib's data segments (16 KiB-aligned in the
image) read-write, applies rebases, opens each bind's library by install name
and binds through that handle (self, flat and weak lookups use the dylib's own
export, else any image), points TLV descriptors at Bao's thunk, restores the
segments' protections, registers the FDEs, builds the TLS template from the
fixed-up image for `bao_tls_configure`, and runs initializers after TLS
configuration. No MAP_JIT and no entitlements.

Verification: `go test ./...` and `go vet ./...` pass on the Linux arm64 host;
a unit test checks the anchor's image section (16 KiB alignment, read-only,
base symbol at offset 0) through the ordinary pipeline for both
architectures. Whether macOS allows the `__TEXT` data pages to become writable
is checked only by the macOS CI legs; hardened-runtime binaries are not
checked.

Follow-up (user request): `@rpath`, `@loader_path` and `@executable_path`
dependencies. `dlopen` resolves them against its caller's image, which in a
Go executable has no rpaths, so the loader expands them itself: the dylib's
code is part of the executable, so `@executable_path` and `@loader_path` name
the executable's directory (symlinks resolved), as dyld treats the main
executable; `@rpath` tries the dylib's LC_RPATH entries in order, each
expanded the same way, and a failed bind lists every path tried. The CI
fixture links `libdep.dylib` (install name `@rpath/libdep.dylib`) with rpaths
`@loader_path/missing` then `@executable_path`, and the consumer finds it next
to itself. A new generated-package test (darwindylib) compiles the loader for
darwin/arm64 at 40000 table entries; it caught a uintptr/int mismatch in the
TLS template code that would have failed every dylib consumer's build.

## 2026-11-14: Loading a dylib from an unlinked file (spike, negative)

Question: Objective-C and Swift dylibs need dyld to load them, because libobjc
and libswiftCore register images only through dyld's notifications. The user
allows no provisional disk writes unless they are hardened. macOS has no
memfd_create or O_TMPFILE; the closest candidate was a file created with
`O_CREAT|O_EXCL|O_NOFOLLOW` in a fresh `0700` directory under `$TMPDIR`,
unlinked (with its directory) before `dlopen("/dev/fd/N")`.

Spike (scripts and logs in .work/spike-dyld-fd): a dylib with a C function, a
constructor and an Objective-C class; a C host; an ad-hoc signed and an
unsigned copy of the dylib; the host plain and with the hardened runtime
(`codesign -s - -o runtime`); loads by original path, by a private copy's
path, through `/dev/fd/N` with the file still linked, and through `/dev/fd/N`
after unlinking. Run natively on an Intel MacBook Pro, macOS 26.6.2 (25G83),
Apple clang 17.0.0 (clang-1700.6.3.2). x86_64 `ld` does not ad-hoc sign
dylibs by default, so the first run's "signed" case was unsigned; the second
run signs it explicitly.

Results:
- Plain host, signed or unsigned dylib: the original path, the private copy
  and `/dev/fd/N` while the file was linked all loaded; the function, the
  constructor and `objc_getClass` plus a message send worked, and `dladdr`
  named the file. dyld resolves `/dev/fd/N` to the file's path (F_GETPATH)
  even when the file is unlinked.
- `/dev/fd/N` after unlinking (link count 0) was refused in every case, plain
  host included, signed or not: "library load disallowed by system policy".
- Hardened host: every load failed, the original path included. The ad-hoc
  signed dylib failed library validation ("mapping process and mapped file
  (non-platform) have different Team IDs"), and the unsigned one had no cdhash.

Conclusion: dyld needs a linked file at `dlopen`, which a same-user process can
replace before it is opened, and a hardened-runtime app would also need the
dylib signed with its own Team ID. Neither meets the no-provisional-write
requirement, so Objective-C and Swift dylibs stay unsupported. Not run: arm64
macOS, which is expected to be stricter, not looser.

## 2026-11-14: Objective-C dylibs

Problem: after the spike above ruled out letting dyld load the dylib, the user
asked for narrow Objective-C and Swift support; this entry covers
Objective-C. libobjc registers images from dyld's notifications, and this
image is part of the executable.

Change: the parser records `__objc_imageinfo`, `__objc_selrefs`,
`__objc_classlist`, `__objc_nlclslist`, `__objc_catlist`, `__objc_nlcatlist`,
`__objc_protolist` and `__objc_protorefs`. After rebases and binds, while the
data segments are writable, the generated loader calls only public libobjc
functions:
1. Selector references are uniqued with `sel_registerName`.
2. Protocols reuse a registered one of the same name or are rebuilt with
   `objc_allocateProtocol`, `protocol_addProtocol`,
   `protocol_addMethodDescription` and `objc_registerProtocol`; protocol lists
   and references are repointed. Class protocol lists are remapped by name in
   libobjc.
3. Classes are read superclass-first with `objc_readClassPair`, the public
   entry point for images dyld did not load; a superclass from another image
   is realized first with a message send.
4. Categories attach methods with `class_replaceMethod` and protocols with
   `class_addProtocol`.
5. `+load` methods (classes, then categories) run before the initializers, as
   dyld orders them.

Method lists are read in both the pointer form (`{SEL, types, IMP}`, selector
by string) and the relative form (bit 31 of the entry-size word; selector
through a selector reference). Category properties and class properties are
not attached.

Verification: the generated loader compiles in the darwindylib
generated-package test. On the Intel MacBook Pro of the spike entry (macOS
26.6.2, Apple clang 17.0.0), testdata/darwin_dylib_objc.m was built with
`xcrun clang -dynamiclib -fobjc-arc -O2 -framework Foundation`, translated
there by a darwin/amd64 Bao built with Go 1.26.11 (`-sdk` from xcrun), and the
consumer cross-built here ran natively with `[11 2 101 7 6 1 1]`: +load in the
class and a category, a category method, a subclass through super, protocol
conformance, a category on NSString, NSClassFromString and Foundation
formatting. Negative control: without the registration and +load steps the
consumer crashed (exit 2). Scripts: .work/objc/loop.sh. A CI leg with the
same control is added to the Darwin suite; arm64 is checked only there.

## 2026-11-14: Swift dylibs

The second half of the user's narrow Objective-C/Swift request. libswiftCore
exports registration functions for images it does not learn about from dyld:
`swift_registerProtocols`, `swift_registerProtocolConformances` and
`swift_registerTypeMetadataRecords`. The parser records `__swift5_protos`,
`__swift5_proto`, `__swift5_types` and `__swift5_types2`; the loader passes
them after the Objective-C step, since Swift classes are Objective-C classes
on Apple platforms and objc_readClassPair reads them. `__swift5_replace`,
`__swift5_replac2` and `__swift5_acfuncs` have no such entry point and are
rejected.

Verification on the Intel MacBook Pro (macOS 26.6.2, Swift 6.2.3):
testdata/darwin_dylib_swift.swift built with `xcrun swiftc -emit-library -O
-target x86_64-apple-macos14`, translated there, consumer cross-built here
with Go 1.26.11, run natively: `[17 3 1 6 2 1 1]` (protocol dispatch over a
struct and a final class, CaseIterable, a dynamic cast from Any to a protocol,
a type name, a dictionary, a caught Swift error, and an enum's description,
which reached its field metadata through the type descriptor). Negative
control: without the registration only the dynamic cast failed
(`[17 3 0 6 2 1 1]`), isolating the conformance registration. Scripts:
.work/objc/swift-loop.sh. A CI leg with the same control is added to the
Darwin suite; arm64 is checked only there.

Follow-ups to the Objective-C entry:
- Category properties (user request): instance properties go to the class and
  class properties (present when the image info has
  OBJC_IMAGE_HAS_CATEGORY_CLASS_PROPERTIES, bit 6) to its metaclass, through
  `class_replaceProperty`, with each attribute string split at commas into
  one-letter names and values (type encodings contain no commas). Classes' own
  properties were already realized by `objc_readClassPair`. On the Intel Mac
  the extended fixture returned `[11 2 101 7 6 1 1 1 1]`, the last two being a
  readonly category instance property (with its `R` attribute) and a category
  class property found by `class_getProperty`; without the property step they
  were `0 0` and the rest unchanged.
- CI failure on b96b5a6 (darwin-arm64): a C/C++ dylib's package did not
  compile (`use of untyped nil in variable declaration`): with no Objective-C
  metadata the generator emitted `var dylibObjC = nil`. The generated-package
  test only covered a plan with Objective-C sections; a darwindylibc variant
  without Objective-C or Swift now compiles too, and it fails with the same
  message when the fix is reverted.

Swift follow-up (user request, after a review of the remaining limits): a
probe on the Intel Mac found that libswiftCore exports no registration for
dynamic replacements (`swift_registerDynamicReplacements`) or accessible
functions (`swift_registerAccessibleFunctions`), so those stay rejected, while
libobjc exports `_objc_realizeClassFromSwift`. The fixture gained an NSObject
subclass with an `@objc` method (called, found with NSClassFromString and
answering `respondsToSelector:`), a generic class, an actor driven from a
detached Task, a JSONEncoder subclass, and a subclass of `open class Base:
NSObject` from a resilient framework (`BaoSwiftBase`, built with
`-enable-library-evolution`, loaded through `@rpath`). The last one makes
swiftc emit `__objc_stublist`, confirmed with otool; the loader does not
process that section, and the class still worked, including lookup by name
before its first Swift use: Swift registers stub-backed classes when it
initializes their metadata, and its class lookup hook finds them through the
registered type records. Result on the Intel Mac: `[17 3 1 6 2 1 1 3 1 6 5 5
17]`. The JSONEncoder subclass alone emitted no stubs (a native Swift class
initialized lazily). Not covered: Objective-C code in the same image naming a
stub-backed class.

CI on 6c95e5b, darwin-arm64: the C/C++ and Objective-C legs passed on native
arm64. The Swift leg failed only in its consumer: widening the Objective-C
consumer to 9 slots had also widened the Swift one, so the expected 7 values
did not match `[17 3 1 6 2 1 1 0 0]`. The first 7 values, all Swift checks of
that commit, were correct on arm64.

Dynamic replacements and accessible functions (user question): libswiftCore
enables an image's `__swift5_replace` record (flags, scope count, relative
pointers to scopes) by enabling each scope, the operation the exported
`swift_enableDynamicReplacementScope` performs under the runtime's lock; the
loader now does that. Opaque-result replacements (`__swift5_replac2`) go into
a runtime-private table, and accessible functions (`__swift5_acfuncs`, only
for distributed actors) are found by `swift_findAccessibleFunction` only in
sections dyld registered; neither has an exported registration, so both stay
rejected. Check on the Intel Mac: `BaoSwiftBase` gained `public dynamic func
greeting()` (returns 1) and `callGreeting()`, which calls it from inside that
framework; the fixture adds `@_dynamicReplacement(for: greeting())` returning
42. The consumer read 42 through `callGreeting()`, so the replacement held
process-wide; without enabling the scopes it read 1, the rest unchanged.
Helper functions the Swift step uses are now emitted for every dylib, and a
generated-package variant without Objective-C image info compiles.

## 2026-11-14: Symbol edits (`-wrap`, `-redefine-sym(s)`, `-prefix-symbols`, `bao objcopy`)

Problem (request from the pythago session, scope chosen by the user: ELF
rename and wrap first, with both build flags and a standalone command):
pythago redirected about 30 libpython calls to its glue by relinking
libpython.o with `ld.lld -r --wrap=...`. That needs lld and covers only call
redirection. Hosts with only a downloaded LLVM have no objcopy, and the
darwin/windows cross hosts have nothing. pythago also needs private prefixes
for each wheel's vendored libraries. pythago later narrowed the request: its
libpython members are bitcode that it lowers with `ld.lld -r --lto-O2` before
Bao sees them, so cross-TU wrapping stays in that LTO link. Prefixes must
cover only a component's own definitions and its references to them, not
imports such as `malloc` or `PyModule_Create` (unlike llvm-objcopy
`--prefix-symbols`).

Decision: a new `symedit` package edits little-endian ELF64 relocatable
objects in place rather than re-encoding them. The linuxelf encoder targets
Go's object reader and drops group and index metadata, so it cannot produce
linker inputs. Renames point the symbol entry at a name appended to a copy of
its string table; existing offsets, shared suffixes and section names stay
valid. Added symbols grow the symbol table and any SHT_SYMTAB_SHNDX. The new
tables are placed at the end of the file and their section headers are
repointed; every other byte is unchanged. Archives are rewritten in GNU
format with a new symbol index, which a searched archive needs once its
definitions are renamed. `bao build` applies the edits to its private copies
of the input and each `-link-archive` before `ld -r`. `bao objcopy` edits one
file. Both are Linux-only for now.

`-wrap` follows lld, not GNU ld. In an object that defines and calls SYM,
the call goes to a newly added undefined `__wrap_SYM`, or to an existing
global one. Only relocations applying to allocated sections are redirected,
so debug data keeps describing the definition. CREL relocation sections are
rejected when a redirection is needed. An undefined `__real_SYM` beside a
defined SYM is renamed to SYM, which the linker binds to the definition.
`-prefix-symbols PATH=PREFIX` matches PATH to the input or a link archive by
file identity. Inputs sharing a prefix form one group, whose definitions are
renamed in each group member only. Explicit renames and wraps take
precedence, so an identity rename keeps an entry point's name. `-bindings
dwarf` still reads the unedited input.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4 (host toolchain, not the
pinned 1.26.11). Bazel was not run.
- `go vet ./...` and `go test ./...` passed. New symedit unit tests use
  hand-built aarch64 objects whose string table also holds the section names.
  They cover wrap with in-object redirection (debug relocation unchanged,
  extended index grown, section names intact), in-place renames, the
  unchanged-input fast path, reuse of a defined `__wrap_`, prefixes, archive
  long names, the regenerated index offsets, and rejected bitcode,
  big-endian and ET_EXEC inputs. CLI tests cover flag and config parsing,
  prefix path matching and usage errors.
- End to end, driver `.work/symedit/e2e.sh` (fixtures in
  `.work/symedit/src`). On native linux/arm64: GCC 13.3.0, GNU ld, and LLD
  22.1.8 (rust-lld from Rust 1.98.0). For linux/amd64: x86_64-linux-gnu-gcc
  14.2.0 in bao-cpp-cross:20261108 with the same LLD binary, executables run
  under emulated qemu-x86_64 10.0.13. The fixture defines `target`, calls it
  from the same object, imports `strlen`, and has wrapper glue for both. On
  both architectures:
  - Linker `--wrap` printed `102 20 1003` under GNU ld (the same-object call
    is not wrapped) and `102 1020 1003` under lld.
  - The Bao-edited objects printed `102 1020 1003` when linked by either
    linker. Unedited objects printed `2 20 3`.
  - Prefixing an archive with `bao objcopy` gave a searched `-lp` archive
    that linked and ran. That proves the new index.
  - `bao build` with `-wrap target -wrap strlen` and two link archives that
    each vendor `vendored_fn`/`counter` produced packages. Each archive used
    its own prefix, with identity renames for its entry points.
  - CGO_ENABLED=0 purego consumers read 103021003 (102/1020/1003) and 11012
    (1+1000, 2+1000; the vendored `strlen` calls are wrapped too). They ran
    natively on arm64 and under qemu on amd64.
  - A build without wrapping read 2020003 and 12 on both.
  - `bao-build.json` recorded the edits.
- Negative controls, both architectures:
  - Linking the unedited glue failed on unresolved `__real_` references.
  - The unprefixed archive left `p_` references unresolved.
  - `bao build` without prefixes failed in `ld -r` with "multiple
    definition of `vendored_fn'".

Remaining: localize/keep-global/strip (phase 2), Mach-O and COFF (phase 3),
section edits. Edits apply only at ingest of relocatable inputs, not to a
linked shared object.

## 2026-11-15: Symbol bindings and stripping (phase 2 of the symbol edits)

Problem: pythago's third request item asks to hide everything except the
Python C API and its glue entry points, with llvm-objcopy's
`--localize-symbol`, `--localize-hidden`, `--keep-global-symbol(s)`,
`--strip-symbol` and `--strip-unneeded`. `--globalize-symbol` and
`--weaken-symbol` are nice-to-have. The user asked for phase 2 after the
phase 1 PR (#11) was opened.

Decisions:
- `symedit.Visibility` follows llvm-objcopy's updateSymbols order:
  localize, keep-global, globalize, weaken, then removal. Matching uses
  input names, as phase 1 does. Undefined and common symbols are never
  localized.
- Strip semantics:
  - `-strip-symbol` on a symbol that a relocation or group signature names
    is an error, as in llvm-objcopy.
  - `-strip-unneeded` removes unreferenced local and undefined symbols,
    except section and mapping symbols (`$x`, `$d.N`).
  - Debug relocations count as references. Debug sections are not removed
    here, unlike llvm-objcopy's `--strip-unneeded`, because Bao strips debug
    data after binding inference.
- `-wildcard` matches with path.Match patterns, and a leading `!` negates,
  as llvm-objcopy's `--wildcard` does.
- A binding change across the local/global boundary, or a removal, rebuilds
  the symbol table, because ELF requires locals before `sh_info`. The rebuild
  renumbers:
  - every REL/RELA entry, including debug sections;
  - SHT_GROUP signatures;
  - SHT_SYMTAB_SHNDX;
  - `.llvm_addrsig` ULEB lists (removed symbols are dropped).
  It rejects CREL, the pre-LLVM-13 call-graph-profile layout that embeds
  indices, and any other section type linked to the symbol table. Weakening
  a global only patches the binding in place.
- Per-member localization breaks archives whose members share hidden
  symbols. GNU objcopy `--localize-hidden` on such an archive produced
  ``undefined reference to `ext_hidden'`` at link time.
  - `bao build` therefore partially links a primary archive on its own (`ld
    -r --whole-archive`, recorded as `combined_first`) before changing its
    bindings. Phase 1 edits then run on that object in the same pass; they
    give the same result as per-member edits.
  - A searched `-link-archive` cannot be combined without pulling every
    member. Its members, and any archive given to `bao objcopy`, are edited
    separately. A member that refers to a definition another member no
    longer exports is then rejected.
- In `bao build` the binding flags name their component (`PATH=SYMBOL`,
  `PATH=FILE`, `PATH`), as `-prefix-symbols` does. Config files gain
  `wildcard` and `symbol_visibility` (path to options).

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4 (host toolchain). Bazel
was not run.
- `go vet ./...` and `go test ./...` passed. New symedit tests use the
  hand-built objects, now with visibility, unreferenced symbols, a COMDAT
  group and `.llvm_addrsig`. They check that symbols stay on the correct
  side of `sh_info` and that references are preserved by name after
  renumbering. They cover:
  - localize-hidden with a common symbol left global;
  - keep-global wildcards with negation, plus globalize, weaken and
    strip-unneeded;
  - strip-symbol refusals;
  - weaken in place;
  - interplay with rename and wrap;
  - the archive cross-member error and the index after localization;
  - matchers and list files.
  CLI tests cover scoped flag resolution, list files and config mapping.
- End to end, driver `.work/symvis/e2e.sh` (fixtures in `.work/symvis/src`).
  Native linux/arm64: GCC 13.3.0, GNU objcopy 2.42. linux/amd64:
  x86_64-linux-gnu-gcc 14.2.0 and GNU objcopy 2.44 in bao-cpp-cross:20261108,
  run under qemu-x86_64 10.0.13. The reference is llvm-objcopy as
  rust-objcopy from Rust 1.98.0 (LLVM 22).
  - Seven operations on a fixture object produced the same symbol tables as
    llvm-objcopy on both architectures: localize-hidden; keep-global with
    wildcards and `!`; strip-unneeded; localize-hidden plus strip-unneeded;
    weaken plus globalize; strip-symbol; localize-symbol. Compared fields:
    type, bind, visibility, defined, name. GNU objcopy agreed except that,
    on arm64, it also drops unreferenced section symbols under
    strip-unneeded. All three kept the `$x`/`$d` mapping symbols.
  - Each edited object linked and printed the unedited `3 9 5 5`.
  - `bao build` with `-wildcard -keep-global-symbol 'libcore.a=api_*'`
    combined the primary archive first, then localized `vendored_fn` and
    the hidden `shared_helper`. The result linked against a `-link-archive`
    vendoring its own `vendored_fn`. A second build used `-localize-hidden`,
    `-strip-unneeded` and `-localize-symbol` on the same primary.
  - CGO_ENABLED=0 purego consumers of both packages read 120 and 34
    natively on arm64 and under qemu on amd64.
  - 50 checks passed in total, with none failing.
- Negative controls, both architectures:
  - A keep-global-localized definition no longer links from another object.
  - Stripping a referenced symbol is refused.
  - GNU objcopy's per-member localize-hidden breaks the archive, and
    `bao objcopy` refuses the same edit.
  - Without edits, `ld -r` fails with ``multiple definition of
    `vendored_fn'``.
  - `-localize-hidden` on the searched link archive is refused, naming
    `ext.o` and `ext_hidden`.

Remaining: Mach-O and COFF (phase 3) and section edits. `-strip-unneeded`
keeps debug sections (see above).

## 2026-11-15: Mach-O symbol edits (phase 3, Mach-O first)

Problem: phase 3 of pythago's request extends the symbol edits to Mach-O and
COFF for its darwin and windows targets. The user chose Mach-O first.

Decisions:
- Edits take C names on both formats, as `-symbol` does. On Mach-O, Bao
  adds and strips the leading underscore, so one flag list serves Linux and
  macOS. Mach-O symbols without that underscore (assembler labels, stabs,
  N_INDR) are never edited.
- Binding mapping:
  - N_EXT is global.
  - N_PEXT (private extern, from hidden visibility) is hidden.
  - N_WEAK_DEF / N_WEAK_REF are weak.
  - An undefined N_EXT symbol with a value is common.
  The ELF binding rules run on that view, and the result is mapped back.
  Localizing clears N_EXT, N_PEXT and the weak bits.
- Every Mach-O edit rebuilds the symbol table. LC_DYSYMTAB requires locals,
  external definitions and undefined symbols as contiguous groups, and LLVM
  and ld64 write the two external groups sorted by name. Locals keep input
  order, because stab sequences depend on it. The rebuild renumbers extern
  relocations (24-bit symbol fields) and the indirect symbol table, except
  INDIRECT_SYMBOL_LOCAL/ABS entries. The new tables go at the end of the
  file and LC_SYMTAB is repointed. Linked-image tables (TOC, modules,
  external/local relocations) and scattered relocations are rejected.
- Wrap:
  - Redirection skips debug sections (S_ATTR_DEBUG), `__LD,__compact_unwind`
    and `__eh_frame`, so unwind data keeps describing the definition.
  - An undefined `__real_SYM` in an object that defines `SYM` is bound
    directly to the definition and removed. One object should not both
    define and import a name.
- ld64 keeps atoms by symbol, so N_NO_DEAD_STRIP (`__attribute__((used))`)
  and REFERENCED_DYNAMICALLY symbols count as referenced. `-strip-unneeded`
  keeps them, and `-strip-symbol` refuses them. Removing one would let ld64
  dead strip its atom.
- Edited Mach-O archives are written in the BSD format of Apple's ar:
  - `#1/N` names padded so each object's data is 8-byte aligned;
  - a `__.SYMDEF` index (or `__.SYMDEF_64` past 4 GiB) of external
    definitions, without commons, as ranlib does by default;
  - mixed ELF/Mach-O archives are rejected.
- Correction to the phase 2 entry (applies to ELF too). In a combined
  primary, `-keep-global-symbol` localized the glue's `__wrap_strlen`. The
  link archives' wrapped `strlen` calls then failed to resolve: bao reported
  "system SDK does not export ___wrap_strlen", found while replaying the new
  CI step on the Intel Mac. A wrap applies to the whole link, so
  keep-global and localize-hidden now leave a wrapped symbol's definition
  and its `__wrap_` wrapper global. An explicit `-localize-symbol` still
  hides them.

Reference tool: llvm-objcopy (rust-objcopy, LLVM 22, run on the Linux host).
For Mach-O it rejects `--strip-unneeded` and `--prefix-symbols`. It accepts
`--localize-hidden` but leaves private externs global, and it accepts
`--strip-symbol` but removed none of three symbols. Those operations were
checked against expected tables instead.

Verification. Linux host: Linux 7.0.0 aarch64, Go 1.27.4. Mac:
macbook-pro-2.local, macOS 26.6.2 on x86_64, Apple clang 17.0.0, ld-1230.1.
Bazel was not run.
- `go vet ./...` and `go test ./...` passed. New symedit tests use
  hand-built arm64 MH_OBJECTs read back with debug/macho. They cover:
  - wrap and rename, with the `__real_` binding, debug and unwind
    relocations left alone, the indirect table renumbered, sorted groups and
    LC_DYSYMTAB counts;
  - keep-global wildcards, localize-hidden, weaken and strip-unneeded, with
    stabs, commons and a no-dead-strip local kept;
  - strip refusals;
  - C-name prefixes, the BSD archive index offsets and alignment, and the
    archive cross-member error;
  - rejected MH_EXECUTE, 32-bit, universal and mixed archives;
  - the wrap exemption on both formats.
  The bao-verify harness gained a `darwin_symbol_edits` step for CI.
- Mac end to end, driver `.work/symmacho/run.sh` (fixtures in
  `.work/symmacho/src`; Mac script `mac.sh`). Fixtures were compiled for
  x86_64 and arm64. Executables ran natively for x86_64; arm64 ones were
  only linked, since the host is Intel. Results:
  - Wrapped objects printed `102 1020 1003`, as on Linux. An `ld -r`
    combined object holding both the definition and `__real_target` printed
    the same, with no `__real_target` left in nm.
  - A BSD archive prefixed by `bao objcopy` linked through `-lp`.
  - Seven binding/strip variants linked and printed `3 9 5 5`.
  - Symbol tables matched llvm-objcopy on both architectures for keep-global
    wildcards, weaken plus globalize, localize-symbol and redefine-sym.
  - `bao build` for darwin/amd64 and darwin/arm64 produced the phase 1 and
    phase 2 packages, combining the primary first for keep-global.
  - CGO_ENABLED=0 darwin/amd64 consumers ran on the Mac and read
    103021003/11012, 2020003/12, 120/34 and 120/34. The darwin/arm64
    consumers were built but not run.
  - A replay of the CI step (`.work/symmacho/ci/mac-ci.sh`) combines wrap,
    prefixes and keep-global on one primary. It printed `PASS: symbol
    edits` on darwin/amd64 after the wrap exemption fix, and failed as
    described above before it.
- Negative controls (Mac, both architectures):
  - unedited glue fails to link;
  - an unprefixed archive leaves references unresolved;
  - localized and stripped definitions no longer link;
  - stripping a no-dead-strip symbol is refused;
  - per-member localize-hidden of a sharing archive is refused;
  - builds without prefixes fail with duplicate symbol `_counter` and
    `_vendored_fn`.

- Final reruns on this commit's code, after the wrap exemption and
  no-dead-strip changes:
  - `.work/symedit/e2e.sh` (Linux phase 1): 26 ok, 0 FAIL;
  - `.work/symvis/e2e.sh` (Linux phase 2): 50 ok, 0 FAIL;
  - `.work/symmacho/run.sh` (Mac): 78 ok, 0 FAIL.

Remaining: COFF. Native darwin/arm64 execution is left to CI's
`darwin_symbol_edits` step.

## 2026-11-15: COFF symbol edits (phase 3, COFF)

Problem: the second half of phase 3, after Mach-O (#13), at the user's
request: the same symbol edits for Windows COFF inputs.

Decisions:
- Scope:
  - amd64 and arm64 COFF only. Their C names carry no underscore, so names
    map directly.
  - i386, ARM64EC, bigobj and short import members are rejected. Bao's own
    COFF translator handles no bigobj either.
- `__imp_` pointers:
  - A dllimport caller's `__imp_SYM` follows its function:
    `-wrap SYM` turns it into `__imp___wrap_SYM`, and `__imp___real_SYM`
    into `__imp_SYM`, as lld-link `-wrap` does.
  - A rename of `SYM` renames `__imp_SYM` too.
- Bindings:
  - COFF has no local/global ordering, so binding changes rewrite the
    storage class in place (EXTERNAL and STATIC).
  - There is no hidden visibility, so `-localize-hidden` matches nothing.
  - `-weaken-symbol` is rejected: a weak external needs a default
    definition.
- Removal rebuilds the table and renumbers:
  - relocations;
  - weak-external TagIndex auxiliary records;
  - `.llvm_addrsig` ULEB lists.
  COFF line numbers are rejected if present.
- Never stripped:
  - COMDAT keys (the first symbol after a COMDAT section's definition);
  - weak-external defaults;
  - section definitions;
  - `@feat.00`.
- Wrap: redirection skips `.debug$*`, `.pdata`, `.xdata` and discardable
  sections. A `__real_SYM` beside its definition is bound to it and
  removed, as on Mach-O.
- `.drectve` (found while testing):
  - The first version refused any edit to a symbol a directive names. But
    MinGW clang writes `-exclude-symbols:` for every hidden-visibility
    symbol, so `-keep-global-symbol` on an ordinary MinGW object failed with
    "a .drectve linker directive names hidden_helper".
  - Directives are now rewritten. Explicit renames (`-redefine-sym`,
    prefixes) follow into `/INCLUDE`, `-exclude-symbols` and
    `/ALTERNATENAME`. A wrap does not, since a directive naming `malloc`
    still means the real `malloc`.
  - An exclusion of a symbol that is no longer exported is dropped. An
    include or alternate name of one is an error.
  - The section moves to the end of the file, with its section-definition
    length updated.
- Windows builds select archive members inside Bao, without a partial
  linker. A Windows primary archive's binding edits therefore run member by
  member with the cross-member check, like a `-link-archive`.
- Edited COFF archives use the Microsoft library format: two linker members
  (the second little-endian and name-sorted) and NUL-terminated long names.
  Bao's own `internal/ar.ParseCOFFForMachine` reads it.

Reference tool: llvm-objcopy (rust-objcopy, LLVM 22). For COFF it supports
only `--redefine-sym`, `--strip-symbol` and `--strip-unneeded`; it rejects
localize, keep-global, globalize, weaken and prefix-symbols. Under
`--strip-unneeded` it also drops unreferenced section definitions and
`@feat.00`, which Bao keeps: the former carry COMDAT selections, the latter
the SafeSEH/CFG compatibility flags. With function sections, it also removes
COMDAT keys that Bao refuses to strip.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Compiler: clang-19 in
bao-cpp-cross:20261108, targets x86_64-pc-windows-msvc,
aarch64-pc-windows-msvc and x86_64-w64-windows-gnu. Linker: lld-link from
rust-lld (LLD 22.1.8, Rust 1.98.0). No Windows host or Wine was available,
so nothing ran locally. Bazel was not run.
- `go vet ./...` and `go test ./...` passed. New symedit tests use hand-built
  amd64 COFF objects read back with debug/pe. They cover:
  - wrap, rename and `__imp_` handling;
  - the bound `__real_`;
  - debug and `.pdata` relocations left alone;
  - weak-external tag and `.llvm_addrsig` renumbering after a removal;
  - keep-global, globalize and strip-unneeded with COMDAT keys, weak
    defaults, commons and `@feat.00` kept;
  - the strip and weaken refusals;
  - directive rewriting and refusals;
  - the Microsoft archive linker members, accepted by
    ParseCOFFForMachine, and the archive cross-member error;
  - rejected i386, bigobj and import members.
  A `bao build -target windows/amd64` CLI test translates a renamed COFF
  object.
- Local driver `.work/symcoff/run.sh` (fixtures in `.work/symcoff/src`;
  `inner.sh` runs in the container; `mkar` writes the indexed control
  archives). Results:
  - For each target, lld-link linked the wrapped objects. The call inside
    the defining object went to `__wrap_target`, and `__imp_target` became
    `__imp___wrap_target`.
  - A prefixed archive linked as a searched library.
  - Five binding/strip variants of the fixture linked.
  - llvm-objcopy parity on all three targets: `--redefine-sym` (one long
    name) and `--strip-symbol` matched exactly. `--strip-unneeded` matched
    apart from the 5-6 section definitions and `@feat.00` that Bao keeps.
  - `bao build` for windows/amd64 and windows/arm64 built the CI fixture,
    compiled through the GNU and clang-cl drivers. The CGO_ENABLED=0
    consumers cross-built but were not run.
  - 69 checks passed in total, with none failing.
- Negative controls, all targets:
  - unedited glue fails to link;
  - an unprefixed archive leaves references unresolved;
  - localized and stripped definitions no longer link;
  - stripping a COMDAT key is refused;
  - builds without prefixes fail with "duplicate NODUPLICATES COMDAT
    external".
- The bao-verify windows suite gains a `windows_symbol_edits` step. It runs
  on every Windows CI driver (llvm-mingw clang, clang-cl, MSVC, and MinGW
  GCC on amd64) with `/Gy` or `-ffunction-sections`. The symedit testdata
  fixtures now need only `<stddef.h>` and read their vendored string
  through a volatile pointer, so no compiler folds the wrapped call. CI's
  native Windows runs are the only execution evidence for COFF.

CI on 0b65679 (#14). `windows_symbol_edits` reported PASS on native Windows
under the llvm-mingw clang, clang-cl and MSVC drivers on both windows-arm64
and windows-amd64. The MinGW GCC leg (amd64 only) failed with `wrapped:
2021003`, the value without in-object wrapping. GCC targeting PE treats
`target` as unpreemptible and propagated `target(1)` into its callers despite
`-fno-inline`, so no call was left to redirect; lld-link would give the same
result for those objects. The fixture now marks its wrapped functions
`__attribute__((noipa))` for GCC only; MSVC rejects the syntax, and clang
keeps the calls.

CI on c663b37 (#14). The MinGW GCC leg still read `wrapped: 2021003`, so
the noipa change above was not the cause. A local check found the real one:
x86_64-w64-mingw32-gcc 14 (Debian `gcc-mingw-w64-x86-64` in a throwaway
bao-cpp-cross container), with CI's flags plus `-ffunction-sections`, emits
`IMAGE_REL_AMD64_REL32 .text$target` for calls to `target` from the same
object (objdump -dr). The calls go through the section symbol, not
`target`, so neither Bao nor lld-link `-wrap` can redirect them. The step
now expects `wrapped: 2021003 components: 11012` for the mingw driver: the
in-object calls stay unwrapped, while strlen and cross-object references are
wrapped. The other drivers keep 103021003, and the README notes the
binutils behaviour. The noipa attribute stays, since it keeps GCC from
folding the calls whatever the relocations are.

## 2026-11-15: ELF section edits (`-remove-section`, `-only-section`, `-add-symbol`)

Problem: item 5, the last of pythago's objcopy-style request, which it marked
low priority. The user asked to continue after the COFF phase (#14). ELF
comes first, as in the earlier phases. Mach-O and COFF reject these flags
with an explicit error.

Decisions:
- Removal:
  - Relocation sections follow their targets. A group goes when its last
    member does; otherwise its member list is rewritten.
  - Symbols defined in a removed section (including its section symbol)
    are removed. If a kept relocation or group still names one, the
    removal is refused, as llvm-objcopy also refuses.
  - A kept section linking to a removed one is refused, as is removing the
    symbol, string or section name table.
- Renumbering: every section index changes. That covers symbol `st_shndx`,
  SHT_SYMTAB_SHNDX values, `sh_link`, relocation `sh_info` (and
  SHF_INFO_LINK), group members, `e_shnum`/`e_shstrndx`, and the extended
  forms in section 0. The compacted section header table goes at the end of
  the file.
- `-only-section` keeps the symbol, string and section name tables, the
  extended index table, the kept sections' relocations, and groups with a
  kept member. llvm-objcopy also drops those relocations, which leaves an
  object that no longer links. GNU objcopy `-j` fails on a relocatable object
  with undefined references ("symbol `strlen' required but not present").
- `-add-symbol` uses llvm-objcopy's `NAME=[SECTION:]VALUE[,FLAGS]` syntax,
  with flags global/local/weak, default/hidden/protected and
  object/function/notype. A local addition joins the local block. Adding a
  name the object already defines is an error.
- In `bao build` these are component flags. The scoped `-add-symbol` splits
  `PATH=` at the second-to-last `=`. As with the binding flags, they make a
  primary archive combine first. Config files gain `remove_sections`,
  `only_sections` and `add_symbols` under `symbol_visibility`.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Native linux/arm64 with
GCC 13.3.0; linux/amd64 with x86_64-linux-gnu-gcc 14.2.0 in
bao-cpp-cross:20261108, run under emulated qemu-x86_64 10.0.13. Reference:
llvm-objcopy (rust-objcopy, LLVM 22). Bazel was not run.
- `go vet ./...` and `go test ./...` passed. New symedit tests cover:
  - removal renumbering (relocation targets, links, group members, symbol
    sections);
  - refusals for a referenced definition, the symbol and string tables, and
    a missing or removed target section of an added symbol;
  - removing a section together with the group it alone fills;
  - `-only-section` keeping relocations and groups;
  - added symbols with value, binding, type and visibility, a local one
    before `sh_info`;
  - ParseAddSymbol;
  - the Mach-O and COFF rejections.
  CLI tests cover the scoped `-add-symbol` split and the config keys.
- End to end, driver `.work/symsect/run.sh` (fixtures in `.work/symsect/src`).
  The fixture was built with `-g -ffunction-sections`. On both
  architectures:
  - Every edited object linked and printed the unedited `3 9 5 5`: removing
    `.comment` and the stack note, removing `.debug*`, `-only-section` with
    text/data/bss/eh_frame/rodata, and three added symbols.
  - A call through the added alias `vis_alias=.text.Py_Api:0,function`
    reached Py_Api.
  - `bao build` added `bao_alias=.text.bao_symedit_wrapped:0,function`,
    removed `.comment` and exported the alias. CGO_ENABLED=0 consumers read
    103021003 through both the function and the alias, natively on arm64
    and under qemu on amd64.
  - Section lists and symbol tables matched llvm-objcopy exactly for the
    two removals and for `--add-symbol`.
  - 34 checks passed in total, with none failing.
- Negative controls, both architectures:
  - Removing `.text.hidden_helper` (called) and `.text.unused_static`
    (named by its FDE and debug data) is refused by Bao and by llvm-objcopy.
  - A removed section's function no longer links.
  - `bao build` refuses to remove `.text.target`.
- The change touches the shared ELF rebuild path: locals are now chosen by
  each entry's own binding, and section indices are remapped. So the earlier
  Linux drivers were rerun on this code. `.work/symedit/e2e.sh` gave 26 ok,
  0 FAIL, and `.work/symvis/e2e.sh` 50 ok, 0 FAIL.

Remaining: section edits for Mach-O and COFF.

## 2026-11-15: Mach-O and COFF section edits

Problem. `-remove-section`, `-only-section` and `-add-symbol` were ELF only.
Mach-O and COFF inputs were refused with "supported only for ELF".

Decision and change (`symedit/macho.go`, `symedit/coff.go`):
- Mach-O sections are matched as `SEGMENT,SECTION`, as llvm-objcopy names
  them.
  - `ParseAddSymbol` now splits off the section at the last colon before it
    splits flags at commas, so `y=__DATA,__data:8,weak` parses.
  - A removed section's header leaves its segment command. Later load
    commands move up, and the freed bytes are zeroed. Segment extents and
    every file offset stay as they were, and the removed contents stay in
    the file unreferenced.
  - Symbol `n_sect` values are renumbered, stabs included. So are the
    section ordinals of section-relative relocations, except
    ARM64_RELOC_ADDEND, which holds an addend there.
  - Symbols defined in a removed section go. A kept extern relocation or
    indirect entry naming one is an error, as is a kept section-relative
    relocation naming a removed section.
  - llvm-objcopy accepts that last case: it drops the relocations, leaving
    `__compact_unwind` and DWARF entries unrelocated (see verification).
  - Removing a pointer or stub section is refused while the object has
    indirect symbol entries.
  - LC_DATA_IN_CODE entries and LC_LINKER_OPTIMIZATION_HINT hints with an
    address in a removed section are dropped. The rewritten blob goes at the
    end of the file.
- COFF:
  - The section header table is compacted in place and NumberOfSections
    updated. Symbol section numbers and the associative COMDAT target in
    section-definition aux records are renumbered.
  - As in llvm-objcopy, a section associated with a removed one goes too,
    repeated until nothing changes.
  - Symbols in removed sections go. A kept relocation, COMDAT key or weak
    external tag naming one is an error.
  - Removed sections' `.drectve` and `.llvm_addrsig` are skipped, and kept
    `.llvm_addrsig` entries for removed symbols are dropped.
- `-add-symbol` on Mach-O and COFF:
  - There is no llvm-objcopy reference for either format; llvm-objcopy
    rejects `--add-symbol` for both.
  - Values are section offsets, as in ELF objects. Mach-O adds the section
    address to get `n_value`.
  - Mach-O: `hidden` makes a private extern, `weak` sets N_WEAK_DEF,
    `protected` is refused, and type flags are ignored.
  - COFF: values are 32-bit and `function` sets type 0x20. `weak`, `hidden`
    and `protected` are refused. The section name must be unique.
  - Names are looked up by output name. An existing undefined external of
    that name is turned into the definition in place, so the object's
    references bind to it, and the binding and strip passes skip it. ELF
    still appends a separate symbol, matching llvm-objcopy.
- Archives: each edited object reports the global names it added. Two
  members adding the same one is an error, since an added symbol goes into
  every member that has its section. This applies to ELF too.
- `bao-verify` gains `darwinSectionEdits` and `windowsSectionEdits`, run
  after the symbol edit step. They use `testdata/symedit_section.c`, one
  function compiled with debug data (`-g`, or `/Z7` for msvc and clang-cl,
  which also get `/Gy-`). Each step:
  - finds the function's section;
  - checks with debug/macho or debug/pe that bao objcopy removed the debug
    sections and placed the alias with the function;
  - builds a package that adds `bao_symedit_alias` at offset 0 of that
    section and removes the debug sections;
  - runs a consumer that wants 7 from both names (darwin also compares the
    addresses);
  - checks that removing the code section is refused.

Findings:
- On Darwin `ld -r` drops `__DWARF` sections. On the Mac, `ld -r -arch x86_64`
  of the `-g` fixture went from 8 `__DWARF` sections to 0. So a combined-first
  primary archive has no debug sections left to remove, and the darwin build
  reported "Edited 1 symbols", the alias only.
- clang-cl puts each function in a COMDAT `.text` beside an empty default
  `.text` even without `/Gy`, so `-add-symbol` naming `.text` is ambiguous
  there. `/Gy-` leaves one `.text`.
- Clang's MinGW function sections keep their unwind data in COMDAT sections
  of their own, `.xdata$f` and `.pdata$f`, with selection ANY rather than
  associative. Removing `.text$f` alone is therefore refused, by llvm-objcopy
  too, and `-wildcard -remove-section '*$f'` removes all three.
  MSVC-environment function sections use associative `.pdata`/`.xdata`.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Reference: llvm-objcopy
(rust-objcopy, LLVM 22). Bazel was not run.
- `go vet ./...` and `go test ./...` passed. New symedit tests cover:
  - Mach-O removal and `-only-section` (identical output): symbol and
    section-relative relocation renumbering, dropped hints, and refusals for
    section-relative references, a referenced definition and an indirect
    stub section;
  - Mach-O added symbols (section offset plus address, private extern, weak,
    absolute local, an undefined symbol turned into the definition) and
    their refusals;
  - COFF removal with associative renumbering, removal of a COMDAT section
    with its associative one, `-only-section`, and the `.text` refusal;
  - COFF added symbols and their refusals;
  - the archive duplicate check and the `SEGMENT,SECTION` parse.
- Mach-O, driver `.work/symsect2/run-mac.sh` (log `run-mac1.log`):
  - Host: macOS 26.6.2 x86_64, Apple clang 17.0.0, ld-1230.1. x86_64
    programs ran natively, while arm64 ones were only linked.
  - Objects removing `__DWARF,*`, keeping only `__TEXT,*`, `__DATA,*` and
    `__LD,*`, or adding three symbols each linked. On x86_64 they printed
    the unedited `3 9 5 5`.
  - A call through `vis_alias=__TEXT,__text:0,function` reached
    hidden_helper on x86_64.
  - arm64 linker optimization hints were kept, 8 bytes.
  - `bao build` for darwin/amd64 and darwin/arm64 built packages for the CI
    fixture. CGO_ENABLED=0 consumers were cross-built on Linux. The
    darwin/amd64 one ran on the Mac and printed `direct: 7 alias: 7`, with
    equal addresses.
  - Refused: removing `__TEXT,__text` or `__DATA,__data` (DWARF has
    section-relative relocations to both), adding a defined name, and the
    build control that removes the fixture's `__TEXT,__text`.
  - Section lists and symbol tables matched llvm-objcopy for the removal and
    `-only-section` cases on both architectures.
  - The run reported 30 ok and 2 FAIL. Both FAIL lines are the "remove the
    code" parity case, where Bao refuses and llvm-objcopy accepts. Inspecting
    llvm-objcopy's arm64 output shows it dropped the 8 `__compact_unwind` and
    12 DWARF relocations into the removed `__text`. Bao's refusal is
    intended.
- COFF, driver `.work/symsect2/run-coff.sh` (log `run-coff3.log`):
  - Toolchain: clang 19.1.7 in bao-cpp-cross:20261108, linking with
    lld-link (rust-lld, LLD 22.1.8). Targets were x86_64/aarch64
    windows-msvc and x86_64 windows-gnu. These were link-only checks, since
    there is no Windows host or emulator here.
  - Objects removing `.debug*`, the two `-only-section` forms (an explicit
    list, and `*` with `!.debug*`) and three added symbols each linked with
    lld-link, as did a program calling the alias.
  - MinGW `-wildcard -remove-section '*$Py_Internal_thing'` removed exactly
    the three sections. The rest linked, and a program calling the removed
    function no longer linked.
  - Removing every msvc-environment `.text` COMDAT also removed their
    associative `.pdata`/`.xdata`.
  - Refused: `.text`, `.text$Py_Internal_thing` alone, and adding a defined,
    weak or hidden symbol.
  - Matching llvm-objcopy for sections and symbols: the removal and
    `-only-section` cases on all three targets, and the MinGW function
    removal. Both tools refused the three refusal cases.
  - The run reported 51 ok and 2 FAIL. Both FAIL lines are the msvc
    "remove every COMDAT code section" case, and they differ only in
    `.llvm_addrsig`. Bao's is empty. llvm-objcopy's keeps the entries 33 and
    38, which named the removed `static_used` and `unused_static` and are
    now past the end of the symbol table.
- Windows CI step by hand, `.work/symsect2/run-coff-ci.sh` (log
  `run-coff-ci2.log`): clang-19 in gnu and cl modes for windows/amd64 and
  windows/arm64. Each passed the objcopy inspection, the bao build and the
  refusal control, and had its consumer cross-built. Nothing ran; 12 ok,
  0 FAIL.
- Earlier drivers were rerun on this code, since the Mach-O and COFF rewrite
  paths changed:
  - `.work/symmacho/run.sh` gave 78 ok, 0 FAIL;
  - `.work/symcoff/run.sh` gave 69 ok, 0 FAIL;
  - `.work/symsect/run.sh` gave 34 ok, 0 FAIL.
- The new CI steps have not run yet. Native execution on Windows and on
  darwin/arm64 is left to them.

## 2026-11-15: CI for Mach-O and COFF section edits

Problem. In the first CI run of the section edit change (Actions run
43692532392), darwin-arm64 failed in the new `darwinSectionEdits` step with
"bao: output parent must exist". The harness passed `-o` into a
`symedit-section-app` directory it had not created. This was a harness bug,
not a section edit result.

Change. The step now creates the directory first, as `windowsSectionEdits`
and `darwinSymbolEdits` already did.

Result. Actions run 43693475713 passed every job: unit, linux-amd64,
linux-arm64, darwin-amd64, darwin-arm64, windows-amd64 and windows-arm64.
- In both darwin jobs, the section edit step ran natively and recorded PASS:
  - `__DWARF` sections removed;
  - the `-add-symbol` alias and the function called through purego, both
    returning 7, at one address;
  - the removal of `__TEXT,__text` refused.
- The Windows section edit step ran natively and passed in both runs, for
  msvc, clang-cl, clang and mingw on windows-amd64 and for msvc, clang-cl
  and clang on windows-arm64.

## 2026-11-15: COFF import library members in symbol edits

Problem. `symedit` refused any archive with a short import member ("COFF
short import members are not edited"). That made every symbol edit fail on a
MinGW or CRT library that mixes static code with DLL imports, including
`-wrap`, `-prefix-symbols` and binding flags on a `-link-archive`. Bao's
Windows member selection (`internal/ar`) already treats such members as
import declarations.

Decision and change (`symedit/coffimport.go`, `symedit/coff.go`):
- Short import members (IMPORT_OBJECT_HEADER, version 0 or 1) pass through
  byte-identical.
  - Their symbols are `__imp_NAME`, plus `NAME` for code and const imports,
    as llvm-lib indexes them. They stay in the rebuilt archive index.
- Import descriptor and thunk objects, which have `.idata` sections (the
  check `internal/ar` uses), also pass through.
  - Short imports refer to `__IMPORT_DESCRIPTOR_<dll>` implicitly, and
    link.exe finds it under that name. A first version prefixed these
    objects' names. lld-link still linked the result, because it builds
    import tables itself.
- Imports are not definitions for `Defined()`. `-prefix-symbols` therefore
  never renames a DLL import, and references to one keep their names.
- `-keep-global-symbol`, `-localize-hidden`, `-strip-unneeded`, section edits
  and `-add-symbol` leave import members alone.
- A wrap applies to the references in other members.
- A flag that names an import's symbol is an error, since the name is also
  the export it binds to: `-redefine-sym`, `-localize-symbol`,
  `-globalize-symbol`, `-weaken-symbol` and `-strip-symbol`.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. clang 19.1.7 in
bao-cpp-cross:20261108. Import libraries came from llvm-lib (`rust-lld
-flavor link /lib /def:`) and links used lld-link (rust-lld, LLD 22.1.8). These
were link-only checks: there is no Windows host, and the CI fixtures have no
import library.
- `go vet ./...` and `go test ./...` passed. `TestCOFFImportMembers` covers:
  - code and data imports in an archive edited with a wrap, a prefix and
    keep-global, with the import bytes unchanged;
  - the index entries `malloc` and `__imp_malloc` (and only `__imp__environ`
    for the data import);
  - `internal/ar` member selection on the result;
  - refusals for each naming flag;
  - a descriptor object left unchanged and excluded from `Defined`;
  - a lone import member.
- `.work/symimp/run.sh` (log `run4.log`):
  - The archive held a clang object importing `malloc` and the data
    `_environ`, plus llvm-lib's import library for ucrtbase.dll.
  - `main` refuses `-wrap malloc -prefix-symbols p_` on it, and this branch
    edits it.
  - Only the static object changed. The two short imports and the three
    descriptor objects are byte-identical.
  - The edited archive linked with lld-link together with the wrapped glue.
  - Controls: the unedited archive leaves `p_vendored_alloc` unresolved,
    omitting the glue leaves `__wrap_malloc` unresolved, and
    `-redefine-sym malloc=my_malloc` is refused.
- `.work/symimp/build.sh` (log `build2.log`):
  - `bao build -target windows/amd64` took a function-only mixed archive as a
    `-link-archive` with `-prefix-symbols ...=p_ -wrap malloc` and
    `-windows-import-library f.lib`.
  - The build bound malloc to ucrtbase.dll, and a consumer was cross-built.
    It was not run.
  - The same build with `main` fails in symedit, as does the build without
    the prefix (`p_vendored_alloc` unresolved).
  - Bao binds DLL functions only, so the data-import archive is not used
    here.

## 2026-11-15: Versioned Linux imports

Problem. pythago reported this from a linux/amd64 CPython build.
- Bao emitted `//go:cgo_import_dynamic LOCAL NAME "libc.so.6"` without a
  symbol version for imports of relocatable inputs. ld.so binds an
  unversioned reference to the oldest version, here
  `pthread_cond_init@GLIBC_2.2.5`, the x86_64 compatibility ABI. That version
  rejects a CLOCK_MONOTONIC condattr, so CPython aborted in `create_gil`.
- Init-time pointer fixups bound the same names with `dlsym`, which returns
  the newest default, so calls and pointers could disagree.
- arm64 has no compatibility versions and did not show it.
- Only shared-object inputs recorded versions, from their own verneed.

Decision and change (`linuxelf/versions.go`):
- After binding, each import gets the default (`@@`) version that its sysroot
  library defines, as a static linker records one. A shared-object input's own
  requirements still take precedence.
- The directive is `NAME#VERSION`. Go's linker splits that at `#` and adds a
  Vernaux, and fixups use `dlvsym` with the same version.
- `-linux-max-symbol-version NAME` caps the choice per namespace, for
  example `GLIBC_2.17` or `GLIBCXX_3.4.19`. It is repeatable and is also
  `linux.max_symbol_versions` in the config. Under a cap, an import binds the
  newest version at or below it.
  - pythago's floor rule, at PBS's `glibc-max-symbol-version` 2.17, ran
    CPython 3.13 and 3.14t on both architectures.
- An import with no version at or below the cap stays unversioned. A version
  requirement would stop the image loading on that glibc even if the import
  is never used.
  - A first version recorded the oldest version instead. With the cap at
    2.17, that made bao's own `__cxa_thread_atexit_impl@GLIBC_2.18` a load
    requirement.
  - Such imports are printed and listed under
    `linux_imports_above_version_cap`.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4 (the harness used Go
1.26.11). Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `TestBindVersions` builds an x86_64 shared object with `.gnu.version` and
    `.gnu.version_d`, and checks defaults, caps of 2.17 and 2.3, an
    unrelated namespace, unversioned symbols, cap parsing and release order.
- `.work/symver/run.sh` (log `run4.log`) used `testdata/linux_symbol_versions.c`,
  which creates a CLOCK_MONOTONIC condition variable and calls memcpy and
  returns 1 on success.
  - linux/amd64: gcc 14.2.0 and the glibc 2.41 sysroot of
    bao-cpp-cross:20261108. The consumer ran under emulated qemu-x86_64
    10.0.13.
    - `main`'s unversioned package returned 221: `pthread_cond_init` gave
      EINVAL (22).
    - This branch returned 1 with the defaults (`pthread_cond_init#GLIBC_2.3.2`,
      `memcpy#GLIBC_2.14`, `pthread_condattr_setclock#GLIBC_2.34`). It also
      returned 1 capped at GLIBC_2.17 (setclock `GLIBC_2.3.3`), where the
      verneed is GLIBC_2.14, 2.2.5, 2.3.2 and 2.3.3.
  - Native linux/arm64 (gcc 13.3.0, host glibc 2.39): every variant returned 1.
    The capped verneed is only GLIBC_2.17.
- `bao-verify -suite cpp -target linux/arm64 -cxx g++` ran natively here in
  bao-cpp-cross:20261108 and passed, including the new `symbol_versions`
  step. There, memcpy and pthread_cond_init bind GLIBC_2.17, and the
  unversioned control also passes, as expected on arm64.
  - On linux/amd64 CI the step requires the unversioned control to fail.

## 2026-11-15: Linux common symbols

Problem. pythago reported that the Linux translator rejected SHN_COMMON
symbols: "unsupported absolute/common/extended symbol OPENSSL_ia32cap_P".
OpenSSL's x86_64cpuid.s declares `.hidden OPENSSL_ia32cap_P` and
`.comm OPENSSL_ia32cap_P,40,16`, and the partial link (`ld -r`) leaves
commons unallocated. lld has no `-d` for `-r`, so pythago defined the array
in its glue as a workaround.

Change (`linuxelf/translate.go`). `allocateCommons` runs before symbol
normalization.
- It lays out every common symbol in one SHT_NOBITS, SHF_ALLOC|SHF_WRITE
  section, `.bss.bao.common`. Each offset is aligned to the symbol's value,
  which must be a power of two no larger than 4096, and the section takes the
  largest alignment.
- Each symbol becomes an STT_OBJECT definition at its offset and keeps its
  binding and visibility. This matches how a final link allocates commons in
  .bss.
- The rejection now names only absolute and extended-index symbols.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed. `TestCommonSymbolsAllocated`
  checks the layout (offsets 0, 40 and 64 for alignments 16, 1 and 64; size
  72; section alignment 64), the kept hidden visibility and binding, and
  the refusal of a non-power-of-two alignment.
- `.work/symcommon/run.sh` (log `run1.log`) used a hidden `.comm ...,40,16`
  in assembly plus a C `-fcommon` tentative definition. readelf showed both
  as COM.
  - linux/amd64 used x86_64-linux-gnu-gcc 14.2.0 in bao-cpp-cross:20261108
    and ran under emulated qemu-x86_64. linux/arm64 used gcc 13.3.0 and ran
    natively.
  - Two successive calls returned 173 and 246. That shows zero-initialized
    storage, 16-byte alignment and persistent state.
  - `main` refuses both builds with the old error.
- `bao-verify -suite cpp -target linux/arm64 -cxx g++`, run natively here in
  bao-cpp-cross:20261108 with Go 1.26.11, passed, including the new
  `common_symbols` step on `testdata/linux_common.c`.

## 2026-11-15: amd64 missing-weak GOT comparisons

Problem. pythago reported "unsupported AMD64 missing-weak reference
R_X86_64_GOTPCREL with addend -5".
- GCC compiles `if (ZSTD_trace_compress_begin)` for an undefined weak hook
  to `cmpq $0, sym@GOTPCREL(%rip)`. Its imm8 follows the displacement, so the
  relocation's RIP bias is -5.
- libzstd's optional trace hooks and CPython's weak `sem_clockwait` produce
  it.
- The translator retargets a missing weak GOT load to a zeroed cell, and
  accepted only the -4 bias. The error also did not name the symbol.

Change (`linuxelf/amd64.go`).
- A GOTPCREL, GOTPCRELX or REX_GOTPCRELX reference to a missing weak symbol
  with an addend from -4 to -8 becomes a PC32 reference to the zero cell with
  the same addend. The range covers immediates of 0, 1, 2 or 4 bytes after
  the displacement.
- The instruction is kept, so a MOV, CMP or indirect CALL reads NULL.
- Other addends are still refused, now naming the symbol, section and offset.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `TestAMD64StrongImportOverridesOtherImageWeak` now also checks a
    `cmpq $0` with addends -5 and -8 retargeted to `.bao.weak_zero` with the
    bias kept.
  - The refused addends 0, 1 and -3 stay refused, and the error text was
    checked.
- `.work/symweak/run.sh` (log `run2.log`) used `testdata/linux_missing_weak.c`.
  - x86_64-linux-gnu-gcc 14.2.0 -O2 -fPIC emitted `R_X86_64_GOTPCREL
    ZSTD_trace_compress_begin - 5` on a `cmpq $0`. The `&bao_optional_data`
    load emitted `REX_GOTPCRELX - 4`.
  - linux/amd64, run under emulated qemu-x86_64 in bao-cpp-cross:20261108:
    the consumer printed `weak: 21`. `main` refuses that build with the
    reported error.
  - Native linux/arm64 printed `weak: 21` with both this branch and `main`,
    since arm64 already handled these forms.
- `bao-verify -suite cpp -target linux/arm64 -cxx g++`, run natively here with
  Go 1.26.11, passed, including the new `missing_weak` step. That step runs
  only for amd64 and arm64.

## 2026-11-15: Symbol-relative -add-symbol

Problem. `-add-symbol NAME=SECTION:VALUE` needs a section name and an
offset.
- A COFF section name is often ambiguous. clang-cl and `/Gy` give every
  function its own COMDAT `.text` or `.text$mn`, and the COFF implementation
  refuses an ambiguous name.
- On Darwin, `ld -r` merges a combined-first primary archive into one
  `__TEXT,__text`, so an offset there depends on member order.
- Both were recorded as limitations in the 2026-11-15 Mach-O and COFF entry.

Decision and change. `SECTION` may be `@SYMBOL`, a Bao extension:
`alias=@target:0,function` adds `alias` 0 bytes past `target`.
- The target is the input C name of a definition: the only global one, or
  else the only local one. More than one is an error, as are a missing,
  undefined or common target and a target in a removed section.
- The alias takes the target's section and its value plus the offset. It is
  absolute when the target is. For Mach-O the value is the target's address.
- `ParseAddSymbol` records the target in `AddedSymbol.Symbol`, and the ELF
  parser now reads `st_value`.
- The darwin and windows CI section edit steps now add the build's alias as
  `@bao_symedit_section:0`. Their objcopy checks keep the section form.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed. The new tests cover:
  - parsing;
  - ELF global and local targets, and an ambiguous pair of locals;
  - Mach-O address arithmetic for a local at 144 (alias at 152) and a
    removed target section;
  - COFF COMDAT and `.text` targets with their function type;
  - refused undefined, common and removed targets.
- `.work/symrel/run.sh` (log `run1.log`):
  - ELF, native linux/arm64 with gcc 13.3.0 `-ffunction-sections`:
    `vis_alias=@Py_Api:0` took Py_Api's section and value, and a program
    calling the alias ran.
  - COFF, clang 19.1.7 `--driver-mode=cl /Gy` in bao-cpp-cross:20261108:
    - vis.obj has 9 `.text` sections, so `vis_alias=.text:0` is refused.
    - `@Py_Api:0` put the alias in Py_Api's section (number 5) at value 0.
    - The calling program linked with lld-link, link-only: there is no
      Windows host.
  - Mach-O, macOS 26.6.2 x86_64 with Apple clang 17.0.0:
    - objcopy aliases matched Py_Api's address (0x10 on x86_64, 0x8 on
      arm64). The x86_64 program ran, and the arm64 one was only linked.
    - `bao build` combined a two-member archive first (other.o, vis.o) and
      added `@Py_Api:0`.
    - The darwin/amd64 consumer ran natively and printed `direct: 3 alias: 3
      same address: true`. The darwin/arm64 consumer was only built.

## 2026-11-15: COFF -weaken-symbol

Problem. COFF refused `-weaken-symbol` because a COFF weak external needs a
default definition (2026-11-15 COFF entry). llvm-objcopy also refuses
`--weaken-symbol` for COFF ("option is not supported for COFF").

Decision and change (`symedit/coff.go`). Weakening writes clang's own weak
encoding. clang 19 compiles `__attribute__((weak))` definitions and
references to a weak external NAME with IMAGE_WEAK_EXTERN_SEARCH_ALIAS (3),
whose tag is an external `.weak.NAME.default.SUFFIX`. SUFFIX is the first
strong external definition in the module.
- Definitions:
  - The record is renamed to its default in place. clang does the same with
    `-ffunction-sections`, where the default is the NODUPLICATES COMDAT key
    of the function's section, so the key stays first in its section.
  - A new weak external is appended.
  - Relocations in runtime sections are retargeted to the weak external, so
    a strong definition elsewhere wins for the object's own calls. Unwind and
    debug data keep naming the default, as for a wrap.
- References: the record becomes the weak external, with a new absolute zero
  default.
- COMDAT keys whose selection merges copies (not NODUPLICATES) are left
  alone. Common symbols, and symbols with auxiliary records, are refused.
- SUFFIX is the object's first strong external definition, or else a digest
  of the object.
- `indexNames` adds weak aliases whose default is in a section, as llvm-lib
  indexes them, including the existing fixture's `opt`. It omits weak
  references, so the linker cannot pull such a member instead of the one with
  the strong definition.
- `.drectve` handling now treats only symbols made static as no longer
  exported.
- `bao-verify` gains `windowsWeaken`:
  - `testdata/symedit_weak.c` gets its `value` definition and its `hook`
    reference weakened.
  - A strong `-link-archive` built from `testdata/symedit_strong.c` must make
    the consumer print `weak: 20`, and the weak default alone `weak: 10`.
  - MinGW GCC calls same-object functions through their section, so it
    expects 10 both times, as for its wrap.
  - Without weakening, the two definitions must collide.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. clang 19.1.7 in
bao-cpp-cross:20261108 and lld-link (rust-lld, LLD 22.1.8). These were
link-only checks: there is no Windows host. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `TestCOFFWeaken` checks the tags, defaults, relocation targets (code to
    the weak external; debug, unwind and addrsig to the default), the index
    entries and the refusal for a common symbol.
  - `TestCOFFWeakenNoDuplicatesKey` checks an in-place COMDAT key.
  - The CLI usage test now expects COFF weakening to succeed.
- `.work/symweaken/run.sh` (log `run3.log`). The targets were x86_64 and
  aarch64 windows-msvc and x86_64 windows-gnu, with `-ffunction-sections`.
  - Weakening `value` in v.c and `hook` in h.c gives the same records and
    relocations as clang's `-DWEAK` objects, apart from order and the
    default suffix.
  - lld-link map files show the resolution:
    - With a strong b.obj, `value` comes from b.obj.
    - Alone, the weakened default serves `value`, and `hook` is absolute 0.
    - A member weakened inside an archive bao wrote is pulled by name.
  - Controls: unweakened v.obj and b.obj collide, and an unweakened hook
    reference is unresolved.
  - Fixture note: without a volatile read, clang folded `value()` into
    `use_value` for the non-weak build. lld-link then dropped `value`, so the
    first run's map had no entry for it.
- `bao build -target windows/amd64` accepted clang gnu-mode objects weakened
  with and without a strong `-link-archive`. A follow-up local run for
  msvc-mode objects was not done: a safety check refused the command because
  of docker's `--rm` flag. Native results for all four drivers come from the
  new CI step.

## 2026-11-15: COFF weakening CI fixture pulls the strong member

Problem. In Actions run 43705103085, `windowsWeaken` failed on windows-amd64
and windows-arm64. The build with the strong `-link-archive` printed
`weak: 10`, not the expected 20.
- An archive is searched only for unresolved names. Once weakened, the weak
  default resolves `value`, so bao's COFF member selection never pulled
  libstrong.a's member.
- The same holds for archives on ELF.
- The earlier lld-link check in `.work/symweaken` passed b.obj as an object,
  which is always linked, so it did not show this.
- The negative control had the same gap: without the member nothing could
  collide.

Change. `testdata/symedit_strong.c` also defines `bao_symedit_strong`. The
strong build and the negative control export it, which pulls the member in.

Verification. `bao build -target windows/amd64` was run locally on clang
19.1.7 gnu- and msvc-mode objects (`.work/symweaken/pull`).
- The strong build translated both objects ("2 Windows amd64 COFF objects").
- Without `-weaken-symbol value`, the control fails with "duplicate
  NODUPLICATES COMDAT external:value".
- Nothing ran here. Native results come from CI.

## 2026-11-15: Weakening COFF definitions with auxiliary records

Problem. With the strong member pulled in (previous entry), Actions run
43706011567 passed `windowsWeaken` natively on windows-amd64 for clang,
clang-cl and msvc: strong `weak: 20`, alone `weak: 10`. MinGW GCC then
failed in symedit with "cannot weaken COFF symbol value, which is common or
has auxiliary records". GNU as writes a function definition auxiliary record
for each function.

Change. Only a weakened reference needs a record without auxiliaries, since
its record becomes the weak external. A weakened definition is renamed in
place, and its auxiliary records stay with it. The refusal now covers common
symbols and undefined symbols with auxiliary records.

Verification. `TestCOFFWeakenFunctionWithAux` weakens a function that has a
function definition auxiliary record. The default keeps the record and its
section, code relocations name the weak external, and an undefined symbol
with an auxiliary record is still refused. Native MinGW GCC results come
from CI.

## 2026-11-15: Removing Mach-O pointer and stub sections

Problem. Mach-O section removal refused symbol pointer and stub sections
(types 0x6, 0x7, 0x8, 0x10 and 0x14) whenever the object had indirect
symbol entries (2026-11-15 Mach-O and COFF section edits entry).

Change (`symedit/macho.go`).
- Each such section owns `reserved1`'s run of the indirect symbol table:
  size/8 entries for pointers, or size/`reserved2` for stubs. A stub section
  without a stub size, or a run past the table, is refused as malformed.
- Removing the section drops its run in place and updates `nindirectsyms`.
  Each kept section's `reserved1` moves down by the entries dropped before
  it.
- The dropped entries no longer make their symbols referenced, so
  `-strip-unneeded` can remove those symbols.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `TestMachORemoveIndirectSections` uses a pointer run of `_a`, `_b` and a
    stub run of `_c`, LOCAL.
    - Removing the pointers leaves `[_c, LOCAL]` with the stubs'
      `reserved1` at 0, and `-strip-unneeded` drops `_a` and `_b`.
    - Removing the stubs leaves `[_a, _b]`.
  - The malformed-stub refusal is tested too.
- `.work/symind` used a hand-written object (top-level asm in `ptrs.c`) on
  macOS 26.6.2 x86_64 with Apple clang 17.0.0 and ld-1230.1. It has an
  unused `__DATA,__unused_ptrs` (`_abort`) before a `__DATA,__kept_ptrs`
  (`_strlen`) that the code loads through.
  - Removing `__unused_ptrs` changed the indirect table from `_abort _strlen`
    to `_strlen`, and `__kept_ptrs` reserved1 from 1 to 0, as read by
    `otool -Iv` and `otool -l` on both architectures.
  - Removing `__kept_ptrs` is refused, because the code's section-relative
    relocation names it.
  - Linking was not possible for either object, edited or not: ld-1230.1
    rejects "non-lazy pointers sections no longer supported for 64-bit
    architectures". Nothing ran.
- Against llvm-objcopy (rust-objcopy, LLVM 22), log `.work/symind/parity.log`:
  - Sections and symbols match.
  - llvm-objcopy keeps the removed section's `_abort` entry and leaves
    `__kept_ptrs` reserved1 at 1, while Bao compacts the table. Both are
    valid, because no kept section covers the dropped entries.
- The practical use is 32-bit Mach-O (a later item), where such sections are
  normal.

## 2026-11-15: ELF CREL relocations in symbol edits

Problem. ELF objects with CREL relocation sections (SHT_CREL 0x40000014,
clang `-Wa,--crel,--allow-experimental-crel`) were refused for any edit that
redirects references, changes bindings, removes sections or adds symbols.
Such edits renumber or retarget relocation symbol indices, and CREL stores
them delta-encoded. CREL relocations also did not count as references for
`-strip-unneeded` and `-strip-symbol`.

Change (`symedit/crel.go`, `symedit/edit.go`).
- `decodeCREL` follows LLVM's decoder (`llvm/lib/Object/ELF.cpp`) and turns
  a section into RELA entries. The ULEB128 header holds count*8, 4 for
  addends, and the shift; each entry has a flags byte with offset bits, then
  SLEB128 deltas.
- `encodeCREL` follows `encodeCrel` in `llvm/include/llvm/MC/MCELFExtras.h`:
  the shift comes from the trailing zeros of 8|offsets, and an offset delta
  is continued in ULEB128 past the first byte.
  - Go's `binary.Varint` is zigzag, not SLEB128, so the codec has its own
    SLEB128 helpers.
  - A first encoder tested `b&4` for the addend flag. Without addends that
    bit belongs to the offset, which the round-trip test caught.
- `editELF` decodes every CREL section linked to the symbol table. Its
  relocation walks (retargeting, referenced symbols) and `reorder`'s
  renumbering go through the decoded entries.
- A section is encoded again and placed at the end of the file only if its
  entries changed.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `TestCRELRoundTrip` encodes and decodes 200 random entries with and
    without addends, and refuses four malformed inputs.
  - `TestCRELEditsMatchRELA` converts two fixtures' RELA sections to CREL and
    checks wrap, localize with strip-unneeded, section removal and an added
    symbol. Decoded relocations and symbols must equal the RELA results.
- `.work/symcrel/run.sh` (log `run3.log`) ran natively on linux/arm64 in
  bao-cpp-cross:20261108. clang 19.1.7 built
  `-Wa,--crel,--allow-experimental-crel` objects, which ld.lld (rust-lld,
  LLD 22.1.8) linked.
  - A copy of crel.go (`parity`) re-encoded all 64 relocations of clang's 8
    CREL sections in vis.o, and the glue's 2, byte for byte. Every
    bao-edited output passes the same check.
  - Each edited object linked and ran:
    - a wrap of strlen printed `3 9 1005 5`;
    - keep-global with strip-unneeded, `.debug*` removal, and an added symbol
      printed the unedited `3 9 5 5`.
  - Each output's decoded relocations (target, offset, type, symbol name,
    addend) equal those of the same edit on a RELA build of the same source.
  - `main` refuses `-strip-unneeded` on the CREL object.
  - `ld.lld -r` preserves CREL, so GNU readelf 2.42 could not be the
    comparison reader; the parity tool's dump mode was.

## 2026-11-15: COFF bigobj in symbol edits

Problem. symedit refused bigobj COFF objects (ANON_OBJECT_HEADER_BIGOBJ,
version 2). MSVC writes them with `/bigobj`, GNU as with `-mbig-obj`, and
LLVM whenever an object has more than 65279 sections.

Change.
- `symedit/coff.go` gains a `coffLayout` that locates every field that
  differs between the formats:
  - the header size (20 or 56 bytes) that section headers follow;
  - the section count (16- or 32-bit), the symbol table pointer and the
    record count;
  - the record size (18 or 20 bytes) for symbols and auxiliary records, and
    with it the type, storage class and auxiliary count offsets;
  - 16-bit signed or 32-bit section numbers;
  - the associative section number's high half, which bigobj stores at
    offset 16 of a section definition.
- Section numbers are `int32` throughout. Bigobj is recognized by its
  signature, a version of 2 or more, and the bigobj class ID.
- `bao build` still does not translate bigobj: `pecoff` reads COFF with
  `debug/pe`, which has no bigobj support. A bigobj input used to fail deep in
  the pipeline. `internal/ar` member selection, `pecoff.Machine` and target
  detection now name the problem and point at `bao objcopy`.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `symedit/bigobj_test.go` converts objects between regular and bigobj.
    The converters round-trip the fixture byte for byte.
  - Six edit kinds give, on a bigobj copy, the same edit count and, read
    back, the same symbols, relocations, weak tags, layout and `.drectve` as
    on the regular object: wrap and rename, bindings, weakening, section
    removal, `-only-section`, and added symbols including `@SYMBOL`.
  - A bigobj archive member works with `Defined` and prefixing.
  - The layout accessors handle section numbers 70000 and -2, and an
    associative number 0x12345 with its high half.
  - The `internal/ar` and target detection errors are tested, and a short
    import record is not taken for bigobj.
- Real bigobj, `.work/symbig/run.sh` (log `run2.log`):
  - clang 19.1.7 in bao-cpp-cross:20261108 wrote bigobj automatically for
    22000 non-leaf functions (`many.c`) built with `--target=x86_64-pc-windows-msvc -ffunction-sections`.
    That gave 66004 sections, 44000 of them associative `.pdata`/`.xdata`,
    with section numbers past 65535. Neither `-Wa,-mbig-obj` nor clang-cl
    `/bigobj` made clang 19 write bigobj for a small file.
  - A standalone dumper (`dump/`) reads both formats and prints sections by
    COMDAT key, with each associative section's target key, plus symbols.
  - Removing `.bss` renumbers 66001 sections. It matches llvm-objcopy
    (rust-objcopy, LLVM 22) exactly, as does `-redefine-sym` to a long name.
  - A combined edit removed `.bss`, renamed f100, weakened f5 (a
    NODUPLICATES COMDAT key renamed in place, with its `.pdata`/`.xdata`
    still associated to it) and added `f_alias=@f21999:0,function`. It linked
    with lld-link (rust-lld, LLD 22.1.8), link-only.
    - In the map, `f_alias` and `f21999` share an address, and f5 resolves
      through its weak alias.
  - `main` refuses the object ("bigobj COFF objects are unsupported").
  - `bao build -target windows/amd64` of the object, or of a GNU ar archive
    of it, now gives the new errors.

## 2026-11-15: Universal and 32-bit Mach-O in symbol edits

Problem. symedit refused universal (fat) Mach-O files ("split a universal
file with lipo first") and 32-bit Mach-O objects.

Change.
- `symedit/fat.go`:
  - `Edit` and `Defined` accept FAT_MAGIC and FAT_MAGIC_64 files. Each slice,
    an object or an archive, is edited as if it were alone.
  - The result keeps the architectures, their order and their alignments,
    with offsets recomputed.
  - Java class files share FAT_MAGIC, so a file is taken as universal only
    with 1 to 31 architectures. A slice past the end of the file and nested
    universal files are refused.
- `symedit/macho.go` gains a `machoLayout`, as COFF did for bigobj, covering
  the 28-byte header, LC_SEGMENT with 68-byte sections, and 12-byte nlist
  entries with 32-bit values.
- 32-bit relocations:
  - Scattered relocations name an address, not a symbol or section. Symbol
    walks skip them.
  - A defined symbol at a scattered target counts as referenced, and a
    scattered target in a removed section is refused.
  - Non-scattered PAIR relocations (type 1 on i386 and ARM) carry no section
    ordinal and are not renumbered.
- On 32-bit ARM, an `@SYMBOL:0` alias copies the target's N_ARM_THUMB_DEF.
  Without it, ld64 warned "ARM function not 4-byte aligned" for the alias.
- `-strip-unneeded` keeps 32-bit section symbols.
  - 32-bit code reaches local functions through section-relative
    relocations, which give only an address.
  - Under MH_SUBSECTIONS_VIA_SYMBOLS each defined symbol starts an atom. When
    keep-global plus strip-unneeded removed localized armv7 functions,
    `ld -r -arch armv7` failed with "internal error: atom is missing a
    symbolIndex(anon)".
  - 64-bit code refers to local functions through extern relocations, which
    bao already counts.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4; Mac: macOS 26.6.2 x86_64,
Apple clang 17.0.0, ld-1230.1. Bazel was not run.
- `go vet ./...` and `go test ./...` passed. `symedit/macho32_test.go`:
  - converts the 64-bit fixtures to i386, and four edit kinds (wrap/rename,
    bindings, section removal, added symbols) give the same symbols,
    relocations, indirect tables and layout;
  - checks a scattered relocation: its target refuses `-strip-symbol`, its
    section cannot be removed, and strip-unneeded keeps 32-bit section
    symbols;
  - checks the ARM Thumb alias;
  - checks universal files with FAT_MAGIC and FAT_MAGIC_64 holding an i386
    object and an archive. Each slice equals editing it alone, at 4096-byte
    alignment, and `Defined` unions the slices.
  - The class-file and truncated-slice refusals are tested too.
  - `TestMachORejects` now checks the reason for each refusal.
- Universal, `.work/symfat/mac.sh` on the Mac (log `run1.log`):
  - `lipo -create` x86_64+arm64 objects and archives, edited with
    keep-global+strip-unneeded, `__DWARF` removal and an `@Py_Api` alias.
  - Each slice is byte-identical to editing that architecture alone
    (`lipo -thin` + `cmp`).
  - The edited universal files linked for both architectures. x86_64 ran
    natively and printed `3 9 5 5`; arm64 only linked.
  - Control: a definition localized in the universal file no longer links.
- 32-bit, `.work/sym32/r4`:
  - clang 19.1.7 in bao-cpp-cross:20261108 built i386-apple-macos10.13 and
    armv7-apple-ios9 objects. Their `__text` carries 2 and 4 scattered
    relocations.
  - `__DWARF,*` removal, `-only-section` and `-redefine-sym` match
    llvm-objcopy (rust-objcopy, LLVM 22), with 8 ok.
  - bao-only edits (wrap, keep-global, strip-unneeded, an `@` alias) ran, and
    removing `__TEXT,__text` is refused.
  - ld-1230.1 cannot link 32-bit executables. `ld -r -arch i386|armv7` read
    every bao and llvm output without error after the two fixes above (log
    `mac.log`), with only i386's deprecation warning.
- `.work/symmacho/run.sh` was rerun on this code: 78 ok, 0 FAIL, as before.

## 2026-11-15: ELF32 and big-endian ELF in symbol edits

Problem. The ELF editor accepted only little-endian ELF64 ("only
little-endian ELF64 objects are supported"). That excluded i386, armv7,
powerpc, mips, s390x and aarch64_be objects for `bao objcopy`. No `bao build`
target uses them.

Decision and change (`symedit/elfwide.go`). The editor reads about fifty
little-endian ELF64 fields. Instead of threading a byte order and class
through all of them, a 32-bit or big-endian object is edited through a shadow.
- The shadow is a little-endian ELF64 file: a 64-byte header, then the whole
  input, so input offsets map by a constant.
- Converted copies of the sections the editor reads are appended: the
  symbol table, REL and RELA (32-bit `r_info` is sym<<8|type), groups,
  extended section indices and the section header table.
- After editing, the result keeps the input's header size, and the input's
  bytes from there on keep their offsets. Sections that the editor rewrote,
  or that are structural, are appended in the input's form, followed by a new
  section header table.
- An unchanged edit returns the input as it is.
- Refused: MIPS64, whose `r_info` packs three types and a special symbol; CREL
  in ELF32, which decodes with 32-bit arithmetic; and values that do not fit
  ELF32 on the way back.
- The `layout` test helper now reads group words in the file's byte order.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed.
  - `symedit/elfwide_test.go` converts the ELF64 fixtures to ELF32 LE,
    ELF32 BE and ELF64 BE. Relocation types keep their low byte for ELF32.
  - Five edit kinds on two fixtures give the same sections, relocation
    links, groups, symbols and decoded relocations in each form, and keep the
    form: wrap/rename, localize with strip-unneeded, keep-global, section
    removal, and added symbols including `@SYMBOL`.
  - PROGBITS contents keep their offsets, an unchanged edit returns the input
    byte for byte, and MIPS64 is refused.
- `.work/symwide/run.sh` (log `run2.log`) ran in bao-cpp-cross:20261108.
  - Setup:
    - clang 19.1.7 built freestanding objects for i686-linux-gnu (ELF32 LE),
      armv7-linux-gnueabihf `-marm` (ELF32 LE, REL), powerpc-linux-gnu and
      mips-linux-gnu `-mno-abicalls -G0` (ELF32 BE), and s390x-linux-gnu and
      aarch64_be-linux-gnu (ELF64 BE), all `-ffunction-sections`.
    - On lib.o: `-wrap target` (also called inside the object),
      `-add-symbol api_alias=@api:0,function`, keep-global, strip-unneeded and
      `.comment` removal. glue.o got `-wrap target`.
    - ld.lld (rust-lld, LLD 22.1.8) linked each static program, and the
      matching qemu-user ran it, so execution was emulated.
  - All six exited 0: the wrapped call gave 1020, and api and its alias 5.
  - Controls: the unwrapped glue does not link, and `main` refuses every
    object.
  - Fixture note: MIPS first segfaulted, and an `ld.lld --wrap` build of the
    unedited objects segfaulted the same way. That was small-data `$gp`
    access with no C runtime to set `$gp`; `-G0` fixed both.
- Against llvm-objcopy (rust-objcopy, LLVM 22) on each target's lib.o:
  `.comment` removal, `-redefine-sym`, localize with strip-unneeded and
  `-add-symbol`. Sections, symbols and relocations matched as read by GNU
  readelf 2.42: 24 of 24 (`.work/symwide/parity.log`).

## 2026-11-15: Notes on imports above the Linux version cap

Finding. pythago moved to main with `-linux-max-symbol-version GLIBC_2.17`
(their report). CPython 3.13 and 3.14t passed natively on linux/arm64 and
under emulated qemu on linux/amd64, without their earlier workarounds for
versions, commons and missing weak references.
`linux_imports_above_version_cap` listed three kinds of import:
- `__cxa_thread_atexit_impl@GLIBC_2.18`, from bao's own TLS runtime.
  `linuxelf/native/tls.c` declares it strong and calls it when a thread
  first uses native TLS, and aborts if the call fails. So 2.18 is the floor
  for any image that uses native TLS.
  - The capped consumers inspected for the versioned-import entry
    (`.work/symver/out`) bind it through a lazy JUMP_SLOT with no BIND_NOW.
    So such a binary should load on glibc 2.17 and fail at the first native
    TLS access. That is inferred from the dynamic section; nothing ran on
    glibc 2.17.
  - A fallback that relies only on the pthread key destructor when the
    symbol is absent was discussed but not implemented. Native TLS
    destructors would then lose their place before other pthread keys'
    destructors.
- Weak imports in the inputs: `getentropy@GLIBC_2.25` and
  `sem_clockwait@GLIBC_2.30`.
- pythago also reported `stat64`, `fstat64` and `lstat64@GLIBC_2.33` from
  PBS's sqlite. Before glibc 2.33 these were static wrappers in
  `libc_nonshared.a` around `__xstat64` and its siblings, so no older
  version exists to bind. pythago defines the wrappers in its glue.

Change. The README's paragraph on the cap now explains the three cases: the
runtime's 2.18 floor, weak imports, and symbols with no older export, where
defining the wrappers in the inputs restores an older floor. No code changed.

## 2026-11-15: Documentation-only pull requests skip the CI suites

Problem. Every pull request ran all seven CI suites (unit, darwin-arm64,
darwin-amd64, linux-arm64, linux-amd64, windows-amd64, windows-arm64), docs
included. #28, which changes only README.md and JOURNAL.md, queued macOS and
Windows runners for over an hour of checks. The result cache was no help,
because it is never consulted for `pull_request` events.

Decision.
- The `main` ruleset requires all seven suite checks. A workflow-level
  `paths-ignore` would therefore leave them missing and block docs pull
  requests from merging.
- A job-level `if` on the matrix job can report a check under the unexpanded
  job name instead of the suite names.
- So each suite still starts, but treats a documentation-only pull request
  like an exact cache hit. Every expensive step already skips on a hit, and
  the job passes in seconds.

Change.
- `ci/docs-only.sh` prints `docs_only=true` only for a `pull_request` event
  whose merge commit (HEAD^2 exists) changes nothing but Markdown outside
  `testdata` directories, comparing against its first parent, the base
  branch.
  - `bindings/testdata/README.md` is under a Bazel `glob(["testdata/**"])`,
    so it still counts as an input.
  - No Go code, Bazel rule or CI script reads the other Markdown files;
    `cmd/bao` only names README.md in help text.
- In `.github/workflows/ci.yml`:
  - checkout fetches depth 2 for the merge commit's parents;
  - a new step runs the script;
  - the validation step sets `hit=true` when it prints true;
  - the summary says the suite was skipped as documentation-only.
- `cmd/bao-release` tests the script (`//ci:docs-only.sh` is now in its
  data).

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `TestCIDocsOnlyPullRequests` builds real merge commits in which the base
  has moved on after the branch.
  - docs_only=true: README.md and JOURNAL.md edits, and a removed AGENTS.md.
  - docs_only=false: source with docs, Markdown under testdata, a workflow
    change, and a non-`pull_request` event.
- actionlint 1.7.7 reports the same findings for the old and new workflow:
  newer runner labels it does not know, and an SC2016 note on the existing
  summary line. Nothing is new.
- Not yet observed in Actions: this pull request changes the workflow, so
  its own CI runs every suite. A later documentation-only pull request will
  show the skip.

## 2026-11-15: Docs-only CI test fixture on macOS

Problem. In #29's first CI run (Actions run 43722475978),
`TestCIDocsOnlyPullRequests` failed under Bazel on darwin-arm64 and
darwin-amd64. It passed on Linux and Windows. Every case printed "warning:
refname 'HEAD' is ambiguous" and then docs_only=false.
- The fixture named its pull-request branch `head`. On a case-insensitive
  file system such as APFS, `refs/heads/head` collides with `HEAD`.
- The script itself was not at fault: GitHub's checkout has no such branch.

Change. The fixture branch is now `topic`.

Verification. `go test -c` built darwin/amd64 binaries of the old and new
tests, which ran on the Mac (macOS 26.6.2, APFS). The old one reproduced
the ambiguous-HEAD failures; the new one passes. The Linux run passes.

## 2026-11-15: Docs-only CI script without a Go test

Decision. On review the script's Go test (`TestCIDocsOnlyPullRequests`) was
removed, together with its Bazel data entry and the `ci/BUILD.bazel`
export. `ci/docs-only.sh` is a short classifier that the workflow runs
directly. The two previous entries describe that test and its macOS fixture
fix; neither applies any more.

## 2026-11-16: -wrap for a Linux shared object's imports

Problem. pythago runs Python threads on goroutines. With LTO-lowered static
archives it relinks with `ld.lld -r --wrap=pthread_create` (and join,
detach, exit), and wants to move to PBS's `libpython3.X.so` via
`-linux-shared-object`. That path binds the library's imports to the
system libraries with `dlvsym`, and `-wrap` edited only the relocatable
inputs, so nothing could interpose the library's own calls.

Decision. Extend `-wrap` instead of adding a rebinding flag. ld.lld's
`--wrap` also redirects a shared object's references, and pythago already
relies on its semantics. The user chose this over a general
`-linux-shared-object-bind SYM=GLUESYM`.

Change.
- `bao build` passes its `-wrap` names to `translate-elf` as
  `-linux-shared-object-wrap` (in `linuxelf.Options.SharedObjectWrap`).
- Before the delinked library merges with the input,
  `delinked.wrapImports` renames each wrapped undefined import to
  `__wrap_SYMBOL`.
  - The library's relocation slots, its PLT and GOT, then bind to the input's
    definition. No library code changes.
  - The input's `__real_SYMBOL`, which symedit's wrap already renames to
    `SYMBOL`, becomes the system import, with the version from the library's
    verneed (versions are keyed by name).
  - A wrapped import without a `__wrap_` definition in the input is an
    error.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel was not run.
- `go vet ./...` and `go test ./...` passed. `TestWrapSharedObjectImports`
  checks the rename of the fixture's `puts` import, that a name the library
  does not import is ignored, that the merge works, and the error without a
  wrapper.
- `.work/sowrap/run.sh` (log `run2.log`):
  - A real shared library (`demo.c`) starts and joins a thread through its own
    PLT imports. Glue (`glue.c`) wraps pthread_create and pthread_join,
    counts the calls and forwards to `__real_`.
  - Native linux/arm64 (gcc 13.3.0, host glibc 2.39): the consumer printed
    `result: 42 wrapped calls: 2`.
  - linux/amd64 (x86_64-linux-gnu-gcc 14.2.0, glibc 2.41 sysroot of
    bao-cpp-cross:20261108) ran under emulated qemu-x86_64 and printed the
    same.
  - The real calls bind `pthread_create#GLIBC_2.34` and
    `pthread_join#GLIBC_2.34`, the library's requirements.
  - Controls: `main` builds with the same flags but prints `wrapped calls: 0`;
    without `-wrap` the glue's `__real_` references do not resolve.

## 2026-11-16: Correction to -wrap for shared objects

Correction to the entry "-wrap for a Linux shared object's imports". It said
the behaviour matches "ld.lld --wrap ... for a shared object's references".
That is wrong. In a dynamic link, `--wrap` cannot redirect a library's own
calls: ld.so resolves them by name at run time. Bao can because it delinks
the library and links its image into the package. The README and the code
comment now say so.

Review question: what if `__wrap_SYMBOL` already exists?
- The input defines it: the intended case.
- The library already imports `__wrap_SYMBOL`: after the rename, both imports
  bind to the input's wrapper. A unit test covers this.
- The library defines `__wrap_SYMBOL` itself. Before, this was caught only by
  the merge's duplicate check, and only for a global definition in both. A
  weak library definition, or none in the input, would have produced two
  definitions or a misleading "input defines no __wrap_" error.
  `wrapImports` now refuses it first: "the shared object itself defines
  __wrap_SYMBOL". Global and weak definitions are both tested.

Verification. `go vet ./linuxelf` and `go test ./linuxelf` passed with the
extended `TestWrapSharedObjectImports`. The end-to-end run is unaffected,
since its library defines no wrapper.

## 2026-11-16: Importable build API

Problem. pythago wants its consumers' `go generate` step to need only Go.
bao's CLI lived in `cmd/bao`, package main, so it could only be run as a
separately installed binary. A go.mod `tool` directive does not reach a
dependent module's consumers.

Decision. The user chose a typed API for `bao build` over exporting the CLI
dispatcher. To keep one code path, `build.Run` produces the same arguments
the command parses, rather than reimplementing the build.

Change.
- The command's implementation moved from `cmd/bao` to `internal/cli`
  (`git mv`, package `cli`). It exports `Run(ctx, args, stdout, stderr)` and
  `ExitCode(err)`, and `cmd/bao/main.go` is now a thin main around them.
- New package `build`:
  - `Options` has typed fields for the common `bao build` flags, including
    everything pythago uses (target, sysroot, package, symbols, wrap, link
    archives, output, and the Linux shared object, version cap and text
    alignment), plus Windows and Darwin options.
  - `Args` passes any other flag, and `CommandLine()` returns the argument
    list. The input follows `--`.
  - `Run(ctx, opts)` calls `cli.Run`. Output writers default to discard.
- Version: when the build is not stamped, `baoVersion()` reports the
  `github.com/moriyoshi/bao` module version (or its replacement) from build
  info. `bao version` and `bao-build.json` use it.
- Release `x_defs` now stamp `github.com/moriyoshi/bao/internal/cli.version`
  and `.commit`.
- Bazel: `//internal/cli:cli`, `//internal/cli:cli_test`, `//build:build`
  and `//build:build_test`; `//cmd/bao:bao` embeds only main.go. The root
  test suite and `ci/check.sh`'s Windows `go test` list follow.

Verification. Host: Linux 7.0.0 aarch64, Go 1.27.4. Bazel is not installed
here, so the Bazel changes are checked only by CI.
- `go vet ./...` and `go test ./...` passed. internal/cli carries the moved
  tests unchanged except for the package name.
- `TestCommandLine` checks the full argument mapping.
- `TestRunTwice` runs two windows/amd64 builds of a synthetic COFF object in
  one process, and `TestRunErrors` checks a missing input, an unknown flag
  and cancellation.
- `.work/importable`:
  - A separate module that requires bao through a `replace` and calls
    `build.Run` built linux/arm64 twice in one process from a gcc 13.3.0
    archive.
  - `bao-build.json` recorded `"bao_version": "v0.0.0 => ../../.."`.
  - A CGO_ENABLED=0 consumer of that package ran natively and printed
    `answer: 42`.
  - `go run ./cmd/bao version -json` still reports `devel`.

## 2026-11-16: Linux TLS lookup without a call

Problem. pythago measured bao's Linux TLS thunk at about half of all
instructions in allocation-heavy CPython on arm64. Every TLSDESC access
saved the full register file (672 bytes on arm64, XSAVE on amd64), called
`bao_tls_lookup`, and that called `pthread_getspecific`. amd64 GD/LD calls
went straight to the C lookup but also paid for `pthread_getspecific`. This
entry is step (b) of the plan: a per-thread cache with an assembly fast path
on arm64 and amd64. Step (a), glibc static TLS through a dlopen'ed stub DSO,
is not started.

Change (`linuxelf/native/tls.c`, both `thunk.S` files, all four runtime
blobs).
- `BaoThread` now starts with the owning thread pointer (offset 0) and the
  block pointer (offset 8). `bao_tls_cache[4096]` holds one record pointer
  per slot, indexed by `((tp >> 12) ^ (tp >> 23)) & 4095`. The thread pointer
  is `tpidr_el0` on arm64, `%fs:0` on amd64, r13 on ppc64le and
  `__builtin_thread_pointer()` on loong64.
- A slot is trusted only when the record's `tp` equals the caller's. Records
  are recycled through a mutex-protected free list and never freed, so a
  stale slot always points at a record whose `tp` is 0 or another live
  thread's. A thread finalizing its TLS clears its slot and sets `tp` to 0
  before its block is freed. The slow path, `current_thread`, publishes the
  record again after every miss, so colliding threads take turns.
- arm64 thunk: spills x1-x3, hashes `tpidr_el0`, loads the slot through the
  GOT, checks it and returns `block + offset - tp`. It leaves NZCV alone. On
  a miss it restores x1-x3 and falls into the unchanged full-save path.
- amd64 thunk: same, spilling RCX, RDX and RSI. The fast path clobbers the
  flags, as glibc's `_dl_tlsdesc_undefweak` (`sub %fs:0`) does; compilers
  treat a TLSDESC call as clobbering them. The full-save path still
  preserves them. README's amd64 TLS text now says this.
- `bao_tls_lookup` (amd64 GD/LD, loong64, ppc64le and both slow paths)
  tries the cache before `current_thread`.
- Fork: glibc's child reclaims the other threads' stacks into its stack
  cache, so a new thread in the child can get a dead thread's TCB and thread
  pointer. Its old record would still be in the table and match. Before the
  cache this was harmless, because glibc's `__reclaim_stacks` clears those
  threads' pthread key values. `bao_tls_configure` now registers fork handlers
  through `__register_atfork` (exported by libc.so.6; `pthread_atfork` is in
  libc_nonshared.a) with `bao_dso_handle`. They hold the free-list lock
  across fork; the child then clears every slot whose record is not the
  forking thread's and zeroes those records' `tp`. Their blocks are
  abandoned, as before.
- README: a new "Linux TLS lookup" subsection.

Limitation. A pthread key destructor that touches native TLS after Bao's
final destructor pass recreates the block, and nothing releases it. That was
already outside the runtime's profile (a leak). With the cache, a later
thread that reuses that TCB would match the leaked record instead of getting
a fresh block.

Verification. Host: Linux 7.0.0 aarch64 (Cortex-X925/A725), Docker 29.6.2.
Runtime blobs were built with Debian GCC 14.2.0-19 in `bao-cpp-cross:20261108`
(`cmd/bao-native -target linux/{arm64,amd64,loong64,ppc64le}`), and
`TestEmbeddedRuntimeProvenance` passed. Consumers used Go 1.26.11 with
CGO_ENABLED=0; Go 1.27.4 consumers fail at init with "cgocall unavailable",
outside the documented toolchain.
- Fixture (`.work/tlsfast`, `run.sh BAO OUT ARCH`): a C archive compiled
  `-O2 -fPIC`, with an exported `__thread` variable and a static
  `__thread` array accessed through `noipa` functions. On amd64 it is built
  twice, `-mtls-dialect=gnu2` (TLSDESC) and `-mtls-dialect=gnu` (GD/LD).
  The Go consumer runs three waves of 32 goroutines. Each one locks its
  thread, checks fresh template values and a distinct block address,
  bumps the counter 10000+i times checking each value, then exits locked,
  so the thread exits. After every wave the destroyed count rises by
  exactly 32 and the live count returns to its earlier value. Then a fork
  check: 16 pthreads touch TLS and wait, the process forks, and the child
  creates 16 threads one at a time, each of which must see the template.
  Finally the startup thread is finalized and live must be 0.
  - arm64: native, GOMAXPROCS=1 and 4: PASS.
  - amd64 (TLSDESC and GD), loong64, ppc64le: QEMU 10.0.13 user mode,
    GOMAXPROCS=1 and 4: PASS.
  - Negative control: the same fixture against a runtime whose fork-child
    loop was disabled (`.work/negctl`, arm64 native) failed with "desc fork
    child: 16 threads saw stale TLS".
- Microbenchmark (`run.sh BAO OUT ARCH bench N`, best of 5; each access is
  a call to a `noipa` function that increments a TLS variable):

  | Target | Access | main (345ad90) | this change |
  | --- | --- | --- | --- |
  | arm64, native | TLSDESC | 7.92 ns | 1.46 ns |
  | amd64, QEMU | TLSDESC | 554 ns | 83 ns |
  | amd64, QEMU | GD | 147 ns | 72 ns |

  QEMU times reflect emulation cost, especially XSAVE, not native amd64.
- Local equivalent of `ci/check.sh linux-arm64` without Bazel
  (`.work/tlsfast/ci.sh`): `go test ./...`, then bao-verify with `-bao` and
  Go 1.26.11.
  - arm64: cpp (g++ and clang++ images), linux, bindings.
  - loong64 and ppc64le: linux-cross, bindings, and cpp with g++ and
    clang++.
  - static: arm64, amd64, loong64 and ppc64le.
  All passed (167 PASS records under `.work/tlsfast/ci-evidence`). The
  linux-amd64 CI job, run natively on a hosted amd64 runner, was not run
  here; amd64 has run only under QEMU.

## 2026-11-16: glibc static TLS for Linux images (-linux-static-tls)

Problem. Even with the per-thread cache from the previous entry, pythago's
callgrind profile of CPython on arm64 put the TLSDESC thunk at 9.4% of
instructions, about 32 instructions per access. A library that glibc loads
at startup gets static TLS: a constant offset from the thread pointer and a
two-instruction descriptor resolver. Go's internal linker cannot give a host
object PT_TLS, so this is step (a) of the plan: obtain static TLS at run time
from a dlopened module.

Change.
- `linuxelf.StaticTLSStub(arch, size, alignment)` builds the start of a
  sectionless ET_DYN for arm64, amd64, loong64 and ppc64le (e_flags 0x43
  LP64D for loong64, 2 ELFv2 for ppc64le). It contains:
  - one RW PT_LOAD (p_align 0x10000);
  - PT_DYNAMIC;
  - PT_TLS covering the template, which the caller appends at the
    template's alignment;
  - PT_GNU_STACK RW, since without it current glibc refuses the dlopen
    because the module would seem to need an executable stack;
  - a dynamic table with a null-only symtab, an empty strtab,
    `DT_FLAGS=DF_STATIC_TLS` and one RELA: R_AARCH64_TLS_TPREL64,
    R_X86_64_TPOFF64, R_LARCH_TLS_TPREL64 or R_PPC64_TPREL64 against
    symbol 0, at an 8-byte word.

  glibc resolves that relocation through `CHECK_STATIC_TLS`. It either
  places the module in static TLS, copying its PT_TLS image into every
  existing thread (`_dl_init_static_tls`) and every later one
  (`_dl_allocate_tls_init`), or dlopen fails with "cannot allocate memory in
  static TLS block". The relocated word is the block's offset from the
  thread pointer, in each target's own convention (`tpidr_el0`, `%fs:0`,
  r13, `$tp`).
- `Options.StaticTLS` / `-linux-static-tls` (config `linux.static_tls`, and
  `build.LinuxOptions.StaticTLS`) records the stub in
  `Plan.StaticTLS` (manifest `static_tls.offset_word`).
- `Plan.TLSDescriptorSymbols` names every descriptor whose first word is
  Bao's thunk:
  - arm64 archive descriptors (`tls_desc_N`);
  - amd64 GNU2 descriptors;
  - shared-object TLSDESC slots, which get new `tls_slot_N` symbols in
    `lowerImageTLS`.
- Generated Go: `useStaticTLS()` runs in init after the import and local
  pointer fixups, which reach the template, and before shared-object RELRO
  protection, which can cover descriptor slots. It:
  1. copies the prefix plus the live template;
  2. writes it to `memfd_create("bao-tls", MFD_CLOEXEC)` (raw syscall:
     279 arm64/loong64, 319 amd64, 360 ppc64le);
  3. dlopens `/proc/self/fd/N` with `RTLD_NOW|RTLD_NODELETE`, through
     `dlsym`'s `lookup`, so libdl provides dlopen on glibc older than 2.34;
  4. reads `l_addr` via `dlinfo(RTLD_DI_LINKMAP)` and then the word;
  5. calls the runtime's `bao_tls_use_static`.

  Any failure returns false and leaves Bao's blocks in use. `TLSStatic()`
  reports the mode and is always generated for Linux packages. The typed
  bindings rewrite handles the new `purego.RegisterFunc` calls.
- Runtime (`tls.c`, both `thunk.S`, all four blobs regenerated):
  - `bao_tls_use_static(offset, descriptors, count)` checks every
    descriptor (thunk first word, offset inside the template) before
    changing any. It then adds the offset to each argument word and
    repoints it at `bao_tls_static_resolver`: `ldr x0, [x0, #8]; ret` or
    `movq 8(%rax), %rax; ret`.
  - loong64 and ppc64le have no descriptors and accept only count 0.
  - `bao_tls_lookup` returns `tp + offset + argument` in static mode, which
    covers `__tls_get_addr` on all four targets.
  - `current_thread` still creates records, now only for threads that
    register thread-exit destructors (`bao_tls_atexit`), pointing at the
    static block.
  - Finalization restores the template in place instead of freeing, so
    later accesses see initial values as from a new block. The live and
    destroyed counters then count only threads with native destructors.
- README: static TLS paragraphs in "Linux TLS lookup" and the config key.

Limitations.
- glibc 2.41's spare static TLS: on arm64 and amd64 a 1664-byte template
  loads by default and 1728 bytes does not (prototype loader, 64-byte
  steps). It is shared with libraries dlopened later that need static TLS,
  which is why the flag is opt-in. `GLIBC_TUNABLES=glibc.rtld.
  optional_static_tls=N` raises it.
- glibc refuses a module whose TLS alignment exceeds its static TLS
  alignment, 64 bytes on arm64: a 128-byte-aligned 384-byte stub failed and
  a 64-byte-aligned one loaded. The Rust std runtime example's template is
  384 bytes aligned to 128, so it falls back.
- Requires memfd_create (Linux 3.17) and a mounted /proc; a seccomp policy
  denying either means fallback.

Verification. Host: Linux 7.0.0 aarch64 (Cortex-X925/A725), Docker 29.6.2.
Runtime blobs and fixtures: Debian GCC 14.2.0-19 in `bao-cpp-cross:20261108`
(glibc 2.41, QEMU 10.0.13). Consumers: Go 1.26.11, CGO_ENABLED=0.
`go vet` and `go test ./...` passed. New tests:
- `TestStaticTLSStub` checks the headers, segments, dynamic table and
  relocation per target, plus the rejected arguments.
- `TestSharedObjectTLSAndImportLowering` checks the slot symbol.
- `linuxstatic` and `linuxsostatic` generated packages: code shape, and
  compilation with 1000+ descriptors.
- A typed-bindings rewrite case with static TLS.

Prototype (`.work/statictls/proto`): a C loader dlopened the stub from a
memfd. A thread created before the dlopen, the main thread and a new thread
all saw the template:
- arm64 native: offset 256;
- amd64, loong64 and ppc64le under QEMU: offsets -240, 160 and -28480.

Fixture (`.work/tlsfast`; `matrix.sh` and `matrix.log`, one bao binary): the
previous entry's fixture plus a `__cxa_thread_atexit_impl` destructor in
every thread. The destructor adds the thread's final TLS counter to a sum
that must be exact, and the explicit finalization checks above apply too.
Each configuration ran at GOMAXPROCS=1 and 4, both passing:
- arm64 native and amd64/loong64/ppc64le under QEMU, with and without
  `-linux-static-tls`: static=true and false respectively.
- The fixture linked into a shared object (`-shared`, signature manifest),
  on arm64 and amd64, both modes.
- A 16 KiB TLS array: static=false (fallback), all checks pass. The same
  binary with `GLIBC_TUNABLES=glibc.rtld.optional_static_tls=32768` ran
  with static TLS.
- Built against Debian buster's root filesystem (glibc 2.28) as the
  sysroot: static=true on glibc 2.41 and, in `debian:buster` (arm64,
  native), at both GOMAXPROCS values.
- A purego-mode package (no `-bindings`): 16 threads, static=true, native
  arm64.
- The Rust std runtime example (purego mode, its own checks: panic, 8
  threads, 9 TLS destructors, live=0 after finalization) passed with the
  flag but fell back: alignment 128.

callgrind (arm64, `bench`): with static TLS, the archive and shared-object
images ran only `tls_static_resolver`, 404,000 instructions for 202,000
accesses, and never the thunk. The per-thread cache spent 20 instructions
per access in the thunk. Whole-access cost, including the `noipa` call and
the increment:

| Runtime | Instructions per access | ns per access (native) |
| --- | --- | --- |
| main (345ad90) | 141 | 7.92 |
| per-thread cache (#32) | 36.8 | 1.46 |
| static TLS | 18.9 | 1.45 |

The main row was measured earlier with the same benchmark functions; main's
generated package lacks `TLSStatic()`, so the final consumer does not build
against it. On the X925 the call and the increment's dependency chain hide
the remaining difference in time.

The local equivalent of `ci/check.sh linux-arm64` (`.work/tlsfast/ci.sh`,
Bao without the flag) passed (167 PASS records, `.work/statictls/
ci-evidence`). Hosted CI does not exercise `-linux-static-tls`.

Other findings.
- ppc64le: with GCC 14.2 `-O2`, a destructor that read a GD TLS variable and
  updated an atomic interleaved a TOC load between the
  `GOT_TLSGD16_HA/LO` pair and the call marker, and translation failed with
  "unsupported PowerPC GD/LD TLS relocation sequence". This is unchanged
  from main and outside this change; the fixture reads the variable through
  a `noipa` helper.
- arm64: GCC's default outline atomics need libgcc's `__aarch64_ldadd8_*`,
  which the fixture archive does not link; it is built with
  `-mno-outline-atomics`.

## 2026-11-16: Finding: the version cap binds glibc 2.34 library moves to libc.so.6

While testing static TLS on an older glibc, an image built against the
glibc 2.41 sysroot with `-linux-max-symbol-version GLIBC_2.17` did not start
on Debian buster (glibc 2.28, arm64):

    /work/exe: relocation error: /work/exe: symbol pthread_key_create version GLIBC_2.17 not defined in file libc.so.6 with link time reference

The cap chose the right version, but the import names the library where
the sysroot defines the symbol. glibc 2.34 moved libpthread, libdl, librt,
libutil and libanl symbols into libc.so.6 and kept their old versions there
as compat symbols. bao-manifest.json for the capped fixture
(`.work/tlsfast/arm64-capped`) binds `pthread_key_create`,
`pthread_getspecific`, `pthread_setspecific`, `pthread_create`,
`pthread_join` and `pthread_barrier_*` `@GLIBC_2.17` to libc.so.6. Before
2.34 they are defined only in libpthread.so.0, which the executable does not
request, so the lookup fails. Some, such as `pthread_mutex_lock`, also had
forwarders in the old libc.so.6. The cap's README text, "the result loads
on an older glibc", is therefore wrong for any image importing a moved
symbol, and Bao's own TLS runtime imports `pthread_key_create`.

A possible fix: for a capped import whose chosen version is older than
GLIBC_2.34 and whose library is libc.so.6, name the pre-2.34 library. On
2.34 and later those libraries still exist as stubs defining the old version
nodes, and the global-scope lookup finds the symbol in libc.so.6. The
sysroot cannot say which library a symbol came from, so this needs a table
from glibc's history. Not fixed here.

Static TLS itself was verified on 2.28 by building against buster's own
root filesystem as the sysroot; see the static TLS entry's verification.

## 2026-11-16: Static TLS memfd path collision

Problem, reported by pythago on 3b1d95e..d209874. `useStaticTLS` closed its
memfd after the dlopen. pythago's extension loader then created its own
memfd, which got the freed number, and dlopened the same
`/proc/self/fd/N`. glibc matches a dlopen path against loaded objects' names
before opening the file, so it returned Bao's RTLD_NODELETE stub. Every
CPython C extension then failed with "undefined symbol: PyExc_SystemError".
The reverse is worse: if an earlier object was loaded under the path, Bao
would have read its "offset word" from the wrong module.

Change (generated `useStaticTLS`):
- The memfd now stays open for the life of the process once the module is
  loaded; it is closed only on failure.
- A `RTLD_NOLOAD` probe of the path comes first. If an object with that
  name is already loaded, static TLS is not used, and the probe's
  reference is left in place.
- After the dlopen, the link map must be the stub's: `l_ld` must equal
  `l_addr` plus `StaticTLSModule.Dynamic`, the PT_DYNAMIC address, now
  recorded and checked in `TestStaticTLSStub`.
- README: a paragraph on the open memfd.

Verification (host, toolchains and fixture as in the static TLS entry). The
fixture gains `memfd_dlopen`. After init it creates a memfd, so it gets the
lowest free number, copies libm.so.6 into it and dlopens `/proc/self/fd/M`.
It requires a new handle with `cos`.
- d209874's bao on arm64 with `-linux-static-tls` failed: "desc: a later
  memfd dlopen did not load its own object (0)".
- The fixed bao passes `matrix2.sh` with `PREFIX=c`
  (`.work/tlsfast/matrix-collide.log`): all four targets in both modes,
  shared-object input on arm64 and amd64, the 16 KiB fallback and the
  tunable, and the buster sysroot build at GOMAXPROCS=1 and 4 on glibc 2.41
  and 2.28. The last two were rerun against the `c-` builds after fixing
  the script's hardcoded `m-` paths.
- The `RTLD_NOLOAD` refusal path was not exercised, since nothing can
  dlopen a memfd path before the package's init.

## 2026-11-16: Version cap names the pre-2.34 library of moved glibc symbols

This fixes the earlier finding entry, "the version cap binds glibc 2.34
library moves to libc.so.6". pythago reproduced it independently: its
examples/hello, built from main 345ad90 with `-linux-max-symbol-version
GLIBC_2.18` and a glibc 2.39 sysroot, failed under buster's ld-2.28.so the
same way.

Change.
- `linuxelf.nameMovedLibraries` runs after version binding and after a
  shared object's own required versions are applied (`checkVersions` still
  checks those against libc.so.6, which defines them). It renames a
  libc.so.6 import's library to the symbol's pre-2.34 library in two
  cases:
  - the bound version is a GLIBC version older than 2.34;
  - the import is unversioned under a GLIBC cap older than 2.34, such as
    one with no version at or below the cap.

  The generated package already emits a DT_NEEDED request for every
  import's library.
- The library comes from `glibcMovedSymbols` (`linuxelf/glibcmoved.go`): 210
  names (libpthread.so.0 156, librt.so.1 35, libdl.so.2 9, libutil.so.1 6,
  libanl.so.1 4), without the version placeholder. No name maps to two
  libraries. Each name is exported outside GLIBC_PRIVATE by glibc 2.33's
  library abilist but not by its libc.so.6 abilist, unioned over aarch64,
  x86_64/64 and powerpc/powerpc64/le. The abilists came from
  `https://raw.githubusercontent.com/bminor/glibc/glibc-2.33/sysdeps/unix/sysv/linux/<arch>/<lib>.abilist`
  (`.work/glibcmove/abilist`). Only `__send` and `pthread_atfork` differ by
  arch. loong64 began at glibc 2.36, so its versions are never older than
  2.34.
- Why the old library name also works on new glibc: glibc 2.41's stubs
  (Debian `bao-cpp-cross:20261108`: arm64 native libs, x86_64 and
  ppc64le cross libs) define every version node that a moved symbol of
  that library used in 2.33 (`readelf -V`, `.work/glibcmove/stubs.txt`),
  so the verneed check passes. The lookup is by name and version in the
  global scope, so it finds the compat symbol in libc.so.6, as for old
  binaries.
- README: the cap caveat now describes this behavior.

Verification. Same host and toolchains as the static TLS entry; bao from
this branch.
- `TestNameMovedLibraries` checks each of the five libraries, symbols old
  libc.so.6 already exported, other providers and namespaces, unversioned
  imports with and without a cap, and a cap at 2.34. `go vet ./...` and
  `go test ./...` passed.
- The previous entries' fixture, built against the glibc 2.41 sysroot with
  `-linux-max-symbol-version GLIBC_2.17`, both with and without
  `-linux-static-tls`. `pthread_key_create` now binds libpthread.so.0, and
  the image needs libc.so.6 and libpthread.so.0. Each run below passed at
  GOMAXPROCS=1 and 4:
  - arm64: glibc 2.41 in `bao-cpp-cross`, and natively in `debian:buster`
    (glibc 2.28).
  - amd64: glibc 2.41, and buster's amd64 `ld-2.28.so --library-path` under
    qemu-x86_64.
  - ppc64le: glibc 2.41, and Ubuntu 20.04's ppc64le `ld-2.31.so` under
    qemu-ppc64le. Debian buster and bullseye publish no ppc64le image.

  The old roots were exported from those images into `.work/statictls/`.
- Negative controls, built with bao before this change and the same cap:
  - arm64 under glibc 2.28: "symbol pthread_key_create version GLIBC_2.17
    not defined in file libc.so.6 with link time reference" (earlier entry);
  - amd64 under ld-2.28.so: the same error for GLIBC_2.2.5.
- Not run: the bao-verify suites, which use no cap, and a shared-object
  input built against a pre-2.34 glibc.

## 2026-11-16: Weak imports bind 0 at initialization

Problem, reported by pythago after #34. libpython references
`sem_clockwait` (glibc 2.30) and `getentropy` (2.25) weakly. A shared-object
input's imports are bound at init through `lookup`/`lookupVersion`, which
panicked when `dlsym`/`dlvsym` failed. On glibc 2.19 and 2.28, init died with
"undefined symbol: sem_clockwait" instead of binding 0 as ld.so does.

Change.
- `linuxelf.Import.Weak` (manifest `weak`) is set by all three binders
  (arm64, amd64, loong64/ppc64le) when every reference is weak. The shared
  object delinker keeps STB_WEAK on imports.
- Generated Go:
  - `lookupOptional` is the dlsym call and returns 0; `lookup` panics on 0.
    The typed-bindings rewrite now replaces `lookupOptional`'s body with
    its fixed-signature dlsym call.
  - `lookupVersion(name, version, weak)` returns 0 for a weak import the
    target lacks.
  - `fixupImports` entries carry `weak`. A weak fixup writes 0 plus its
    addend, as ld.so does for an unresolved weak symbol.
- README: the cap's weak-import note now says which references bind 0.

Limitation, verified rather than assumed. For an archive input, code
references to a weak import that the sysroot defines (calls, GOT loads) go
through Go's linker as ordinary dynamic imports. Go 1.26.11's linker has no
weak dynamic symbols: `symtab.go` notes "maybe one day elf.STB_WEAK". A
target that lacks the symbol then fails at load. The archive fixture with
weak `close_range` (2.34) and `pthread_clockjoin_np` (2.31) references,
capped to GLIBC_2.17, failed on buster with "symbol lookup error:
/work/exe: undefined symbol: close_range". Fixing this needs per-symbol
cells filled at init, with call stubs through them, for every target's
reference forms. On ppc64le that includes the TOC save around calls. Not
done here.

Verification. Host and toolchains as in the static TLS entry.
- `go vet ./...` and `go test ./...` passed. Tests:
  - `TestWeakImportDoesNotSelectSharedProvider` checks `Weak` on all four
    machines;
  - `TestLinuxWeakFixups` checks the generated table and helpers;
  - the typed-bindings rewrite test covers `lookupOptional`.
- Fixture (`.work/tlsfast`; `OLDLINKROOT`/`OLDTRIPLE` in `run.sh`): the
  shared-object build linked with `-nodefaultlibs` against buster's
  libc.so.6, libpthread.so.0 and libdl.so.2, as a distribution build for
  glibc 2.28 would be. Its weak `close_range` and `pthread_clockjoin_np`
  stay unversioned, and its own `pthread_create@GLIBC_2.17` requirement
  names libpthread.so.0. bao was built with `-linux-max-symbol-version
  GLIBC_2.17`, with and without `-linux-static-tls`.
  - This change: on glibc 2.41 the weak probe is 3 and all checks pass. On
    glibc 2.28 (arm64 native in `debian:buster`, amd64 through buster's
    ld-2.28.so under qemu) the probe is 0 and all checks pass, at
    GOMAXPROCS=1 and 4.
  - Negative control, bao at 28adac1: on glibc 2.28 the image loads, so the
    previous entry's library naming works for a shared object's own
    requirements, then init panics with "native symbol unavailable:
    close_range". With static TLS on 2.41 it also shows the memfd collision
    fixed in b991cc8.

## 2026-11-16: DT_NEEDED order: libc.so.6 first, the dynamic linker last

Problem, reported by pythago on #35 (54648d6). Shared-mode images aborted
on glibc 2.28 (debian:buster, arm64 native and under its ld-2.28.so) at
their second RTLD_GLOBAL dlopen: "Inconsistency detected by ld.so:
dl-minimal.c: 126: realloc: Assertion `ptr == alloc_last_block' failed!".
The generated package emitted its `//go:cgo_import_dynamic _ _ LIB`
requests sorted by name. An image importing from the dynamic linker, such
as arm64's `__stack_chk_guard`, therefore got DT_NEEDED
[ld-linux-aarch64.so.1, libc.so.6, ...]. pythago's diagnosis: before glibc
2.32, rtld rebinds its malloc family by looking those functions up in the
global scope. With ld.so searched first, it finds its own minimal
allocator, which then stays in use for the life of the process; the
allocator is neither thread-safe nor able to realloc anything but its last
block. pythago confirmed it by hand-moving the ld-linux directive last.

Change. `neededOrder` emits libc.so.6 first, the dynamic linker
(`ld-` or `ld64.so` prefix) last and the rest by name. libgcc_s.so.1, when
requested, is now in the same ordered list instead of after it.
`TestNeededOrder` covers this.

Verification. The fixture gains `global_dlopen`, two RTLD_GLOBAL dlopens
(libresolv.so.2, libutil.so.1). It used the previous entry's
buster-linked shared object plus `-fstack-protector-all`, which makes it
import `__stack_chk_guard` from ld-linux-aarch64.so.1, built with
`-linux-max-symbol-version GLIBC_2.17`, and ran natively in
`debian:buster`, three times at each GOMAXPROCS:
- bao at 54648d6: DT_NEEDED [ld-linux-aarch64.so.1, libc.so.6, libdl.so.2,
  libpthread.so.0, libgcc_s.so.1]. GOMAXPROCS=1 passed 3/3. GOMAXPROCS=4
  exited with status 135 (SIGBUS) 3/3, with no message, after the weak
  probe line, during the dlopen checks. That is not pythago's assertion
  text; it is consistent with the same allocator used by concurrent
  threads.
- This change: DT_NEEDED [libc.so.6, libdl.so.2, libgcc_s.so.1,
  libpthread.so.0, ld-linux-aarch64.so.1]. Both GOMAXPROCS values passed
  3/3.

amd64 images rarely import from ld-linux-x86-64.so.2 (its stack
protector reads %fs), and this was not separately run there.

## 2026-11-17: README stale-text fixes before the docs split

First of four stacked documentation changes that end with moving reference
material from README.md into `docs/`. This one corrects README statements that
had fallen behind the implementation, without moving text:

- The Linux profile said it "targets glibc/AArch64" inside text that covers all
  four Linux architectures, and that "symbol version requirements… need
  separate verification" right after the section documenting them. It now
  states the glibc profile for every target, keeps the TLSDESC requirement to
  arm64, and names `unavailable_weak_symbols`, the manifest field
  (`linuxelf.Plan.WeakZero`) that lists missing weak imports.
- The Darwin boundaries listed ObjC/Swift image metadata as unsupported. That
  is true of object input (`translate/object.go` rejects it) but not of dylib
  input, which registers it; the sentence now says so.
- The diagnostics finding list lacked `BAO-ELF-TEXT-ALIGNMENT-CAPPED`, which
  `internal/cli` emits.
- Helper regeneration said to run `bazel run //:native` on Linux arm64. Per
  `cmd/bao-native`, each Linux architecture and Windows target is regenerated
  with `-target`, Linux cross targets with the matching GNU toolchain and
  Windows with Clang.
- The Linux implementation note described TLSDESC and pthread storage only; it
  now also names `__tls_get_addr` lowering, the thread-pointer lookup table
  and `-linux-static-tls`.
- The `compatibility and pointer lifetimes` heading is capitalized; its anchor
  is unchanged.

Verification on Linux arm64 with Python 3: `.work/readme-cleanup/check.py`
passed. It checks that every relative link and anchor in the repository's
Markdown files and every `README.md#...` reference in Go sources resolves,
that code fences balance, that every code block of the pre-change README
survives, and that the prior journal is an unchanged prefix. Two journal links
that already pointed at removed anchors (`#bindings`, `#verification`) are
exempted. `git diff --check` passed. Documentation-only change; no builds,
runtime tests or hosted workflows were run.

## 2026-11-17: README platform support matrix and merged duplicates

Second of the stacked README clean-up changes. README repeated several facts
in different words, and its user sections carried dated verification history
that belongs here.

- A new "Platform support" section has one table of targets, profile status,
  native input kinds, where runtime checks ran, and where cgo-enabled
  consumer builds ran, with the remaining gaps listed under it. It replaces
  three differently worded lists of cgo-enabled executions (walkthrough,
  "Using generated Go packages", FAQ). The FAQ's Windows arm64 caveat,
  "cross-linked but not executed", appeared in only one of them; it is now in
  the table.
- The cgo/internal-linker rule is stated once, under "Using generated Go
  packages". The walkthrough and FAQ link to it; their copies of
  `CGO_ENABLED=1 go build -ldflags=-linkmode=internal` were removed.
- Linux weak references were described in three places. One paragraph now
  covers references no sysroot library defines (NULL, listed in
  `unavailable_weak_symbols`), the amd64 GOT forms, and imports an older
  target lacks (0 when bound at initialization, still required for an
  archive's code references).
- The Windows implementation note said native VM CI "checks" compilers and
  that native runtime verification "remains pending"; it now says the CI is
  configured and its results are pending, consistent with the table.

Dated statements removed from README, preserved here as README stated them
before this change:

- Linux amd64 C++ profile (GCC 14.4.0 or Clang 19.1.7, libstdc++, glibc 2.41,
  GNU ld 2.44): "checked with Go 1.26.10 and not yet rechecked with the pinned
  Go 1.26.11".
- Linux amd64 TLSDESC: "GCC 14.2 and Clang 19.1.7 TLSDESC output has run only
  under QEMU 10.0.13 (AVX2 and SSE-only CPU models)". "Local amd64 Docker
  verification uses QEMU on an arm64 daemon; hosted CI selects a native amd64
  runner."
- Linux loong64 and ppc64le: "Their Rust runtime and typed-binding examples
  pass under QEMU 10.0.13 with Go 1.26.11. Both GCC 14.2 and Clang
  19.1.7/libstdc++ C++ lifecycle suites passed with Go 1.26.10 and have not
  yet been rechecked with Go 1.26.11."
- Darwin amd64: "The eight examples and TLS register negative control passed
  under Rosetta 2 on macOS/arm64 with Go 1.26.11. The first hosted release
  rehearsal also passed on native macOS Intel before the current SDK bump;
  that hosted check has not yet run with the new SDK."
- Windows consumer: "Current local checks use Wine; native Windows CI remains
  a release gate."

The table keeps the still-current caveats from these: the Go 1.26.10 C++
suites, the hosted Intel check, unverified physical LoongArch/PowerPC
hardware, and pending native Windows results.

Verification on Linux arm64 with Python 3: `.work/readme-cleanup/check.py`
passed (links, anchors, fences, journal prefix). It reports the two removed
`go build -ldflags=-linkmode=internal` blocks, listed as intended removals in
`.work/readme-cleanup/removed-blocks.txt`; every other code block of the
pre-clean-up README is present. `git diff --check` passed.
Documentation-only change; no builds, runtime tests or hosted workflows were
run.

## 2026-11-17: README runtime bundling moved out of the FAQ

Third of the stacked README clean-up changes. Two FAQ answers, "Can packages
bundle language runtimes?" and "Can Linux packages bundle C++ and Rust
runtimes?", held about 100 lines of reference: the bundling flags, a Linux
example, `FinalizeRuntime()` and maintainer suite commands.

- They are now a "Bundling language runtimes" section for library developers,
  with macOS, Linux and Windows subsections. The FAQ keeps a three-line answer
  that links to it, and the Linux-only question is gone. Links from the Linux
  amd64 and Windows producer sections point at the new anchors; nothing
  outside README linked to the old ones.
- The Linux answer repeated what the general paragraph says about
  `-require-static-runtime` (declared imports only, not `dlopen`). The repeat
  was dropped; its statement that final executables keep dynamic OS
  dependencies stays.
- `FinalizeRuntime()` is consumer API, so its paragraph moved to the consumer
  "Runtime caveats" as "Linux runtime finalization", beside TLS finalization.
- The `-suite static` commands and results moved to a maintainer "Static
  runtime verification" section. It now shows the Bazel form used by the
  other maintainer sections, adds the Linux invocation from `ci/check.sh`, and
  drops a dangling "see the following Linux recipe" that had pointed at the
  removed FAQ answer.

Verification on Linux arm64 with Python 3: `.work/readme-cleanup/check.py`
passed (links, anchors, fences, journal prefix, code blocks of the
pre-clean-up README apart from the two removals recorded in the previous
entry). `git diff --check` passed. Documentation-only change; no builds,
runtime tests or hosted workflows were run.

## 2026-11-17: README reference moved into docs/

Last of the stacked README clean-up changes. README was 2,533 lines, 58% of
it library-developer reference, and most Linux material sat under "Linux
arm64 / ELF" whatever architecture it concerned. AGENTS.md now keeps workflows
and an overview of supported behavior in README and detailed reference in
`docs/`, with each fact stated in one place.

- `docs/symbol-edits.md`: the symbol edit, binding/stripping and section edit
  reference, unchanged apart from heading levels and a "Renames" heading.
- `docs/linux.md`: every Linux section regrouped by topic (building, target
  profiles per architecture, imports and symbol versions, weak references,
  code and data, thread-local storage with lookup and static TLS, shared
  objects, implementation notes). Paragraphs were moved rather than
  rewritten. The exceptions are the opening, which described only
  `-target linux/arm64`, the sentence that pointed at "separate target
  profiles", and the amd64 TLS paragraph, whose non-TLS sentences went to the
  amd64 profile; one repeated sentence about IFUNCs, preinit arrays and musl
  was dropped.
- `docs/darwin.md`: the Darwin object-input boundaries, dylib input and
  implementation notes.
- `docs/windows.md`: the producer reference, DLL input and implementation
  notes.
- `docs/signature-verification.md`: policy, scanning, both verified-build
  flows, limitations, the release envelope format, implementation notes and
  tests. README keeps the command table and a summary paragraph, so the
  `#consumer-controlled-signature-verification` anchor stays. The
  `verified-build` help text now points at the new file for the trust
  boundary.
- `docs/config.md`: config files, with the key list turned from one
  paragraph into a table checked against `internal/cli/config.go`, and
  diagnostics.
- `docs/maintainers.md`: the maintainer suite details. README keeps the build
  and test commands plus a table of `-suite` names, the checks each runs and
  links to their details. `cmd/bao-verify` also has `linux-cross`, `windows`,
  `release-smoke` and `gpui` suites, which README had never listed; it now
  names where CI and release run the first three.

README keeps short "Symbol edits", "Platform reference" and "Config files and
diagnostics" sections that link out, and README is now 1,209 lines. Anchors
linked from outside README (`internal/cli/verified.go`, `examples/README.md`,
`examples/linux_runtime/README.md`, JOURNAL) are unchanged.

The split was done by `.work/readme-cleanup/split.py`, with link rewriting by
`.work/readme-cleanup/fixlinks.py`, followed by hand edits for the seams
listed above.

Verification on Linux arm64 with Python 3 and Go 1.26.11:
`.work/readme-cleanup/check.py` passed. It checked links, anchors, fences, the
journal prefix, and that every code block of the pre-clean-up README is in
README or `docs/` apart from the two intended removals. A paragraph comparison
against the previous commit's README found 42 of 341 prose paragraphs not
verbatim. All 42 are renamed or promoted headings, paragraphs split at a topic
boundary, or the edits listed above. `go build ./...` and
`go test ./internal/cli -run 'Help|Verified|Usage'` passed after the help-text
change. `git diff --check` passed. No other builds, runtime tests or hosted
workflows were run.

## 2026-11-17: Relocatable code with a Darwin dylib (`-darwin-dylib`)

pythago's macOS port needs on darwin what `-linux-shared-object` does on
Linux. Its glue object references libpython's `Py*` exports and defines
`__wrap_pthread_{create,join,detach,exit}`, and libpython's own pthread
imports should go to those wrappers. Darwin dylib input could not be combined
with relocatable code until now.

What changed:
- `-darwin-dylib PATH` (config `darwin.dylib`, `build.Options.Darwin.Dylib`)
  takes the dylib, and the input is relocatable code. It is one object, or an
  archive that the partial linker combines first; the archive case was not
  exercised.
- `translate.AttachDylib` appends the parsed image to the object as a 16
  KiB-aligned `__TEXT,__bao_image` section, the same placement as the dylib
  anchor. Each undefined object symbol that the dylib exports becomes a local
  definition at its image offset. The object's calls, GOT loads and data
  pointers to the dylib are therefore ordinary relocations: no `dlsym`, no
  import, and no native linker. Go inserts its trampolines for arm64 branches
  into the image.
- `-symbol` resolves against the object's global definitions first, then
  against functions the dylib exports, which get a global definition.
- `-wrap` (from `bao build`) edits the object as before. A dylib bind of a
  wrapped name records the object's `__wrap_` symbol, and the loader resolves
  it from an address table. A wrapped name that the dylib binds while the
  object does not define it is refused.
- The object's own TLS, which pythago's glue has as `static __thread`
  variables, shares the dylib's TLS runtime. The combined template is the
  object's template followed by the dylib's, and `dylibLoad` adds that shift
  to every dylib TLV offset.
- Existing dylib-input bug fixed. An `LC_DYLD_INFO` dylib (no chained
  fixups), such as python-build-standalone's libpython, binds
  `dyld_stub_binder` for its stub helpers, and `dlsym` does not find it on
  macOS 26.5.2. The load panicked with "dylib import dyld_stub_binder is
  unavailable". Lazy binds are bound eagerly, so that bind is now dropped. The
  existing fixtures use chained fixups and never reached this path.

Verification:
- Linux host: Linux 7.0.0 aarch64. Producer and consumer builds used Go
  1.26.11 (`GOTOOLCHAIN=go1.26.11`); `go vet ./...` and `go test ./...` used
  Go 1.27.4. New tests: `TestAttachDylib` (local and selected definitions,
  the data relocation's target in the ELF container, the wrap target name,
  refused wraps and selections) and the config/command-line tests.
- Cross production on Linux: `bao build -target darwin/{arm64,amd64}` used
  only the SDK text stubs copied from dengaku.local (CommandLineTools
  MacOSX.sdk 26.5) as `-sdk`. Inputs were Mac-compiled
  `testdata/darwin_dylib_glue.c` and `darwin_dylib.cpp`. Consumers were built
  with `CGO_ENABLED=0` and run natively on dengaku.local (macOS 26.5.2, M1
  Max, Apple clang 21.0.0) for arm64, and on macbook-pro-2.local (macOS
  26.6.2, i9-9880H, Apple clang 17.0.0) for amd64. Two dylib builds were used:
  chained fixups, and `-Wl,-no_fixup_chains` (`LC_DYLD_INFO`).
  - On each Mac and dylib build, at GOMAXPROCS 1 and 4: `[85 9 14 16 7]`. In
    order: the dylib's 8-thread TLS sum, 1 glue plus 8 dylib
    `pthread_create` calls through `__wrap_`, a new thread's glue TLS
    (zero-fill plus initialized), this thread's glue TLS, and the dylib's
    data export.
  - Negative controls failed on every pair. With the wrapped binds dropped,
    the dylib's 8 thread starts bypass the wrapper: `[85 1 ...]`. With the TLV
    offset shift dropped, the dylib's TLS overlaps the glue's: `[84 ...]`.
- Real inputs, arm64 only, on dengaku.local: python-build-standalone
  20261110 `libpython3.13.dylib` (3.13.18) and free-threaded
  `libpython3.14t.dylib` (3.14.10), both `LC_DYLD_INFO` with
  `MH_HAS_TLV_DESCRIPTORS`. Each was combined with pythago's unity glue object
  (`unity-python3.13-arm64.o` and `unity-python3.14t-arm64.o`, four `__thread`
  variables), produced on Linux with `-wrap` for all four pthread calls.
  - The consumer ran `Py_InitializeEx`, eight `threading` threads,
    `hashlib` and `json`, then `Py_FinalizeEx`. Both versions passed at
    GOMAXPROCS 1 and 4, and 3.14t reported the GIL disabled.
  - pythago's spawn hook was not installed, so the wrappers fell through to
    `__real_pthread_*`. That glue copy has no `pythago_symtab`, so
    `-symbol pythago_config_new` stood in.
- Not run: the `darwin` bao-verify suite, which now includes
  `darwinDylibAttached`, and hosted CI; the Macs have no Go toolchain. The
  amd64 real-input case was not run; no x86_64 libpython was available.
  Extension modules that libpython loads with `dlopen` (`_dbm`, `_tkinter`)
  were not tried and are not expected to find its symbols.

Scripts and logs: `.work/darwin-attach/` (`fetch.sh`, `run.sh`,
`py/run.sh`, `run-1.26.11.log`, `py/run-1.26.11.log`).

## 2026-11-17: Relocatable code with a Windows DLL (`-windows-dll`)

The Windows counterpart of `-darwin-dylib` (previous entry) and
`-linux-shared-object`. `docs/windows.md` listed "Relocatable code combined
with a DLL" as unsupported.

What changed:
- `-windows-dll PATH` (config `windows.dll`, `build.Options.Windows.DLL`)
  takes the DLL; the input is a COFF object or archive.
- `pecoff.TranslateDLLWithObjects` puts the DLL's existing anchor object (the
  helper references and the DLL's TLS template) ahead of the input's members.
  It translates them together through the factored-out `translateMembers`.
- References that no member defines bind to the DLL's exports before the
  import catalog and import libraries; `-windows-import` still overrides.
  They become ordinary private import cells whose DLL is
  `pecoff.EmbeddedDLL` (""). The generated init skips them in the
  `LoadLibrary` pass and fills them from `SharedObjectExport` right after
  `dllLoad`, before the TLS runtime, `DllMain` and the input's initializers.
  Unlike Darwin, the DLL lives in `VirtualAlloc` memory outside the
  executable, so static relocations to it are impossible.
- `-symbol` resolves the input's definitions first, then the DLL's function
  exports. `Plan.Exports` holds "" and `DLL.Selected` holds 0 for the entry
  the other side supplies.
- `-wrap` from `bao build` edits the input as before. A DLL import by name
  of a wrapped symbol records the input's `__wrap_` function, which is
  selected so that its namespaced name survives. `dllLoad` stores its address
  instead of resolving the import. A wrapped import without a `__wrap_`
  definition is refused.
- TLS needs no shift: the anchor's `.tls` sorts before the input's `.tls$`
  contributions, so the DLL's template stays at offset 0 and the input's
  follows.

Verification. Linux host: Linux 7.0.0 aarch64, Go 1.27.4 for `go vet ./...`
and `go test ./...` (pass); Go 1.26.11 for consumer builds.
- `TestTranslateDLLWithObjects` covers the following. A hand-built amd64 glue
  object directly calls the fixture DLL's `fn` and loads `__imp_data_value`,
  and both become embedded-DLL imports. The mixed selection maps to
  `Exports`/`Selected`. The `GetTickCount64` import gets the namespaced
  `__wrap_` target. The glue's `.tls$` bytes follow the DLL's initializer in
  the template. A missing wrapper and selecting DLL data are refused.
- `testdata/windows_dll_glue.c` was compiled with clang 19 (image
  `bao-ci-cpp-clang`) for `x86_64`/`aarch64-w64-windows-gnu` with the
  harness's GNU flags, and for `x86_64`/`aarch64-pc-windows-msvc` with its
  clang-cl flags. Each object was built by `bao build -windows-dll -wrap
  CreateThread -symbol glue_check` against the synthetic fixture DLL, patched
  to export `dll_threads`/`dll_value` and import `CreateThread`. All four
  translated:
  - `dll_threads` and `dll_value` were embedded-DLL imports;
  - the glue's `__real_CreateThread` became kernel32 `CreateThread`;
  - the DLL's `CreateThread` import got the `__wrap_` target;
  - 4 glue TLS accesses were lowered.
  The `windowsDLLAttached` consumer then cross-linked with
  `GOOS=windows CGO_ENABLED=0` for amd64 and arm64.
- Not run: execution. Neither Wine nor a Windows C++ toolchain is installed
  here or on the Macs now (the Wine setup recorded on 2026-11-09 is gone).
  `windowsDLLAttached` runs inside the `windows` suite after `windowsDLL`
  (llvm-mingw clang and MSVC drivers) on the hosted native Windows runners.
  Its result is `[85 9 14 16 7]`, and its negative controls drop the wrapped
  imports and the embedded-import fill. Those CI legs are its first execution.

Scratch: `.work/windows-attach/`.

## 2026-11-17: Darwin TLS at thread exit, seen from pthread key destructors

pythago reported a problem with #41's darwin dylib-with-object mode. At thread
exit, a pthread key destructor in its glue read a glue `__thread` variable as
NULL. They worked around it by passing the value through the key.
`docs/darwin.md` now has a "Thread-local variables at thread exit" section.

Cause, from `translate/native/tls.c`:
- Each generated package keeps every thread's block under one pthread key,
  created by `bao_tls_configure` at package initialization.
- Its destructor runs the thread's `_tlv_atexit` terminators and frees the
  block.
- A pthread key created later by native code can have its destructor run
  after that.
- A thread-local access there reaches `current_thread`, which finds no block
  and allocates a new one from the template. The variable reads as its
  initial value.

Reproduction on dengaku.local (macOS 26.5.2, M1 Max, Apple clang 21.0.0):
- Source is `.work/darwin-attach/tlskey/tlskey.c`. A worker thread sets a
  `__thread int` to 42 and a value on a key created after package
  initialization. The key's destructor records the `__thread` value.
- Bao build: produced on Linux with `-darwin-dylib fixture.dylib -symbol
  tls_key_check`, consumer built with Go 1.26.11 `CGO_ENABLED=0`.
  - Three runs each printed 0.
  - `TLSDestroyedBlocks` was 2 and `TLSLiveBlocks` 0 afterwards, so the new
    block was freed by a later destructor round.
- Native control: the same C, linked by `xcrun clang` into an ordinary
  executable using dyld's TLV, also printed 0 in three runs. This is not a
  Bao divergence from macOS.

Not checked: amd64, plain object input (same runtime code), and an access
during the last destructor round permitted by `PTHREAD_DESTRUCTOR_ITERATIONS`.

## 2026-11-18: MSVC arm64 DLL TLS loads: callee-saved destinations and far `_tls_index`

pythago reported that `bao build -target windows/arm64 -symbol Py_InitializeEx
python313.dll` failed with "unsupported DLL TLS array register x21 at 0xc200".
The DLL is from python-build-standalone 20261110
(`cpython-3.13.18+20261110-aarch64-pc-windows-msvc-install_only.tar.gz`,
tarball sha256 `f050f4df...`, DLL sha256 `f4c423bc...`). It has 1178
`ldr xN, [x18, #0x58]` loads. 45 of them write a callee-saved register
(x19-x28).

First problem: the arm64 TLS thunk saved only x0-x17 and stored the helper
result into the saved slot. So it rejected any other destination.
- `arm64TLSThunkCode` now accepts x0-x30 except x18 (the TEB) and x31 (xzr).
- For x19-x29 it emits `MOV Xn, X0` after the helper call. The Windows arm64
  ABI makes the helper preserve those registers, and the thunk's restores
  never touch them.
- For x30 it replaces the saved LR.
- Object input (`patchTLSReads`) shares the same register check.

Second problem: the evidence rule. With the register fix,
translation stopped at 0xccf4: "no nearby reference to _tls_index". MSVC had
loaded `_tls_index` into w24 0x114 bytes earlier, or spilled it to the
stack.
- A scan of the DLL (`.work/win-py313/scan`) counted the cases:
  - 922 loads had a `_tls_index` reference within 64 bytes and lay in a
    `.pdata` function.
  - 102 had the reference but no `.pdata` entry (leaf functions).
  - 136 lay in a `.pdata` function with `_tls_index` farther away.
  - 18 lay in a `.pdata` function whose own range never references
    `_tls_index`. The nearest reference was 0x230-0x68d8 bytes away.
- On arm64, `patchDLLTLSReads` now also accepts an aligned match inside a
  `.pdata` function. That shows it is an instruction, and x18 is reserved for
  the TEB there.
- The 64-byte rule still covers leaf functions. amd64 is unchanged, because
  its byte-level match can start inside another instruction.

Result: the DLL translates with all 1178 loads patched.

Verification:
- Unit tests:
  - `TestParseDLLFunctionTLSLoad` covers x1, x17, x21, x29 and x30 with no
    nearby `_tls_index`, inside `.pdata`.
  - `TestARM64TLSThunkDestination` checks the instruction after the helper
    call for both thunk forms, and rejects x18 and x31.
  - `TestParseDLLRejects` gains x18.
  - Negative controls: disabling the `.pdata` rule fails the first test, and
    storing x19 into the frame fails the second. `go test ./...` passes.
- Native thunk execution on this Linux arm64 host (Cortex-X925, GCC 13.3), in
  `.work/win-py313/thunk`:
  - `gen.sh` extracts the current `arm64TLSThunkCode` and emits every
    destination register in both direct and indirect form.
  - `harness.S` seeds x0-x30, v0-v31 and NZCV, enters each thunk, and
    captures the state at its return branch.
  - The helper clobbers every caller-saved register and the flags and
    returns a magic value.
  - 60 runs, 0 failures: only the destination changed; vectors, flags and SP
    were preserved; one helper call per run, with an aligned stack.
  - Negative control: replacing the result instruction with NOP failed all 60.
- Emulated Windows execution: Wine 11.22 arm64, pythago's `pythago-wine:11.22`
  image, on the same host.
  - Consumer: Go 1.27.4 `CGO_ENABLED=0`, windows/arm64.
  - It calls `Py_InitializeEx(0)`, then `PyRun_SimpleString` of a script
    using 8 threads with `threading.local` and `contextvars`, then
    `Py_FinalizeEx`.
  - `PYTHONHOME` is the PBS tree. Two runs printed `3.13.18 win32 (7, 70,
    3496500, True) -1 True 9ce59f71 69`, which is identical to PBS
    `python.exe` under the same Wine.
  - Negative control: the same bao with x19-x29 thunks' `MOV` replaced by
    NOP. The consumer printed nothing and hung for 10 minutes until killed.
  - Native Windows was not run.

Limitation found along the way: extension modules (`.pyd`) such as
`_sqlite3` import `python313.dll` by name. The ordinary loader cannot bind
them to Bao's in-memory copy: under Wine the import failed with "DLL load
failed while importing _sqlite3". The check above therefore uses only
built-in modules. This is an open design question for pythago, not a TLS
issue.

Scratch: `.work/win-py313/`.

## 2026-11-18: amd64 DLL TLS loads far from `_tls_index`

This follows the arm64 entry above, after the user asked whether amd64 had the
same problem. It does.

PBS 20261110's x86_64 `python313.dll`:
- Tarball `cpython-3.13.18+20261110-x86_64-pc-windows-msvc-install_only.tar.gz`,
  sha256 `7e93813b...`, which matches the release's `SHA256SUMS`. DLL sha256
  `c9c15352...`.
- Translation failed with "DLL TLS array load at 0x29dd7 has no nearby
  reference to _tls_index". The code there is `mov rax, gs:[0x58]` followed by
  `mov rax, [rax+rdi*8]`, with `_tls_index` loaded into rdi earlier.

Scan (`.work/win-py313-amd64/scan`): `golang.org/x/arch` decodes each `.pdata`
function linearly from its start.
- 1107 `gs:[0x58]` loads in total.
- 948 lay in a `.pdata` function, had a `_tls_index` reference within 64
  bytes, and the function references `_tls_index`. 2 more had the nearby
  reference but the function does not.
- 90 lay outside `.pdata` and all had the nearby reference.
- 67 had no reference within 64 bytes: 56 into rax, 10 into rcx, 1 into
  r14. Of those, 47 lay in a function that references `_tls_index` and 20 in
  one that does not.
- Every match inside a function started at an instruction boundary of the
  linear decode.

Registers were never the problem on amd64: its thunk already handles every
register except rsp.

Change: `.pdata` evidence now applies to amd64 too.
- `parseDLL` records amd64 `RUNTIME_FUNCTION` begin/end ranges.
- `patchDLLTLSReads` requires the whole match (9 bytes on amd64, 4 on arm64)
  to lie inside one function.
- Bao still does not decode x86 instructions: it relies on the nine-byte,
  GS-prefixed sequence not forming across other compiled instructions. The
  scan found no such case.

Result: the DLL translates with 1107 TLS loads patched. Retranslating the
arm64 DLL produced a byte-identical image.

Verification:
- Unit tests: `go test ./...` passes.
  - New: `TestPatchDLLTLSReadsFunctionEvidence` (both arches). A match is
    accepted when it is wholly inside a function, and rejected when it
    straddles two functions, lies outside them, or no table exists.
  - `TestParseDLLFunctionTLSLoad` gains an amd64 fixture case.
  - Negative controls: bounding only the start of the match fails the
    straddle case, and dropping the amd64 `.pdata` collection fails the amd64
    fixture case.
- A Go 1.27.4 `CGO_ENABLED=0` windows/amd64 consumer cross-links.
- Not run on amd64 at all.
  - pythago's Wine image is arm64-only.
  - An amd64 Debian container failed at its first exec ("exec /bin/sh: no
    such file or directory"): the host's `qemu-x86_64` binfmt entry doesn't
    work inside containers.
  - Hosted CI's native Windows amd64 legs run only Bao's own DLL fixtures.

The `.pyd` limitation holds on amd64 as well: all 32 `.pyd` files in
`DLLs/` import `python313.dll` by name.

Scratch: `.work/win-py313-amd64/`.

## 2026-11-21: Linux TLS runtime aborts on a foreign value under its pthread key

Problem. Reported by the pythago session, with the root cause in pythago and
already fixed there (bao v0.0.8, linux/amd64 under QEMU, shared-object mode,
dynamic TLS). Its glue called `pthread_setspecific(owned_key, tstate)` before
`owned_key` was created, so the key was 0, the key `bao_tls_configure` had
created first. The thread's Bao key then held a `PyThreadState *`. Accesses
kept working while the thread's `bao_tls_cache` entry was found. After an
eviction `current_thread` took the value from `pthread_getspecific` as the
`BaoThread` and used the foreign object's second word as the block pointer:
TLS lookups returned garbage or another thread's block. No Bao defect; the
report suggested a check that turns this into an immediate diagnosis.

Change (`linuxelf/native/tls.c`, all four runtime blobs, `docs/linux.md`
"TLS lookup").
- `owned(thread)` requires `thread->tp == thread_pointer()` and otherwise
  writes one line to fd 2 and aborts: "bao: the TLS pthread key holds a value
  that is not this thread's record; other code stored through Bao's key, for
  example pthread_setspecific with a key that pthread_key_create never set".
  The runtime now imports `write`.
- It is applied wherever a value comes back from the key: the non-NULL branch
  of `current_thread`, `bao_tls_finalize_current_thread`, and the key
  destructor's argument in `destroy_thread`.
- `compiler_tls_exit` (the `__cxa_thread_atexit_impl` hook, which runs before
  all key destructors) now requires `pthread_getspecific(key)` to be exactly
  its record. Without that, `run_terminators` stored the record again and the
  thread exited cleanly, which the first version of this change showed: the
  control's "exit" mode passed with status 0.
- The invariant holds on every legitimate path. A record's `tp` is its
  owner's from `new_record` until `release`, and `release` runs only after
  the key is set to NULL. During the retained destructor passes `tp` is still
  the thread's own. The fork child zeroes only other threads' records.

Limitations.
- The check reads the first word of whatever the key holds. A foreign value
  that is not a readable pointer faults instead of printing the message.
- Detection comes at the thread's next slow-path access, destructor
  registration or exit, not at the foreign store. With `-linux-static-tls`
  lookups never read the key, so only registration and exit detect it.
- The opposite order (Bao's record overwritten, then foreign code reading
  the key back) is not Bao's to detect.
- The Darwin runtime (`translate/native/tls.c`) has no such check. Its
  record has no owner field, and its blobs were not rebuilt.
- amd64 under QEMU user mode: when the abort happens at thread exit the
  message is printed and the process then stalls instead of dying (no CPU
  use; killed after 90 s). The same executable flow on native arm64 and on
  arm64 under `qemu-aarch64` terminates. Native amd64 was not run, so
  whether this is QEMU's is not known. The two other abort sites terminate
  under QEMU amd64.

Verification. Host: Linux 7.0.0-1019 aarch64, Docker. Blobs built with Debian
GCC 14.2.0-19 in `bao-cpp-cross:20261108` (glibc 2.41, QEMU 10.0.13) by
`cmd/bao-native -target linux/{arm64,amd64,loong64,ppc64le}`. Consumers: Go
1.26.11, CGO_ENABLED=0. `go test -count=1 ./...` passed with go1.26.11,
including `TestEmbeddedRuntimeProvenance`.
- Control (`.work/keycheck/ctl`, `run.sh BAO OUT ARCH`): an archive with one
  `__thread` counter and `kc_clobber`, which stores a static 128-byte zeroed
  object through a zero `pthread_key_t`. A locked goroutine thread runs one
  of three modes; `kc_clobber` reported that key 0 already held a value, so
  key 0 was Bao's in these processes.

  | Mode | main (6bfae04) | this change |
  | --- | --- | --- |
  | first: clobber before the thread's first access | SIGSEGV in `kc_bump` | message, abort, status 2 |
  | atexit: access, clobber, access, `__cxa_thread_atexit_impl` | no error, status 0 | message, abort, status 2 |
  | exit: access, clobber, access, thread exits | no error, status 0 | message; arm64 status 133, amd64 stalls (see above) |

  Identical on arm64 (native) and amd64 (QEMU) except as noted. In every mode
  the access after the clobber still returned the right value through the
  cache, the masking the report described. main's two silent rows are the
  negative control.
- Regression: the `.work/tlsfast` fixture from the 2026-11-16 entries (three
  waves of 32 exiting threads with destructors, fork check, explicit
  finalization, GOMAXPROCS 1 and 4) passed with the rebuilt runtime:
  - archive input, dynamic TLS: arm64 (native), amd64, loong64 and ppc64le
    (QEMU);
  - archive input, `-linux-static-tls`: arm64, amd64 and ppc64le;
  - shared-object input (`SO=1`), dynamic TLS: arm64 and amd64.
  On loong64 the fixture's later-added `dlopen("libutil.so.1")` probe fails
  on main as well ("RTLD_GLOBAL dlopen 1"; that sysroot has no such library),
  so loong64 ran a copy with `libm.so.6` in its place
  (`.work/keycheck/loongfix`).
- Not run: the bao-verify suites, pythago itself, and native amd64.

## 2026-12-08: Bao builds with GOARCH=386

Problem: nyancc (a C compiler that imports Bao v0.0.9 to produce `.syso`
files) is adding GOARCH=386 support, and `GOARCH=386 go build ./...` failed
inside Bao. Four constants overflowed a 32-bit `int`:
- `linuxelf/translate.go` `validateFrames`: `n == int(^uint32(0))`.
- `symedit/archive.go` `writeBSDArchive` and `writeCOFFArchive`:
  `size > 0xffffffff` and `offset > 0xffffffff`.
- `translate/dylibunwind.go` `ehFrameRecords`: `n == 0xffffffff`.

A plain `int(...)` cast is not enough. A 32-bit length of `0x80000000` or more
turns negative and slips past `off+4+n > len(b)`. In `ehFrameRecords` the
cursor then moves backwards.

Change:
- `validateFrames` and `ehFrameRecords` keep the record length as `uint64`
  and compare it with the bytes remaining. They convert to `int` only after
  the bounds check.
- The two archive size checks compare `uint64(...)`.
- An audit of the other `int(Uint32(...))` conversions found three more that
  compile but misbehave on 386: `parseFat` (architecture count),
  `elfFile` group-member filtering (`symedit/elf.go`) and group rewriting
  (`symedit/edit.go`). Each now compares unsigned values. The remaining ones
  are already safe: a lower bound (`size < 4`, `size < 8`) or a `uint64`
  comparison rejects a negative value.
- `internal/cli` `TestConfigBindingForms` now passes `-target linux/arm64`.
  It used to rely on `auto`, which resolves to the unsupported `linux/386`
  on a 386 host.
- `ci/check.sh unit` also runs `go vet ./...` with `GOARCH=386`.

Bao still has no `linux/386` target. This change only lets Bao itself build
and run on a 32-bit host.

Verification (aarch64 Linux host, Go 1.27.4, qemu-i386 8.2.2 user-mode):
- `GOARCH=386 go vet ./...` and native `go vet ./...` are clean.
- `go test -count=1 ./...` passes natively.
- `GOARCH=386 go test -exec qemu-i386 -count=1 ./...` passes under emulation.
  Before the test fix, `TestConfigBindingForms` failed with
  `unsupported target "linux/386"`.
- New tests: `TestValidateFramesHighLength`, `TestEHFrameRecordsHighLength`,
  `TestParseFatHighCount`. They feed length or count values of `0x80000000`
  and above.
- Negative control: with plain `int` casts in `ehFrameRecords` and
  `parseFat`, the 386 run panics (`slice bounds out of range
  [-2147483644:]`, `makeslice: len out of range`). The same code passes on
  arm64. `validateFrames` was already safe with a cast, because `n < 4`
  rejects negative values. Its test guards the unsigned form.
- Not run: the new CI line itself, because Bazel is not installed on this
  host. Only the equivalent plain `go vet` command ran.

Scratch: `.work/386-negctl/`.

## 2026-12-08: linux/386 stage 1: pointer-width words in Linux translation

Decision: the user approved a seven-stage plan for an Experimental
`linux/386` target, verified under QEMU, with one stacked PR per stage. The
stages are word-size groundwork, then C without TLS, dynamic TLS, typed
bindings, the cross image and suites, `-linux-static-tls`, and shared-object
input. This entry covers stage 1, which adds no target and changes no
behavior.

Change: the words that Bao lays out in native data and generated code now
take their width from the target, not a literal 8.
- `linuxelf`:
  - `image.ptrSize` and `putPtr`, plus the exported `PointerSize(arch)` (4
    for `386`, 8 otherwise). `arch()` maps EM_386 to `386`; `parse` still
    rejects ELF32.
  - The init and fini table stride.
  - TLS descriptors: two words, with the template offset in word 1, matching
    `descriptor[1]` in `native/tls.c`.
  - `addTLSDescriptor` symbol sizes and the TLS-template pointer bound in
    `moveTemplateRelocs`.
  - `importFixup` slots and shared-object TLS slot words.
- `internal/cli` for Linux:
  - `writeAddressTable` takes the word size; Windows and Darwin pass 8.
  - Accessor frames are `$0-<word>`.
  - Constructor and finalizer strides.
  - Fixup addends wrap at the target width, so a negative addend still fits
    a 32-bit `uintptr`.

Left for later stages, because each is specific to an architecture or
format that a later stage rewrites:
- ELF64 object parsing and encoding (stage 2).
- The aarch64 TLSDESC lowering and the 64-bit absolute relocations of
  amd64, loong64 and ppc64le.
- Shared-object dynamic relocation reading (stage 7).
- The static-TLS stub (stage 6).
- The `bindings` call frame and adapters. The plan listed these for stage 1,
  but they are moved to stage 4: the 386 adapters are all new code, and a
  layout change with no 386 consumer could not be tested.

Verification (aarch64 Linux host, Go 1.27.4):
- `go vet ./...` and `GOARCH=386 go vet ./...` are clean.
- `go test -count=1 ./...` passes.
- `GOARCH=386 go test -exec qemu-i386` passes for `./linuxelf` and
  `./internal/cli` (qemu-i386 8.2.2).
- New tests: `TestPointerWords` (word size, `putPtr` and descriptor size for
  each machine, including EM_386) and `TestWriteAddressTableWord`.
- Byte identity against the parent commit a75fae2, using
  `.work/w386-s1/gen.sh`:
  - In `bao-cpp-cross:20261108` (GCC 14.2.0), it compiles the
    `.work/so-cross` fixture (TLS with a pointer initializer, constructors,
    finalizers and import fixups).
  - It runs `bao build` in static-archive and `-linux-shared-object` modes for
    arm64-gd, amd64-gd, amd64-gnu2, loong64-gd and ppc64le-gd.
  - All 36 generated `.syso`, `.go` and `.s` files and the manifests are
    identical. `bao-build.json` differs only in temp paths and the `+dirty`
    version stamp.
  - The ppc64le static-archive build fails identically with both binaries:
    an existing "unsupported PowerPC GD/LD TLS relocation sequence" at `-O2`.
    So ppc64le is covered only in shared-object mode.
- Negative control: making `PointerSize` return 4 for loong64 changes exactly
  the loong64 `.syso`, `.go`, `.s` and manifest files in both modes.
- Nothing was linked into a Go consumer or executed. The identical outputs
  stand in for that.

Scratch: `.work/w386-s1/`.

## 2026-12-08: linux/386 stage 2: C and C++ translation without TLS

Problem: stage 2 of the linux/386 plan is translating i686 code that uses no
native TLS. Before this, Bao rejected ELF32 and had no i386 relocation
binder, runtime or target entry.

Change:
- Parsing (`linuxelf/object.go`): Bao accepts EM_386 ELF32 ET_REL.
  - In an SHT_REL entry, each implicit addend moves into the relocation and
    its field becomes 0, so the image is in RELA form throughout.
  - `R_386_TLS_DESC_CALL` has no field. 8- and 16-bit relocations are
    rejected.
- Encoding: ELF32 RELA. Go's 386 loader reads a 32-bit RELA addend from the
  entry, sign-extended, and does not add the field
  (`cmd/link/internal/loadelf/ldelf.go`, Go 1.26.11).
- `bindI386` (`linuxelf/i386.go`):
  - `R_386_GOTPC` against `_GLOBAL_OFFSET_TABLE_` passes through, as does
    `R_386_GOTOFF` to image symbols. `R_386_PLT32`, and GOT32 or GOT32X loads
    of imports, also pass through. Go's 386 linker applies all of these
    against the executable's GOT and PLT (`cmd/link/internal/x86/asm.go`).
  - Go rewrites a GOT32 or GOT32X load of a symbol it defines only for
    `movl` and `pushl` ("unexpected GOT reloc for non-dynamic symbol"
    otherwise). Every GOT load of an image symbol therefore becomes
    `R_386_GOTOFF` to a cell in `.bao.got_cells`, which holds the symbol's
    address through `R_386_32`.
  - A missing weak symbol reads a zero cell, calls an
    `xor %eax,%eax; jmp *%eax` stub, or zeroes a data word.
  - An `R_386_32` to an import becomes an init-time fixup in writable data,
    and is rejected (compile with `-fPIC`) in read-only data.
  - An `R_386_PC32` call (e8/e9) to an import becomes `R_386_PLT32`; any
    other PC32 to an import is rejected.
  - A GOT reference without a base register (non-PIC) is rejected.
  - `__x86.get_pc_thunk.*` becomes local to each image.
- TLS: any SHF_TLS section or i386 TLS relocation is rejected with "not yet
  supported on linux/386" (stage 3).
- Native runtime: `tls.c` reads the i386 thread pointer from `%gs:0`.
  `linuxelf/native/386/runtime.bin` is built from `tls.c` alone, as on
  loong64, by `bao-native -target linux/386`.
  - Every helper was regenerated, because the manifests record the `tls.c`
    hash. The arm64, amd64, loong64 and ppc64le `runtime.bin` files came out
    byte-identical; only their manifests changed.
- Plumbing:
  - `linux/386` (`i686-unknown-linux-gnu`) is in `bao targets`, and
    ELF32 EM_386 objects are detected as that target.
  - The cross linker is `i686-linux-gnu-ld`.
  - An i386 sysroot is checked for ELFCLASS32 libraries and also looks for
    `ld-linux.so.2`. Only i386 looks for it, so a 64-bit multilib sysroot that
    holds it is not rejected.
  - Library directories include `lib/i386-linux-gnu`.
  - Generated accessors use `MOVL ... AX`.
- Rejected on linux/386 with explicit messages: typed bindings (now in
  `resolvePlatform`, before any work), shared-object input and
  `-linux-static-tls`.
- Docs: a README platform row, "In progress", and a docs/linux.md "386"
  section.

Verification (aarch64 Linux host; Go 1.27.4 for Bao, Go 1.26.11 for the
consumer):
- Toolchain image: the scratch `bao-cross-386:scratch` image is
  `bao-cpp-cross:20261108` plus Debian snapshot 20261108T000000Z
  packages: `gcc-i686-linux-gnu=4:14.2.0-1`, `g++-i686-linux-gnu`,
  `gcc-14-i686-linux-gnu=14.2.0-19cross1`, `binutils-i686-linux-gnu=2.44-3`
  and `libc6-dev-i386-cross=2.41-11cross1`, with QEMU 10.0.13. Its
  Dockerfile is in `.work/w386-s2/image/`; stage 5 moves this into
  `testdata/toolchains`.
- Purego baseline: a `CGO_ENABLED=0 GOARCH=386` program using purego v0.11.3
  runs under `qemu-i386 -L /usr/i686-linux-gnu`, and gets a 64-bit `llabs`
  result through EDX:EAX.
- End to end (`.work/w386-s2/fixture/run.sh`, emulated execution):
  - The fixture is `lib.c` plus `cxx.cc`. It has imports, `environ`,
    pointers to imports in `.data` and RELRO, constructors and destructors,
    a libc `qsort` callback, a missing weak function and variable,
    `__divdi3`/`__umoddi3` from libgcc_s, and a C++ `std::runtime_error`
    thrown and caught through registered `.eh_frame`.
  - It is compiled `-O2 -fPIC`, with and without `-fno-plt`, archived, and
    translated by `bao build -target linux/386 -sysroot /usr/i686-linux-gnu`.
  - The consumer is a `CGO_ENABLED=0 GOARCH=386` program built with
    GOTOOLCHAIN=go1.26.11. It ran under qemu-i386 at GOMAXPROCS 1 and 4,
    three times each, for both variants: 12 of 12 runs printed the native C
    control's line, `ops=1040 format=v7/1359/5 env=1 weak=120
    div=1884332467 throw=25 ctor=42`, then `fini=99`.
  - The control is the same objects linked by i686 g++ and run under
    qemu-i386.
- Negative controls:
  - Without the pointer-cell rewrite, the `-fno-plt` consumer fails to link
    with "unexpected GOT reloc for non-dynamic symbol lib_global_op", and
    again for `__dso_handle` in the runtime.
  - Without moving REL addends, the consumer dies with SIGTRAP.
  - A TLS object, a `-fno-pic` object, an x86_64 sysroot, a target mismatch
    and `-bindings dwarf` are each rejected with their messages.
- Byte identity: `.work/w386-s1/gen.sh` with the final binary reproduces the
  stage 1 baseline (parent of stage 1) for arm64, amd64 (GD, GNU2), loong64
  and ppc64le in static and shared-object modes.
- Unit tests:
  - Run: `go vet ./...` and `GOARCH=386 go vet ./...` are clean. The 386 vet
    caught a new `len(out) > 0xffffffff`, fixed. `go test -count=1 ./...`
    passes.
  - Run under `qemu-i386`: `GOARCH=386 go test -exec qemu-i386` for
    `./linuxelf`, `./toolchain` and `./internal/cli`.
  - New: `TestI386RELAddendsMoveIntoRelocs`, `TestI386ELF32RoundTrip`,
    `TestBindI386`, `TestBindI386Rejections`, `TestI386TLSRejected` and
    `TestDetectI386ELF32`. 386 is added to `TestCrossRuntimeProvenance`.

Rebase onto #45: main gained #45 (the foreign pthread-key check in `tls.c`,
with every Linux helper regenerated), which was merged up the stack, then the
checks were rerun.
- `bao-native` regenerated all five helpers from the merged `tls.c`. The
  arm64, amd64, loong64 and ppc64le `runtime.bin` files are byte-identical to
  main's. The i386 helper gains only a `write` import, for #45's abort
  message.
- The end-to-end fixture passed again, 12 of 12 runs.
- Byte identity against stage 1 on the merged base held.
- Native `go test ./...` passes, and `go vet` is clean on both
  architectures.

Limitations:
- No native TLS, shared objects, static TLS or typed bindings yet.
- Clang-built i386 objects and Rust i686 staticlibs are untested.
- The glibc moved-symbol list (`glibcmoved.go`) was derived for 64-bit
  targets and is unchecked for i386 version nodes.
- Only emulated execution ran.

Scratch: `.work/w386-s2/`.

## 2026-12-08: linux/386 stage 3: dynamic TLS

Problem: after stage 2, linux/386 rejected every object with native
thread-local storage. This stage adds the GNU GD/LD and GNU2 TLSDESC models,
mirroring amd64.

Change:
- Lowering (`linuxelf/cross.go`, `linuxelf/i386.go`):
  - `R_386_TLS_GD`/`R_386_TLS_LDM` on the LEA into EAX becomes
    `R_386_GOTOFF` to a private 8-byte descriptor. The LEA's base or index
    register holds the GOT, so GOT + (descriptor - GOT) is the descriptor.
    Accepted LEA forms are `8D 04 /SIB no base` and `8D 80+r`.
  - The call to `___tls_get_addr` must follow the LEA at once, either as
    `E8` (PLT32 or PC32) or as `-fno-plt`'s `FF 93` (GOT32X or GOT32). The
    call is renamed to the runtime's regparm(1) `bao_tls_get_addr`, which
    wraps `bao_tls_lookup`. `R_386_TLS_LDO_32` folds into template offsets.
  - `R_386_TLS_GOTDESC` becomes GOTOFF to a descriptor whose first word is an
    `R_386_32` to `bao_tls_thunk`. `R_386_TLS_DESC_CALL` must mark
    `FF 10` and is dropped. `_TLS_MODULE_BASE_` gives offset 0, as on amd64.
  - Rejected: IE/LE, the Sun dialect (`__tls_get_addr` is no longer renamed
    on i386; `R_386_TLS_GD_32` and similar are refused), and malformed
    sequences.
  - `image.absReloc` now supplies the per-machine pointer relocation for TLS
    template pointers and descriptor thunk words. i386 TLS initializers that
    point at image data work through this.
- Native runtime:
  - New `linuxelf/native/386/thunk.S`, built with `tls.c` by `bao-native`
    as on amd64, and the ported amd64 thunk.
  - Fast path: hash `%gs:0`, read `bao_tls_cache` through the GOT, check the
    record's tp, return `data + offset - tp`. It spills ECX, EDX and ESI and
    clobbers the flags.
  - Slow path: preserve the flags and all general registers; XSAVE (mask
    0xE7, sized from CPUID leaf 0xD) or FXSAVE without OSXSAVE; then call
    `bao_tls_lookup`.
  - `tls.c` gains `bao_tls_get_addr` for i386, and its comment gives the
    record's data offset as one word (4 on i386).
  - All five helpers were regenerated. The arm64, amd64, loong64 and ppc64le
    `runtime.bin` files are byte-identical; only their manifest hashes
    changed.
- Docs: a docs/linux.md "386 TLS" subsection. The README row no longer says
  "without TLS".

Verification (aarch64 host, `bao-cross-386:scratch` from stage 2: GCC 14.2.0,
glibc 2.41, QEMU 10.0.13; Go 1.27.4 for Bao, 1.26.11 for consumers; all
consumers CGO_ENABLED=0 GOARCH=386 calling through purego; emulated
execution only):
- TLS fixture (`.work/w386-s3/fixture/run.sh`):
  - The tlsfast library (`.work/tlsfast/src/fix.c`) was built three ways:
    `-mtls-dialect=gnu2`, `=gnu`, and `=gnu -fno-plt`. With it is so-cross's
    `lib.c`, whose TLS initializer points at image data.
  - For each build: 3 waves of 32 exiting locked threads, checking fresh
    template values, distinct blocks, 10000+ increments, `destroyed` +32 per
    wave, `live` steady, and `__cxa_thread_atexit_impl` destructor sums. Then
    a fork child creating 16 threads, then main-thread finalization to
    live=0. The lib.c check printed `hello/7/5 env=1 threads=85`.
  - Passed at GOMAXPROCS 1 and 4, under QEMU's default CPU model and
    `QEMU_CPU=max`.
- Probe fixture (`.work/w386-s3/probe/run.sh`):
  - `probe.c` uses GD, LD and a 128-byte-aligned 512-byte block, with 8
    threads.
  - `probe386.S` loads patterns into EBX, ECX, EDX, ESI, EDI, XMM/YMM0-7 and
    ST0/ST1. It makes a thread's first GNU2 access (slow path), then a second
    (fast path), and compares every register.
  - The fixture was built `-mtls-dialect=gnu2` (relocations include
    `_TLS_MODULE_BASE_` and `LDO_32`) and `=gnu` (`TLS_GD`, `TLS_LDM`,
    `LDO_32`).
  - Passed with `QEMU_CPU=qemu32` (no OSXSAVE: FXSAVE path, avx=0) and
    `max` (XSAVE, avx=1), at GOMAXPROCS 1 and 4: 8 of 8 runs.
- Negative controls (helper rebuilt from an edited `thunk.S` with
  `.work/w386-s3/neg/mk.sh`):
  - Slow path without the EDI restore: probe bit 0x10 (EDI) on both CPU
    models and both dialects, with the fast path clean.
  - Fast path without the ESI restore: bit 0x8 (ESI) on the fast path only.
    The GNU2 build's other code then hit #45's foreign-key abort.
  - Forced `pxor %xmm0` and `fninit` after the lookup with the restores
    removed:
    - qemu32 shows 0x100c0 (ST0, ST1, XMM0).
    - max shows 0xff00c0: all eight vector registers. glibc's own code
      clobbers YMM state during the lookup, so the positive runs exercise
      XRSTOR for real, unlike the amd64 environment of 2026-11-14.
  - The same forced clobber with the restores intact passed everywhere.
  - Earlier driver versions put `timeout` around `docker run`. The
    container's PID 1 qemu ignored SIGTERM, so a hung control never ended.
    The runner now runs `timeout` inside the container.
- Regression:
  - The stage 2 fixture passed 12 of 12.
  - `.work/w386-s1/gen.sh` output for arm64, amd64 (GD, GNU2), loong64 and
    ppc64le is byte-identical to main (81e16e9).
- Tests:
  - New: `TestI386GDLDLowering`, `TestI386GNU2Lowering` and
    `TestI386TLSRejections` (ten forms), replacing stage 2's
    `TestI386TLSRejected`.
  - `go vet ./...` and `GOARCH=386 go vet ./...` are clean, and
    `go test -count=1 ./...` passes.
  - Under `qemu-i386`: `GOARCH=386 go test -exec qemu-i386` for
    `./linuxelf` and `./toolchain`.

Limitations:
- AVX-512 state preservation is unverified.
- Clang i386 TLS sequences are untested.
- Static TLS (stage 6) and shared objects (stage 7) remain rejected.
- Only emulated execution ran.

Scratch: `.work/w386-s3/`.

## 2026-12-08: linux/386 stage 4: typed bindings

Problem: linux/386 rejected `-bindings`. The generated adapters, call frame,
hook assembly, DWARF inference and bundled bootstrap all assumed 64-bit
targets.

Change:
- `bindings/asm.go`:
  - `layout("linux/386")` places every argument on the stack: 4-byte slots,
    and 8 bytes for int64, uint64 and float64.
  - The 386 adapter takes the frame from 4(SP), as `runtime.asmcgocall`
    passes it on the g0 stack.
  - It keeps the frame in ESI and the entry stack in EBP, so a callee that
    pops arguments cannot skew the stack. It saves ESI/EBP and leaves
    EBX/EDI alone.
  - It aligns the stack to 16 bytes. It extends int8/uint8/int16/uint16
    with MOVBLSX/MOVBLZX/MOVWLSX/MOVWLZX and copies 64-bit values as two
    words.
  - Results are stored from EAX, EDX:EAX, or with FMOVDP/FMOVFP, so x87 ST0
    is popped.
  - Accessors are `$0-4` with MOVL.
- `bindings/generate.go`: on 386 the call frame is
  `{fn uintptr; _ uint32; result uint64; args [32]uint64}`, so the adapters
  read result at 8 and args from 16 as on the other targets. The 64-bit
  frame text is unchanged.
- `bindings/hooks.go`:
  - A 386 hook thunk with CX as scratch: rt0_go calls `_cgo_init` with its
    arguments on the stack, which the tail jump to
    `x_cgo_init_trampoline` keeps.
  - On 386 the `_cgo_init` and syscall hook slots are 8-byte DUPOK symbols
    with `/4` words. The 64-bit hook text is unchanged.
- `bindings/bootstrap`: purego v0.11.3's `asm_386.s`, `trampolines_386.s`
  and `trampolines_linux_386.s` are copied unchanged, with their SHA-256
  hashes added to `provenance.json`.
- `bindings/dwarf.go`: an i386 ELF32 relocatable object is accepted. The
  pointer width comes from each compile unit's address size, and mixed
  sizes are rejected. Pointers must be that wide. `uintptr_t`, `size_t` and
  `usize` map to `uintptr` when their underlying type is pointer-width.
- `internal/cli`: stage 2's typed-bindings rejection on linux/386 is
  removed.
- README:
  - The linux/386 row's cgo column reads "Executed under QEMU".
  - A new consumer rule: the application's cgo code must live in a package
    that does not import the generated package (finding below).
- docs/linux.md: describes 386 typed bindings.

Finding (all Linux targets): an application whose cgo code is in a package
that imports the Bao package cannot use Go's internal linker. That includes
cgo code in `main`.
- Cause: for a cgo package, cmd/go test-links `_cgo_.o` with the `.syso` files
  of the package and all its dependencies
  (`cmd/go/internal/work/exec.go`, Go 1.26.11). The image's imports are
  unresolved there, so cmd/go writes `dynimportfail`. cmd/link then
  requires external linking: "some packages could not be built to support
  internal linking ([main])".
- Bao's own suites always put the dependency in a separate `cgodep`
  package, so this never showed.
- Confirmed natively on arm64 with a fresh typed package: cgo in `main`
  failed to link, while the same code in `cgodep` linked and printed
  `35 42`. The same happened on 386 under QEMU.

Verification (aarch64 host; GCC 14.2.0, glibc 2.41 and QEMU 10.0.13 in
`bao-cross-386:scratch`; Go 1.27.4 for Bao and 1.26.11 for consumers):
- Fixture (`.work/w386-s4/fixture/run.sh`):
  - `bind.c` has 16 exports covering every scalar width, mixed 4- and
    8-byte slots, a 10-argument call, `size_t` and pointers, a void
    out-parameter, float/double results called 20 times, and an x87-state
    reader (`fnstenv`).
  - It was compiled `-O2 -g -fPIC` and translated with
    `-bindings dwarf`.
  - Consumers (all emulated): `CGO_ENABLED=0`; `CGO_ENABLED=1` with no cgo
    dependency; and `CGO_ENABLED=1` with a `cgodep` package and
    `-ldflags=-linkmode=internal`. The cgo builds ran in the container with
    the host's Go 1.26.11 mounted and `CC=i686-linux-gnu-gcc`.
  - All 6 runs (GOMAXPROCS 1 and 4) printed the native C control's line,
    including `x87=0xffff` (empty after one double result).
  - `go tool nm`: an 8-byte `_cgo_init` in all three builds. `x_cgo_init` is
    the 1-byte placeholder without runtime/cgo and runtime/cgo's 84-byte
    TEXT with it.
- Negative control: replacing FMOVDP/FMOVFP with non-popping FMOVD/FMOVF
  failed with `x87=0x73fff` (one register left on the stack).
  - Under QEMU the values stay correct even after 20 leaked results. QEMU
    does not model x87 stack overflow, and after eight pushes the stack
    wraps until it reads as empty.
  - An earlier fixture that read the state only after 20 calls therefore
    passed the control. The check now reads it after the first call.
- Byte identity: `.work/w386-s4/gen-bind.sh` built typed packages of the
  same fixture for arm64, amd64, loong64 and ppc64le with the stage 3 binary
  and this one. Every generated file and `.syso` is identical. The one
  exception is `bao-bootstrap-provenance.json`, which gains the three 386
  entries.
- Tests:
  - New: `TestInferI386ELF32` on a new fixture, `c_elf386.bin`
    (`i686-linux-gnu-gcc -O2 -gdwarf-4 -c infer.c`, recorded in
    `testdata/provenance.json`). It infers the same manifest as the 64-bit
    objects and rejects callbacks, aggregates and varargs.
  - New: `TestPointerWidthFollowsAddressSize` and `TestI386Adapter`
    (layout, adapter instructions, accessor, and 386 and unchanged 64-bit
    hook text).
  - `go vet` is clean on both architectures and `go test ./...` passes.
    `GOARCH=386 go test -exec qemu-i386` passes for `./bindings` and
    `./linuxelf`.

Limitations:
- purego's linux/386 support is Tier 2.
- Struct-by-value, callbacks and varargs remain unsupported, as on other
  targets.
- Only emulated execution ran.

Scratch: `.work/w386-s4/`.

## 2026-12-08: linux/386 stage 5: cross image, verify suites and CI

Problem: linux/386 was checked only with scratch fixtures and a local
`bao-cross-386:scratch` image. CI and `bao-verify` knew nothing of the
target.

Change:
- `testdata/toolchains/linux-cross.Dockerfile`: two final layers install
  the i686 cross tools from the same Debian snapshot (20261108T000000Z):
  - `gcc-i686-linux-gnu=4:14.2.0-1`, `gcc-14-i686-linux-gnu=14.2.0-19cross1`
    and the matching g++ packages;
  - `binutils-i686-linux-gnu=2.44-3`;
  - `libc6-dev-i386-cross=2.41-11cross1`;
  - Rust's `i686-unknown-linux-gnu` target.

  The layers come after the existing ones, so the earlier layers keep their
  cache.
- `cmd/bao-verify`:
  - linux/386 added to `linux-cross`, `bindings` (C and Rust), `cpp` (g++
    and clang++, including the missing-weak check) and `static`.
  - The `linux-cross` summary no longer assumes a `local_pointer_fixups`
    list. The manifest omits it when empty, as on 386, which made the
    first run panic after every check had passed.
  - The static audit accepts `ld-linux.so.2`, which i386 images need for
    glibc's `___tls_get_addr`, as amd64 images need
    `ld-linux-x86-64.so.2`.
- `verify/build.go` pins `GO386=sse2` for verified 386 builds.
- `ci/check.sh linux-arm64`: 386 added to the cross loop (linux-cross,
  bindings, cpp g++/clang++) and to the static loop.
- Not changed: `verify/bazel.go`'s verified-build allowlist, because Bazel
  is not installed here to check it. `cmd/bao-release`'s targets, because
  they are the hosts the Bao CLI is released for, not translation targets.
- Docs: `testdata/toolchains/README.md`, the docs/linux.md "386" checked
  environment, and the README row, which now lists Rust staticlibs.

Verification (aarch64 Linux host; image `bao-ci-cross` built locally from
the edited Dockerfile, sha256:9850ce93...f904; Go 1.27.4 for Bao, 1.26.11
for consumers; emulated execution only):
- Driver: `.work/w386-s5/ci386.sh`, the linux/386 legs of
  `ci/check.sh linux-arm64` without Bazel. It ran `bao-verify -bao -go`;
  evidence is under `.work/w386-s5/ci-evidence/`.
  - `linux-cross` (Rust std runtime): PASS. Caught panic, 2 RAII drops, 8
    threads, 9 TLS drops, live=0 freed=9 at GOMAXPROCS 1 and 4. Without FDE
    registration it aborts with "failed to initiate panic". The image has 8
    TLS descriptors and 188 imports.
  - `bindings`: PASS. C scalars with `CGO_ENABLED=0` and `=1`, and typed
    Rust std with native debug stripped.
  - `cpp -cxx g++` and `cpp -cxx clang++`: PASS.
  - `static`: PASS after the `ld-linux.so.2` fix. The first run failed only
    that audit.
- Regression: `linux-cross` for loong64 on the new image passed.
- `go vet ./...` and `GOARCH=386 go vet ./...` are clean, and
  `go test -count=1 ./...` passes.

Not run: the edited `ci/check.sh` itself (it needs Bazel) and hosted CI.

Scratch: `.work/w386-s5/`.

## 2026-12-08: linux/386 stage 6: -linux-static-tls

Problem: `-linux-static-tls` was rejected on linux/386 ("static TLS is
unsupported on 386"). Its stub module, resolver and loader were 64-bit
only.

Change:
- `linuxelf/statictls.go`: `staticTLSStub32` builds the i386 stub.
  - Layout: an ELF32 ET_DYN with 52-byte header, 32-byte program headers
    (PT_LOAD, PT_DYNAMIC, PT_TLS, PT_GNU_STACK), 8-byte dynamic entries,
    and a 16-byte null symbol.
  - Its one relocation is `R_386_TLS_TPOFF` against symbol 0 in a DT_REL
    table, because i386 glibc applies only REL dynamic relocations. The
    relocated word holds the implicit addend 0. glibc adds
    `st_value - l_tls_offset`, so the word becomes the block's negative
    offset from the thread pointer (TLS variant II).
- `linuxelf/native/386/thunk.S`: `bao_tls_static_resolver`
  (`movl 4(%eax), %eax`). `tls.c` enables the descriptor repointing in
  `bao_tls_use_static` for `__i386__`.
  - All five helpers were regenerated in the CI image
    (`bao-ci-cross`, same GCC 14.2.0). The arm64, amd64, loong64 and
    ppc64le `runtime.bin` files are byte-identical.
- `internal/cli`:
  - memfd_create is syscall 356 on 386.
  - The loader reads the link map's `l_ld` at 2 words, which is
    `*linkMap+8` on 386; it was a hard-coded 16.
- Tests:
  - `TestStaticTLSStub` decodes the ELF32 REL stub.
  - `linux386` and `linux386static` generated packages join the code-shape
    and large-package compile tests.
  - New `TestStaticTLSLinkMapWord`.
- docs/linux.md: the 386 profile no longer rejects static TLS; the "386 TLS"
  subsection describes it.

Verification (aarch64 host, `bao-ci-cross` from stage 5, glibc 2.41, QEMU
10.0.13, Go 1.26.11 purego consumers; emulated execution only):
- The stage 3 thread-wave fixture, copied to `.work/w386-s6/fixture/`:
  GNU2, GD and `-fno-plt` GD builds plus a TLS pointer initializer, with
  3 waves of 32 exiting threads, destructor sums, a fork child and
  finalization to live=0.
  - With `-linux-static-tls`: static=true for all three, every check
    passing at GOMAXPROCS 1 and 4, under QEMU's default and `max` CPU
    models.
  - With `-DBIG=16384` (a 49280-byte template): static=false (fallback),
    all checks passing. The same build with
    `GLIBC_TUNABLES=glibc.rtld.optional_static_tls=65536`: static=true,
    all checks passing.
  - Without the flag: static=false, all checks passing.
- Negative control: a bao whose stub uses `R_386_TLS_TPOFF32` (the
  positive, backward offset) still loads static TLS, but reads wrong
  memory: "tls pointer initializer: (null)/7/5 env=1 threads=-8" at both
  GOMAXPROCS values.
- The stage 3 register probe passed 8 of 8 with the regenerated helper.
- Byte identity: `.work/w386-s1/gen.sh` output for the four 64-bit targets
  is identical to main (81e16e9).
- `go vet ./...` and `GOARCH=386 go vet ./...` are clean, and
  `go test -count=1 ./...` passes.

Not measured: the exact size limit of i386's default spare static TLS.

Scratch: `.work/w386-s6/`.

## 2026-12-09: linux/386 stage 7: shared-object input

Problem: the last stage of the linux/386 plan. `toolchain.Detect` refused
i386 shared objects ("shared-object input is not yet supported on
linux/386"), and `delink` accepted only ELF64 with RELA tables and 8-byte
slots.

Change:
- `linuxelf/sharedobject.go`:
  - `delink` accepts ELF32 for EM_386 and ELF64 otherwise. It reads e_flags
    at the class's offset and uses the word size for slots, slot alignment,
    TLS module words, TLS initializer pointers, `.init_array` and
    `.fini_array` entries and the base-check offset.
  - Each machine has one relocation format: `DT_REL` (entry size 8) on
    i386, `DT_RELA` on the others. The other format's tag is rejected, and
    `DT_PLTREL` must match. `DT_RELR` uses word-sized entries, and an ELF32
    bitmap covers 31 words.
  - `implicitAddend` reads REL addends as glibc's i386 ld.so does.
    `GLOB_DAT`, `JUMP_SLOT` (whose slot holds a lazy PLT address) and
    `TLS_DTPMOD32` ignore the slot, and `TLS_DESC` reads its second word.
    The read happens after the slot is checked to be in a writable segment.
  - `soArches[EM_386]`: RELATIVE, 32, GLOB_DAT, JUMP_SLOT, DTPMOD32 and
    DTPOFF32 (resolver), TLS_DESC (thunk), TPOFF and TPOFF32 (initial-exec,
    rejected), IRELATIVE and COPY (rejected).
  - An import of the Sun-dialect `__tls_get_addr` is rejected. Only
    `___tls_get_addr` is redirected to Bao's regparm(1) resolver on i386,
    so the Sun form would reach glibc with a zeroed module ID.
  - DT_INIT and array targets need no 4-byte alignment on i386; the check
    is unchanged on the other machines.
- `toolchain/target.go`: Detect maps an ELF32 EM_386 ET_DYN to linux/386
  and refuses an ELF64 one.
- No change was needed downstream. `bindI386` already treated the image's
  `R_386_32` against imports as base-relative fixups (stage 2), and
  `lowerImageTLS` writes word-sized offsets (stage 1).
- Tests:
  - The synthetic shared-object builder now writes ELF32/REL, putting
    addends in slots.
  - `TestDelinkSharedObject` runs for EM_386.
  - New: `TestDelinkI386ImplicitAddends` (lazy JUMP_SLOT, GD pair,
    descriptor argument word, RELR with a 31-bit bitmap stride),
    `TestDelinkI386Rejects`, `TestSharedObjectI386Lowering`, and an
    i386 shared-object case in `TestDetectI386ELF32`.
  - Mutation check: a 63-bit RELR stride and honouring the JUMP_SLOT slot
    each fail `TestDelinkI386ImplicitAddends`.
- README and docs/linux.md: linux/386 is listed as Experimental, with shared
  objects. The shared-object section has the i386 TLS row, the REL addend
  rules and the i386 page-size default.

Verification (aarch64 host, `bao-ci-cross` from stage 5: Debian GCC 14.2.0,
GNU ld 2.44, glibc 2.41, QEMU 10.0.13. Bao was built with Go 1.27.4 for
linux/arm64; consumers were built with Go 1.26.11, CGO_ENABLED=0 GOARCH=386.
Emulated execution only.)
- Fixture: the so-cross library (lib.c, cxx.cc), glue.c and control.c from
  the 2026-11-14 entry, built `-O2 -fPIC -pthread`. The driver is
  `.work/w386-s7/run.sh .work/w386-s7/bao .work/w386-s7/final <variants>`,
  translating with `-linux-shared-object libfix.so -symbol glue_call
  -symbol lib_threads`.
- Seven variants:
  - `gd` (`-z relro -z now`): 2 DTPMOD32 and 2 DTPOFF32.
  - `gnu2`: 2 TLS_DESC, which GNU ld puts in `DT_JMPREL`.
  - `gd-lazy` and `gnu2-lazy`: `-z lazy`.
  - `gd-relr`: `-z pack-relative-relocs`, giving a 12-byte RELR table in
    place of the 8 RELATIVE.
  - `gd-static` and `gnu2-static`: Bao's `-linux-static-tls`.
- Results: every variant printed the native control's `ops=35
  format=hello/7/5 env=1 threads=85 throw=24 glue=22 ctor=42`, then
  `fini=99 exports=7`. That held on 3 runs each at GOMAXPROCS 1 and 4,
  under QEMU's default and `max` CPU models: 84 of 84 runs.
  - The consumer also printed `TLSStatic()`: true for the two `-static`
    variants and false for the rest.
  - The library was 81948 to 82020 bytes as one image, with pages up to
    8 KiB.
- The whole-input form (`bao build -target linux/386 ... libfix.so`, with
  the consumer reaching everything through `SharedObjectExport`) passed at
  GOMAXPROCS 1 and 4 for the gd and gnu2 libraries (`.work/w386-s7/whole.sh`).
- Negative controls:
  - A library built `-fno-pic` has `DT_TEXTREL` and `DF_STATIC_TLS`; the
    producer rejects it ("shared object uses DT_TEXTREL").
  - A Bao that takes JUMP_SLOT addends from the slot built a consumer
    that hit SIGSEGV inside its first call into the library, on all 12
    `gd` runs (`.work/w386-s7/bao-slotaddend`).
- Byte identity (`.work/w386-s7/ident.sh`): the existing amd64 GD and GNU2,
  loong64 and ppc64le `libfix.so` files, with glue and whole, and the arm64
  `.work/so-e2e/libfix.so` whole, all translate to the same files as Bao at
  37a6648. The only differences are `bao-build.json`'s `+dirty` version
  suffix and its temporary directory names.
- `go vet ./...` and `GOARCH=386 go vet` of linuxelf, toolchain and
  internal/cli are clean, and `go test ./...` passes.

Not run:
- Native i386 hardware.
- Real i386 libraries other than the fixture.
- An lld-linked i386 library.
- The Sun dialect end to end; GCC does not emit it, so only the unit test
  covers its rejection.
- CI has no shared-object end-to-end leg on any Linux target; the e2e
  scripts are local.

Scratch: `.work/w386-s7/`.

## 2026-12-09: linux/386 shared objects with real Debian libraries

Problem: the user asked for the linux/386 shared-object path (stage 7) to be
tested with a real-world i386 library. Stage 7 had only the so-cross
fixture. python-build-standalone, the arm64 entry's libpython source, ships
no i686 Linux builds (its 20261201 and 20261110 releases have i686 only for
Windows).

Setup:
- Libraries: Debian trixie i386 packages from the cross image's pinned
  snapshot (snapshot.debian.org 20261108T000000Z), fetched with `apt-get
  download` into `.work/w386-real/debs`:
  - libpython3.13 3.13.5-2+deb13u5: `libpython3.13.so.1.0`, sha256
    fa4233f75b4fea62..., 7.4 MB. It is not BIND_NOW, with relocations
    15854 RELATIVE, 4414 `R_386_32`, 229 GLOB_DAT, 486 JUMP_SLOT and 5
    TLS_DTPMOD32. Its 5 TLS offsets are local and GNU ld wrote them into
    the GOT, so there is no DTPOFF32. It needs libm, libz, libexpat, libc
    and ld-linux.so.2, and imports exp, log and pow at GLIBC_2.29.
  - libsqlite3-0 3.46.1-7+deb13u2: `libsqlite3.so.0.8.6`, sha256
    aa8c1f86b814191d..., BIND_NOW. Relocations: 1461 RELATIVE, 326
    `R_386_32`, 54 GLOB_DAT and 1277 JUMP_SLOT; no TLS.
- Sysroot: `bao-ci-cross`'s `/usr/i686-linux-gnu` copied to
  `.work/w386-real/sysroot`, plus the Debian libz, libexpat and libsqlite3.
- Bao: built from main a787ce5 with Go 1.27.4 for linux/arm64.
- Translation: `bao build -target linux/386 -sysroot sysroot
  -linux-system-library libz.so.1 -linux-system-library libexpat.so.1
  -package py -o pkg libpython3.13.so.1.0`. It reported 531 imports, 1708
  exports and one 7673476-byte image with pages up to 64 KiB. For sqlite:
  100 imports, 1427 exports and a 1841508-byte image.
- Consumers: Go 1.26.11, CGO_ENABLED=0 GOARCH=386, calling exports through
  purego. All runs were under qemu-i386 10.0.13 in `bao-ci-cross` on the
  aarch64 host, so this is emulated execution only.

libpython (`.work/w386-real/run.sh`):
- The consumer calls `Py_Initialize`, `PyRun_SimpleString(smoke.py)` and
  `Py_FinalizeEx`.
- smoke.py covers zlib, five hash algorithms, libm through math and cmath,
  big integers, json, re, ElementTree and pyexpat, pickle, csv, random,
  unicodedata, datetime, struct and array, a socketpair with select, 16
  threads with `threading.local`, a traceback and gc. It prints a sha256
  digest of its output.
- It avoids `lib-dynload` extensions. Those need libpython's symbols in the
  executable's dynamic table, which Bao does not provide (docs/linux.md).
  decimal, fractions and statistics import `_contextvars` and so are left
  out; the first run failed with `undefined symbol: PyContextVar_Type`.
- The control is Debian's i386 `python3.13 -I smoke.py` under the same
  QEMU. Bao's output differed from it only in `math.exp(1.5)` and
  `math.pow(2.5, 3.7)`, by one unit in the last place.
  - Cause: Go's 386 runtime runs `FLDCW runtime·controlWord64` (0x23f,
    53-bit precision) in `asminit` on every thread, while a Linux process
    starts in 64-bit extended precision. The i386 libm's x87 code rounds
    differently under each.
  - The same control with an `LD_PRELOAD` constructor that loads 0x23f
    (`fpu53.c`) printed exactly Bao's values.
- Result: all 12 Bao runs (3 each at GOMAXPROCS 1 and 4, under QEMU's
  default and `max` CPU models) returned 0 from both calls. Their output was
  byte-identical to that FPU-matched control (digest 8e16a89fb96c9c98...).
- Two corrections to the smoke script along the way, both test issues and
  not Bao faults:
  - Embedded `Py_Initialize` keeps ASCII stdout under the C locale while
    the `python3.13` command coerces it to UTF-8, so the script writes
    UTF-8 bytes itself.
  - A gc check depended on when automatic collection ran after
    differently sized startups, so automatic collection is disabled around
    it.

sqlite (`.work/w386-real/sq-run.sh`):
- The consumer runs query.sql statement by statement with
  `sqlite3_prepare_v2` and prints rows as list mode does.
  - query.sql: a 200000-row recursive CTE, a 5000-row table with an index,
    BETWEEN ranges, JSON functions, Unicode string functions, GROUP BY and
    a window function.
  - Then 8 goroutines, each locked to its own OS thread, repeat the
    script on private connections and compare.
- The control is Debian's i386 `sqlite3 -batch :memory: < query.sql`, using
  the same `libsqlite3.so.0` plus libreadline and libtinfo from the snapshot.
- Result: all 12 runs printed output byte-identical to the control (19
  lines), with 0 mismatches across the 8 threads and
  `sqlite3_threadsafe()=1`.
- A first version of the consumer passed `&db` and `&stmt` as plain
  uintptrs through a wrapper without `//go:uintptrescapes`. New goroutines'
  stacks grew under the calls, and sqlite3_open wrote to stale addresses.
  The consumer now keeps everything C touches in `sqlite3_malloc` memory.
  This was a consumer bug, not a Bao one.

Negative control: libpython translated by stage 7's
`.work/w386-s7/bao-slotaddend`, which takes JUMP_SLOT addends from the
slot, hit SIGSEGV on 3 of 3 runs.

Docs: the docs/linux.md 386 profile notes the x87 precision difference.

Not run: native i386 hardware, an lld-linked library, and libpython's
extension modules.

Scratch: `.work/w386-real/`.

## 2026-12-17: Go 1.27 keeps the runtime's `_cgo_init` over Bao's DUPOK slots

Problem. An external agent built a large Rust library into a Go program
through Bao and left a hand-off (findings 1 to 6). Finding 1: with Go 1.27,
generated packages stop at startup with `fatal error: cgocall unavailable`
when runtime/cgo is not linked, and run without Bao's thunk when it is. The
earlier entries at 4262 (the DUPOK slot design) and 6991 (Go 1.27.4 consumers
fail at init, put down to an unsupported toolchain) recorded the symptom
without the cause. The 4295 note that the DUPOK size rule "could change" is
what happened.

Cause. `(*loadState).addSym` in `cmd/link/internal/loader/loader.go`
resolves duplicate named symbols:
- Go 1.26.11: a new DUPOK symbol replaces the old one if it is larger,
  whatever the old one is; an old DUPOK symbol beats a new non-DUPOK one.
- Go 1.27.4 and 1.27.5: a new DUPOK symbol replaces the old one only if the
  old one is DUPOK too, and a new non-DUPOK symbol replaces an old DUPOK one.
  So a DUPOK symbol always loses to a non-DUPOK one, in either load order.
The runtime's 8-byte `_cgo_init` and syscall's `cgo_libc_*` placeholders
(BSS) and runtime/cgo's definitions (DATA) are not DUPOK. Two non-DUPOK
symbols fall to the DATA/BSS rule, which is the same in both versions: DATA
beats BSS, and DATA against DATA is a link error. No single definition can
beat the BSS placeholder and also yield to runtime/cgo. ELF host-object
definitions do not help: a weak one may only duplicate another host object,
and against Go DATA the loader stops with "unexpected non-empty interior
symbol", as recorded at 4256. When runtime/cgo is linked the thunk only
stores runtime/cgo's own values and jumps to its `x_cgo_init`, so letting
runtime/cgo win gives the same state.

Decision. Build constraints choose the slot definitions (the user chose the
third case's behavior over a runtime check or refusing Go 1.27 with cgo):
- `!cgo` (`bao_bootstrap_hooks_nocgo_<goos>_<arch>.s`): plain `NOPTR` DATA
  slots. runtime/cgo is not linked, and DATA beats the runtime's BSS under
  both rules.
- `cgo && !go1.27` (`bao_bootstrap_hooks_cgo_<goos>_<arch>.s`): today's
  `DUPOK|NOPTR` slots, unchanged.
- `cgo && go1.27` (`bao_bootstrap_hooks_cgo_go127_<goos>.go`): no slots, and
  `import _ "runtime/cgo"`. The cost: on Go 1.27 every cgo-enabled build needs
  `-ldflags=-linkmode=internal` (runtime/cgo plus a non-standard host object
  selects external linking, which fails with `unwindAddresses: relocation
  target ... not defined`) and a C compiler for runtime/cgo.
The thunk stays in `bao_bootstrap_hooks_<goos>_<arch>.s`. The CLI hint, the
NOTICE, README's consumer section and the docs/linux.md 386 note say this.
Two bundled bootstraps already failed at link time, so plain DATA slots
change nothing there. `bao verify` builds with cgo disabled and takes the
`!cgo` path.

Tests. `bindings/hooks_link_test.go` (`TestBootstrapHooksLinkAndRun`) emits
the bootstrap, links a program with the host go command and runs it. It
checks `_cgo_init`'s size and type and whether `bao_cgo_init_thunk` is linked
(`go tool nm -size`), and calls `syscall.Setuid(Getuid())` on Linux. It runs
`CGO_ENABLED=0` always, and with a C compiler also cgo-enabled builds (Go
1.26: default and internal link, thunk expected; Go 1.27: internal link,
runtime/cgo's 8-byte `_cgo_init` expected). `ci/cgo-linux.sh` checks thunk
linkage the same way; from Go 1.27 its no-dependency build expects the
default link to fail and uses `-linkmode=internal`.

Verification. Host: Linux 7.0.0 aarch64, Ubuntu GCC 13.3.0, GNU ld 2.42,
glibc 2.39. Bao built with Go 1.27.4. Consumers: Go 1.26.11 and 1.27.5 from
the module cache's toolchain modules and the host 1.27.4, with `GOROOT`
unset (mise exports it). Everything ran natively on linux/arm64; nothing
ran on amd64, 386, loong64, ppc64le or Darwin.
- Reproduction before the change (`.work/dupok-arm64/run.sh`, the hand-off's
  `startup.sh` for linux/arm64, Bao at 77396ac): with 1.27.4 and 1.27.5,
  `CGO_ENABLED=0` and `CGO_ENABLED=1` without a cgo package stopped with
  `cgocall unavailable` (`_cgo_init` 8 B, no thunk); with a cgo package and
  internal linking the program printed the right result with runtime/cgo's
  8-byte `_cgo_init` and no thunk. 1.26.11 worked in all three (16 D,
  thunk). Removing `DUPOK` fixed the cases without runtime/cgo and broke
  the cgo package case on both versions with `duplicated definition of symbol
  _cgo_init`.
- After the change (`.work/dupok-arm64/matrix.sh`, log `m2.log`; one C `add`
  through `bao build -bindings dwarf`, a program printing `Add(2, 3)` and
  `Setuid(Getuid())`):

  | Consumer | Go 1.26.11 | Go 1.27.4 and 1.27.5 |
  | --- | --- | --- |
  | `CGO_ENABLED=0` | 5, nil; 16 D; thunk | 5, nil; 16 D; thunk |
  | `CGO_ENABLED=1`, default link | 5, nil; 16 D; thunk | link fails (external) |
  | `CGO_ENABLED=1`, internal link | 5, nil; 16 D; thunk | 5, nil; 8 D (runtime/cgo); no thunk |
  | cgo package, internal link | cgo 3, 5, nil; 16 D; thunk | cgo 3, 5, nil; 8 D; no thunk |

- `go test -run TestBootstrapHooksLinkAndRun ./bindings` passed with
  1.26.11 (nocgo, cgo, cgo-internal), 1.27.4 and 1.27.5 (nocgo, cgo).
  Negative control: the same test on an origin/main worktree passed with
  1.26.11 and failed with 1.27.4 and 1.27.5 (`_cgo_init "8 B", thunk linked
  false`) in both subtests. Those broken programs still ran and printed
  `linked true <nil>` because nothing called through cgocall, so the symbol
  check, not the run, is what catches the fault.
- `ci/cgo-linux.sh` (TLS, scheduler and scalar fixture, GOMAXPROCS 1 and 4)
  passed with 1.26.11, 1.27.4 and 1.27.5 on PATH, with Bao built by the
  same toolchain.
- `go vet ./...` and `go test -count=1 ./...` passed with 1.26.11 and with
  1.27.4 (13 packages with tests each). Bazel was not run.

Remaining. Darwin, amd64 (the hand-off's target), 386, loong64 and ppc64le
were not run with Go 1.27; the generator change is the same for each, and
the 386 slots are 8 bytes. Hand-off findings 2 to 6 (unwind table keeps all
native code, two `.eh_frame` sections, section limit message, findfunc
bucket density only warned, `.note.gnu.property`) are not addressed here.

Scratch: `.work/dupok-arm64/`.

## 2026-12-17: Two `.eh_frame` sections in one Linux object

Problem. Finding 3 of the same hand-off as the previous entry. `ld -r` with a
linker script that does not name `.eh_frame` kept two sections of that name:
LLVM's `SHT_X86_64_UNWIND` one from a Rust staticlib and GCC's PROGBITS one
from `libgcc_eh.a`. `bao translate` accepted the object, and `go build` then
failed with `loadelf: ... duplicate symbol reference: bao_elf_<id>_unwind_0
in both ...0.3.eh_frame and ...0.4.eh_frame`, followed by
`constructorsAddresses: relocation target bao_elf_<id>_ctors_0_8 not
defined`. The second error is a consequence: the `.syso` failed to load.

Cause and change. `linuxelf/translate.go` named each unwind table
`<ns>unwind_<object>`, so two `.eh_frame` sections in one object got one
symbol and were listed twice. Tables are now named
`<ns>unwind_<object>_<section>`, as `ctors` and `finis` already were, and
each section is registered as its own table. Nothing else referred to the old
names. docs/linux.md's implementation notes say that each allocated
`.eh_frame` section is registered.

Test. `linuxelf/unwind_sections_test.go` (`TestTwoUnwindSectionsInOneObject`)
encodes an object for the host machine with two `.eh_frame` sections (on
amd64 the first is `SHT_X86_64_UNWIND`), translates it against the host
sysroot `/` and requires distinct table symbols for both. It skips on
hosts other than linux/amd64 and linux/arm64. Negative control: with the old
naming restored, it failed with `unwind table symbol ..._unwind_0 registered
twice`.

Verification. Host: Linux 7.0.0 aarch64. Bao built with Go 1.27.4 from
`go127-cgo-hooks` plus this change; "before" is the same tree without it.
Consumers used Go 1.26.11 with `CGO_ENABLED=0`.
- linux/arm64, native (`.work/ehframe2/run.sh`; Ubuntu GCC 13.3.0, GNU ld
  2.42). `a.c` (`bao_run`, `bao_middle`) and `b.c` (`bao_depth`, which counts
  frames with `_Unwind_Backtrace`), `-O2 -fPIC -fasynchronous-unwind-tables`,
  combined by `ld -r` with a script that puts each object's `.eh_frame` in
  its own output section, then `objcopy --rename-section
  .eh_frame_b=.eh_frame` (two.o). The control is a plain `ld -r` (one.o).
  - Before: one.o printed 307 (3 native frames walked); two.o failed `go
    build` with the duplicate symbol reference.
  - After: two.o printed 307.
  - Negative controls, editing the generated table list: without b.c's
    table the program printed 107, without a.c's 207. Each table carries one
    of the walked frames.
- linux/amd64, emulated (`.work/ehframe2/amd64.sh` in bao-cpp-cross:20261108:
  rustc 1.99.1 `x86_64-unknown-linux-gnu`, x86_64-linux-gnu GCC 14.2.0 and
  ld, glibc 2.41 sysroot `/usr/x86_64-linux-gnu`, qemu-x86_64; the host's
  arm64 Go 1.26.11 and Bao mounted in). The hand-off's `ehframe.sh` inputs,
  except that `tiny_add` panics for a negative argument inside
  `catch_unwind`. The program prints `Add(2, 3)` and `Add(-1, 3)`.
  - Before: two.o reproduced both `go build` errors above; one.o (script
    with `KEEP(*(.eh_frame .eh_frame.*))`, one `X86_64_UNWIND` section)
    printed `5 -1`.
  - After: two.o printed `5 -1` at GOMAXPROCS 1 and 4, the panic caught.
  - Negative controls (`neg-amd64.sh`, `drop.py`): without Rust's table
    (0x19c38 bytes) the panic aborted with `fatal runtime error: failed to
    initiate panic, error 5`; without libgcc_eh's (0xf4c bytes) it aborted
    with SIGABRT.
- `go vet ./...` and `go test -count=1 ./...` passed with Go 1.26.11 and
  1.27.4 (13 packages with tests each). Bazel was not run.

Not run: loong64, ppc64le and 386, and native amd64 hardware. Shared-object
input keeps its single `unwind_so` table and is unchanged.

Scratch: `.work/ehframe2/`.

## 2026-12-17: Fail `bao build` when Go's findfunc table could overflow

Problem. Finding 5 of the same hand-off. With 1,200 empty functions in one
`.text`, `bao build -v` printed `functions WARN bucket density 1230 / 256
predicted` and wrote the package; `go build` then stopped with `too many
functions in a findfunc bucket!`. Without `-v` nothing was printed. The
warning's model was also wrong in the other direction: one function per
section (`-ffunction-sections`) predicted 2046 and links fine.

How Go counts (cmd/link 1.26.11 and 1.27.4, verified in source and by nm):
- `pcln.go` `findfunctab`: 4 KiB buckets from the start of text, 16
  sub-buckets each; a sub-bucket stores a one-byte index relative to the
  function covering the bucket start. Only sub-bucket starts are checked, so
  the link fails when 256 or more functions start in (B, B+3840].
- `loadelf`: every FUNC, OBJECT or NOTYPE symbol in a host-object text section
  is a function (`emitPcln` skips the section symbol when it has any; a
  section with none is one function). ARM mapping symbols are dropped, loong64
  `.L*` labels are kept out of the table.
- `data.go`: each host text section is aligned to max(its alignment,
  funcAlign): 32 on amd64, 16 on arm64, loong64, ppc64le and 386. So one
  function per section never exceeds 240 per bucket.
- `loader.AssignTextSymbolOrder` starts textp with reachable host-object text:
  with `CGO_ENABLED=0` the package's text starts at `runtime.text` (bucket 0)
  on arm64 and amd64, Go 1.26.11 and 1.27.4, and Go functions follow it. With
  a cgo package, its C text came first (`app/c(.text)` at 0x11000).

Decision (the user chose an accurate check that fails over thinning names or
promoting the old warning). `internal/cli/findfunc.go` lays out the
generated ELF `.syso` files as cmd/link would and fails `build` and
`translate` (before publishing, with or without `-v`) when, for any bucket
start that is a multiple of funcAlign, more than 255 functions start in (B,
B+3840]. A bucket reaching past the package's text also counts neighbors:
one per funcAlign bytes, at most 63 (the shared-object path's reserve, 255 -
192). Darwin packages ship ELF `.syso` and use the same model; Windows COFF
keeps the old warning. The error names the window's file, section and first
and last symbols and gives the remedies (`-ffunction-sections` and no `ld -r`
script that merges `.text.*`, or `-falign-functions=32` /
`-C llvm-args=-align-all-functions=5`). `-v` and `-report` show it as a
`functions` FAIL with finding `BAO-GO-FINDFUNC` and the symbols as evidence;
for packages that pass, `-v` prints the modeled count and headroom.
docs/config.md describes the check.

Tests (`internal/cli/findfunc_test.go`, with a small ELF64 writer): loader
rules (aliases, `$x`, a section without symbols, alignment), the densest
window (one per slot gives 240; a dense run split by phase 0 is still found;
neighbors capped at the edge), and `checkFindfunc` over two `.syso` files
(and no check for a windows target).

Verification. Host: Linux 7.0.0 aarch64, Ubuntu GCC 13.3.0, GNU as/ld 2.42.
Bao built with Go 1.27.4 on `linux-two-eh-frames` (before) and with this
change; consumers Go 1.26.11, native linux/arm64 (`.work/findfunc/try.sh`).

| Input | Before: bao / go build | After: bao |
| --- | --- | --- |
| tiny.o, 1,200 empty C functions, `-falign-functions=1` | WARN under -v / findfunc error | FAIL, 960 native |
| stat.o, the same as static functions | WARN / findfunc error | FAIL, 960 native |
| tiny32.o, `-falign-functions=32` | OK / links, prints 5 | OK, 152 (120 native plus neighbors) |
| tinysec.o, `-ffunction-sections` | WARN 2046 / links, prints 5 | OK, 241 |

Threshold (`threshold.sh`: N four-byte assembly functions in one `.text`,
the package made without the check and linked with `CGO_ENABLED=0` and with
a cgo package linked internally): `go build` linked up to N=225 and failed
from N=228 in both (257 to 260 at bucket 0, sub-bucket 14 or 15). The
check passes up to N=160 and fails from N=170 (194 native in the window plus
63 neighbors). N=170 to 225 is the margin the neighbor reserve costs; the
measured Go neighbors were 15 (1.26.11) and 13 (1.27.4) functions in the
3840 bytes after the native text.

Realistic input: the amd64 Rust std staticlib from the previous entry,
merged by the hand-off's `ld -r` script, reports 107 / 255 and still prints
`5 -1` under qemu-x86_64. `ci/cgo-linux.sh` passed with Go 1.26.11. `go vet
./...` and `go test -count=1 ./...` passed with Go 1.26.11 and 1.27.4 (13
packages with tests each). Bazel was not run.

Limits. The neighbor reserve is a heuristic: dense C code from a user's own
cgo package placed before the package is not bounded by it. The layout
assumes the generated `.syso` files are placed consecutively in name order
and ignores dead-code removal, which only lowers counts. Not run: Darwin,
loong64, ppc64le, 386, amd64 consumers of a failing package.

Scratch: `.work/findfunc/`.

## 2026-12-17: Drop unused sections of a Linux relocatable input

Problem. Finding 2 of the external hand-off (bao on a large Rust library,
linux/amd64): Go's linker drops an unreferenced host-object section, but the
`.eh_frame` table Bao registers is one symbol whose relocations reach every
function, so nothing in a translated object was ever dropped. The hand-off's
`unused.sh` (one used function and one unused 8 MiB function) gave a 10.1 MB
program from one function per section, 1.65 MB only after
`ld -r --gc-sections -u add` before Bao.

Change. `linuxelf/unused.go` `dropUnusedSections` runs in
`TranslateWithOptions` right after parsing a relocatable input, before TLS
lowering, binding and table registration, so dropped code adds no imports,
fixups or unwind entries. Roots: the sections defining the exports, the names
Bao's runtime image references (its undefined globals) and a bundled
`__register_frame`; `.init_array`, `.fini_array`, `.preinit_array`, `.ctors`,
`.dtors`, `.init`, `.fini`; `SHF_GNU_RETAIN`; allocated sections of any type
other than `PROGBITS` and `NOBITS` (left for the later checks to reject).
Relocations from live sections mark their targets, by section index or, for an
undefined reference, by the input's global definition of the name. Each
`.eh_frame` is split into CIEs and FDEs; an FDE belongs to the section its
`pc_begin` relocation names and becomes live with it, keeping its CIE and
whatever either refers to (LSDA, personality). Dead FDEs are removed, CIE
pointers recomputed, relocations and symbols in the table moved (AArch64 GCC
puts `$d` mapping symbols there), and a table nothing else describes is dropped.
A table that cannot be parsed, or that anything outside its own entries refers
to, is kept whole. Dropped sections become empty non-allocated sections and the
symbols in them null section symbols, so indices stay valid and Go's ELF loader
neither loads them nor rejects a named symbol in an unloaded section. Shared-
object inputs (and relocatable glue merged with one) are not collected:
a delinked library resolved most references without relocations. The plan and
bao-manifest.json record `unused_sections_dropped` and `unused_bytes_dropped`.
There is no opt-out flag.

The first version broke the `linux` and `bindings` suites on arm64 with
`native symbol outside section: $d`: the rewritten table was shorter than
the offsets of its mapping symbols. Fixed as above, with a unit test.

Tests: `TestDropUnusedSections` (exports and a by-name call as roots,
`.init_array` keeping a constructor, an LSDA dropped with its FDE, the
rewritten table's size, CIE pointer, relocations and `$d` symbols, a by-name
root keeping everything, a table referred to from code kept whole).
`TestTwoUnwindSectionsInOneObject` now gives each table a real FDE for the
exported function; a CIE-only table is dropped.

Verification. Host: Linux 7.0.0 aarch64, Ubuntu GCC 13.3.0, GNU ld 2.42; bao
built with Go 1.27.4 from `findfunc-density` (9cf16d2, before) and with this
change; consumers Go 1.26.11 with `-ldflags="-s -w"`.

The hand-off's `unused.sh` natively on linux/arm64 (no `-fcf-protection`;
`.work/unused/unused.sh`), program bytes, all print 5:

| Input | Before | After |
| --- | --- | --- |
| a. one function per section | 10,092,809 | 1,638,665 |
| b. merged by an `ld -r` script | 10,092,809 | 10,092,809 |
| c. `ld -r --gc-sections -u add` | 1,638,665 | 1,638,665 |
| d. a without asynchronous unwind tables | 10,092,809 | 1,638,665 |

On arm64 GCC still emits `.eh_frame` with `-fno-asynchronous-unwind-tables`, so
d was not dropped before either, unlike the hand-off's amd64 run.

linux/amd64 under qemu-x86_64 10.0.13 in `bao-cpp-cross:20261108` (rustc
1.99.1, GNU ld 2.44; `.work/unused/rust/gc.sh`): a Rust staticlib whose
`tiny_add` panics inside `catch_unwind`, plus `libgcc_eh.a`, combined by
`ld -r --whole-archive`, then `bao translate`:

| Combination | Sections | Before | After | Prints |
| --- | --- | --- | --- | --- |
| apart (no script) | 9,671 | 3,248,393 | 2,101,513 (5,470 sections, 636,712 bytes dropped) | `5 -1` at GOMAXPROCS 1 and 4 |
| merged by the hand-off's script | 44 | 3,227,913 | 3,227,913 | `5 -1` |
| `ld -r --gc-sections -u tiny_add` | 1,782 | 2,089,225 | 2,089,225 | `5 -1` |

Bao's collection comes within 12 KiB of GNU ld's: kept text 255,309 against
254,716 bytes, `.eh_frame` 23,844 against 23,656, `.gcc_except_table` equal;
most of the rest is `.rodata` strings that ld merges (37,329 against 30,785).
The caught panic shows that the rewritten tables unwind.

The `linux-arm64` CI job's suites, run without Bazel by
`.work/unused/suites.sh` (`go run ./cmd/bao-verify` with Go 1.26.11, the
fixed bao, images `bao-ci-cpp`, `bao-ci-cpp-clang` and `bao-ci-cross` rebuilt
from the current Dockerfiles), all passed: C++ with g++ and clang++ on arm64;
`linux` runtime and `bindings` on arm64; `linux-cross` runtime, `bindings` and
C++ with both compilers on loong64, ppc64le and 386; `static` on arm64,
amd64, loong64, ppc64le and 386 (non-arm64 under the image's QEMU). The
collection was exercised: the runtime suites' manifests dropped 9,004 to
10,560 sections, the static suites 11,520 to 23,892, the bindings suites
2,232 to 5,259 and the g++ C++ suites 28 to 30. The clang++ C++ fixtures are
not built with function sections and dropped none. Native linux/amd64 (the
`linux-amd64` job), Darwin and Windows suites were not run; Bazel was not run.
`go vet ./...` and `go test -count=1 ./...` passed with Go 1.26.11 and 1.27.4.

Limits. The section is the unit: merged text (the hand-off's IMBH script, or
C without `-ffunction-sections`) keeps everything, as before. `__start_`/
`__stop_` section references, which Bao does not resolve today, would not
keep their sections. Bao does not merge duplicate strings as ld does.

Scratch: `.work/unused/`.

## 2026-12-18: Linux inputs with more than 65,279 sections

Problem. Finding 4 of the external hand-off: IMBH's archive has 645,692
sections, because Rust puts each function in a section of its own. Go's ELF
loader reads `e_shnum` as written (no extended numbering), so an object needs
fewer than `SHN_LORESERVE` (65,280) sections, and Bao refused any such input
in `parse`. The message named neither the count nor the limit and came from
the first pass that parsed the object: `strip embedded LLVM bitcode:
unsupported ELF program headers or extended section indices`. Only `-v`
showed `limits FAIL sections 66,021 / 65,279`. The hand-off worked around it
with an `ld -r` script that merges `.text.*`, `.rodata.*` and so on.

Decision (asked): accept such inputs instead of only improving the message.

Change.
- `symbol.sect` is now 32 bits. Reserved indices (`SHN_ABS`, `SHN_COMMON`)
  move to `0xffff0000 | index` (`shnAbs`, `shnCommon`, `shnLoReserve`), so a
  real index from 0xff00 up cannot be mistaken for one.
- `parse` accepts extended numbering (debug/elf reads it) and takes each
  `SHN_XINDEX` symbol's section from `SHT_SYMTAB_SHNDX`. `encode` writes
  extended numbering when needed (count in section 0's `sh_size`, `.shstrtab`
  index in its `sh_link`, a `.symtab_shndx` table), so the bitcode and debug
  strippers can pass large objects on.
- New `linuxelf/merge.go` `reduceSections` runs after `dropUnusedSections` in
  `TranslateWithOptions` when the object encode would write exceeds 65,279
  less a margin of 64. It first removes the sections encode only keeps as
  placeholders (relocation and symbol tables, groups, emptied sections) and
  renumbers. If that is not enough, it merges allocated `PROGBITS`/`NOBITS`
  sections of one class (`.text`, `.rodata`, `.data.rel.ro`, `.data`, `.bss`,
  `.tdata`, `.tbss`, `.gcc_except_table`, by name prefix), type and flags (less
  `SHF_MERGE`, `SHF_STRINGS`, `SHF_GROUP`, `SHF_GNU_RETAIN`) into the first, each
  at its alignment, code at least at Go's funcAlign (32 amd64, 16 elsewhere) so
  findfunc density is what separate sections would give. Symbols move with their
  section. Go's loader ignores a section symbol's value, so relocations against
  a merged section's section symbol are redirected to the combined section's
  with the offset added to the addend. `.eh_frame`, init/fini tables and other
  names are not merged.
- Still too many sections, at reduction or at the final encode, is a
  `SectionLimitError` naming the input and output counts and the `ld -r`
  remedy. The plan and manifest record `merged_sections`.
- Diagnostics: for a Linux ELF input over the limit, `limits` is OK with
  "translation drops unused sections and merges the rest", and after
  generation a second `limits` line checks the package's largest object. A
  `SectionLimitError` is a `limits` FAIL with `BAO-ELF-SECTIONS`.

The first large Rust run failed in the debug stripper with `ELF symbol 111256
has an extended section index but no SHT_SYMTAB_SHNDX entry`: encode skipped
the table entry of symbols with a reserved index, shifting the rest. Fixed;
`TestExtendedSectionNumbering` now puts an `SHN_ABS` symbol first and fails
without the fix.

Tests (`linuxelf/merge_test.go`, 66,000-section images): extended numbering
round trip through encode, debug/elf and parse; merging (one `.text` with
16-byte spacing, function symbols moved, section-symbol relocations
redirected with the offset in the addend); compaction alone after dropping
unused sections; and `SectionLimitError` for 66,000 sections no rule merges.

Verification. Host: Linux 7.0.0 aarch64, Ubuntu GCC 13.3.0, GNU as/ld 2.42.
Before: bao from `linux-unused-sections` (bbc9598); after: this change, both
built with Go 1.27.4; consumers Go 1.26.11.

linux/arm64 native (`.work/sections/many.sh`): `bao build` of an archive
holding `add` and 66,000 one-function sections (`mov w0, #i%4096; ret`), as
in the hand-off's `limits.sh`; "live" adds a `.data.rel.ro` table of all
66,000 and `add(a, b) = a + tab[b]()`.

| Case | Before | After |
| --- | --- | --- |
| unused (66,022 sections combined) | strip error | 66,002 dropped, 12 sections, prints `5 65999` |
| live (66,025) | strip error | 66,000 merged, 15 sections, findfunc 240 / 255, prints `5 463` |

linux/amd64 under qemu-x86_64 in `bao-cpp-cross:20261108`
(`.work/sections/rust/big.sh`, rustc 1.99.1 `-C opt-level=1`): a staticlib of
25,000 `#[inline(never)]` functions that panic on one input, all reached
through a static table from `tiny_call`, which calls inside `catch_unwind`;
`ld -r --whole-archive` with `libgcc_eh.a` gives 133,778 sections. Before: the
strip error. After: 5,463 sections dropped and 75,181 merged, largest object
28 sections, findfunc 87 / 255, and the program prints `10 -1 41705 -1` at
GOMAXPROCS 1 and 4 (two results and two caught panics, in merged code).

The `linux-arm64` CI job's suites, run without Bazel by
`.work/unused/suites.sh` against this bao (as in the previous entry), all
passed: 21 runs covering C++ (g++, clang++) on arm64, loong64, ppc64le and
386, runtime and bindings on those four, and static on arm64, amd64, loong64,
ppc64le and 386. No suite input exceeds the limit (no manifest records
`merged_sections`), so they check the 32-bit section index and encoder on
ordinary objects; the merge path is covered by the cases above. `go vet ./...`
and `go test -count=1 ./...` passed with Go 1.26.11 and 1.27.4. Not run:
native linux/amd64 (the `linux-amd64` job), Darwin, Windows, Bazel; inputs
with more sections than 133,778, such as IMBH itself.

Limits. Merging is all or nothing per class, so a library that only just
exceeds the limit loses section granularity it did not need to lose. Unused
sections are dropped before merging, so merging keeps no dead code alive.
Classes outside the list (for example many `.toc` or custom-named sections)
are not merged and still fail with the counts. A merged `SHF_MERGE` string
section is not deduplicated.

Scratch: `.work/sections/`.

## 2026-12-18: Discard `.note.gnu.property` in Linux inputs

Problem. Finding 6 of the external hand-off: GCC on Ubuntu 24.04 amd64 builds
with `-fcf-protection` by default and writes an allocated `SHT_NOTE` section
`.note.gnu.property` declaring IBT and SHSTK. Bao refused it in the
translation loop with `unsupported allocated section .note.gnu.property:
SHT_NOTE`; only `-fcf-protection=none` worked. AArch64 code built with
`-mbranch-protection` (BTI, PAC) writes the same section, and x86 assemblers
can add ISA-level properties to it. The host GCC (Ubuntu 13.3.0 aarch64) does
not enable branch protection by default, which is why the arm64 suites never
met it.

Decision. Discard the note. Go's ELF loader skips sections other than
`PROGBITS` and `NOBITS` (`cmd/link/internal/loadelf/ldelf.go`, Go 1.26.11), so
with internal linking the note has no effect. An external linker ANDs the
feature bits of all inputs, and Go's objects carry no note, so the program
never enables the features either way. The code still runs: `ENDBR64` and
`BTI` are no-ops when the feature is off, and PAC instructions sign and check
return addresses whenever the CPU supports them. Other allocated notes are
still refused.

Change. `dropPropertyNotes` (`linuxelf/unused.go`) discards every `SHT_NOTE`
section named `.note.gnu.property` in the input image (including glue merged
with a shared object) right after the plan is created, before unused sections
are dropped, using a new `discardSection` helper that `dropUnusedSections` now
shares. The plan and manifest record `property_notes_dropped`. Docs:
`docs/linux.md` "Code and data".

Tests. `TestGNUPropertyNoteDropped` translates a host-machine object with a
property note and `endbr64; ret` or `bti c; ret`, checks the count and that no
note reaches the translated object, and checks that an allocated `.note.other`
is still refused. Negative control: with the `dropPropertyNotes` call removed
the test fails with the hand-off's error.

Verification (`.work/gnuprop/prop.sh <bao> <goroot> <out> <arch>`). Before:
bao at aacafa8 (#59); after: this change; both built with Go 1.27.4,
consumers Go 1.26.11. Inputs: the hand-off's `add` (`cet`), and `ind`, where
`add` calls a static function through a volatile pointer, so the callee needs
a landing pad and AArch64 signs `add`'s return address; `none` is `ind`
without the note. Each is `bao build -bindings dwarf -symbol add`, then
`go build` of a program printing `Add(2, 3)`.

| Target, flags | Case | Before | After |
| --- | --- | --- | --- |
| linux/arm64 native, `-mbranch-protection=standard` (note: BTI, PAC) | cet | refused | prints 5 |
| | ind | refused | prints 7; program has `bti c` x2, `paciasp`, `autiasp` |
| linux/arm64 native, `-mbranch-protection=none` | none | prints 7 | prints 7 |
| linux/amd64 under qemu-x86_64, `-fcf-protection=full` (note: IBT, SHSTK) | cet | refused | prints 5 |
| | ind | refused | prints 7; program has 2 `endbr64` |
| linux/amd64 under qemu-x86_64, `-fcf-protection=none` | none | prints 7 | prints 7 |

No program has a property note (`readelf -n`). arm64: host GCC 13.3.0, GNU ld
2.42, Linux 7.0.0, a CPU with `bti`, `paca` and `pacg`, so the PAC
instructions ran with real keys and BTI was not enforced. amd64: in
`bao-cpp-cross:20261108`, Debian GCC 14.2.0 (x86_64-linux-gnu) and
qemu-x86_64 10.0.13, which does not model CET, so this shows only that the
code runs with the note discarded.

The `linux-arm64` CI job's suites, run without Bazel by
`.work/unused/suites.sh` against this bao, all passed: 21 runs covering C++
(g++, clang++), runtime and bindings on arm64, loong64, ppc64le and 386, and
static on arm64, amd64, loong64, ppc64le and 386. No suite input has a property
note (no manifest records `property_notes_dropped`), so they check only that
the shared `discardSection` path did not change unused-section dropping.
`go vet ./...` and `go test -count=1 ./...` passed with Go 1.26.11 and 1.27.4.

Limits. Not run: native linux/amd64 hardware, with or without CET in the
kernel; loong64, ppc64le and 386 with a property note (386 GCC writes one with
`-fcf-protection`; the change is not machine-specific). The program has no
shadow stack, indirect branch tracking, BTI guarded pages or load-time ISA
check, as for any Go program.

Scratch: `.work/gnuprop/`.

## 2026-12-18: State the oldest glibc a Linux package needs

Problem. A smaller observation of the external hand-off: with
`-linux-max-symbol-version GLIBC_2.17`, Bao listed the imports that stay
unversioned (9 in their build) and said the target must provide them, but not
what that means. The strong ones included `_dl_find_object` (2.35) and
`fstat64` (2.33); the program ran on Debian 12 and 13 and stopped on Debian 11
and Ubuntu 20.04 with `undefined symbol: fstat64`. They asked for the
resulting minimum in one line.

Change. `requiredVersions` (`linuxelf/versions.go`) computes, per version
namespace, the newest version the imports need, and the imports at that
version. The plan and manifest record it as `linux_required_symbol_versions`,
and translation prints `the target needs GLIBC_2.35 or later
(_dl_find_object)`, with up to three imports per version, whether or not a
cap is given. An import counts when a relocation in the translated images
still refers to it after binding (Go's linker cannot import it weakly), or
when it is strong (an init-time fixup panics without it). A weak import
reached only through fixups binds 0 and does not count. A versioned import
needs its version; an unversioned one above the cap needs the oldest version
that defines it. Go's linker may drop code that refers to an import, so the
line is an upper bound. Docs: `docs/linux.md` "Imports and symbol versions".

Tests. `TestRequiredVersions`: strong, weak fixup-only and weak referenced
imports, ties, an unversioned import above the cap, `GLIBC_PRIVATE`, and
namespace order (GLIBC before GLIBCXX).

Verification (`.work/glibcfloor/build.sh` in `bao-cpp-cross:20261108`,
arm64, glibc 2.41, rustc 1.99.1; `run.sh` on local arm64 images). Input: a
Rust staticlib whose `tiny_call` reads `/proc/self/exe`'s size and catches a
panic, `ld -r` with `libgcc_eh.a`, translated with the default versions and
with `GLIBC_2.17`; consumer Go 1.26.11 printing `Call(4), Call(-1)`. Before:
bao at 7f1a1a2 (#60); after: this change; both built with Go 1.27.4. The
packages are the same except the manifest.

- Before, default: no floor line; `readelf -V` of the program shows
  `GLIBC_2.33`, `GLIBC_2.34`, `GLIBC_2.35`.
- Before, capped: 13 unversioned imports (`__cxa_thread_atexit_impl@2.18`
  through `pidfd_spawnp@2.39`); the program needs only `GLIBC_2.17` nodes.
- After, both: `the target needs GLIBC_2.35 or later (_dl_find_object)`. The
  2.39 `pidfd_*` imports are weak and reached through fixups, so they do not
  count.

| Target libc (image) | Newest GLIBC node | default | capped |
| --- | --- | --- | --- |
| 2.28 (debian:buster) | 2.28 | `version GLIBC_2.34 not found` | `undefined symbol: gettid` |
| 2.34 (amazoncorretto:21, Amazon Linux 2023) | 2.35 | `5 -1` | `5 -1` |
| 2.35 (gvisor.dev/images/default) | 2.35 | `5 -1` | `5 -1` |
| 2.36 (dotnet/sdk:8.0, Debian 12) | 2.36 | `5 -1` | `5 -1` |
| 2.41 (debian:trixie) | 2.41 | `5 -1` | `5 -1` |

Amazon Linux 2023's glibc 2.34 backports the `GLIBC_2.35` node and
`_dl_find_object`, so the line names version nodes rather than releases. A
trivial C `add` built with `bao build` now prints `GLIBC_2.34 or later
(pthread_getspecific, pthread_key_create, pthread_setspecific)`: Bao's own
runtime binds those at their 2.34 default unless capped.

`go vet ./...` and `go test -count=1 ./...` passed with Go 1.26.11 and 1.27.4.
The bao-verify suites were not rerun: the change adds a manifest field and a
line of output and does not change the package.

Limits. No local image has a newest GLIBC node between 2.29 and 2.34, so the
floor was shown not to be too high but not shown to be tight from below. The
local `ubuntu:20.04` image is ppc64le and was skipped. The line counts only
Bao's imports: Go's runtime and other cgo packages in the program add their
own. With lazy binding a missing function fails only when called, so a program
can start on an older target and fail later, as the hand-off's did.

Scratch: `.work/glibcfloor/`.

## 2026-12-18: Verify Go 1.27.5 as a Linux consumer

Problem. A smaller observation of the external hand-off: `bao doctor` names
Go 1.26.11 and Rust 1.99.1, while Rust 1.100.1 worked for them and Go 1.27.5
after finding 1 (2026-12-17 entry on `_cgo_init`). `doctor` does more than
name them: any other release fails its `go` or `rustc` check, so the
toolchain is not ready.

Decision (asked): verify Go 1.27 as a second consumer, rather than only
warning on other releases. Rust stays pinned at 1.99.1.

First run. `bao-verify` accepted go1.27.5 and the `linux-arm64` job's 21
suites ran with it as the consumer (`.work/unused/suites.sh` with
`GO=<go1.27.5>`, bao from this branch). 7 failed:
- `bindings` on arm64, loong64 and 386: the cgo-enabled leg builds with no
  C compiler, expecting runtime/cgo not to be linked. Go 1.27 links it
  into every cgo-enabled build (README, finding 1), so the build stopped with
  `cgo: C compiler ... no-native-compilers/cc not found` in runtime/cgo. The
  suite's premise, not the package, was wrong for Go 1.27.
- `bindings` (in its cgo-disabled build), `cpp` (g++, clang++) and `static`
  on ppc64le: `link: bao-cpp-check/native: invalid reference to
  runtime.save_g`. The ppc64le bootstrap hook (since
  0e51ffd) calls `runtime·save_g` from the generated package's assembly. Go
  1.27's `checkLinkname` (`cmd/link/internal/loader/loader.go`) now refuses an
  assembly reference from outside the standard library to a runtime assembly
  symbol without a linkname on targets with ABI wrappers; 1.26.11 allowed any
  ABI wrapper. `runtime·iscgo`, used on every architecture, is linknamed and
  still allowed. Every ppc64le package with typed bindings (which carry the
  bundled bootstrap) generated since 0e51ffd fails to link with Go 1.27,
  with cgo enabled or not; `runtime-ppc64le` (PureGo registration, no
  bootstrap) passed. Finding 1's verification did not run ppc64le.

Change.
- `bindings/hooks.go`: the ppc64le thunk no longer names `runtime·save_g`.
  After setting `iscgo` it calls the `setg_gcc` that `rt0_go` passes to
  `_cgo_init` in R4, which sets g from R3, calls `save_g` and restores g,
  R31 and LR (identical in 1.26.11 and 1.27.5). LR, g, setg and R5 wait in
  R8-R11 (rt0_go allows R0 and R3-R12 to be clobbered), then the thunk enters
  the bundled `x_cgo_init` as before.
- `toolchain/goversion.go`: `VerifiedGoReleases` (go1.26.11 on every target,
  go1.27.5 on the five Linux targets), `GoVerified`, `VerifiedGoFor`,
  `GoReleaseOf`. `doctor` accepts the releases verified for its target;
  `bao version` lists them (`verified_go_linkers` in JSON;
  `verified_go_linker` stays go1.26.11 for the CI check that compares it with
  `built_with`). `bao-verify` requires a release verified for its `-target`.
- `bao-verify` `bindings` on Linux with Go 1.27 or later: the build without a
  C compiler must fail in runtime/cgo; the cgo-enabled consumer is then built
  in the suite's image with the target's compiler (`gcc`,
  `loongarch64-linux-gnu-gcc`, `powerpc64le-linux-gnu-gcc`,
  `i686-linux-gnu-gcc`), the Go SDK mounted read-only and
  `-ldflags=-linkmode=internal`, and run as before. Go 1.26 keeps the
  compiler-less default build.
- README: consumers use Go 1.26.11 on every target or Go 1.27.5 on Linux, with
  the coverage gap below.

Verification. Host: Linux 7.0.0 aarch64; Docker images as in the 2026-12-17
entries (`bao-ci-cpp`, `bao-ci-cpp-clang`, `bao-ci-cross`, the pinned rust
image). Bao built with Go 1.27.4. Consumers from the module cache's
toolchain modules, `GOROOT` unset.

| Consumer | Before (first run) | After |
| --- | --- | --- |
| go1.27.5 | 14 of 21 passed (above) | 21 of 21 passed |
| go1.26.11 | not rerun | 21 of 21 passed |

The 21: C++ (g++, clang++) on arm64, loong64, ppc64le and 386; runtime and
bindings on those four; static on arm64, amd64, loong64, ppc64le and 386.
Every evidence file records the consumer's `go version`. The Go 1.27
`bindings` runs record `bindings_cgo_consumer` with each target's compiler,
and their cgo-enabled programs passed under native arm64 and QEMU at
GOMAXPROCS 1 and 4. The ppc64le `bindings`, `cpp` and `static` runs build
with cgo disabled, so the bundled bootstrap and its new `setg_gcc` call ran under
qemu-ppc64le with both Go releases; the first Go 1.27 run is the negative
control for the link error. `go vet ./...` and `go test -count=1 ./...` passed
with Go 1.26.11 and 1.27.5.

Not run: the `linux-amd64` job's native suites (amd64 is covered only by
`static-amd64` under QEMU), Darwin and Windows with Go 1.27 (doctor and
bao-verify do not accept go1.27.5 there), Bazel, physical loong64, ppc64le
and 386 hardware. CI still runs only Go 1.26.11, so Go 1.27.5 has this local
run as its evidence. Go 1.27.4, used during finding 1, is not in the verified
list.

Scratch: `.work/go127/`.

## 2026-12-18: Run the Linux CI jobs with Go 1.27.5 as the consumer

Problem. Go 1.27.5 became a verified consumer on the Linux targets (previous
entry) on the evidence of one local run; CI ran only Go 1.26.11, so nothing
would notice a later change that broke Go 1.27 consumers.

Change.
- `.github/workflows/ci.yml`: jobs `linux-arm64-go1.27.5` (ubuntu-26.04-arm)
  and `linux-amd64-go1.27.5` (ubuntu-26.04). The matrix's `go` installs that
  stock Go with `actions/setup-go`; the Windows jobs now name their 1.26.11
  the same way.
- `ci/check.sh`: a `-goVERSION` job requires that release as the `go` on
  PATH, runs `go vet ./...` and `go test -count=1 ./...` with it instead of
  `bazel test //:tests`, then the same suites as its base job with
  `-go` naming it. The flag follows Bazel's own `-go`, which it replaces;
  Bazel's Go 1.26.11 still builds Bao and the harness. Evidence is under
  `.work/ci-evidence/JOB/`.
- `ci/cache.sh` accepts the two job names; the job name, and with it the Go
  release, is part of the cached result's key (`TestCIResultContentAddress`).

Verification. Host: Linux 7.0.0 aarch64, the Docker images of the previous
entry. Bazel 8.4.2 is not installed here, so `ci/check.sh
linux-arm64-go1.27.5` ran with `BAZEL` set to a stub that runs a
`bao-verify` built with Go 1.26.11 as `bazel run //:verify` would: Bazel's
arguments (Go 1.26.11 as `-go`) first, then the job's. With the Go 1.27.5
toolchain module first on PATH the job exited 0 in 6 minutes: vet and every
package's tests passed, and all 21 suites passed, each recording
`go version go1.27.5 linux/arm64` (so the job's `-go` won over the stub's).
With Go 1.26.11 on PATH the job refused to start ("linux-arm64-go1.27.5
requires go1.27.5 as the go on PATH"). After the full run, the test that
picks the consumer path changed from the length of the `-go` arguments to
whether a consumer Go was found (same result, and safe with an empty array in
older bash); only the refusal was rerun after it.

Not run locally: `linux-amd64-go1.27.5` (no amd64 host), and the jobs under
real Bazel and `actions/setup-go`.

Scratch: `.work/ci127/`.

## 2026-12-18: Drop unused code from Darwin objects

Problem. Linux translation drops the sections nothing reaches (2026-12-17);
Darwin kept everything. Bao combines a Darwin archive with `ld -r -all_load`,
and Apple's linker refuses dead stripping there ("-r and -dead_strip cannot be
used together", ld-1267), so every package carried all of Rust std: 2.3 MB of
native code for the framework examples' one export, in a 4.8 MB program.
The combined Rust staticlib also lacked `MH_SUBSECTIONS_VIA_SYMBOLS`, which
dead stripping needs: 100 of the 393 objects in the `rust_runtime` example's
staticlib (Rust 1.99.1, aarch64-apple-darwin) are compiler_builtins'
outline-atomics assembly (`lse_cas16_acq.o` and so on) without the flag, and
`ld -r` sets it on its output only when every input has it. Each of those
objects has its two symbols (`__aarch64_cas16_acq`, `ltmp0`) at offset 0 of
its only `__text`.

Change.
- `translate/unused.go` `dropUnusedAtoms`, run by `LowerTLSCollecting` right
  after `__text` is merged, before anything is bound or registered. With
  `MH_SUBSECTIONS_VIA_SYMBOLS`, code and data sections (types regular and
  zerofill, without no-dead-strip or live-support attributes) split into atoms
  at every symbol other than an alt entry, as ld64 does; `__eh_frame` splits
  into CIEs and FDEs (after folding its in-section differences) and
  `__compact_unwind` into 32-byte records. Roots: the exports, `keep` names,
  `___register_frame` and the names Bao's TLS runtime objects import, atoms with
  `N_NO_DEAD_STRIP` symbols, and every other `__TEXT`/`__DATA` section whole,
  as is a section a `section$start`/`section$end` symbol names. A reference
  from a live atom keeps the atom of the symbol it names and the atom at the
  address it resolves to (symbol plus addend; amd64 `SIGNED_1/2/4` add their
  trailing immediate). An FDE or compact record is live with the function its
  first pointer names, and keeps its CIE, LSDA and personality; an unowned
  entry is kept, and a table that cannot be parsed, that refers across its
  entries, or that something outside refers to is kept whole. Live atoms move
  down, keeping their offset modulo the section alignment; unwind entries are
  packed and FDE CIE pointers recomputed. A reference that resolves outside its
  symbol's atom (`ltmpN` plus an offset) is re-pointed: the arm64 `ADDEND`
  relocation is rewritten, or the stored addend (arm64 `UNSIGNED`, amd64).
  `SUBTRACTOR` pairs keep their addends. Symbols in dropped atoms are removed
  and relocation indices renumbered; relocations in `__DWARF` and other
  unloaded sections that name a removed symbol are dropped. Input it cannot
  follow is kept whole, with the reason.
- `toolchain/subsections.go` `FlagSubsections`; the Darwin combine runs it on
  the input and each dependency archive and passes a copy (beside the output)
  to `ld -r` when a member changed: it sets the flag on 64-bit objects whose
  defined symbols all start their sections, where it changes nothing. It is
  best effort: an input Bao cannot read or parse goes to `ld` unchanged.
- `internal/cli/tls.go`: collects unless a dylib is attached; bao-manifest.json
  gains `unused_atoms_dropped`, `unused_bytes_dropped`,
  `unused_unwind_records_dropped` and `unused_collection_skipped`, and the
  build prints a line for either.
- `cmd/bao-verify/darwin.go`: the `darwin` suite requires each Cargo-built
  example to drop something and records the counts.
- docs/darwin.md, "Object and archive input".

The first end-to-end run crashed at the first native call (SIGBUS at a garbage
PC in `rust_runtime`): relocations were re-pointed against section sizes that
compaction had already shrunk. Relocations and patches are now computed against
the original layout before any section changes.

Verification. Producer: Linux 7.0.0 aarch64, bao from this change and from
main (95705e4) for the before column, Rust 1.99.1 with the aarch64- and
x86_64-apple-darwin std, SDK 26.5 text stubs. `-ld` was
`.work/darwingc/remote-ld`, which runs Apple's ld-1267 (Command Line Tools,
macOS 26.5.2) on dengaku.local over ssh. Consumers: Go 1.26.11, `CGO_ENABLED=0`,
purego v0.11.3, cross-built on Linux. Execution: dengaku.local (Apple silicon,
macOS 26.5.2), darwin/arm64 natively and darwin/amd64 under Rosetta 2.
`.work/darwingc/check.sh` repeats the `darwin` suite's example checks: build
with `-symbol bao_example_run` (and `bao_example_check_finalized`), run at
GOMAXPROCS 1 and 4, sign ad hoc with Hardened Runtime, `codesign --verify
--strict`, run again; for `rust_runtime`, the no-unwind negative control
(registration disabled) must abort with "failed to initiate panic". All 32 runs
(8 examples, 2 architectures, before and after) passed, and all four negative
controls aborted. Bytes of `native_0` .syso and program:

| Arch | Example | Before | After | Dropped |
| --- | --- | --- | --- | --- |
| arm64 | rust_runtime | 2,345,768 / 4,857,090 | 658,160 / 3,432,866 | 5,169 atoms (586,442 bytes), 3,494 unwind records |
| arm64 | core_foundation | 2,322,888 / 4,835,170 | 77,440 / 2,883,938 | 6,429 (823,485), 4,484 |
| arm64 | accelerate | 2,323,808 / 4,834,642 | 586,160 / 3,383,810 | 5,277 (602,312), 3,571 |
| amd64 | rust_runtime | 2,414,800 / 4,986,640 | 660,600 / 3,441,600 | 5,160 (609,334), 4,560 |
| amd64 | core_foundation | 2,392,944 / 4,964,624 | 55,328 / 2,867,248 | 6,383 (882,569), 5,693 |
| amd64 | accelerate | 2,393,840 / 4,964,176 | 588,624 / 3,379,600 | 5,275 (628,009), 4,647 |

core_graphics, core_text, security, image_io and foundation are within 4 KiB
(.syso) and 36 KiB (program) of core_foundation on each architecture. The
after runs were repeated with bao built by Go 1.26.11 after the last code
change to collection or flagging (best effort flagging, copies beside the
output; only the manifest's key order changed later): all 48 runs and both
negative controls passed again, with identical sizes. Without
`FlagSubsections` the same build kept everything ("input lacks
MH_SUBSECTIONS_VIA_SYMBOLS").

Tests: `TestDropUnusedAtoms` (a dead function and constant dropped, an
`ltmp1+32` reference re-pointed to `+16`, the dead FDE and compact record
removed and the CIE pointer kept, an `N_NO_DEAD_STRIP` function kept, the
result encodes and reads back), `TestDropUnusedAtomsKeepsWhatItCannotSplit`
(no flag, a `section$start` section, a frame table referred to from outside),
`TestFlagSubsectionsOnlyWhereItChangesNothing`. Disabling the re-pointing made
`TestDropUnusedAtoms` fail. `go vet ./...` (also `GOARCH=386`) and `go test
-count=1 ./...` passed with Go 1.26.11; `go vet ./...` and the touched
packages' tests with Go 1.27.5.

Not run: the other Darwin suites (`tls`, `bindings`, `cpp`, `static`,
`signatures`, `bazel`, the dylib and symbol-edit checks) and the `darwin`
suite itself, which need a macOS host with Go; native x86_64 hardware
(macbook-pro-2.local did not resolve); Bazel.

Limits. The atom is the unit, and an object that still lacks the flag (several
symbols in a section of an object without it, or an object combined without
Bao, such as the `darwin` suite's manually combined core_graphics object)
keeps everything. Literal sections (`__cstring`, `__literal4/8/16`) are kept
whole, where ld64 would split them by content. amd64 data-in-code entries keep
their original offsets as provenance. Dylib input keeps everything.

Scratch: `.work/darwingc/`.

## 2026-12-18: Drop unused COMDAT sections from Windows objects

Problem. Windows translation selected archive members by the exports, then
kept every section of each selected member. Go's linker would drop an
unreferenced section, but Bao roots every amd64 `.pdata` target and registers
every arm64 `.pdata`, so all code with unwind data stayed. In Rust 1.99.1's
`aarch64-pc-windows-gnullvm` std every function is a COMDAT (2,718 `.text$`
sections, 708 KB), with GNU-style `.pdata$X` and `.xdata$X` COMDATs (selection
ANY, keyed by name, not associative) for each `.text$X`. Its
`x86_64-pc-windows-gnu` std has no COMDATs at all: one `.text` per codegen
unit.

Change.
- `pecoff/unused.go` `dropUnusedCOMDATs`, run after member and COMDAT
  selection, before imports are bound, TLS is laid out or SEH sections are
  merged. As link.exe and LLD do with `/OPT:REF`, only COMDAT sections can go.
  Roots: every other allocated section, the sections defining the exports,
  `/include` targets and the defaults of weak aliases. A relocation from a live
  section keeps the section of its symbol, through the selection's definitions
  for an undefined name. An associative COMDAT is live with its parent; GNU
  `.pdata$X`/`.xdata$X` with `.text$X` of the same object, as LLD's
  `maybeAssociateSEHForMingw` does. A dropped section's symbols become
  undefined `discard_` names and the section `.bao.drop`, as a losing
  COMDAT's do; the auxiliary-record cleanup that `selectCOMDAT` did inline is
  now `dropUndefinedAux`, shared by both. Imports only dropped code referred to
  are no longer bound.
- `Plan.UnusedSections`/`UnusedBytes`; bao-manifest.json
  `unused_sections_dropped` and `unused_bytes_dropped`; a stderr line when
  something was dropped. The Windows Rust std check records both.
- `TestCOMDATUnwindSelection` now has its exports call the shared COMDAT, as
  it otherwise would be collected. New `TestUnusedCOMDATsAreDropped` (a dead
  COMDAT function with GNU `.pdata$`/`.xdata$`, its constant and its only
  import dropped; the export's associative unwind kept; everything kept once
  the export calls it). Disabling the GNU pairing made it fail.
- docs/windows.md, "Implementation notes".

Verification. Host: Linux 7.0.0 aarch64. bao built with Go 1.27.4 from this
change (before the plan fields moved to the end of `Plan`, a layout-only edit)
and, for the before column, from main (1bfc5ce) plus the previous entry's
Darwin files, which do not touch Windows; harness and consumers Go 1.26.11; Rust 1.99.1 (`aarch64-pc-windows-gnullvm`); LLVM-MinGW 20261104
`ucrt-ubuntu-22.04-aarch64` (the CI pin's release; tarball SHA-256
595e95bdffabfc62559fe26e30bdfbccf277cbaed4902793555015ee47306b94) as the clang
driver, static runtime root and DLL directory. Execution: windows/arm64
under arm64 Wine 11.22 (`pythago-wine:11.22`, no CPU emulation) through
`.work/wingc/wine-docker` as `-windows-runner`. `.work/wingc/suites.sh` runs
the windows-arm64 CI job's clang legs: `-suite windows -windows-driver clang`
and `-suite static`. Both passed before and after, including their negative
controls. Bytes of all .syso and of the program:

| Build | Before | After | Dropped sections (bytes) |
| --- | --- | --- | --- |
| Rust std, static profile (manifest bindings) | 3,329,809 / 4,610,048 | 2,077,111 / 3,216,896 | 6,713 (539,811) |
| Rust std (purego) | 3,329,809 / 4,765,696 | 2,077,111 / 3,372,544 | same |
| static C++ comdat | 1,022,949 / 3,077,120 | 860,505 / 2,885,120 | 1,050 (51,349) |
| static C++ lifecycle | 1,023,735 / 3,096,064 | 861,738 / 2,903,552 | 1,047 (51,037) |
| static C++ primitive exception | 1,007,298 / 3,063,808 | 843,655 / 2,868,224 | 1,060 (51,896) |

In the `windows` suite (DLL C++ runtime) only the COMDAT fixture (3 sections,
104 bytes), the weak symbol-edit fixture (1, 12) and the no_std Rust example
(1, 8) had anything to drop; programs kept their sizes. `go vet ./...` (also
`GOARCH=386`) and `go test -count=1 ./...` passed with Go 1.26.11.

Not run: windows/amd64 (no amd64 Windows or Wine here; native CI covers it),
the MSVC, clang-cl and MinGW GCC drivers, native Windows, Bazel.

Limits. Sections that are not COMDATs are always kept, as link.exe keeps them,
so code without function sections (MinGW GCC without `-ffunction-sections`,
MSVC without `/Gy`, Rust's `x86_64-pc-windows-gnu` std) gains only member
selection. Weak-alias defaults are kept even when the alias is unused.

Scratch: `.work/wingc/`.
