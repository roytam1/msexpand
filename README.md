# C89 reconstruction of the modern `expand.exe`

This directory contains a from-scratch C89 reimplementation of the supplied
Windows 10-era `expand.exe`, built with **Microsoft Visual C++ 6.0**.

The reconstruction is driven by the IDA/Hex-Rays materials in the root
directory (`expand.exe.c/.lst`, `cabinet.dll.c/.lst`, `dpx.dll.c/.lst`).
It is a *functional core* reconstruction: the original control flow,
messages, argument rules and exit codes are preserved, while the C++
template/COM/ETW/MUI machinery of the modern binary is folded into plain C.

## Build

```
cd recon
build.bat
```

`build.bat` calls `VCVARS32.BAT`, compiles all sources with `cl /ML /W3`
in C mode and links `expand_recon.exe`. No SDK `fdi.h`/`cabinet.lib` is
needed; the CAB reader is compiled into the EXE.

## Source map

| File | Reconstructs |
|------|--------------|
| `src/expand.c` | `main`, `ParseArguments`, `CheckArguments`, `GetNextFileArg`, `ProcessNotification`, path helpers |
| `src/messages.c` | The RT_STRING message table (hardcoded English text) and `DisplayErrorMessage`/`PrintMsg` |
| `src/lz.c` | `InitGlobalBuffers`, `GetHdr`, `IsCompressed`, `Expand`/`ExpandOrCopyFile`; SZDD A/B, QBasic SZDD and KWAJ methods 0-4 (see `../FORMAT.md`) |
| `src/cab.c` | FDI/CAB path: `CabIsCabinet`, cabinet header/folder/file parsing, MSZIP and LZX folder decompression, selected-file extraction. MSZIP uses a bit-buffer refill, 10-bit Huffman prefix table and direct output history |
| `src/lzx.c` | CAB LZX decoder (verbatim/aligned/uncompressed blocks, 12-bit Huffman prefix table with canonical fallback, fast match copy) |
| `src/sfx.c` | Windows Update SFX detection, embedded-CAB carving and manifest-driven patch application |
| `src/cixapply.c` | CIX manifest application: RAW targets and PA30 deltas with basis chains |
| `src/dpx.c` | `DpxExpandFile`, `EnumerateFilesToExtract`, `AddFilesToExtract`, `ProcessDpxNotification` semantics |
| `src/util.c` | Wide/ANSI conversion, path joining, `PatternMatch`, parent-directory creation |
| `src/xml.c` | Minimal UTF-8 XML DOM parser for CIX manifests |
| `src/cix.c` | CIX target/source/hash model and CRC32 verification |
| `src/psf.c` | PSTREAM container reader (Phase A: RAW targets) |
| `src/hash.c` | CRC32 and hexadecimal blob decoding |
| `src/xpress.c` | XPRESS and XPRESS-HUFF raw decompression (ported from go-ntfs) |
| `src/lzms.c` | LZMS raw/chunk decompression (ported from wimlib, LGPL-2.1+) |
| `src/delta.c` | PA30 `DeltaApply`, PA19 `Pa19Apply`, RIFT/compo codecs and PE seed transforms |
| `src/mslzx.c` | LZXD decoder used by PA19 sections (see `../FORMAT.md`) |
| `src/pefix.c` | PA19 PE seed transform (relocations, imports, exports, resources) |
| `test_delta.c` / `test_arm32hint.c` | PA30 delta harness and ARM32 hint-mask unit check |
| `test_legacy.bat` / `testdata/legacy` | Checks SZDD A/B, QBasic SZDD and KWAJ methods 0-4 fixtures |
| `test_lzms.c` / `test_lzms.bat` | Generates vectors with the OS compressor and runs the LZMS tests |
| `test_xpress.c` / `test_xpress.bat` | Runs the 40 go-ntfs XPRESS vectors |
| `test_sfx.bat` | Unpacks the IE6 SP1 hotfix SFX natively and compares all patched binaries with the SFX-run outputs |
| `diag/rust-oracle` | Optional Rust differential decoders, PA30/PA31 test-delta creation, and reverse-delta checks |

## What is implemented

* Exact banner, help, error and progress messages, recovered **verbatim**
  from the RT_STRING resources of the supplied `expand.exe`.
* Full `-R`, `-I`, `-?`, `-D`, `-F:` option handling plus the hidden
  `-K:` / `-E:` switches, with the original argument-count / target-directory
  rules and exit codes.
* Classic `SZDD` A LZ expansion (14-byte header including the `88 F0 27 33`
  magic, 8-tokens-per-control-byte stream, 4096-byte ring dictionary), plus
  the legacy SZDD B, QBasic SZDD and KWAJ method 0-4 formats from
  `COMPRESS.EXE`, and raw file copying, including the expansion-name
  restoration and the `bytes expanded to ... % increase` summaries.
  `test_legacy.bat` covers each format.
* Cabinet expansion: CFHEADER/CFFOLDER/CFFILE/CFDATA parsing, uncompressed,
  **MSZIP** (raw DEFLATE: stored, fixed and dynamic Huffman) and **LZX**
  folders, `-D` listing, `-F:` selective extraction, multi-file cabinets,
  and the original DPX-style progress messages.
* **Windows Update SFX packages:** when the input carries an embedded CAB
  with `_sfx_manifest_` and/or `_sfx_.dll`, the CAB is carved out, extracted
  and the manifest's `[Deltas]` are applied with `DeltaApply()`, so patched
  binaries are written directly. The manifest `[Verify]` list is then
  checked: the MD5 of each produced output (32 hex digits, MD5 only) is
  compared with the expected hash; a mismatch is reported and fails the run,
  and files skipped by `-F:` selection are ignored. The `[Delete]` list is
  then honoured: every file written during the run matching a DOS wildcard
  pattern (e.g. `*._p`, `_sfx_.dll`) is removed, so the patch files and the
  stub DLL do not pollute the output tree. `PA19_NO_OS=1` forces the native
  decoder.
* **MSU packages with nested cabinets:** an `.msu` outer CAB is extracted,
  any CAB found among its entries is expanded into a directory named after
  that CAB, and a `_manifest_.cix.xml` in it is applied: RAW targets are
  copied and `PA30` deltas are decoded with their basis chains resolved. Real
  PA30 deltas use explicit per-segment code lengths, so the system
  `msdelta.dll` is the default (`PA30_NO_OS=1` forces the native decoder).
  The native seed pipeline includes guarded IA64 and ARM32 bundle transforms
  (`PA30_NO_IA64PORT=1` / `PA30_NO_ARM32PORT=1` disable them). Staged
  progress is reported per file for nested CAB extraction, patching and
  verification, with a short summary. The manifest SHA256 hashes are now really
  computed for every produced target. Verified on `KB2959977`: all 513 CIX
  targets match their manifest
  SHA256 hashes and lengths, as are the 209 targets of `KB5131083`, both
  natively and via OS delegation. KB4539601 IA64 matches all 3279 CIX targets
  natively. KB5022513 ARM matches all 161 targets after the offset-rift
  composition was made dynamic, and KB4536952 IA64 matches all 90 targets.
  KB5012142 ARM matches 220/220, KB5020868 ARM 158/158, KB5028864 x64
  544/544, KB5021653 x64 1811/1811 and KB5020447 x64 3485/3485.
  Nested packages are walked through their
  packaging descriptors (`toc.xml`, `cabinet.cablist.ini`) so the payload
  CABs of Windows 10 LCUs are expanded too, without expanding the `.cab`
  data files shipped inside those payloads. CAB images are memory-mapped,
  one decoded folder is cached at a time, extraction is one pass per cabinet
  and `\\?\` long paths are supported; this lets the 884 MB combined CAB and
  both 65,256-entry payload CABs of `KB5136493` expand natively.
  SFX `[Verify]` and `[Delete]` stages also
  report per-file progress. Very large nested LZX folders (such as the Windows 11 NDP481 payload) can desync our native CAB LZX decoder; when native extraction fails the tool falls back to the system `expand.exe` for that folder (`CAB_NO_OS=1` keeps the failure visible). PA30 patching itself stays native; on the Windows 11 NDP481 MSU the native
  decoder now matches **all 2732/2732 x64 CIX targets** and **all 2124/2124
  ARM64 CIX targets** byte-for-byte on the Windows 11 NDP481 packages. The C port now also reads UNCOMPRESSED LZX bytes through `lzxGetBits(8)` exactly as the original `CabLzx.cpp` does.
* **PSTREAM/PSF containers (Phase A):** 48-byte header parsing, UTF-8 CIX
  XML index, `-D` listing, `-F:` selection, RAW source ranges, CRC32
  verification, and creation of nested output directories. Tested with the
  hand-built `testdata/psf/sample.psf` fixture.
* **XPRESS / XPRESS-HUFF (Phase B):** complete C89 port of both MS-XCA
  decoders. All 40 vectors from `go-ntfs/parser/xpress_test_data.go` pass
  (`test_xpress.bat`). CIX `algId` values 3 (XPRESS) and 4 (XPRESS-HUFF)
  are honoured on PSF targets; verified with `testdata/psf/xpress_00.psf`
  and `xpress_39.psf`.
* **LZMS (Phase D):** C89 port of wimlib's raw LZMS decoder (range coder,
  adaptive Huffman codes, LZ/delta matches, x86 filter) plus dpx's chunk
  framing and a verbatim fallback for incompressible blocks. All 6
  OS-generated vectors pass (`test_lzms.bat`); `algId` 5 is verified with
  `testdata/psf/lzms.psf`. `ref_lzms/` holds an independent wimlib oracle.

## Known limitations (outside the agreed functional core)

* **PA30 decompression:** the native port in `delta.c` handles default and
  explicit CompositeFormat compression lengths, including multi-segment
  formats. PA19 decoding is byte-exact both via `mspatcha.dll` and natively in
  `src/mslzx.c`; `PA19_NO_OS=1` / `PA30_NO_OS=1` force the native paths. The
  IA64 seed transform can be disabled with `PA30_NO_IA64PORT=1`. See
  `DPX_REQUIREMENTS.md`.
* Remaining DPX features: CIX manifests
  inside CABs. Building a PSF requires the
  `job.xml` / CIX machinery of `dpx.dll`, which is far beyond the core.
* Cabinet compression types other than 0 (none), 1 (MSZIP) and 3 (LZX)
  (for example Quantum or LZMS) are reported as `Unrecognized compression scheme`.
* Split/spanned cabinets and the `-K:` / `-E:` encryption path are not
  implemented.
* MUI localisation, ETW tracing and the asynchronous progress thread are
  omitted (hardcoded English messages, synchronous extraction).

## Validation

`testdata/` contains fixtures and a differential harness was used to
compare the reconstruction against the original `expand.exe` on many
cases (help, argument errors, LZ expansion, raw copy, single/multi-file
CAB listing and extraction, large MSZIP cabinets, wildcard patterns).
All compared cases produced identical console output, exit codes, and
byte-identical extracted files.


