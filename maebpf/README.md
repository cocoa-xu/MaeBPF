# maeBPF (`:maebpf`)

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf.svg?style=flat&color=blue)](https://hex.pm/packages/maebpf)

Core standalone Mix package for **Managed Atomic eBPF** (`maeBPF`) with zero `clang` or LLVM dependencies.

## Features

- **Unified Multi-Hook DSL & Fused `MaeBPF.Plug` Compiler (`use MaeBPF`)**:
  - One Elixir module compiles to one multi-program, multi-map little-endian `bpfel` ELF64 object (`xdp`, `tcx`, `trace`) embedded in `.beam` at `mix compile` time on both macOS and Linux.
  - Built-in compile-time plugs (`DropInvalid`, `Blocklist`, `DropUDP`, `DropTCP`, `PassUDP`, `PassTCP`, `CountPackets`, `CountTracepoint`, `SampleRingBuf`) fuse into a single instruction stream with shared Eth/IPv4/L4 bounds-check deduplication and compile-time 512-byte stack and branch-budget validation.
  - Every `stream` declaration automatically injects a hidden `"__maebpf_rb_drops_<stream>"` `PERCPU_ARRAY` counter exposed via `MaeBPF.status/1` (`ringbuf_drops`).
- **Dual-Mode Testing & Diagnostics (`MaeBPF.Sim`, `MaeBPF.Test`, `MaeBPF.Diagnostics`, `MaeBPF.Disasm`)**:
  - `MaeBPF.Sim` executes the exact IR natively on macOS and Linux with per-plug traces.
  - `MaeBPF.Test.run/4` runs `:sim`, real Linux `:kernel` (`BPF_PROG_TEST_RUN`), or `:both` parity verification.
  - `MaeBPF.Diagnostics` maps Linux kernel verifier instruction offsets back to the originating Elixir plug, file, and line; `MaeBPF.Disasm` decodes ELF or live kernel `prog_dump/2` bytecode.
- **Schema Codecs & Live Map Migration (`MaeBPF.Schema`, `MaeBPF.Migration`)**:
  - Zero-padding packed binary codecs with automatic network endianness (`be16`, `be32`, `ipv4`, `ipv6`, `mac`, `lpm_ipv4`) and SHA-256 layout fingerprints.
  - Transactional hot-swap map migration reusing unchanged maps (`bpf_map__reuse_fd`), migrating resized or evolved maps, and reconciling post-swap deltas.
- **Managed Atomic Lifecycle & Live Zero-Downtime Debug (`MaeBPF.Server`)**:
  - Manages single-hook (`attach:`) and multi-hook (`hooks:`) attachments over one shared `Object`, safe XDP `exclusive: true` attachment guards with native-to-generic fallback, TCX chain ordering (`:first`, `:last`, `{:before, link}`, `{:after, link}`), and `/sys/fs/bpf` pinning with zero-drop crash takeover.
  - `MaeBPF.debug/2` and `MaeBPF.undebug/1` atomically swap a live server into per-plug RingBuf tracing reusing all production maps and swap back to zero-overhead bytecode with zero dropped packets.
  - `MaeBPF.Probe.capabilities/0` inspects Linux kernel version, BTF, JIT, privileges, and map/program/link support.

## Module Layout

```text
MaeBPF                     Top-level facade (use MaeBPF, attach, hot_swap, debug/undebug, probe, test_run, prog_dump)
|-- MaeBPF.DSL             Compile-time use MaeBPF macro DSL and AOT ELF embedding
|-- MaeBPF.IR              Multi-program IR, header fusion analysis, stack & budget safety checks
|-- MaeBPF.Plug            Fused compile-time plug behaviour and built-in MaeBPF.Plugs.*
|-- MaeBPF.Compiler.Pure   Zero-clang Elixir eBPF ISA v3 + ELF64 + .BTF + .BTF.ext compiler
|-- MaeBPF.Schema          Packed binary codecs, network endianness, and map layout fingerprints
|-- MaeBPF.Migration       Transactional hot-swap map migration planner and executor
|-- MaeBPF.Sim             Pure-Elixir macOS/Linux IR simulator
|-- MaeBPF.Test            Dual-mode Sim + Linux BPF_PROG_TEST_RUN harness
|-- MaeBPF.TestRun         Direct Linux BPF_PROG_TEST_RUN wrapper
|-- MaeBPF.Packet          Ethernet/IPv4/UDP/TCP packet builders, CIDR/LPM keys, event codecs
|-- MaeBPF.Probe           Kernel version, BTF/JIT, privilege, and feature probing
|-- MaeBPF.Diagnostics     Source-mapped Linux verifier error formatter
|-- MaeBPF.Disasm          eBPF ISA v3 disassembler
|-- MaeBPF.Server          OTP GenServer for multi-hook lifecycle, ringbuf, migration, and live debug
|-- MaeBPF.Map             Map CRUD, per-CPU lookup/sum/update, LPM CIDR helpers, dump/fill_ratio, pinning
|-- MaeBPF.Link            Safe XDP/TCX/tracepoint attach, chain ordering, update_program, pinning
|-- MaeBPF.RingBuf         Bounded/packed enif_select ring buffer consumer and decoder
|-- MaeBPF.Telemetry       Runtime stats toggle, prog_info, prog_dump, and kernel ID listing
`-- MaeBPF.Native          Private NIF bindings to priv/maebpf_nif.so (c_src/maebpf_nif.c)
```

## Optional C CO-RE Compilation

`:maebpf` contains no `clang` code. To compile C eBPF sources (`{:c, source}` / `{:c_source, source}` or `MaeBPF.compile_c/2`), add the companion [`:maebpf_c`](../maebpf_c/README.md) package to your dependencies; `:maebpf` detects `MaeBPF.Compiler.C` automatically at runtime.

## Quick Usage

```elixir
defmodule MyEdge.Gateway do
  use MaeBPF

  counter   :blocked_dns
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  stream    :alerts, ringbuf_kb: 256

  xdp :ingress do
    plug MaeBPF.Plugs.DropInvalid
    drop ipv4(src_in: :bad_cidrs), count: :blocked_dns
    drop udp(dport: 53), count: :blocked_dns, emit: :alerts
    pass tcp(dport: 443)
    default :pass
  end

  tcx :egress, direction: :egress do
    drop tcp(dport: 25)
    default :pass
  end
end

# Works on both macOS (:sim) and Linux (:both with BPF_PROG_TEST_RUN)
{:ok, res} = MaeBPF.Test.run(MyEdge.Gateway, :ingress, MaeBPF.Packet.udp(dport: 53))
```

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- On Linux (to build `priv/maebpf_nif.so` and run against the kernel): kernel >= 5.10 (6.6+ for TCX), `libbpf` >= 1.4 (`libbpf-dev`), `libelf-dev`, `zlib1g-dev`, C11 compiler (`cc`)
- On macOS: `mix compile` and `mix test` skip the Linux NIF build automatically and run the pure-Elixir compiler, simulator, and unit tests natively.

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```
