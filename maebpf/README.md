# maeBPF (`:maebpf`)

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf.svg?style=flat&color=blue)](https://hex.pm/packages/maebpf)

Pure-Elixir eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime with zero `clang` or LLVM dependencies.

## Example 1: Define a Multi-Hook Filter and Test on macOS or Linux

One Elixir module compiles AOT into a single little-endian `bpfel` ELF64 + BTF object embedded in `.beam` at `mix compile` time (works natively on macOS and Linux, zero `clang`):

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
```

Run `ExUnit` tests immediately on macOS with step-by-step per-plug traces, or run `:both` on Linux to verify 100% parity against the real kernel via `BPF_PROG_TEST_RUN`:

```elixir
# 1. Drop DNS UDP/53 and inspect which plug halted the packet
pkt = MaeBPF.Packet.udp(src: "203.0.113.9", dport: 53)
res = MaeBPF.Test.run!(MyEdge.Gateway, :ingress, pkt)

res.action
#=> :drop

res.trace
#=> [
#=>   {MaeBPF.Plugs.DropInvalid, :cont},
#=>   {MaeBPF.Plugs.Blocklist, :cont},
#=>   {MaeBPF.Plugs.DropUDP, {:halt, :drop}}
#=> ]

# 2. Match a CIDR entry in the LPM trie blocklist
cidr_pkt = MaeBPF.Packet.tcp(src: "10.99.1.2", dport: 443)

res =
  MaeBPF.Test.run!(MyEdge.Gateway, :ingress, cidr_pkt,
    maps: %{bad_cidrs: ["10.99.0.0/16"]}
  )

res.action
#=> :drop

# 3. On Linux, verify simulator parity against real kernel BPF_PROG_TEST_RUN
{:ok, both} = MaeBPF.Test.run(MyEdge.Gateway, :ingress, pkt, mode: :both)
both.parity
#=> true
```

## Example 2: Attach Live on Linux, Hot-Swap Rules, and Debug with Zero Downtime

```elixir
# Check Linux kernel version, BTF, JIT, privileges, and map/link support
{:ok, caps} = MaeBPF.probe()

# Attach both XDP ingress and TCX egress sharing one kernel Object + maps
{:ok, srv} =
  MaeBPF.attach(
    MyEdge.Gateway,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    ringbuf_map: "alerts",
    on_event: fn raw_bin ->
      IO.inspect(MaeBPF.Packet.decode_event(raw_bin), label: "alert")
    end
  )

# Inspect live status (links, program info, non-silent ringbuf_drops)
{:ok, info} = MaeBPF.status(srv)

# Dynamically toggle BPF_STATS_RUN_TIME only when profiling (off by default)
:ok = MaeBPF.enable_stats(srv)
{:ok, profiled} = MaeBPF.status(srv)
:ok = MaeBPF.disable_stats(srv)

# Atomically hot-swap to a new version (same link_id, live maps reused)
{:ok, swap_meta} = MaeBPF.hot_swap(srv, MyEdge.GatewayV2)

# Live zero-downtime per-plug tracing in IEx, then revert cleanly
{:ok, _} =
  MaeBPF.debug(srv,
    sample: 100,
    on_event: fn trace -> IO.inspect(trace, label: "plug_trace") end
  )

{:ok, _} = MaeBPF.undebug(srv)
```

## Example 3: Build and Hot-Swap a Dynamic Plug Pipeline at Runtime

Compose and compile new XDP rules in microseconds at runtime without `clang` or redeploying:

```elixir
{:ok, compiled} =
  MaeBPF.compile_pipeline(
    [
      MaeBPF.Plugs.DropInvalid,
      {MaeBPF.Plugs.DropUDP, ports: [53, 1900, 11211], count: :blocked_udp},
      {MaeBPF.Plugs.CountPackets, counter: :passed_pkts}
    ],
    hook: :xdp,
    default: :pass
  )

# Disassemble generated eBPF ISA v3 bytecode directly in IEx
IO.puts(MaeBPF.disasm(compiled.elf, source_map: compiled.source_map))

# Hot-swap straight onto a running server
{:ok, _} = MaeBPF.hot_swap(srv, compiled)
```

## Installation

Add `:maebpf` to your list of dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:maebpf, "~> 0.1.0"}
  ]
end
```

`:maebpf` contains no `clang` code. If you also want to compile raw C CO-RE eBPF programs (`{:c, source}` or `MaeBPF.compile_c/2`), add the optional companion [`:maebpf_c`](../maebpf_c/README.md) package to your dependencies; `:maebpf` discovers it automatically at runtime.

## Features

- **Unified Multi-Hook DSL & Fused `MaeBPF.Plug` Compiler (`use MaeBPF`)**: Compiles `xdp`, `tcx`, and `trace` hooks sharing maps into one `bpfel` ELF64 + BTF object with shared Eth/IPv4/L4 bounds-check deduplication, 512-byte stack validation, and hidden `ringbuf_drops` `PERCPU_ARRAY` counters on every `stream`.
- **Dual-Mode Testing & Diagnostics (`MaeBPF.Sim`, `MaeBPF.Test`, `MaeBPF.Diagnostics`, `MaeBPF.Disasm`)**: Pure-Elixir simulation on macOS/Linux, real Linux `BPF_PROG_TEST_RUN` parity checks, source-mapped kernel verifier diagnostics, and bytecode disassembly.
- **Schema Codecs & Live Map Migration (`MaeBPF.Schema`, `MaeBPF.Migration`)**: Zero-padding packed binary codecs with automatic network endianness (`be16`, `be32`, `ipv4`, `ipv6`, `mac`, `lpm_ipv4`) and transactional hot-swap map migration (`bpf_map__reuse_fd` for unchanged maps, batched copy + delta reconciliation for resized or evolved maps).
- **Managed Atomic Runtime (`MaeBPF.Server`, `MaeBPF.RingBuf`, `MaeBPF.Link`, `MaeBPF.Map`)**: C11 `libbpf` NIF with `BPF_LINK_UPDATE` hot-swap, safe XDP `exclusive` attach and TCX chain ordering, `/sys/fs/bpf` pinning with zero-drop crash takeover, bounded/packed `enif_select` ring buffers, and `PERCPU`/`LPM_TRIE`/`LRU_HASH` maps.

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

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- On Linux (to build `priv/maebpf_nif.so` and run against the kernel): kernel >= 5.10 (6.6+ for TCX), `libbpf` >= 1.4 (`libbpf-dev`), `libelf-dev`, `zlib1g-dev`, C11 compiler (`cc`)
- On macOS: `mix compile` and `mix test` skip the Linux NIF build automatically and run the pure-Elixir compiler, simulator, and unit tests natively.

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```
