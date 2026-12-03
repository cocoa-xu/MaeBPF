# maeBPF (`:maebpf`)

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf.svg?style=flat&color=blue)](https://hex.pm/packages/maebpf)

Pure-Elixir eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime with zero `clang` or LLVM dependencies.

## Mental Model: Blueprint -> Attach -> Auto-Detach

1. **Blueprint != Active**: Defining `defmodule MyPolicy do use MaeBPF ... end` compiles eBPF bytecode into `.beam` with zero kernel mutations. Policies declare rules and maps; runtime targets live outside the module.
2. **Explicit Activation**: Attach the same policy module to an interface (`{:xdp, "eth0"}`, `{:tcx, "eth0", :egress}`), a Linux cgroup v2 app/service (`{:cgroup, path}`, `{:systemd, "app.service"}`, `{:pid, os_pid}`), a list of targets (`MaeBPF.attach([...])`), or directly inside an OTP `Supervisor`.
3. **Automatic Teardown**: Calling `MaeBPF.detach(handle)` or exiting the owning process/supervisor automatically detaches every unpinned kernel `bpf_link` cleanly (unless explicitly persisted via `pin_dir:`).

## Example 1: App-Scoped `cgroup` Policy with `scope ports:`

Scope outbound rules to specific ports inside a `cgroup :egress` policy so traffic on other ports (for example SSH on 22 or metrics on 9090) skips the blocklist untouched, and other applications on the host are unaffected:

```elixir
defmodule MyApp.EgressPolicy do
  use MaeBPF

  counter   :blocked
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  stream    :alerts, ringbuf_kb: 256

  cgroup :egress, direction: :egress do
    plug MaeBPF.Plugs.DropInvalid

    scope ports: [80, 443] do
      drop ipv4(dst_in: :bad_cidrs), count: :blocked, emit: :alerts
    end

    default :pass
  end
end
```

Test immediately on macOS (`:sim`) or verify 100% parity against real Linux `BPF_PROG_TEST_RUN` (`:both`):

```elixir
# Blocked HTTPS destination inside scoped ports [80, 443]
res =
  MaeBPF.Test.run!(
    MyApp.EgressPolicy,
    :egress,
    MaeBPF.Packet.tcp(dst: "198.51.100.2", dport: 443),
    maps: %{bad_cidrs: ["198.51.100.0/24"]}
  )

res.action
#=> :drop

# Same destination IP on port 22 (outside scope ports: [80, 443]) passes untouched
ssh =
  MaeBPF.Test.run!(
    MyApp.EgressPolicy,
    :egress,
    MaeBPF.Packet.tcp(dst: "198.51.100.2", dport: 22),
    maps: %{bad_cidrs: ["198.51.100.0/24"]}
  )

ssh.action
#=> :pass
```

## Example 2: Attach to One App, Multiple Targets, or an OTP `Supervisor`

Policy modules implement standard OTP `child_spec/1` and `start_link/1` with deterministic per-target IDs, so multiple instances coexist cleanly in one `Supervisor`:

```elixir
# 1. Attach to a single app via cgroup path, systemd unit, or OS PID
{:ok, srv} = MaeBPF.attach(MyApp.EgressPolicy, {:systemd, "payments.service"})
:ok = MaeBPF.detach(srv)

# 2. Apply one policy across multiple services (starts a MaeBPF.Supervisor)
{:ok, sup} =
  MaeBPF.attach(MyApp.EgressPolicy, [
    {:systemd, "payments.service"},
    {:systemd, "checkout.service"}
  ])

:ok = MaeBPF.detach(sup)

# 3. Supervise a heterogeneous list of NIC, cgroup, and tracepoint policies
{:ok, sup} =
  MaeBPF.attach([
    {MyEdge.Gateway, targets: [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}]},
    {MyApp.EgressPolicy, {:cgroup, "/sys/fs/cgroup/my_app"}},
    {MyAudit.Syscalls, {:tracepoint, "raw_syscalls", "sys_enter"}, pids: [app_os_pid]}
  ])

# Stops all supervised workers in reverse order and detaches all unpinned links
:ok = MaeBPF.detach(sup)

# 4. Drop straight into your Phoenix/OTP Application supervision tree
children = [
  {MyApp.EgressPolicy, target: {:systemd, "payments.service"}},
  {MyApp.EgressPolicy, target: {:systemd, "checkout.service"}}
]

Supervisor.start_link(children, strategy: :one_for_one)
```

## Example 3: Multi-Hook NIC Policy, Atomic Hot-Swap, and Live Zero-Downtime Debug

One module can declare shared maps across `xdp`, `tcx`, `cgroup`, and `trace` hooks compiled into a single ELF64 + BTF object:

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

# Attach both hooks sharing one kernel Object + maps
{:ok, srv} =
  MaeBPF.attach(
    MyEdge.Gateway,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    ringbuf_map: "alerts",
    on_event: fn raw_bin ->
      IO.inspect(MaeBPF.Packet.decode_event(raw_bin), label: "alert")
    end
  )

# Atomically hot-swap to a new version (same link_id, live maps reused)
{:ok, _swap_meta} = MaeBPF.hot_swap(srv, MyEdge.GatewayV2)

# Live zero-downtime per-plug tracing in IEx, then revert cleanly
{:ok, _} = MaeBPF.debug(srv, sample: 100)
{:ok, _} = MaeBPF.undebug(srv)

# Immediately detaches every unpinned kernel link
:ok = MaeBPF.detach(srv)
```

## Example 4: Dynamic Plug Pipeline at Runtime

Compose, disassemble, and hot-swap new pipelines in microseconds at runtime without `clang`:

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

IO.puts(MaeBPF.disasm(compiled.elf, source_map: compiled.source_map))
{:ok, _} = MaeBPF.hot_swap(srv, compiled)
```

## Example 5: Pure-Elixir TLS SNI Filtering (`MaeBPF.Plugs.TLSSNI`)

Zero-`clang` TLS ClientHello SNI filtering on `tcx` or `cgroup` hooks using reversed-FQDN `LPM_TRIE` (exact + arbitrary-depth `*.suffix` wildcards) and a 5-tuple `LRU_HASH` flow cache with `TCP SYN` invalidation:

```elixir
defmodule MyEdge.EgressSNI do
  use MaeBPF

  blocklist :blocked_domains, type: :lpm_domain, max_entries: 10_000
  counter   :sni_blocked
  stream    :sni_alerts, ringbuf_kb: 256

  tcx :egress, direction: :egress do
    plug MaeBPF.Plugs.TLSSNI,
      domains: :blocked_domains,
      mode: :blocklist,
      ech_action: :pass,
      split_action: :pass,
      count: :sni_blocked,
      emit: :sni_alerts

    default :pass
  end
end

# Simulate locally on macOS or verify :both parity on Linux
res =
  MaeBPF.Test.run!(
    MyEdge.EgressSNI,
    :egress,
    MaeBPF.Packet.tls_client_hello(sni: "a.b.c.blocked.org"),
    maps: %{blocked_domains: ["evil.example.com", "*.blocked.org"]}
  )

res.action
#=> :drop

# Attach live and add/remove rules at runtime
{:ok, srv} = MaeBPF.attach(MyEdge.EgressSNI, {:tcx, "eth0", :egress})
:ok = MaeBPF.map_put_domain(srv, "blocked_domains", "*.blocked.org")
:ok = MaeBPF.map_delete_domain(srv, "blocked_domains", "*.blocked.org")
```

For allowlist policies, declare `allowlist :allowed_domains, type: :lpm_domain` and pass `mode: :allowlist, ech_action: :drop, split_action: :drop`.

## Example 6: Tracing, Probes, BTF Globals, Tail Calls, and Custom Compilers

```elixir
# Auto-attach fentry/kprobe/uprobe/LSM/iter objects with conditional autoload and BTF globals
{:ok, srv} =
  MaeBPF.attach(
    elf_or_mod,
    :auto,
    autoload: %{
      "fentry_open" => {:when_supported, :fentry},
      "kprobe_open" => {:when_unsupported, :fentry}
    },
    globals: %{max_pps: 25_000, enabled: true, target_comm: "curl"},
    prog_arrays: %{"jump_table" => %{0 => "tail_v1"}},
    swap_strategy: :overlap
  )

{:ok, true} = MaeBPF.get_global(srv, :enabled)
:ok = MaeBPF.put_global(srv, :enabled, false)
:ok = MaeBPF.map_put_prog(srv, "jump_table", 0, "tail_v2")
{:ok, iter_bytes} = MaeBPF.read_iter(srv, max_bytes: 1_048_576)

# Locate a shared library inside a running process for uprobe attachment
{:ok, libssl} = MaeBPF.Target.find_process_library(os_pid, "libssl.so")
{:ok, up} = MaeBPF.attach(uprobe_elf, {:uprobe, libssl, "SSL_write", pid: os_pid})

# Pluggable compiler backend via @behaviour MaeBPF.Compiler
defmodule MyPolicy do
  use MaeBPF, compiler: MyCustomCompiler
  ...
end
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

- **Unified Multi-Hook DSL & Fused `MaeBPF.Plug` Compiler (`use MaeBPF`, `@behaviour MaeBPF.Compiler`)**: Compiles `xdp`, `tcx`, `cgroup` (`cgroup_skb/ingress`, `cgroup_skb/egress`), and `trace` hooks (with `scope ports:`, `allowlist`/`blocklist`, pure-Elixir `MaeBPF.Plugs.TLSSNI`, and pluggable compiler backends) into one `bpfel` ELF64 + BTF object with shared bounds-check fusion, 512-byte stack validation, and hidden `ringbuf_drops` counters.
- **Policy-vs-Target Separation & OTP Supervision (`MaeBPF.Target`, `MaeBPF.Supervisor`, `MaeBPF.Server`)**: Generated OTP `child_spec/1` and `start_link/1`, full `libbpf 1.5` target resolution (`:xdp`, `:tcx`, `:cgroup`, `:systemd`, `:pid`, `:tracepoint`, `:kprobe`, `:uprobe`, `:fentry`, `:fexit`, `:fmod_ret`, `:lsm`, `:raw_tracepoint`, `:freplace`, `:iter`, `:auto`), conditional `autoload:`, declarative `prog_arrays:`, `swap_strategy: :atomic | :overlap | :replace | :auto`, and automatic kernel link teardown.
- **BTF Globals & Schema Codecs (`MaeBPF.Globals`, `MaeBPF.Schema`, `MaeBPF.Migration`)**: Zero-padding packed codecs (`:bool`, `{:string, n}`, `{:array, elem, n}`, integers, `:ipv4`, `:be16`/`:be32`), BTF-driven `.rodata`/`.data`/`.bss` global configuration and live updates, and transactional hot-swap map migration.
- **Dual-Mode Testing & Diagnostics (`MaeBPF.Sim`, `MaeBPF.Test`, `MaeBPF.Diagnostics`, `MaeBPF.Disasm`)**: Pure-Elixir simulation on macOS/Linux (including `Packet.tls_client_hello/1`), real Linux `BPF_PROG_TEST_RUN` parity checks, source-mapped kernel verifier diagnostics, and bytecode disassembly.
- **Managed Atomic Runtime (`MaeBPF.RingBuf`, `MaeBPF.Link`, `MaeBPF.Map`)**: C11 `libbpf` NIF with `BPF_LINK_UPDATE` hot-swap, `BPF_TOKEN` support, `PROG_ARRAY` tail-call updates, reversed-FQDN `LPM_TRIE` helpers, `/sys/fs/bpf` pinning with zero-drop crash takeover, and bounded/packed `enif_select` ring buffers.

## Module Layout

```text
MaeBPF                     Top-level facade (use MaeBPF, attach/1..3, detach, hot_swap, globals, tail calls, iter, debug, probe, test_run)
|-- MaeBPF.DSL             Compile-time use MaeBPF macro DSL, allowlist/blocklist, scope blocks, AOT ELF embedding, OTP child_spec/1
|-- MaeBPF.Compiler        @behaviour MaeBPF.Compiler for pluggable compiler backends
|-- MaeBPF.Compiler.Pure   Zero-clang Elixir eBPF ISA v3 + ELF64 + .BTF + .BTF.ext compiler
|-- MaeBPF.Globals         BTF-driven .rodata/.data/.bss global variable discovery, pre-load patching, and live reads/writes
|-- MaeBPF.Target          Target resolution (:xdp, :tcx, :cgroup, :systemd, :pid, :kprobe, :uprobe, :fentry, :lsm, :freplace, :iter, :auto)
|-- MaeBPF.Supervisor      Standard OTP Supervisor for multi-policy and multi-target trees
|-- MaeBPF.IR              Multi-program IR, header fusion analysis, stack & budget safety checks
|-- MaeBPF.Plug            Fused compile-time plug behaviour and built-in MaeBPF.Plugs.* (including MaeBPF.Plugs.TLSSNI)
|-- MaeBPF.Schema          Packed binary codecs (:bool, {:string, n}, {:array, t, n}, scalars, IPv4), endianness, and fingerprints
|-- MaeBPF.Migration       Transactional hot-swap map migration planner and executor
|-- MaeBPF.Sim             Pure-Elixir macOS/Linux IR simulator
|-- MaeBPF.Test            Dual-mode Sim + Linux BPF_PROG_TEST_RUN harness
|-- MaeBPF.TestRun         Direct Linux BPF_PROG_TEST_RUN wrapper
|-- MaeBPF.Packet          Ethernet/IPv4/UDP/TCP/TLS ClientHello packet builders, CIDR/LPM keys, event codecs
|-- MaeBPF.Probe           Kernel version, BTF/JIT, LSM, privilege, and feature probing
|-- MaeBPF.Diagnostics     Source-mapped Linux verifier error formatter
|-- MaeBPF.Disasm          eBPF ISA v3 disassembler
|-- MaeBPF.Server          OTP GenServer for multi-hook lifecycle, globals, autoload, tail calls, ringbuf, migration, and live debug
|-- MaeBPF.Map             Map CRUD, per-CPU lookup/sum/update, CIDR & reversed-FQDN LPM helpers, PROG_ARRAY, pinning
|-- MaeBPF.Link            Safe XDP/TCX/cgroup/tracepoint/kprobe/uprobe/tracing/LSM/iter attach, update_program, pinning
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
