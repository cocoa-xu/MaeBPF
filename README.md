# maeBPF

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf.svg?style=flat&color=blue&label=maebpf)](https://hex.pm/packages/maebpf)
[![Hex.pm](https://img.shields.io/hexpm/v/maebpf_c.svg?style=flat&color=blue&label=maebpf_c)](https://hex.pm/packages/maebpf_c)

```text
  BEAM  <-- mirror -->  MAEB
                           + eBPF
                           -------> maeBPF (Managed Atomic eBPF)
```

**Managed Atomic eBPF** (`maeBPF`) is a live-compiled, hot-swappable eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime for Elixir/BEAM.

## Packages

### [`:maebpf`](maebpf/README.md)

Pure core Elixir runtime and compiler with zero `clang` or LLVM dependencies:

- **Unified Multi-Hook DSL & Fused `MaeBPF.Plug` Compiler**: Write `use MaeBPF` modules with `xdp`, `tcx`, `cgroup` (`cgroup_skb/ingress`, `cgroup_skb/egress`), and `trace` hooks (plus `scope ports:` blocks and tracepoint `pids:` filtering) sharing maps in one ELF64 + BTF binary, AOT-embedded into `.beam` on both macOS and Linux.
- **Policy-vs-Target Separation & OTP Supervision**: Policy modules are pure compiled blueprints with generated `child_spec/1` and `start_link/1`. Attach to NICs, Linux cgroup v2 apps (`{:cgroup, path}`, `{:systemd, unit}`, `{:pid, os_pid}`), lists of targets (`MaeBPF.attach/1,2,3`), or standard OTP `Supervisor` trees; `MaeBPF.detach/1` or process exit automatically detaches every unpinned kernel link.
- **Zero-Polling Runtime & Atomic Hot-Swap**: C11 `libbpf` NIF supporting `BPF_LINK_UPDATE` atomic program replacement, `/sys/fs/bpf` pinning with zero-drop crash takeover, bounded/packed `enif_select` ring buffers, and `LPM_TRIE` / `LRU_HASH` / `PERCPU` maps.
- **Packed Schemas & Live Map Migration**: Zero-padding binary codecs with automatic network byte-order handling (`MaeBPF.Schema`) and transactional hot-swap map migration (`MaeBPF.Migration`).
- **Dual-Mode Testing & Live Zero-Downtime Debug**: Step-by-step IR simulation on macOS and Linux (`MaeBPF.Sim`), real Linux `BPF_PROG_TEST_RUN` parity checks (`MaeBPF.Test`), source-mapped verifier diagnostics (`MaeBPF.Diagnostics`), and live `MaeBPF.debug/2` / `MaeBPF.undebug/1` tracing.
- **Kernel Introspection**: `MaeBPF.Probe` capability/privilege checks, `MaeBPF.Telemetry` runtime stats toggle and `prog_dump`, plus `MaeBPF.Disasm`.

### [`:maebpf_c`](maebpf_c/README.md)

Optional C CO-RE compiler companion (auto-discovered by `:maebpf` when added to your dependencies):

- **In-Memory C CO-RE Compilation**: Compiles C eBPF sources via Linux `memfd_create` and `clang -O2 -g -target bpf` with zero temporary files.
- **Cached `vmlinux.h` Management**: Generates and caches kernel BTF headers once per kernel release via `bpftool`.
- **Seamless `:maebpf` Integration**: Automatically enables `{:c, source}` compilation in `MaeBPF.attach/3`, `MaeBPF.Server`, and `MaeBPF.hot_swap/3`.

## Quick Example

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

  cgroup :app_egress, direction: :egress do
    scope ports: [80, 443] do
      drop ipv4(dst_in: :bad_cidrs), count: :blocked_dns
    end

    default :pass
  end
end

# Runs natively on macOS (:sim) or Linux (:both with BPF_PROG_TEST_RUN)
{:ok, res} = MaeBPF.Test.run(MyEdge.Gateway, :ingress, MaeBPF.Packet.udp(dport: 53))

# On Linux, attach to NICs, cgroups/systemd services, or OTP supervisors, then auto-detach
{:ok, sup} = MaeBPF.attach([{MyEdge.Gateway, targets: [app_egress: {:systemd, "app.service"}]}])
:ok = MaeBPF.detach(sup)
```

## Building and Testing

Each package builds and tests independently on both macOS (pure-Elixir compiler, simulator, and unit tests; Linux NIF build is skipped automatically) and Linux (full `libbpf` C11 NIF build and kernel tests):

```sh
# Core pure package (zero clang dependency)
cd maebpf
mix compile --warnings-as-errors
mix test

# Optional C CO-RE companion package
cd ../maebpf_c
mix compile --warnings-as-errors
mix test
```

To run the full Linux live verification suite exercising both `:maebpf` and `:maebpf_c` inside an isolated network namespace:

```sh
cd maebpf_c
sudo nsenter --net=/var/run/netns/maebpf_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
