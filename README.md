# maeBPF

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf.svg?style=flat&color=blue&label=maebpf)](https://hex.pm/packages/maebpf)
[![Hex.pm](https://img.shields.io/hexpm/v/maebpf_c.svg?style=flat&color=blue&label=maebpf_c)](https://hex.pm/packages/maebpf_c)

```text
  BEAM  <-- mirror -->  MAEB
                           + eBPF
                           -------> maeBPF (Managed Atomic eBPF)
```

Live-compiled, hot-swappable eBPF compiler, fused Plug pipeline DSL, and OTP-managed runtime for Elixir and BEAM.

## What You Can Write

### 1. Pure-Elixir Policy

Zero clang required. Compiles AOT on macOS and Linux and embeds the BPF ELF inside the BEAM module.

```elixir
defmodule MyEdge.Gateway do
  use MaeBPF

  counter   :blocked
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  blocklist :bad_domains, type: :lpm_domain, max_entries: 10_000
  stream    :alerts, ringbuf_kb: 256

  xdp :ingress do
    plug MaeBPF.Plugs.DropInvalid
    drop ipv4(src_in: :bad_cidrs), count: :blocked
    drop udp(dport: 53), count: :blocked, emit: :alerts
    pass tcp(dport: 443)
    default :pass
  end

  tcx :egress, direction: :egress do
    plug MaeBPF.Plugs.TLSSNI, domains: :bad_domains, count: :blocked, emit: :alerts
    default :pass
  end

  cgroup :app_egress, direction: :egress do
    scope ports: [80, 443] do
      drop ipv4(dst_in: :bad_cidrs), count: :blocked
    end

    default :pass
  end
end

# Simulate on macOS or verify :both parity against Linux BPF_PROG_TEST_RUN
res = MaeBPF.Test.run!(MyEdge.Gateway, :ingress, MaeBPF.Packet.udp(dport: 53))
res.action
#=> :drop

# Attach to NICs, systemd services, cgroups, or OTP supervisors; auto-detaches on exit
{:ok, sup} =
  MaeBPF.attach([
    {MyEdge.Gateway, targets: [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}]},
    {MyEdge.Gateway, targets: [app_egress: {:systemd, "app.service"}]}
  ])

:ok = MaeBPF.detach(sup)
```

### 2. Hybrid Elixir and Inline C CO-RE

Mix declarative plugs with inline C blocks, typed BTF globals, static BPF object linking, and full C TLS SNI filtering.

```elixir
defmodule MyEdge.HybridPolicy do
  use MaeBPFC,
    include_dirs: ["c_src"],
    includes: ["my_defs.h"],
    defines: [MAX_PORTS: 4],
    link_objects: ["priv/helper.bpf.o"]

  global :target_comm, {:string, 16}, default: "curl"
  global :target_port, :u32, default: 443
  global :watch_ports, {:array, :u16, 4}, default: [80, 443, 8080, 8443]
  global :magic_hdr, {:bytes, 4}, default: <<0xDE, 0xAD, 0xBE, 0xEF>>
  global :debug_mode, :bool, default: false, readonly: false

  blocklist :bad_domains, type: :lpm_domain, max_entries: 10_000
  counter   :dropped

  c_preamble ~BPFC"""
  static __always_inline int is_watched(__u16 port) {
      #pragma unroll
      for (int i = 0; i < MAX_PORTS; i++) {
          if (watch_ports[i] == port) return 1;
      }
      return 0;
  }
  """

  xdp :ingress do
    plug MaeBPF.Plugs.DropInvalid

    plug ~BPFC"""
    if (pkt.l4_ok && (pkt.dport == target_port || is_watched(pkt.dport))) {
        return MAEBPF_DROP;
    }
    """

    default :pass
  end

  tcx :egress, direction: :egress do
    plug MaeBPFC.Plugs.TLSSNI,
      domains: :bad_domains,
      max_extensions: 64,
      ipv6: true,
      vlan: true,
      ech_action: :drop,
      split_action: {:tproxy, 15001},
      count: :dropped

    default :pass
  end
end

{:ok, srv} =
  MaeBPF.attach(
    MyEdge.HybridPolicy,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    globals: %{target_port: 8443, target_comm: "nginx", debug_mode: true}
  )

{:ok, true} = MaeBPF.get_global(srv, :debug_mode)
:ok = MaeBPF.put_global(srv, :debug_mode, false)
IO.puts(MyEdge.HybridPolicy.__maebpf__(:c_source))
```

## Packages

### [maebpf](maebpf/README.md)

Core package with zero clang or LLVM dependencies.

- Pure-Elixir eBPF compiler (`MaeBPF.Compiler.Pure`) and fused Plug pipeline DSL (`use MaeBPF`)
- Pure-Elixir TLS SNI filtering (`MaeBPF.Plugs.TLSSNI`), typed schemas (`MaeBPF.Schema`), and BTF globals (`MaeBPF.Globals`)
- Local simulator and Linux kernel parity test harness (`MaeBPF.Sim`, `MaeBPF.Test`)
- C11 libbpf 1.5 runtime supporting XDP, TCX, cgroup_skb, tracepoint, kprobe, uprobe, fentry/fexit, LSM, iter, and PROG_ARRAY
- Atomic hot-swap, `enif_select` ring buffers, and OTP supervision

### [maebpf_c](maebpf_c/README.md)

Optional C CO-RE compiler companion, auto-discovered by `:maebpf` when added to `deps`.

- Inline C blocks (`use MaeBPFC`, `~BPFC`) with exact `#line` Elixir error mapping
- Typed `.rodata`, `.data`, and `.bss` globals via `global/3`, plus `c_preamble`, includes, and defines
- Static linking for BPF-target `.bpf.o` objects via `link_objects:` and cached `vmlinux.h`
- Full C TLS SNI plug (`MaeBPFC.Plugs.TLSSNI`) with 64-extension `bpf_iter_num`, IPv6, VLAN, ECH, and optional TPROXY punt

## Building and Testing

```sh
# Core pure package (macOS or Linux)
cd maebpf
mix compile --warnings-as-errors
mix test

# Optional C CO-RE companion package against local checkout (macOS or Linux)
cd ../maebpf_c
MAEBPF_PATH=../maebpf mix compile --warnings-as-errors
MAEBPF_PATH=../maebpf mix test
```
