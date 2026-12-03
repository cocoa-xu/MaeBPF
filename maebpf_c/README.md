# maeBPF C Compiler (`:maebpf_c`)

[![Hex.pm](https://img.shields.io/hexpm/v/maebpf_c.svg?style=flat&color=blue)](https://hex.pm/packages/maebpf_c)

Optional companion Mix package providing live in-memory C CO-RE eBPF compilation (`MaeBPF.Compiler.C` and `MaeBPFC`) for [`:maebpf`](../maebpf/README.md).

## Features

- **In-Memory C CO-RE Compilation (`MaeBPF.Compiler.C`)**: Feeds C source to `clang -O2 -g -target bpf -mcpu=v3 -c -o -` via Linux `memfd_create` (with temporary file fallback on non-Linux hosts) and reads the compiled ELF64 object directly from stdout.
- **Cached `vmlinux.h` Management**: Dumps kernel BTF once from `/sys/kernel/btf/vmlinux` via `bpftool` into a per-kernel cache directory.
- **Automatic `:maebpf` Integration**: Adding `:maebpf_c` to your dependencies automatically enables `MaeBPF.compile_c/2`, `MaeBPF.compile_c_timed/2`, `MaeBPF.ensure_vmlinux_h/1`, and `{:c, source}` / `{:c_source, source}` sources in `MaeBPF.attach/3`, `MaeBPF.Server`, and `MaeBPF.hot_swap/3`.

## Quick Usage

```elixir
# Add both :maebpf and :maebpf_c (or :maebpf_c, which depends on :maebpf)
{:ok, elf} = MaeBPFC.compile(c_source)

# Or pass C source directly through the MaeBPF facade
{:ok, srv} =
  MaeBPF.attach(
    {:c, v1_c_source},
    {:xdp, "veth0"},
    program: "xdp_monitor",
    ringbuf_map: "events_rb",
    on_event: fn sample_bin -> IO.inspect(byte_size(sample_bin)) end
  )

{:ok, swap_meta} = MaeBPF.hot_swap(srv, {:c, v2_c_source})
```

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- `clang` with BPF target support (`-target bpf`)
- `bpftool` and `/sys/kernel/btf/vmlinux` on Linux for CO-RE `vmlinux.h` generation

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```

To run the full Linux live verification script exercising both `:maebpf` and `:maebpf_c` inside an isolated network namespace:

```sh
sudo nsenter --net=/var/run/netns/maebpf_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
