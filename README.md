# maeBPF

```text
  BEAM  <-- mirror -->  MAEB
                           + eBPF
                           -------> maeBPF (Managed Atomic eBPF)
```

**Managed Atomic eBPF** (`maeBPF`) is an Elixir/BEAM eBPF runtime and compiler monorepo organized as independent, additive Mix packages:

| Package | Path | Description |
| --- | --- | --- |
| `:maebpf` | [maebpf/](maebpf/README.md) | Pure core runtime: zero-`clang` Elixir eBPF ISA v3/ELF64/BTF compiler, `libbpf` C11 NIF, atomic `BPF_LINK_UPDATE` hot-swap, bpffs pinning, per-CPU maps, and zero-polling `enif_select` ring buffers. |
| `:maebpf_c` | [maebpf_c/](maebpf_c/README.md) | Optional C CO-RE compiler companion (`MaeBPF.Compiler.C` / `MaeBPFC`) using Linux `memfd_create`, `clang`, and cached `vmlinux.h`. Automatically discovered by `:maebpf` when present. |

## Building and Testing

Each package builds and tests independently on both macOS (pure-Elixir compiler and unit tests; Linux NIF build is skipped automatically) and Linux (full `libbpf` C11 NIF build and tests):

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

To run the full Linux live verification suite exercising both `:maebpf` and `:maebpf_c` against an isolated `veth` pair inside a dedicated network namespace:

```sh
cd maebpf_c
sudo nsenter --net=/var/run/netns/maebpf_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
