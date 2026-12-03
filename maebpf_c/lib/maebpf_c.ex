defmodule MaeBPFC do
  @moduledoc """
  Optional C CO-RE eBPF compiler companion package for `:maebpf`.

  Convenience facade delegating to `MaeBPF.Compiler.C`, which compiles C eBPF
  sources in memory via Linux `memfd_create`, `clang`, and a cached kernel
  `vmlinux.h`.

  When `:maebpf_c` is added as a dependency alongside `:maebpf`, functions on
  `MaeBPF` (`MaeBPF.compile_c/2`, `MaeBPF.compile_c_timed/2`,
  `MaeBPF.ensure_vmlinux_h/1`, and `{:c, source}` / `{:c_source, source}`
  inputs in `MaeBPF.attach/3`, `MaeBPF.Server`, and `MaeBPF.hot_swap/3`)
  automatically discover and dispatch to `MaeBPF.Compiler.C`.
  """

  alias MaeBPF.Compiler.C

  defdelegate compile(c_source, opts \\ []), to: C
  defdelegate compile_timed(c_source, opts \\ []), to: C
  defdelegate ensure_vmlinux_h(opts \\ []), to: C
end
