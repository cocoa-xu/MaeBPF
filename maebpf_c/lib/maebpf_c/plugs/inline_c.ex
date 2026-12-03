defmodule MaeBPFC.Plugs.InlineC do
  @moduledoc """
  `MaeBPF.Plug` wrapper for inline eBPF C blocks.

  Prefer `plug ~BPFC\"\"\"...\"\"\"` directly inside `use MaeBPFC` hooks; use
  `MaeBPFC.Plugs.InlineC` when passing options or building pipelines
  programmatically.

      plug MaeBPFC.Plugs.InlineC,
        code: ~BPFC\"\"\"
        if (pkt.l4_ok && pkt.dport == target_port) return MAEBPF_DROP;
        \"\"\"
  """

  use MaeBPF.Plug

  alias MaeBPF.IR
  alias MaeBPFC.InlineC

  @impl MaeBPF.Plug
  def init(opts) when is_list(opts) do
    case Keyword.fetch(opts, :code) do
      {:ok, %InlineC{} = ic} ->
        %{
          code: ic.code,
          file: ic.file,
          line: ic.line,
          modifiers: ic.modifiers,
          desc: Keyword.get(opts, :desc, "inline C block")
        }

      {:ok, code} when is_binary(code) ->
        %{
          code: code,
          file: Keyword.get(opts, :file),
          line: Keyword.get(opts, :line),
          modifiers: [],
          desc: Keyword.get(opts, :desc, "inline C block")
        }

      _ ->
        raise ArgumentError,
              "MaeBPFC.Plugs.InlineC requires :code option (~BPFC\"\"\"...\"\"\" or binary string)"
    end
  end

  @impl MaeBPF.Plug
  def ir(opts) do
    [
      %IR.Op{
        op: :inline_c,
        args: %{
          code: opts.code,
          file: opts.file,
          line: opts.line,
          modifiers: opts.modifiers
        },
        plug: __MODULE__,
        file: opts.file,
        line: opts.line,
        desc: opts.desc
      }
    ]
  end
end
