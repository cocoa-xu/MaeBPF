defmodule MaeBPFC.InlineC do
  @moduledoc """
  Compile-time representation of an inline C eBPF snippet created by
  `~BPFC\"\"\"...\"\"\"` (`MaeBPFC.Sigils.sigil_BPFC/2`).

  Carries the original Elixir `:file` and `:line` so `MaeBPFC.Codegen` emits
  accurate `#line` directives and `clang` errors point directly to the Elixir
  source line.
  """

  alias MaeBPF.IR

  @type t :: %__MODULE__{
          code: String.t(),
          file: String.t() | nil,
          line: non_neg_integer() | nil,
          modifiers: charlist()
        }

  @enforce_keys [:code]
  defstruct [:code, :file, :line, modifiers: []]

  @doc false
  def expand_plug(%__MODULE__{} = ic, _raw_opts, meta) do
    file = ic.file || Keyword.get(meta, :file)
    line = ic.line || Keyword.get(meta, :line)

    op = %IR.Op{
      op: :inline_c,
      args: %{
        code: ic.code,
        file: file,
        line: line,
        modifiers: ic.modifiers
      },
      plug: MaeBPFC.Plugs.InlineC,
      file: file,
      line: line,
      desc: "inline C block"
    }

    {[], [op]}
  end
end
