defmodule MaeBPF.Plugs.DropInvalid do
  @moduledoc """
  Drops frames shorter than 14 bytes (Ethernet header) or malformed IPv4
  packets (`ethertype == 0x0800` with fewer than 34 bytes or `ihl < 5`).
  """

  use MaeBPF.Plug

  alias MaeBPF.IR

  @impl MaeBPF.Plug
  def init(opts) when is_list(opts) do
    %{
      count: Keyword.get(opts, :count),
      emit: Keyword.get(opts, :emit)
    }
  end

  @impl MaeBPF.Plug
  def ir(%{count: count, emit: emit}) do
    [
      %IR.Op{
        op: :drop_invalid,
        args: %{count: count, emit: emit},
        plug: __MODULE__,
        desc: "drop truncated (<14B) or malformed IPv4 packets"
      }
    ]
  end
end
