defmodule MaeBPF.Plugs.PassTCP do
  @moduledoc """
  Passes IPv4 TCP packets matching one or more destination or source ports.

  Options:
    * `:ports` / `:dport` / `:sport` - port or list of ports (`1..65535`)
    * `:count` - optional counter map name to increment on match
    * `:emit` - optional RingBuf stream name to emit a 16-byte event on match
  """

  use MaeBPF.Plug

  alias MaeBPF.IR

  @impl MaeBPF.Plug
  def init(opts) when is_list(opts), do: MaeBPF.Plug.normalize_port_opts(opts)

  @impl MaeBPF.Plug
  def ir(%{direction: dir, ports: ports, count: count, emit: emit}) do
    [
      %IR.Op{
        op: :match_l4_port,
        args: %{
          proto: :tcp,
          direction: dir,
          ports: ports,
          action: :pass,
          count: count,
          emit: emit
        },
        plug: __MODULE__,
        desc: "pass TCP #{dir} in #{MaeBPF.Plug.format_ports(ports)}"
      }
    ]
  end
end
