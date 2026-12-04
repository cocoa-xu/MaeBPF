defmodule MaeBPF.DSL do
  @moduledoc """
  Unified compile-time DSL backing `use MaeBPF`.

  One Elixir module compiles to one multi-program, multi-map little-endian
  `bpfel` ELF64 object embedded directly into the `.beam` at `mix compile` time
  (on both macOS and Linux with zero `clang` dependency).

  Example:

      defmodule MyEdge.Gateway do
        use MaeBPF

        counter   :blocked_dns
        blocklist :bad_ips, type: :lpm_ipv4, max_entries: 10_000
        stream    :alerts,  ringbuf_kb: 256

        xdp :ingress do
          plug MaeBPF.Plugs.DropInvalid
          drop ipv4(src_in: :bad_ips), count: :blocked_dns
          drop udp(dport: 53),         count: :blocked_dns, emit: :alerts
          pass tcp(dport: 443)
          default :pass
        end

        tcx :egress, direction: :egress do
          drop tcp(dport: 25)
          default :pass
        end
      end
  """

  alias MaeBPF.Compiler.Pure
  alias MaeBPF.IR
  alias MaeBPF.IR.MapDef
  alias MaeBPF.IR.Program
  alias MaeBPF.Plug, as: BpfPlug

  defmacro __using__(opts \\ []) do
    license = Keyword.get(opts, :license, "GPL")
    compiler = Keyword.get(opts, :compiler, MaeBPF.Compiler.Pure)
    compiler_opts = Keyword.get(opts, :compiler_opts, [])

    quote do
      import MaeBPF.DSL,
        only: [
          counter: 1,
          counter: 2,
          blocklist: 1,
          blocklist: 2,
          allowlist: 1,
          allowlist: 2,
          stream: 1,
          stream: 2,
          bpf_map: 2,
          global: 2,
          global: 3,
          c_preamble: 1,
          xdp: 2,
          xdp: 3,
          tcx: 2,
          tcx: 3,
          cgroup: 2,
          cgroup: 3,
          trace: 3,
          trace: 4,
          scope: 2,
          plug: 1,
          plug: 2,
          drop: 1,
          drop: 2,
          pass: 1,
          pass: 2,
          default: 1
        ]

      Module.register_attribute(__MODULE__, :__maebpf_maps__, accumulate: true)
      Module.register_attribute(__MODULE__, :__maebpf_programs__, accumulate: true)
      Module.register_attribute(__MODULE__, :__maebpf_plug_maps__, accumulate: true)
      Module.register_attribute(__MODULE__, :__maebpf_globals__, accumulate: true)
      Module.register_attribute(__MODULE__, :__maebpf_c_preamble__, accumulate: true)
      Module.put_attribute(__MODULE__, :__maebpf_license__, unquote(license))
      Module.put_attribute(__MODULE__, :__maebpf_compiler__, unquote(compiler))
      Module.put_attribute(__MODULE__, :__maebpf_compiler_opts__, unquote(compiler_opts))
      Module.put_attribute(__MODULE__, :__maebpf_in_hook__, false)
      Module.put_attribute(__MODULE__, :__maebpf_hook_ops__, [])
      Module.put_attribute(__MODULE__, :__maebpf_hook_default__, :pass)

      @before_compile MaeBPF.DSL
    end
  end

  # ==================== Module-Level Map Declarations ====================

  @doc """
  Declares a module-level counter map (`:percpu_array` by default, `key: u32`,
  `value: u64`).
  """
  defmacro counter(id, opts \\ []) do
    quote do
      @__maebpf_maps__ MaeBPF.IR.counter_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a module-level IPv4 or domain blocklist map
  (`type: :lpm_ipv4 | :lpm_domain | :lru_hash | :hash`).
  """
  defmacro blocklist(id, opts \\ []) do
    quote do
      @__maebpf_maps__ MaeBPF.IR.blocklist_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a module-level IPv4 or domain allowlist map
  (`type: :lpm_domain | :lpm_ipv4 | :lru_hash | :hash`).

      allowlist :allowed_domains, type: :lpm_domain, max_entries: 10_000
  """
  defmacro allowlist(id, opts \\ []) do
    quote do
      @__maebpf_maps__ MaeBPF.IR.allowlist_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a module-level RingBuf event stream (`ringbuf_kb:` default `256`).
  IR normalization automatically registers `"__maebpf_rb_drops_<name>"`.
  """
  defmacro stream(id, opts \\ []) do
    quote do
      @__maebpf_maps__ MaeBPF.IR.stream_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a custom BPF map using explicit `%MaeBPF.IR.MapDef{}` fields.
  """
  defmacro bpf_map(id, opts) do
    quote do
      @__maebpf_maps__ struct!(
                         MaeBPF.IR.MapDef,
                         Keyword.merge(
                           [id: unquote(id), name: Atom.to_string(unquote(id))],
                           unquote(opts)
                         )
                       )
    end
  end

  @doc """
  Declares a typed eBPF global variable in `.rodata` (`readonly: true`, default)
  or `.data`/`.bss` (`readonly: false`) for `use MaeBPFC` modules.

      global :target_comm, {:string, 16}, default: "curl"
      global :target_port, :u32, default: 443
      global :watch_ports, {:array, :u16, 4}, default: [80, 443, 8080, 8443]
      global :magic_hdr, {:bytes, 4}, default: <<0xDE, 0xAD, 0xBE, 0xEF>>
      global :debug_mode, :bool, default: false, readonly: false

  Supported types: `:bool`, `:u8`, `:u16`, `:u32`, `:u64`, `:i8`, `:i16`,
  `:i32`, `:i64`, `:be16`, `:be32`, `:be64`, `:ipv4`, `:ipv6`, `:mac`,
  `{:string, n}`, `{:bytes, n}`, and `{:array, elem_type, n}`.
  """
  defmacro global(name, type, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      @__maebpf_globals__ MaeBPF.DSL.__build_global__(
                            unquote(name),
                            unquote(type),
                            unquote(opts),
                            unquote(file),
                            unquote(line)
                          )
    end
  end

  @doc """
  Declares module-level C code (structs, `static __always_inline` helpers, or
  `extern` declarations) emitted before hook functions in `use MaeBPFC` modules.

      c_preamble ~BPFC\"\"\"
      static __always_inline int is_watched(__u16 port) {
          return port == target_port;
      }
      \"\"\"
  """
  defmacro c_preamble(code_or_inline) do
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      @__maebpf_c_preamble__ MaeBPF.DSL.__build_c_preamble__(
                               unquote(code_or_inline),
                               unquote(file),
                               unquote(line)
                             )
    end
  end

  # ==================== Hook Blocks ====================

  @doc """
  Declares an `xdp` program hook block sharing all module-level maps.
  """
  defmacro xdp(name, do: block) do
    build_hook_block(name, :xdp, [], block)
  end

  defmacro xdp(name, opts, do: block) do
    build_hook_block(name, :xdp, opts, block)
  end

  @doc """
  Declares a `tcx` program hook block (`direction: :ingress | :egress`).
  """
  defmacro tcx(name, do: block) do
    dir = if name == :egress, do: :egress, else: :ingress
    build_hook_block(name, {:tcx, dir}, [], block)
  end

  defmacro tcx(name, opts, do: block) do
    dir =
      case opts do
        kw when is_list(kw) ->
          Keyword.get(kw, :direction, if(name == :egress, do: :egress, else: :ingress))

        _ ->
          if name == :egress, do: :egress, else: :ingress
      end

    build_hook_block(name, {:tcx, dir}, opts, block)
  end

  @doc """
  Declares a Linux cgroup v2 `cgroup_skb` hook block (`direction: :ingress | :egress`).

  Compiles to ELF section `"cgroup_skb/ingress"` or `"cgroup_skb/egress"` with
  L3 IPv4 packet offsets (no 14-byte Ethernet header) and `cgroup_skb` verdicts
  (`1` = `:pass`, `0` = `:drop`).
  """
  defmacro cgroup(name, do: block) do
    dir = if name == :egress, do: :egress, else: :ingress
    build_hook_block(name, {:cgroup_skb, dir}, [], block)
  end

  defmacro cgroup(name, opts, do: block) do
    dir =
      case opts do
        kw when is_list(kw) ->
          Keyword.get(kw, :direction, if(name == :egress, do: :egress, else: :ingress))

        _ ->
          if name == :egress, do: :egress, else: :ingress
      end

    build_hook_block(name, {:cgroup_skb, dir}, opts, block)
  end

  @doc """
  Declares a kernel `tracepoint` hook block.

  Target may be a `"category/name"` string or keyword options
  `[tracepoint: "category/name"]` / `[category: "syscalls", name: "sys_enter_openat"]`.
  Pass `filter_pids: true` or `pids: [os_pid, ...]` to compile in an entry PID
  filter backed by the hidden `"__maebpf_pid_filter"` `HASH` map.
  """
  defmacro trace(name, target_or_opts, do: block) do
    {target, opts} =
      cond do
        is_binary(target_or_opts) ->
          {target_or_opts, []}

        is_list(target_or_opts) ->
          tp =
            Keyword.get(target_or_opts, :tracepoint) ||
              "#{Keyword.fetch!(target_or_opts, :category)}/#{Keyword.fetch!(target_or_opts, :name)}"

          {tp, target_or_opts}

        true ->
          raise ArgumentError, "trace/3 expects a \"category/name\" string or keyword options"
      end

    build_hook_block(name, {:tracepoint, target}, opts, block)
  end

  defmacro trace(name, target, opts, do: block) when is_binary(target) do
    build_hook_block(name, {:tracepoint, target}, opts, block)
  end

  defp build_hook_block(name, hook, opts, block) do
    quote do
      if Module.get_attribute(__MODULE__, :__maebpf_in_hook__) do
        raise CompileError, description: "nested MaeBPF hook blocks are not allowed"
      end

      Module.put_attribute(__MODULE__, :__maebpf_in_hook__, true)
      Module.put_attribute(__MODULE__, :__maebpf_hook_ops__, [])
      Module.put_attribute(__MODULE__, :__maebpf_hook_default__, :pass)

      unquote(block)

      __ops__ = Module.get_attribute(__MODULE__, :__maebpf_hook_ops__) |> Enum.reverse()
      __default__ = Module.get_attribute(__MODULE__, :__maebpf_hook_default__)
      __opts__ = unquote(opts)
      __hook__ = unquote(Macro.escape(hook))
      __name__ = unquote(name)

      __meta__ =
        %{}
        |> then(fn m ->
          if Keyword.get(__opts__, :filter_pids, false),
            do: Map.put(m, :filter_pids, true),
            else: m
        end)
        |> then(fn m ->
          case Keyword.get(__opts__, :pids) do
            nil ->
              m

            single when is_integer(single) ->
              m |> Map.put(:filter_pids, true) |> Map.put(:pids, [single])

            list when is_list(list) ->
              m |> Map.put(:filter_pids, true) |> Map.put(:pids, list)

            other ->
              Map.put(m, :pids, other)
          end
        end)

      @__maebpf_programs__ %MaeBPF.IR.Program{
        name: __name__,
        c_name: Keyword.get(__opts__, :prog_name, MaeBPF.IR.default_c_name(__hook__, __name__)),
        hook: __hook__,
        section: Keyword.get(__opts__, :section, MaeBPF.IR.section_for_hook(__hook__)),
        ops: __ops__,
        default_action: __default__,
        meta: __meta__
      }

      Module.put_attribute(__MODULE__, :__maebpf_in_hook__, false)
      Module.put_attribute(__MODULE__, :__maebpf_hook_ops__, [])
    end
  end

  # ==================== Pipeline Statements Inside Hook Blocks ====================

  @doc """
  Scopes a block of packet rules to matching L4 ports and/or protocol inside an
  `xdp`, `tcx`, or `cgroup` hook block.

  Packets that do not match the scope guard skip every rule inside the block
  untouched and continue to subsequent rules or `default`.

  Options:
    * `:ports` - integer port or list of ports in `1..65535` (also accepts
      `:dport` or `:sport` shorthands)
    * `:proto` - `:any` (default, matching TCP or UDP), `:tcp`, or `:udp`
    * `:match` - `:dport` (default), `:sport`, or `:either`
  """
  defmacro scope(opts, do: block) do
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      __maebpf_prev_ops__ = MaeBPF.DSL.__begin_scope__(__MODULE__, unquote(file), unquote(line))
      unquote(block)

      MaeBPF.DSL.__end_scope__(
        __MODULE__,
        __maebpf_prev_ops__,
        unquote(opts),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Appends a `MaeBPF.Plug` module to the current hook pipeline.
  """
  defmacro plug(plug_mod, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      MaeBPF.DSL.__add_plug__(
        __MODULE__,
        unquote(plug_mod),
        unquote(opts),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Declarative drop rule sugar inside a hook block:
    * `drop :invalid` -> `MaeBPF.Plugs.DropInvalid`
    * `drop udp(dport: 53), count: :c, emit: :s` -> `MaeBPF.Plugs.DropUDP`
    * `drop tcp(dport: 25), count: :c, emit: :s` -> `MaeBPF.Plugs.DropTCP`
    * `drop ipv4(src_in: :bad_ips), count: :c, emit: :s` -> `MaeBPF.Plugs.Blocklist`
  """
  defmacro drop(matcher, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line
    {plug_mod, merged_opts_ast} = desugar_rule(:drop, matcher, opts)

    quote do
      MaeBPF.DSL.__add_plug__(
        __MODULE__,
        unquote(plug_mod),
        unquote(merged_opts_ast),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Declarative pass rule sugar inside a hook block:
    * `pass udp(dport: 443), count: :c, emit: :s` -> `MaeBPF.Plugs.PassUDP`
    * `pass tcp(dport: 443), count: :c, emit: :s` -> `MaeBPF.Plugs.PassTCP`
    * `pass ipv4(src_in: :allowlist), count: :c, emit: :s` -> `MaeBPF.Plugs.Blocklist` (`action: :pass`)
  """
  defmacro pass(matcher, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line
    {plug_mod, merged_opts_ast} = desugar_rule(:pass, matcher, opts)

    quote do
      MaeBPF.DSL.__add_plug__(
        __MODULE__,
        unquote(plug_mod),
        unquote(merged_opts_ast),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Sets the default fallback action (`:pass`, `:drop`, `:tx`, `:next`, etc.) for
  packets that reach the end of the current hook pipeline.
  """
  defmacro default(action) do
    quote do
      if not Module.get_attribute(__MODULE__, :__maebpf_in_hook__) do
        raise CompileError, description: "default/1 must be called inside an xdp/tcx/trace block"
      end

      Module.put_attribute(__MODULE__, :__maebpf_hook_default__, unquote(action))
    end
  end

  # ==================== Compile-Time Support ====================

  @allowed_scalar_globals [
    :bool,
    :u8,
    :u16,
    :u32,
    :u64,
    :i8,
    :i16,
    :i32,
    :i64,
    :be16,
    :be32,
    :be64,
    :ipv4,
    :ipv6,
    :mac
  ]

  @doc false
  def __build_global__(name, type, opts, file, line) do
    unless is_list(opts) and Keyword.keyword?(opts) do
      raise CompileError,
        file: file,
        line: line,
        description: "global/3 expects keyword options, got: #{inspect(opts)}"
    end

    {id, name_str} =
      cond do
        is_atom(name) and not is_nil(name) and not is_boolean(name) ->
          {name, Atom.to_string(name)}

        is_binary(name) and byte_size(name) > 0 ->
          {String.to_atom(name), name}

        true ->
          raise CompileError,
            file: file,
            line: line,
            description: "global/3 expects an atom or string identifier, got: #{inspect(name)}"
      end

    unless Regex.match?(~r/^[A-Za-z_][A-Za-z0-9_]*$/, name_str) do
      raise CompileError,
        file: file,
        line: line,
        description: "global #{inspect(name)} must be a valid C identifier"
    end

    unless valid_global_type?(type) do
      raise CompileError,
        file: file,
        line: line,
        description:
          "unsupported global type #{inspect(type)} for #{inspect(name)} " <>
            "(expected :bool, integers, :be16/:be32/:be64, :ipv4/:ipv6/:mac, {:string, n}, {:bytes, n}, or {:array, elem, n})"
    end

    schema =
      case MaeBPF.Schema.compile(type) do
        {:ok, s} ->
          s

        {:error, reason} ->
          raise CompileError,
            file: file,
            line: line,
            description:
              "invalid global type #{inspect(type)} for #{inspect(name)}: #{inspect(reason)}"
      end

    readonly = Keyword.get(opts, :readonly, true)

    unless is_boolean(readonly) do
      raise CompileError,
        file: file,
        line: line,
        description:
          "global #{inspect(name)} :readonly option must be boolean, got: #{inspect(readonly)}"
    end

    has_default? = Keyword.has_key?(opts, :default)
    default_val = Keyword.get(opts, :default)

    encoded_default =
      if has_default? do
        case MaeBPF.Globals.encode_value(type, schema.byte_size, default_val) do
          {:ok, bin} ->
            bin

          {:error, reason} ->
            raise CompileError,
              file: file,
              line: line,
              description:
                "invalid default #{inspect(default_val)} for global #{inspect(name)} (#{inspect(type)}): #{inspect(reason)}"
        end
      else
        nil
      end

    %{
      id: id,
      name: name_str,
      type: type,
      byte_size: schema.byte_size,
      readonly: readonly,
      has_default: has_default?,
      default: default_val,
      encoded_default: encoded_default,
      file: file,
      line: line
    }
  end

  defp valid_global_type?(t) when t in @allowed_scalar_globals, do: true
  defp valid_global_type?({:string, n}) when is_integer(n) and n > 0, do: true
  defp valid_global_type?({:bytes, n}) when is_integer(n) and n > 0, do: true

  defp valid_global_type?({:array, elem, n}) when is_integer(n) and n > 0 do
    valid_global_array_elem?(elem)
  end

  defp valid_global_type?(_), do: false

  defp valid_global_array_elem?(t)
       when t in [:bool, :u8, :u16, :u32, :u64, :i8, :i16, :i32, :i64, :be16, :be32, :be64, :ipv4],
       do: true

  defp valid_global_array_elem?({:bytes, n}) when is_integer(n) and n > 0, do: true
  defp valid_global_array_elem?({:string, n}) when is_integer(n) and n > 0, do: true
  defp valid_global_array_elem?(_), do: false

  @doc false
  def __build_c_preamble__(%{code: code} = inline, file, line) when is_binary(code) do
    %{
      code: code,
      file: Map.get(inline, :file) || file,
      line: Map.get(inline, :line) || line
    }
  end

  def __build_c_preamble__(code, file, line) when is_binary(code) do
    %{code: code, file: file, line: line}
  end

  def __build_c_preamble__(other, file, line) do
    raise CompileError,
      file: file,
      line: line,
      description:
        "c_preamble/1 expects ~BPFC\"\"\"...\"\"\" or a binary string, got: #{inspect(other)}"
  end

  @doc false
  def __begin_scope__(mod, file, line) do
    if not Module.get_attribute(mod, :__maebpf_in_hook__) do
      raise CompileError,
        file: file,
        line: line,
        description: "scope/2 must be called inside an xdp, tcx, or cgroup hook block"
    end

    prev = Module.get_attribute(mod, :__maebpf_hook_ops__) || []
    Module.put_attribute(mod, :__maebpf_hook_ops__, [])
    prev
  end

  @doc false
  def __end_scope__(mod, prev_ops, opts, file, line) when is_list(opts) do
    inner_ops = (Module.get_attribute(mod, :__maebpf_hook_ops__) || []) |> Enum.reverse()
    proto = Keyword.get(opts, :proto, :any)

    {match_dir, raw_ports} =
      cond do
        Keyword.has_key?(opts, :dport) ->
          {:dport, Keyword.fetch!(opts, :dport)}

        Keyword.has_key?(opts, :sport) ->
          {:sport, Keyword.fetch!(opts, :sport)}

        Keyword.has_key?(opts, :ports) ->
          {Keyword.get(opts, :match, :dport), Keyword.fetch!(opts, :ports)}

        true ->
          {Keyword.get(opts, :match, :dport), nil}
      end

    ports =
      case raw_ports do
        nil -> nil
        list when is_list(list) -> list
        single -> [single]
      end

    desc =
      case ports do
        nil -> "scope proto=#{proto}"
        list -> "scope proto=#{proto} #{match_dir}=#{BpfPlug.format_ports(list)}"
      end

    scope_op = %IR.Op{
      op: :scope,
      args: %{
        proto: proto,
        match: match_dir,
        ports: ports,
        ops: inner_ops
      },
      plug: MaeBPF.DSL.Scope,
      file: file,
      line: line,
      desc: desc
    }

    Module.put_attribute(mod, :__maebpf_hook_ops__, [scope_op | prev_ops])
  end

  @doc false
  def __add_plug__(mod, plug_mod, opts, file, line) do
    if not Module.get_attribute(mod, :__maebpf_in_hook__) do
      raise CompileError,
        file: file,
        line: line,
        description:
          "plug/drop/pass must be called inside an xdp, tcx, cgroup, or trace hook block"
    end

    {plug_maps, ops} = BpfPlug.expand(plug_mod, opts, file: file, line: line)

    Enum.each(plug_maps, fn m ->
      Module.put_attribute(mod, :__maebpf_plug_maps__, m)
    end)

    existing = Module.get_attribute(mod, :__maebpf_hook_ops__) || []
    Module.put_attribute(mod, :__maebpf_hook_ops__, Enum.reverse(ops) ++ existing)
  end

  defp desugar_rule(:drop, :invalid, opts) do
    {MaeBPF.Plugs.DropInvalid, opts}
  end

  defp desugar_rule(:drop, {:udp, _meta, [match_opts]}, opts) do
    {MaeBPF.Plugs.DropUDP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:drop, {:tcp, _meta, [match_opts]}, opts) do
    {MaeBPF.Plugs.DropTCP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:pass, {:udp, _meta, [match_opts]}, opts) do
    {MaeBPF.Plugs.PassUDP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:pass, {:tcp, _meta, [match_opts]}, opts) do
    {MaeBPF.Plugs.PassTCP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(action, {:ipv4, _meta, [match_opts]}, opts) do
    merged =
      quote do
        mo = unquote(match_opts)

        {field, map_id} =
          cond do
            Keyword.has_key?(mo, :src_in) -> {:src, Keyword.fetch!(mo, :src_in)}
            Keyword.has_key?(mo, :dst_in) -> {:dst, Keyword.fetch!(mo, :dst_in)}
            true -> raise ArgumentError, "ipv4(...) requires :src_in or :dst_in option"
          end

        Keyword.merge([map: map_id, field: field, action: unquote(action)], unquote(opts))
      end

    {MaeBPF.Plugs.Blocklist, merged}
  end

  defp desugar_rule(action, other, _opts) do
    raise ArgumentError, "unsupported #{action} rule matcher: #{Macro.to_string(other)}"
  end

  @doc false
  defmacro __before_compile__(env) do
    mod = env.module
    declared_maps = Module.get_attribute(mod, :__maebpf_maps__) |> Enum.reverse()
    plug_maps = Module.get_attribute(mod, :__maebpf_plug_maps__) |> Enum.reverse()
    programs = Module.get_attribute(mod, :__maebpf_programs__) |> Enum.reverse()
    globals = Module.get_attribute(mod, :__maebpf_globals__) |> Enum.reverse()
    c_preamble = Module.get_attribute(mod, :__maebpf_c_preamble__) |> Enum.reverse()
    license = Module.get_attribute(mod, :__maebpf_license__) || "GPL"
    compiler = Module.get_attribute(mod, :__maebpf_compiler__) || Pure
    compiler_opts = Module.get_attribute(mod, :__maebpf_compiler_opts__) || []

    unless is_atom(compiler) and Code.ensure_loaded?(compiler) and
             function_exported?(compiler, :compile_ir, 2) do
      raise CompileError,
        file: env.file,
        line: env.line,
        description:
          "invalid MaeBPF :compiler #{inspect(compiler)} (expected a module implementing MaeBPF.Compiler)"
    end

    merged_maps = merge_maps(declared_maps, plug_maps)

    ir_module = %IR.Module{
      module: mod,
      license: license,
      maps: merged_maps,
      programs: programs,
      globals: globals,
      c_preamble: c_preamble,
      compiler_opts: compiler_opts
    }

    compiled =
      case compiler.compile_ir(ir_module, compiler_opts) do
        {:ok, %{elf: elf} = res} when is_binary(elf) ->
          res

        {:error, errors} when is_list(errors) ->
          msg = errors |> Enum.map(&IR.format_error/1) |> Enum.join("\n  - ")
          raise ArgumentError, "MaeBPF IR validation failed:\n  - " <> msg

        {:error, msg} when is_binary(msg) ->
          raise CompileError,
            file: env.file,
            line: env.line,
            description: msg

        {:error, reason} ->
          raise CompileError,
            file: env.file,
            line: env.line,
            description: "MaeBPF compiler #{inspect(compiler)} failed: #{inspect(reason)}"
      end

    compiled_ir = Map.get(compiled, :ir, ir_module)
    source_map = Map.get(compiled, :source_map, %{})
    c_source = Map.get(compiled, :c_source)

    headers_by_prog =
      Map.new(compiled_ir.programs, fn %Program{} = p ->
        {p.name, IR.analyze_headers(p)}
      end)

    meta = %{
      license: compiled_ir.license,
      compiler: compiler,
      insn_counts: Map.get(compiled, :insn_counts, %{}),
      stack_bytes: Map.get(compiled, :stack_bytes, %{}),
      headers: headers_by_prog
    }

    quote do
      @__maebpf_elf__ unquote(compiled.elf)
      @__maebpf_ir__ unquote(Macro.escape(compiled_ir))
      @__maebpf_source_map__ unquote(Macro.escape(source_map))
      @__maebpf_c_source__ unquote(c_source)
      @__maebpf_meta__ unquote(Macro.escape(meta))

      @doc """
      Returns AOT-compiled eBPF artifacts embedded at compile time:
      `:elf`, `:ir`, `:source_map`, `:c_source`, `:maps`, `:globals`,
      `:programs`, `:compiler`, or `:meta`.
      """
      def __maebpf__(:elf), do: @__maebpf_elf__
      def __maebpf__(:ir), do: @__maebpf_ir__
      def __maebpf__(:source_map), do: @__maebpf_source_map__
      def __maebpf__(:c_source), do: @__maebpf_c_source__
      def __maebpf__(:maps), do: @__maebpf_ir__.maps
      def __maebpf__(:globals), do: @__maebpf_ir__.globals
      def __maebpf__(:programs), do: @__maebpf_ir__.programs
      def __maebpf__(:compiler), do: @__maebpf_compiler__
      def __maebpf__(:meta), do: @__maebpf_meta__

      @doc """
      Compiles this module's IR with `debug_trace: true`, injecting the hidden
      `"__maebpf_debug_rb"` RingBuf and `"__maebpf_rb_drops___maebpf_debug_rb"`
      drop counter for live zero-downtime tracing.
      """
      def compile_debug(opts \\ []) when is_list(opts) do
        @__maebpf_compiler__.compile_ir(
          @__maebpf_ir__,
          Keyword.merge(@__maebpf_compiler_opts__, Keyword.put(opts, :debug_trace, true))
        )
      end

      @doc """
      Simulates a packet or tracepoint against `hook_name` using `MaeBPF.Sim`.
      """
      def simulate(hook_name, packet_bin, state \\ %{}) do
        MaeBPF.Sim.run(@__maebpf_ir__, hook_name, packet_bin, state)
      end

      @doc """
      Returns an OTP supervisor child specification for this policy module.

      Computes a deterministic unique `:id` from the module and attachment
      target so multiple instances targeting different interfaces, cgroups,
      systemd units, or PIDs coexist cleanly inside one `Supervisor`.
      """
      def child_spec(opts) do
        MaeBPF.DSL.build_child_spec(__MODULE__, opts)
      end

      defoverridable child_spec: 1

      @doc """
      Starts this policy module under a linked `MaeBPF.Server` (or
      `MaeBPF.Supervisor` when given a list of multiple targets).
      """
      def start_link(opts \\ []) do
        MaeBPF.DSL.start_module_link(__MODULE__, opts)
      end

      @doc """
      Attaches this compiled policy module to `target_or_targets`.
      """
      def attach(target_or_targets, opts \\ []) when is_list(opts) do
        MaeBPF.attach(__MODULE__, target_or_targets, opts)
      end

      @doc """
      Detaches a running policy server or supervisor handle cleanly.
      """
      def detach(handle, reason \\ :normal) do
        MaeBPF.detach(handle, reason)
      end

      @doc """
      Atomically hot-swaps a running server attached from this policy module.
      """
      def hot_swap(handle, source, opts \\ []) when is_list(opts) do
        MaeBPF.hot_swap(handle, source, opts)
      end

      @doc """
      Returns live status telemetry for a running policy server.
      """
      def status(handle, timeout \\ 5_000) do
        MaeBPF.status(handle, timeout)
      end
    end
  end

  @reserved_child_keys [
    :id,
    :name,
    :target,
    :targets,
    :hooks,
    :attach,
    :pids,
    :pin_dir,
    :ringbuf_map,
    :ringbuf_mode,
    :ringbuf_max_events,
    :ringbuf_max_bytes,
    :on_event,
    :enable_stats,
    :reuse_maps,
    :open_opts,
    :compile_opts,
    :map_specs,
    :source_map,
    :program,
    :globals,
    :autoload,
    :prog_arrays,
    :swap_strategy,
    :bpf_token_path,
    :restart,
    :shutdown
  ]

  @doc false
  def normalize_child_opts(opts) do
    cond do
      MaeBPF.Target.target?(opts) ->
        [target: opts]

      is_map(opts) ->
        [targets: opts]

      is_list(opts) ->
        cond do
          MaeBPF.Target.target_list?(opts) ->
            [targets: opts]

          Keyword.keyword?(opts) and Enum.any?(opts, fn {k, _} -> k in @reserved_child_keys end) ->
            opts

          MaeBPF.Target.named_hooks?(opts) ->
            [targets: opts]

          true ->
            opts
        end

      true ->
        [target: opts]
    end
  end

  @doc false
  def build_child_spec(mod, raw_opts) do
    opts = normalize_child_opts(raw_opts)

    id_key =
      Keyword.get(opts, :id) ||
        Keyword.get(opts, :name) ||
        Keyword.get(opts, :target) ||
        Keyword.get(opts, :targets) ||
        Keyword.get(opts, :hooks) ||
        Keyword.get(opts, :attach)

    id = if is_nil(id_key), do: mod, else: {mod, id_key}

    %{
      id: id,
      start: {mod, :start_link, [opts]},
      type: :worker,
      restart: Keyword.get(opts, :restart, :permanent),
      shutdown: Keyword.get(opts, :shutdown, 5_000)
    }
  end

  @doc false
  def start_module_link(mod, raw_opts) do
    opts =
      raw_opts
      |> normalize_child_opts()
      |> Keyword.drop([:id, :restart, :shutdown])

    {attach_spec, rest} =
      cond do
        Keyword.has_key?(opts, :targets) ->
          Keyword.pop!(opts, :targets)

        Keyword.has_key?(opts, :hooks) ->
          Keyword.pop!(opts, :hooks)

        Keyword.has_key?(opts, :target) ->
          Keyword.pop!(opts, :target)

        Keyword.has_key?(opts, :attach) ->
          Keyword.pop!(opts, :attach)

        true ->
          {:none, opts}
      end

    MaeBPF.attach(mod, attach_spec, rest)
  end

  @doc false
  def merge_maps(declared_maps, plug_maps) do
    declared_by_name = Map.new(declared_maps, &{&1.name, &1})

    {extra_by_name, extra_order} =
      Enum.reduce(plug_maps, {%{}, []}, fn %MapDef{} = m, {acc, order} ->
        name = m.name || Atom.to_string(m.id)
        m = %{m | name: name}

        cond do
          Map.has_key?(declared_by_name, name) ->
            {acc, order}

          Map.has_key?(acc, name) ->
            merged =
              Map.update!(acc, name, fn prev ->
                %{prev | max_entries: max(prev.max_entries, m.max_entries)}
              end)

            {merged, order}

          true ->
            {Map.put(acc, name, m), [name | order]}
        end
      end)

    extra = extra_order |> Enum.reverse() |> Enum.map(&Map.fetch!(extra_by_name, &1))
    declared_maps ++ extra
  end
end
