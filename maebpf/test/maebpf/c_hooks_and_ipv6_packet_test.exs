defmodule MaeBPF.CHooksAndIPv6PacketTest do
  use ExUnit.Case, async: true

  alias MaeBPF.Compiler.Pure
  alias MaeBPF.Globals
  alias MaeBPF.IR
  alias MaeBPF.Packet
  alias MaeBPF.Plug, as: BpfPlug

  defmodule TestExpandableStruct do
    defstruct [:code]

    def expand_plug(%__MODULE__{code: code}, _opts, meta) do
      op = %IR.Op{
        op: :inline_c,
        args: %{code: code},
        file: Keyword.get(meta, :file),
        line: Keyword.get(meta, :line),
        desc: "test inline c"
      }

      {[], [op]}
    end
  end

  defmodule NonExpandableStruct do
    defstruct [:value]
  end

  describe "Pure compiler guards against C-only DSL features" do
    test "rejects :tls_sni_c with actionable error pointing to use MaeBPFC" do
      ir = %IR.Module{
        maps: [IR.blocklist_map(:blocked_domains, type: :lpm_domain)],
        programs: [
          %IR.Program{
            name: :egress,
            hook: {:tcx, :egress},
            ops: [%IR.Op{op: :tls_sni_c, args: %{map: :blocked_domains}}]
          }
        ]
      }

      assert {:error, msg} = Pure.compile_ir(ir)
      assert msg =~ "MaeBPFC.Plugs.TLSSNI requires :maebpf_c"
      assert msg =~ "switch 'use MaeBPF' to 'use MaeBPFC'"
    end

    test "rejects :inline_c, c_preamble, and global inside use MaeBPF" do
      assert_raise CompileError,
                   ~r/requires :maebpf_c; switch 'use MaeBPF' to 'use MaeBPFC'/,
                   fn ->
                     Code.compile_string("""
                     defmodule MaeBPF.PureRejectGlobal do
                       use MaeBPF

                       global :target_port, :u32, default: 443

                       xdp :ingress do
                         default :pass
                       end
                     end
                     """)
                   end

      assert_raise CompileError,
                   ~r/requires :maebpf_c; switch 'use MaeBPF' to 'use MaeBPFC'/,
                   fn ->
                     Code.compile_string("""
                     defmodule MaeBPF.PureRejectPreamble do
                       use MaeBPF

                       c_preamble "static int helper(void) { return 0; }"

                       xdp :ingress do
                         default :pass
                       end
                     end
                     """)
                   end

      ir_inline = %IR.Module{
        programs: [
          %IR.Program{
            name: :ingress,
            hook: :xdp,
            ops: [%IR.Op{op: :inline_c, args: %{code: "return MAEBPF_PASS;"}}]
          }
        ]
      }

      assert {:error, msg} = Pure.compile_ir(ir_inline)
      assert msg =~ "requires :maebpf_c; switch 'use MaeBPF' to 'use MaeBPFC'"
    end
  end

  describe "global/3 compile-time validation" do
    test "rejects invalid identifiers, unsupported types, and invalid default values" do
      assert_raise CompileError, ~r/valid C identifier/, fn ->
        Code.compile_string("""
        defmodule MaeBPF.BadGlobalIdent do
          use MaeBPF
          global :"123bad", :u32, default: 1
          xdp :ingress do
            default :pass
          end
        end
        """)
      end

      assert_raise CompileError, ~r/unsupported global type/, fn ->
        Code.compile_string("""
        defmodule MaeBPF.BadGlobalType do
          use MaeBPF
          global :x, :lpm_ipv4
          xdp :ingress do
            default :pass
          end
        end
        """)
      end

      assert_raise CompileError, ~r/invalid default/, fn ->
        Code.compile_string("""
        defmodule MaeBPF.BadGlobalStringDefault do
          use MaeBPF
          global :comm, {:string, 4}, default: "toolong"
          xdp :ingress do
            default :pass
          end
        end
        """)
      end

      assert_raise CompileError, ~r/invalid default/, fn ->
        Code.compile_string("""
        defmodule MaeBPF.BadGlobalBytesDefault do
          use MaeBPF
          global :hdr, {:bytes, 4}, default: <<1, 2>>
          xdp :ingress do
            default :pass
          end
        end
        """)
      end
    end
  end

  describe "MaeBPF.Plug struct expansion and Globals IPv6/MAC encoding" do
    test "expands structs exporting expand_plug/3 and rejects unsupported structs" do
      {maps, [op]} =
        BpfPlug.expand(%TestExpandableStruct{code: "return MAEBPF_CONT;"}, [],
          file: "a.ex",
          line: 9
        )

      assert maps == []
      assert op.op == :inline_c
      assert op.args.code == "return MAEBPF_CONT;"
      assert op.file == "a.ex"
      assert op.line == 9

      assert_raise ArgumentError, ~r/unsupported MaeBPF plug struct/, fn ->
        BpfPlug.expand(%NonExpandableStruct{value: 1})
      end
    end

    test "encodes IPv6 strings for {:bytes, 16} and MAC tuples/strings for {:bytes, 6}" do
      assert {:ok, <<0x20, 0x01, 0x0D, 0xB8, 0::80, 0x00, 0x01>>} =
               Globals.encode_value({:bytes, 16}, 16, "2001:db8::1")

      assert {:ok, <<0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF>>} =
               Globals.encode_value({:bytes, 6}, 6, "aa:bb:cc:dd:ee:ff")

      assert {:ok, <<0x02, 0x00, 0x00, 0x00, 0x00, 0x01>>} =
               Globals.encode_value({:bytes, 6}, 6, {0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
    end
  end

  describe "IPv6 and VLAN packet builders" do
    test "builds valid Ethernet + IPv6 + TCP + TLS ClientHello and 802.1Q VLAN frames" do
      pkt6 = Packet.tls_client_hello6(sni: "evil.example.com", vlan: 100)

      assert <<_dmac::48, _smac::48, 0x8100::big-16, 100::big-16, 0x86DD::big-16, 6::4, _::28,
               payload_len::big-16, 6::8, 64::8, _s6::128, _d6::128, tcp::binary>> = pkt6

      assert byte_size(tcp) == payload_len
      assert :binary.match(tcp, "evil.example.com") != :nomatch

      vlan4 = Packet.tcp(dport: 443, vlan: 42)
      assert <<_::96, 0x8100::big-16, 42::big-16, 0x0800::big-16, _::binary>> = vlan4
    end
  end
end
