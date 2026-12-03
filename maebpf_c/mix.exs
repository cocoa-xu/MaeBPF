defmodule MaeBPFC.MixProject do
  use Mix.Project

  def project do
    [
      app: :maebpf_c,
      version: "0.1.0",
      elixir: "~> 1.17",
      description:
        "Optional C CO-RE (memfd + clang + cached vmlinux.h) eBPF compiler companion for maeBPF",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
      {:maebpf, path: "../maebpf"}
    ]
  end
end
