defmodule MaeBPFC.MixProject do
  use Mix.Project

  @app :maebpf_c
  @version "0.1.0"
  @github_url "https://github.com/cocoa-xu/MaeBPF"

  def project do
    [
      app: @app,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      dialyzer: dialyzer(),
      source_url: @github_url,
      homepage_url: @github_url,
      description: description(),
      package: package(),
      docs: docs()
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  # Set MAEBPF_PATH to develop against a local checkout of maebpf rather
  # than the published Hex package.
  defp maebpf_dep do
    case System.get_env("MAEBPF_PATH") do
      nil -> {:maebpf, "~> 0.1.0"}
      path -> {:maebpf, path: path, override: true}
    end
  end

  defp deps do
    [
      maebpf_dep(),
      {:ex_doc, "~> 0.34", only: :docs, runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp dialyzer do
    [
      flags: [:extra_return, :missing_return, :error_handling, :unknown],
      plt_add_apps: [:mix]
    ]
  end

  defp description do
    "Optional C CO-RE eBPF compiler companion for maeBPF with inline ~BPFC blocks, typed globals, BPF linking, and C TLSSNI."
  end

  defp package do
    [
      name: to_string(@app),
      files: ~w(
        lib
        .formatter.exs
        mix.exs
        README.md
        LICENSE
      ),
      licenses: ["MIT"],
      links: %{"GitHub" => @github_url}
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      source_url_pattern: "#{@github_url}/blob/v#{@version}/maebpf_c/%{path}#L%{line}",
      extras: ["README.md"]
    ]
  end
end
