# Homebrew formula template for `monocursive/homebrew-tap` (`Formula/ukai.rb`).
# Replace VERSION and SHA256 placeholders from the signed release candidate
# before publishing to `monocursive/homebrew-tap`.
class Ukai < Formula
  desc "Zero-secret-exposure sandbox for coding agents and command-line tools"
  homepage "https://ukai.sh"
  version "0.1.1"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/monocursive/ukai/releases/download/ukai-jail-v#{version}/ukai-jail-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "9bbf4b6e33b18f51bd2f85a30b4084ef1a38e8fe5237dbe5d10e1bba7d2bc72c"
    end

    on_arm do
      url "https://github.com/monocursive/ukai/releases/download/ukai-jail-v#{version}/ukai-jail-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "97d47720204fa89178fb7e8e1d9acde63d9668a43c2e131abb27ae6eb2364763"
    end
  end

  on_macos do
    on_arm do
      # Update to the notarized universal/arm64 release archive once published.
      # Until then, build from source or install the notarized warm-VM DMG via
      # https://ukai.sh/install.sh.
      head "https://github.com/monocursive/ukai.git", branch: "main"
      depends_on "rust" => :build
    end

    on_intel do
      odie "Ukai requires Linux (x86_64/ARM64) or Apple Silicon macOS (arm64)."
    end
  end

  def install
    if OS.linux?
      bin.install "ukai-jail" => "ukai"
      bin.install_symlink "ukai" => "ukai-jail"
      doc.install "ukai-jail.LICENSES.txt" if File.exist?("ukai-jail.LICENSES.txt")
    else
      system "cargo", "install", *std_cargo_args(path: "crates/ukai")
      bin.install_symlink "ukai" => "ukai-jail"
      system "cargo", "build", "--release", "--locked", "-p", "ukai-jail", "--bin", "ukai-vm"
      bin.install "target/release/ukai-vm"
      doc.install "LICENSE"
      if File.exist?("crates/ukai-jail/dist/THIRD_PARTY_NOTICES.txt")
        doc.install "crates/ukai-jail/dist/THIRD_PARTY_NOTICES.txt"
      end
    end
  end

  def caveats
    if OS.linux?
      <<~EOS
        Verify your host prerequisites (bubblewrap >= 0.11.1, AppArmor, systemd user cgroups):
          ukai doctor --fix

        Quickstart:
          ukai auth set anthropic
          ukai claude
      EOS
    else
      <<~EOS
        On Apple Silicon macOS, Ukai runs sandboxed commands inside a warm Linux microVM
        with host-side credential vaulting and egress enforcement.

        Check VM image readiness and setup instructions:
          ukai doctor --fix
          ukai vm status
      EOS
    end
  end

  test do
    json_out = shell_output("#{bin}/ukai version --json")
    assert_match '"component": "ukai-jail"', json_out
    assert_match '"frozen": true', json_out

    alias_out = shell_output("#{bin}/ukai-jail version --json")
    assert_equal json_out, alias_out
  end
end
