# Ukai for Apple Silicon

This package is a native macOS preview for Claude Code and OpenCode. Codex is unavailable. Use macOS 27 or later with standard System Integrity Protection, Xcode developer tools and a terminal permitted to use Endpoint Security. No VM, sudo, Rust build or changes to shell startup files are needed.

## Install or upgrade

Verify the SHA-256 of the entire ZIP against a trusted release record before running any scripts. A checksum delivered only inside the same archive cannot authenticate its installer. Use the reviewed Ukai installer and keep a copy of the archive for recovery. From a trusted checkout, run

```sh
bash install.sh --native --from-dir "$HOME/Downloads"
export PATH="$HOME/.local/bin:$PATH"
ukai doctor --profile agent
ukai run --profile tool --isolate -- /usr/bin/uname -s
```

The check should print Darwin. If an unrelated command already occupies ~/.local/bin/ukai, the installer refuses to replace it. Keep the existing command somewhere safe before retrying. If doctor reports an unavailable capability, stop and inspect the reason. Do not disable macOS protections.

## Run a first task

Install the stock agent on your PATH. From a small Git checkout with no private data, set an API key at the hidden prompt. For Claude Code use an Anthropic key. OpenCode can also use an OpenAI key stored with `ukai auth set openai`. When several credentials exist, Claude prefers claude-oauth and OpenCode prefers anthropic. Inspect the selected credential before using a paid model.

```sh
ukai auth set anthropic
ukai doctor --launch claude --from-path
ukai claude --shell-toolchain node -- -p "Use the Ukai shell to fix the failing test and run node --test"
ukai review
```

For OpenCode, use `ukai opencode --shell-toolchain node -- run -m anthropic/claude-haiku-4-5-20251001 "Use the Ukai shell to fix the failing test and run node --test"`. With an OpenAI key selected, specify `-m openai/gpt-5.4-mini`. Node must be installed locally. Omit the toolchain for system utilities only.

**The two Mac shortcuts authorize arbitrary offline shell commands in a private copy without further confirmation.** The agent can send code and command output to its allowed provider and incur charges. Use an explicit `--strict-proxy` to skip the shell. Vendor state is temporary. Plain `ukai run` can edit the source directly. The long form `run --launch` requires explicit isolation and strict binding.

Inspect the result, then use `ukai apply ATTEMPT_ID --interactive` or `ukai discard ATTEMPT_ID`. A successful exit alone does not establish cleanup. Check the receipt for an empty tree and verified integrity. If both monitors die, processes can survive. Keep sensitive data outside the workspace.

## Recovery and removal

Repeat the installation command to reinstall. Append `recover` to handle an interrupted transaction. Append `remove` to remove only the managed app and matching launcher. Credentials, project changes and receipts remain. For more details see the native macOS chapter in the Ukai guide.
