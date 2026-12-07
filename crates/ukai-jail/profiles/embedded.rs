/// Embedded Tier-1 launch profiles (vault-backed, persistent state, binary-bound).
/// Profiles stay experimental until their exact version has a live A-row.
pub fn bundled_profile(name: &str) -> Option<&'static str> {
    match name {
        "claude" => Some(include_str!("launch/claude.toml")),
        "codex" => Some(include_str!("launch/codex.toml")),
        "gemini" => Some(include_str!("launch/gemini.toml")),
        "opencode" => Some(include_str!("launch/opencode.toml")),
        _ => None,
    }
}

pub fn bundled_fragment(name: &str) -> Option<&'static str> {
    match name {
        "containers" => Some(include_str!("bundles/containers.toml")),
        "go" => Some(include_str!("bundles/go.toml")),
        "java" => Some(include_str!("bundles/java.toml")),
        "node" => Some(include_str!("bundles/node.toml")),
        "python" => Some(include_str!("bundles/python.toml")),
        "ruby" => Some(include_str!("bundles/ruby.toml")),
        "rust" => Some(include_str!("bundles/rust.toml")),
        "scm" => Some(include_str!("bundles/scm.toml")),
        _ => None,
    }
}
