use base64::{Engine as _, prelude::BASE64_STANDARD};

pub const READ_AUTHORIZED_KEYS: &str =
    r#"if [ -f "$HOME/.ssh/authorized_keys" ]; then cat "$HOME/.ssh/authorized_keys"; fi"#;

pub fn write_authorized_keys_command(text: &str) -> String {
    let encoded = BASE64_STANDARD.encode(text);
    format!(
        "umask 077; d=\"$HOME/.ssh\"; mkdir -p \"$d\" && chmod 700 \"$d\" && t=\"$d/.porthmos.$$\" \
         && printf %s '{encoded}' | base64 -d > \"$t\" && cat \"$t\" > \"$d/authorized_keys\"; s=$?; rm -f \"$t\"; exit $s"
    )
}

#[cfg(test)]
mod tests;
