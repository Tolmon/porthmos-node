use base64::{Engine as _, prelude::BASE64_STANDARD};

#[cfg(unix)]
use super::READ_AUTHORIZED_KEYS;
use super::write_authorized_keys_command;

fn decoded(command: &str) -> String {
    let encoded = command.split("printf %s '").nth(1).unwrap().split('\'').next().unwrap();
    String::from_utf8(BASE64_STANDARD.decode(encoded).unwrap()).unwrap()
}

#[test]
fn the_write_command_carries_the_text_only_as_base64_so_no_content_can_break_the_shell() {
    let hostile = "a'; rm -rf / #\n\"$(reboot)\"`x`\n";

    let command = write_authorized_keys_command(hostile);

    assert_eq!(decoded(&command), hostile);
    for piece in ["rm -rf", "reboot", "$(", "`"] {
        assert!(!command.contains(piece), "{piece} leaked into {command}");
    }
    assert!(command.starts_with("umask 077;"));
    assert!(command.contains("chmod 700"));
}

#[test]
fn the_write_command_replaces_the_file_in_place_so_a_symlinked_file_stays_a_link() {
    let command = write_authorized_keys_command("x");

    assert!(command.contains("cat \"$t\" > \"$d/authorized_keys\""));
    assert!(!command.contains("mv "));
    assert!(command.contains("rm -f \"$t\"; exit $s"));
}

#[cfg(unix)]
fn sh(home: &std::path::Path, command: &str) -> std::process::Output {
    std::process::Command::new("sh").arg("-c").arg(command).env("HOME", home).output().unwrap()
}

#[cfg(unix)]
#[test]
fn the_commands_work_in_a_real_shell_creating_private_files_and_reading_them_back() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let text = "# note\nssh-ed25519 AAAA key one\n'quoted' \"double\" $HOME `x`\n";

    assert!(sh(home.path(), READ_AUTHORIZED_KEYS).stdout.is_empty());
    let written = sh(home.path(), &write_authorized_keys_command(text));

    assert!(written.status.success(), "{}", String::from_utf8_lossy(&written.stderr));
    let file = home.path().join(".ssh/authorized_keys");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(home.path().join(".ssh")).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(String::from_utf8(sh(home.path(), READ_AUTHORIZED_KEYS).stdout).unwrap(), text);
    let leftovers: Vec<_> = std::fs::read_dir(home.path().join(".ssh")).unwrap().collect();
    assert_eq!(leftovers.len(), 1, "the temporary file is removed: {leftovers:?}");
}

#[cfg(unix)]
#[test]
fn a_real_shell_keeps_a_symlinked_file_a_link_and_an_empty_text_empties_the_file() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
    let target = home.path().join("dotfiles-authorized_keys");
    std::fs::write(&target, "old\n").unwrap();
    std::os::unix::fs::symlink(&target, home.path().join(".ssh/authorized_keys")).unwrap();

    assert!(sh(home.path(), &write_authorized_keys_command("new\n")).status.success());
    assert!(home.path().join(".ssh/authorized_keys").symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new\n");
    assert!(sh(home.path(), &write_authorized_keys_command("")).status.success());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "");
}

#[cfg(unix)]
#[test]
fn a_real_shell_reports_failure_when_the_ssh_folder_cannot_be_made() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".ssh"), "i am a file").unwrap();

    let written = sh(home.path(), &write_authorized_keys_command("x\n"));

    assert!(!written.status.success());
    assert_eq!(std::fs::read_to_string(home.path().join(".ssh")).unwrap(), "i am a file");
}
