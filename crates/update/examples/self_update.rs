//! Checks a feed, stages a newer release and swaps it in: `self_update FEED_URL PUBLIC_KEY_FILE DATA_DIR`.
//!
//! A real program builds the feed URL and the public key into itself. Never take them from its user.

use std::{path::PathBuf, sync::atomic::AtomicBool, time::Duration};

use porthmos_update::{
    Channel, Checker, InstallPlace, Outcome, Product, Stager, UpdateDir, Version, find_staged, install, install_place,
    parse_public_key, running_target,
};

/// The id the manifest is signed for, and the name of the executable.
const APP: Product = Product::new("myapp", "myapp");

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [url, key_file, data_dir] = arguments.as_slice() else {
        return Err("usage: self_update FEED_URL PUBLIC_KEY_FILE DATA_DIR".into());
    };
    let current: Version = env!("CARGO_PKG_VERSION").parse()?;
    let executable = std::env::current_exe()?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let InstallPlace::Managed { reason } = install_place(&executable, home.as_deref()) {
        return Err(reason.into());
    }

    let trusted = vec![parse_public_key(std::fs::read_to_string(key_file)?.trim())?];
    let channel = Channel::of(&current);
    let checker = Checker::new(url, trusted, APP.id(), channel.id(), running_target(), "myapp")?;
    let Outcome::Available(update) = checker.check(&current).await? else {
        println!("up to date");
        return Ok(());
    };

    let updates = PathBuf::from(data_dir).join("updates");
    let cancel = AtomicBool::new(false);
    Stager::new(APP, updates.clone(), "myapp")?.stage(&update, &cancel, &mut |_done, _total| {}).await?;

    let dir = UpdateDir::for_product(updates, APP);
    if let Some(staged) = find_staged(&dir, &current) {
        install(&dir, &staged, &executable, Duration::from_secs(5))?;
        println!("updated to {}", staged.version);
    }
    Ok(())
}
