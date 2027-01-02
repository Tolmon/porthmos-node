use semver::Version;

use super::*;

fn version(text: &str) -> Version {
    text.parse().unwrap()
}

const APP: Product = Product::new("app", "myapp");

#[test]
fn a_product_is_whatever_the_caller_names() {
    assert_eq!((APP.id(), APP.program()), ("app", "myapp"));
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    assert_eq!(APP.program_file(), format!("myapp{suffix}"));
}

#[test]
fn channel_of_is_preview_only_for_dev_and_dev_number() {
    for preview in ["2026.5.0-dev", "2026.5.0-dev.1", "2026.5.0-dev.12"] {
        assert_eq!(Channel::of(&version(preview)), Channel::Preview, "{preview}");
    }
    for stable in [
        "2026.5.0",
        "2026.5.0-rc.1",
        "2026.5.0-developer",
        "2026.5.0-dev-1",
        "2026.5.0-alpha.dev",
        "2026.5.0-dev.1.2",
        "2026.5.0-dev.x",
    ] {
        assert_eq!(Channel::of(&version(stable)), Channel::Stable, "{stable}");
    }
}

#[test]
fn channel_ids_are_stable_and_preview() {
    assert_eq!((Channel::Stable.id(), Channel::Preview.id()), ("stable", "preview"));
}

#[test]
fn feed_release_joins_product_and_channel() {
    assert_eq!(feed_release(APP, Channel::Preview), "app-preview");
    assert_eq!(feed_release(APP, Channel::Stable), "app-stable");
}
