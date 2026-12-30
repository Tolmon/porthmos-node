use semver::Version;

const PREVIEW_CHANNEL: &str = "dev";

/// The program being updated: `id` names its manifests and folders, `program` its executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Product {
    id: &'static str,
    program: &'static str,
}

impl Product {
    /// A product with this manifest id and executable name.
    pub const fn new(id: &'static str, program: &'static str) -> Product {
        Product { id, program }
    }

    /// The name in manifests, feeds and update folders.
    pub fn id(self) -> &'static str {
        self.id
    }

    /// The executable's name, without `.exe`.
    pub fn program(self) -> &'static str {
        self.program
    }

    /// The executable's file name on this system.
    pub fn program_file(self) -> String {
        if cfg!(windows) { format!("{}.exe", self.program) } else { self.program.to_string() }
    }
}

/// Which releases a user follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Channel {
    /// Releases without a pre-release tag, or with one other than `dev`.
    Stable,
    /// Versions tagged `-dev` or `-dev.N`.
    Preview,
}

impl Channel {
    /// The channel a version belongs to.
    pub fn of(version: &Version) -> Channel {
        let mut parts = version.pre.as_str().split('.');
        let name = parts.next();
        let build = parts.next();
        let is_preview = name == Some(PREVIEW_CHANNEL)
            && parts.next().is_none()
            && build.is_none_or(|build| build.bytes().all(|byte| byte.is_ascii_digit()));
        if is_preview { Channel::Preview } else { Channel::Stable }
    }

    /// The name in manifests and feeds.
    pub fn id(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Preview => "preview",
        }
    }
}

/// `<product>-<channel>`, a name for the feed of one product and channel.
pub fn feed_release(product: Product, channel: Channel) -> String {
    format!("{}-{}", product.id(), channel.id())
}

#[cfg(test)]
mod tests;
