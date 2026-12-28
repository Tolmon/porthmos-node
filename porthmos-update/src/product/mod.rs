use semver::Version;

const PREVIEW_CHANNEL: &str = "dev";

/// The program being updated: `id` names its manifests and folders, `program` its executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Product {
    id: &'static str,
    program: &'static str,
}

impl Product {
    pub const fn new(id: &'static str, program: &'static str) -> Product {
        Product { id, program }
    }

    pub fn id(self) -> &'static str {
        self.id
    }

    pub fn program(self) -> &'static str {
        self.program
    }

    pub fn program_file(self) -> String {
        if cfg!(windows) { format!("{}.exe", self.program) } else { self.program.to_string() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Preview,
}

impl Channel {
    pub fn of(version: &Version) -> Channel {
        let mut parts = version.pre.as_str().split('.');
        let name = parts.next();
        let build = parts.next();
        let is_preview = name == Some(PREVIEW_CHANNEL)
            && parts.next().is_none()
            && build.is_none_or(|build| build.bytes().all(|byte| byte.is_ascii_digit()));
        if is_preview { Channel::Preview } else { Channel::Stable }
    }

    pub fn id(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Preview => "preview",
        }
    }
}

pub fn feed_release(product: Product, channel: Channel) -> String {
    format!("{}-{}", product.id(), channel.id())
}

#[cfg(test)]
mod tests;
