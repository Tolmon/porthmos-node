/// The target triple this crate was built for.
pub fn running_target() -> &'static str {
    env!("TARGET_TRIPLE")
}

#[cfg(test)]
mod tests;
