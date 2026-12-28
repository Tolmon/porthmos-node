pub fn running_target() -> &'static str {
    env!("TARGET_TRIPLE")
}

#[cfg(test)]
mod tests;
