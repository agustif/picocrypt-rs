pub enum CipherCascade {
    XChaCha20,
    SerpentThenXChaCha20,
}

// Placeholder to ensure serpent + cipher crate linkage compiles on all targets.
#[cfg(test)]
mod compile_check {
    #[test]
    fn _linkage() {
        // Touch the type so the crate links
        let _ = core::mem::size_of::<serpent::Serpent>();
    }
}
