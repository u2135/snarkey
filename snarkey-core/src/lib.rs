pub mod encoding;
pub mod encryption;
pub mod circuit;

/// The operating system's random number generator, made infallible (it panics if the
/// OS source fails). Use it for keys, `r` and nonces.
pub fn os_rng() -> impl rand::CryptoRng {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}
