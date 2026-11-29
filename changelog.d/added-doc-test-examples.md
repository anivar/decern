- **Runnable doc-test examples on the core public types.** `Model`, `Kernel::new`,
  `Kernel::check`, `EntityRef` and `digest` now carry `/// # Examples` blocks that
  `cargo test --doc` exercises; the kernel examples load and decide through
  `with_evaluation_stack`, the pattern a static musl binary needs. Authored by @anivar.
