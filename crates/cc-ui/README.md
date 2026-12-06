# cc-ui

The Control Center operator UI: Leptos 0.8 (client-side rendering), compiled to
WebAssembly with [trunk](https://trunkrs.dev) and embedded into `cc-server`.

```sh
trunk build --release     # -> dist/, embedded by the next cc-server build
trunk watch --release     # rebuild on change (with ui_dir = "crates/cc-ui/dist" in the server config)
```

- `src/app/term_view.rs`: the terminal (vt100 screen state drawn on a canvas, key encoding).
- `src/paths.rs`: path helpers (plain Rust, unit-tested natively).
- Everything else only compiles for `wasm32`: on native targets this crate is an empty binary.
