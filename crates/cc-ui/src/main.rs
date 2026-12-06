//! Control Center operator UI: Leptos, client-side rendered, compiled to
//! WebAssembly with trunk and embedded into `cc-server`.

#[cfg(target_arch = "wasm32")]
mod app;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod paths;

fn main() {
    #[cfg(target_arch = "wasm32")]
    app::start();
}
