fn main() {
    // Recompile keyden-server whenever the embedded Vite bundle in web/dist changes.
    println!("cargo:rerun-if-changed=../../web/dist");
    println!("cargo:rerun-if-changed=../../web/dist/index.html");
}
