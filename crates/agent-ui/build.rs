fn main() {
    #[cfg(all(target_os = "windows", not(feature = "no-manifest")))]
    {
        let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
        let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        if target_os == "windows" && target_env == "msvc" {
            let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
            let manifest_path = std::path::Path::new(&manifest_dir).join("app.manifest");
            println!("cargo:rerun-if-changed=app.manifest");
            println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
            println!(
                "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
                manifest_path.display()
            );

            // Embed icon-only resource (do NOT set a manifest here to avoid CVT1100 duplicate RT_MANIFEST).
            let icon_path = std::path::Path::new(&manifest_dir)
                .join("..")
                .join("..")
                .join("assets")
                .join("ephem.ico");
            if icon_path.exists() {
                println!("cargo:rerun-if-changed={}", icon_path.display());
                let mut res = winresource::WindowsResource::new();
                res.set_icon(&icon_path.to_string_lossy());
                res.set("ProductName", "Ephem");
                res.set(
                    "FileDescription",
                    "Ephem — Windows AI Agent Monitor & Panic Switch",
                );
                res.set("LegalCopyright", "MIT OR Apache-2.0 — Ephem Contributors");
                res.compile()
                    .expect("failed to compile Windows icon resource for ephem.exe");
            }
        }
    }
}
