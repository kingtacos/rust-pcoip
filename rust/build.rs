fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_ghostty)");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let root = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
        if std::env::var_os("CARGO_FEATURE_NETWORK").is_some() {
            let library = root.join("../tools/wolfssl-native-build/build/libwolfssl.a");
            assert!(
                library.is_file(),
                "Build the source wolfSSL dependency with scripts/setup-wolfssl-macos.sh first"
            );
            println!(
                "cargo:rustc-link-search=native={}",
                library.parent().unwrap().display()
            );
            println!("cargo:rustc-link-lib=static=wolfssl");
            println!("cargo:rerun-if-changed={}", library.display());
        }

        // Embedded GhosttyKit (libghostty-internal.a) for the Claude CLI drawer.
        let ghostty_dir = root.join("../tools/ghostty-src/macos/GhosttyKit.xcframework/macos-arm64");
        let ghostty_lib = ghostty_dir.join("libghostty-internal.a");
        let ghostty_headers = ghostty_dir.join("Headers");
        let shim_src = root.join("src/ghostty_shim.c");
        println!("cargo:rerun-if-changed={}", shim_src.display());
        println!("cargo:rerun-if-changed={}", ghostty_lib.display());
        if ghostty_lib.is_file() {
            let out_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
            let shim_obj = out_dir.join("ghostty_shim.o");
            let shim_lib = out_dir.join("libghostty_shim.a");
            let status = std::process::Command::new("xcrun")
                .args(["clang", "-c", "-O2", "-arch", "arm64", "-DGHOSTTY_STATIC", "-I"])
                .arg(&ghostty_headers)
                .arg(&shim_src)
                .arg("-o")
                .arg(&shim_obj)
                .status()
                .expect("failed to invoke xcrun clang for ghostty_shim.c");
            assert!(status.success(), "ghostty_shim.c compilation failed");
            let status = std::process::Command::new("ar")
                .args(["rcs"])
                .arg(&shim_lib)
                .arg(&shim_obj)
                .status()
                .expect("failed to archive libghostty_shim.a");
            assert!(status.success(), "ar failed for libghostty_shim.a");

            println!("cargo:rustc-cfg=has_ghostty");
            println!("cargo:rustc-link-search=native={}", out_dir.display());
            println!("cargo:rustc-link-search=native={}", ghostty_dir.display());
            println!("cargo:rustc-link-lib=static=ghostty_shim");
            println!("cargo:rustc-link-lib=static=ghostty-internal");
            println!("cargo:rustc-link-lib=c++");
            println!("cargo:rustc-link-lib=z");
            println!("cargo:rustc-link-lib=iconv");
            for fw in [
                "Carbon",
                "Metal",
                "QuartzCore",
                "CoreText",
                "CoreGraphics",
                "CoreVideo",
                "IOSurface",
                "UniformTypeIdentifiers",
                "AppKit",
                "Foundation",
            ] {
                println!("cargo:rustc-link-lib=framework={fw}");
            }
        }
    }
}
