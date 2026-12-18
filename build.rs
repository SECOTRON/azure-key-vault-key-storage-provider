//! Embeds Windows version information (Company, Product, Copyright) so the DLL and the
//! tools show SECOTRON branding in Explorer's file properties and in security tooling.

fn main() {
    // `cfg!(windows)` would describe the build machine; the target is what matters.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("packaging/secotron.ico");
    res.set("CompanyName", "SECOTRON");
    res.set("ProductName", "SECOTRON Azure Key Vault KSP");
    res.set(
        "FileDescription",
        "SECOTRON Azure Key Vault Key Storage Provider for Active Directory Certificate Services",
    );
    res.set("InternalName", "secotron-akv-ksp");
    res.set(
        "LegalCopyright",
        "Copyright 2026 SECOTRON | Thomas Geens. Licensed under FSL-1.1-ALv2.",
    );
    if let Err(e) = res.compile() {
        // Branding metadata must never make the build fail on a machine without windres.
        println!("cargo:warning=could not embed Windows version info: {e}");
    }
}
