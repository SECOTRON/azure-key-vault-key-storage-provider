//! Registers / unregisters the key storage provider with CNG.
//!
//! ```text
//! secotron-akv-ksp install     copy secotron_akv_ksp.dll to System32 first, then run this (elevated)
//! secotron-akv-ksp uninstall [provider-name] [--force]
//!                              a SECOTRON name removes an older registration; any other
//!                              provider only with --force
//! secotron-akv-ksp configure [options]  write config.json from questions or options, after
//!                              checking it against Key Vault (configure --help)
//! secotron-akv-ksp set-secret <client-id>     service principal secret from stdin -> LSA
//! secotron-akv-ksp remove-secret <client-id>  (both elevated)
//! secotron-akv-ksp version
//! secotron-akv-ksp check-update  explicit check for a newer GitHub release (never automatic)
//! secotron-akv-ksp status      exit 0 = healthy, 1 = not registered, 3 = registered but
//!                              hidden from AD CS setup by a failing provider ahead of it
//! ```
//!
//! The call sequence follows Microsoft's sample KSP (Cryptographic Provider Development
//! Kit): register the provider image, add the key-storage algorithm to the CNG priority
//! list, then bind the provider to that algorithm. The image is registered by bare file
//! name, so the DLL must be in `%SystemRoot%\System32`.

fn usage() -> ! {
    eprintln!(
        "usage: secotron-akv-ksp install | uninstall [provider-name] [--force] | status | \
         configure [options] | set-secret <client-id> | remove-secret <client-id> | \
         check-update | version"
    );
    std::process::exit(2);
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

/// `set-secret <client-id>` / `remove-secret <client-id>`: a service principal's client
/// secret in LSA private data (readable by SYSTEM and administrators only). The secret is
/// read from stdin, never from the command line, so it stays out of shell history and
/// process listings; there is a prompt only when stdin is a terminal.
fn secret(cmd: &str, client_id: Option<&str>) -> ! {
    let Some(client_id) = client_id.filter(|c| secotron_akv_ksp::url::is_guid(c)) else {
        fail(format!("{cmd} needs the application (client) id, a GUID"))
    };
    #[cfg(windows)]
    {
        use secotron_akv_ksp::lsa;
        use std::io::{BufRead, IsTerminal};
        if !secotron_akv_ksp::access::is_elevated() {
            fail(format!(
                "{cmd} needs an elevated prompt (Run as administrator)"
            ));
        }
        if cmd == "remove-secret" {
            match lsa::remove(client_id) {
                Ok(true) => println!("removed the client secret for {client_id}"),
                Ok(false) => println!("no client secret was stored for {client_id}"),
                Err(e) => fail(e),
            }
            std::process::exit(0)
        }
        if std::io::stdin().is_terminal() {
            eprintln!("Paste the client secret and press Enter:");
        }
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
            fail("no secret on stdin");
        }
        let result = lsa::store(client_id, line.trim_end_matches(['\r', '\n']));
        // Best effort: do not leave the secret in this buffer.
        // SAFETY: overwriting with zeros keeps the String valid UTF-8.
        unsafe { line.as_bytes_mut().fill(0) };
        match result {
            Ok(()) => {
                println!(
                    "stored the client secret for {client_id} in LSA private data ({}); \
                     set \"client_secret\": \"lsa\" in config.json",
                    lsa::key_name(client_id)
                );
                std::process::exit(0)
            }
            Err(e) => fail(e),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = client_id;
        fail(format!(
            "{cmd} uses the Windows LSA and runs on Windows only"
        ))
    }
}

/// `check-update`: 0 = up to date, 4 = a newer release exists, 1 = the check failed.
fn check_update() -> ! {
    let current = env!("CARGO_PKG_VERSION");
    let agent = secotron_akv_ksp::keyvault::build_agent().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1)
    });
    match secotron_akv_ksp::update::check(
        &agent,
        &secotron_akv_ksp::update::latest_release_url(),
        current,
    ) {
        Ok(Some(r)) => {
            println!(
                "A newer release is available: {} (installed: {current})\n{}",
                r.tag, r.url
            );
            std::process::exit(4)
        }
        Ok(None) => {
            println!("secotron-akv-ksp {current} is up to date.");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("version") => println!("secotron-akv-ksp {}", env!("CARGO_PKG_VERSION")),
        Some("check-update") => check_update(),
        Some(cmd @ ("set-secret" | "remove-secret")) => {
            secret(cmd, args.get(2).map(String::as_str))
        }
        Some("configure") => {
            let rest: Vec<&str> = args[2..].iter().map(String::as_str).collect();
            configure::run(&rest)
        }
        #[cfg(windows)]
        Some(cmd @ ("install" | "uninstall" | "status")) => {
            let rest: Vec<&str> = args[2..].iter().map(String::as_str).collect();
            windows::run(cmd, &rest)
        }
        #[cfg(not(windows))]
        Some("install" | "uninstall" | "status") => {
            eprintln!("this command only runs on Windows");
            std::process::exit(2)
        }
        _ => usage(),
    }
}

#[cfg(windows)]
mod windows {
    use secotron_akv_ksp::health::{assess, parse_multi_sz, ListHealth};

    /// Prints what `status` reports; returns its exit code.
    pub fn print_status() -> i32 {
        let (code, text) = status();
        println!("{text}");
        // Key creation (config.json `create`); the provider's health does not depend on it.
        match secotron_akv_ksp::runtime::config() {
            Ok(c) => println!(
                "{}",
                c.create_summary(secotron_akv_ksp::created::generated_store().names().len())
            ),
            Err(e) => println!("config.json: {e}"),
        }
        code
    }

    pub fn run(cmd: &str, args: &[&str]) -> ! {
        if cmd == "status" {
            std::process::exit(print_status());
        }
        let result = if cmd == "install" {
            install()
        } else {
            secotron_akv_ksp::health::uninstall_target(args, PROVIDER_NAME)
                .and_then(|name| uninstall(&name))
        };
        match result {
            Ok(msg) => {
                println!("{msg}");
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1)
            }
        }
    }
    use secotron_akv_ksp::provider::{DLL_NAME, PROVIDER_NAME};
    use secotron_akv_ksp::wide::{from_pcwstr, to_wide};
    use windows_sys::Win32::Security::Cryptography::{
        BCryptAddContextFunction, BCryptAddContextFunctionProvider, BCryptRegisterProvider,
        BCryptRemoveContextFunctionProvider, BCryptUnregisterProvider, NCryptEnumStorageProviders,
        NCryptFreeBuffer, NCryptFreeObject, NCryptOpenStorageProvider, CRYPT_IMAGE_REG,
        CRYPT_INTERFACE_REG, CRYPT_LOCAL, CRYPT_OVERWRITE, CRYPT_PRIORITY_BOTTOM,
        CRYPT_PROVIDER_REG, NCRYPT_KEY_STORAGE_ALGORITHM, NCRYPT_KEY_STORAGE_INTERFACE,
    };
    use windows_sys::Win32::Security::Cryptography::{NCryptEnumAlgorithms, NCRYPT_SILENT_FLAG};

    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ,
    };

    /// STATUS_OBJECT_NAME_NOT_FOUND / NTE_NOT_FOUND-style "nothing to remove" results.
    const NOT_FOUND: [i32; 3] = [
        0xC0000034u32 as i32,
        0xC0000225u32 as i32,
        0x80090011u32 as i32,
    ];

    const NAME_COLLISION: i32 = 0xC0000035u32 as i32;
    /// Index in the CNG key-storage provider list: right after the Microsoft Software KSP.
    const PROVIDER_POSITION: u32 = 1;

    fn check(call: &str, status: i32) -> Result<(), String> {
        if status >= 0 {
            Ok(())
        } else {
            Err(format!("{call} failed with 0x{:08X}", status as u32))
        }
    }

    pub fn install() -> Result<String, String> {
        let name = to_wide(PROVIDER_NAME);
        let mut dll = to_wide(DLL_NAME);
        let mut algorithms = [NCRYPT_KEY_STORAGE_ALGORITHM as *mut u16];
        let mut interface = CRYPT_INTERFACE_REG {
            dwInterface: NCRYPT_KEY_STORAGE_INTERFACE,
            dwFlags: CRYPT_LOCAL,
            cFunctions: 1,
            rgpszFunctions: algorithms.as_mut_ptr(),
        };
        let mut interfaces = [&mut interface as *mut CRYPT_INTERFACE_REG];
        let mut image = CRYPT_IMAGE_REG {
            pszImage: dll.as_mut_ptr(),
            cInterfaces: 1,
            rgpInterfaces: interfaces.as_mut_ptr(),
        };
        let reg = CRYPT_PROVIDER_REG {
            cAliases: 0,
            rgpszAliases: std::ptr::null_mut(),
            pUM: &mut image,
            pKM: std::ptr::null_mut(), // kernel-mode image must be null
        };
        // SAFETY: every pointer refers to a local that outlives the calls.
        unsafe {
            check(
                "BCryptRegisterProvider",
                BCryptRegisterProvider(name.as_ptr(), CRYPT_OVERWRITE, &reg),
            )?;
            // Without this the provider is not visible to BCryptResolveProviders.
            let added = BCryptAddContextFunction(
                CRYPT_LOCAL,
                std::ptr::null(),
                NCRYPT_KEY_STORAGE_INTERFACE,
                NCRYPT_KEY_STORAGE_ALGORITHM,
                CRYPT_PRIORITY_BOTTOM,
            );
            // STATUS_OBJECT_NAME_COLLISION: already present from an earlier install.
            if added != NAME_COLLISION {
                check("BCryptAddContextFunction", added)?;
            }
            // Position matters. AD CS setup walks this list in order and stops at the first
            // provider that fails to initialize; on Azure VMs that is the built-in "Microsoft
            // Azure Integrated HSM Key Storage Provider", so anything listed after it is never
            // offered. Sit directly behind the Microsoft Software KSP (which stays the
            // default at position 0). Remove first so a reinstall also fixes the position.
            let _ = BCryptRemoveContextFunctionProvider(
                CRYPT_LOCAL,
                std::ptr::null(),
                NCRYPT_KEY_STORAGE_INTERFACE,
                NCRYPT_KEY_STORAGE_ALGORITHM,
                name.as_ptr(),
            );
            check(
                "BCryptAddContextFunctionProvider",
                BCryptAddContextFunctionProvider(
                    CRYPT_LOCAL,
                    std::ptr::null(),
                    NCRYPT_KEY_STORAGE_INTERFACE,
                    NCRYPT_KEY_STORAGE_ALGORITHM,
                    name.as_ptr(),
                    PROVIDER_POSITION,
                ),
            )?;
        }
        secotron_akv_ksp::eventlog::register_source().map_err(|e| format!("event source: {e}"))?;
        Ok(format!(
            "registered {PROVIDER_NAME:?} ({DLL_NAME}) and the event source {:?}",
            secotron_akv_ksp::eventlog::SOURCE
        ))
    }

    /// Removes the registration of `provider` (this provider, or an older SECOTRON name).
    pub fn uninstall(provider: &str) -> Result<String, String> {
        let name = to_wide(provider);
        // Each step tolerates "not there" so a half-finished install can still be cleaned up.
        // The KEY_STORAGE function entry itself is shared with every other key storage
        // provider on the machine and is deliberately left alone (as in Microsoft's sample).
        // SAFETY: `name` outlives the calls; the other arguments are constants or null.
        unsafe {
            let steps = [
                (
                    "BCryptRemoveContextFunctionProvider",
                    BCryptRemoveContextFunctionProvider(
                        CRYPT_LOCAL,
                        std::ptr::null(),
                        NCRYPT_KEY_STORAGE_INTERFACE,
                        NCRYPT_KEY_STORAGE_ALGORITHM,
                        name.as_ptr(),
                    ),
                ),
                (
                    "BCryptUnregisterProvider",
                    BCryptUnregisterProvider(name.as_ptr()),
                ),
            ];
            for (call, status) in steps {
                if !NOT_FOUND.contains(&status) {
                    check(call, status)?;
                }
            }
        }
        if provider == PROVIDER_NAME {
            secotron_akv_ksp::eventlog::unregister_source()
                .map_err(|e| format!("event source: {e}"))?;
        }
        Ok(format!("unregistered {provider:?}"))
    }

    fn registered() -> Result<bool, String> {
        let mut count = 0u32;
        let mut list = std::ptr::null_mut();
        // SAFETY: out-pointers are valid; the list is freed with NCryptFreeBuffer.
        unsafe {
            check(
                "NCryptEnumStorageProviders",
                NCryptEnumStorageProviders(&mut count, &mut list, 0),
            )?;
            let found = (0..count as usize)
                .any(|i| from_pcwstr((*list.add(i)).pszName).is_some_and(|n| n == PROVIDER_NAME));
            NCryptFreeBuffer(list as *mut _);
            Ok(found)
        }
    }

    /// The CNG key-storage provider list, in priority order.
    fn provider_order() -> Result<Vec<String>, String> {
        let key = to_wide(
            r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\Default\00010001\KEY_STORAGE",
        );
        let value = to_wide("Providers");
        let mut size = 0u32;
        // SAFETY: size query, then a buffer of at least the reported size.
        unsafe {
            let r = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_MULTI_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            );
            if r != 0 {
                return Err(format!("cannot read the CNG provider list (error {r})"));
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2)];
            let r = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_MULTI_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            );
            if r != 0 {
                return Err(format!("cannot read the CNG provider list (error {r})"));
            }
            Ok(parse_multi_sz(&buf))
        }
    }

    /// Repeats the probe AD CS setup makes for each provider: open it, then enumerate its
    /// asymmetric algorithms silently. Opening alone is not enough: on Azure VMs the
    /// "Microsoft Azure Integrated HSM Key Storage Provider" opens fine and then rejects
    /// the enumeration (NTE_BAD_FLAGS), which is what stops setup's provider listing.
    fn initializes(provider: &str) -> bool {
        const SETUP_OPERATIONS: u32 = 0x1C; // asymmetric encryption | secret agreement | signature
        let name = to_wide(provider);
        let mut h = 0;
        // SAFETY: `name` is NUL-terminated; handle and list are freed when the calls succeed.
        unsafe {
            if NCryptOpenStorageProvider(&mut h, name.as_ptr(), 0) < 0 {
                return false;
            }
            let mut count = 0u32;
            let mut list = std::ptr::null_mut();
            let status = NCryptEnumAlgorithms(
                h,
                SETUP_OPERATIONS,
                &mut count,
                &mut list,
                NCRYPT_SILENT_FLAG,
            );
            if status >= 0 && !list.is_null() {
                NCryptFreeBuffer(list as *mut _);
            }
            NCryptFreeObject(h);
            status >= 0
        }
    }

    /// Exit code and report: 0 healthy, 1 not registered / error, 3 hidden from AD CS setup.
    pub fn status() -> (i32, String) {
        match registered() {
            Err(e) => return (1, format!("error: {e}")),
            Ok(false) => return (1, format!("{PROVIDER_NAME:?} is not registered")),
            Ok(true) => {}
        }
        let order = match provider_order() {
            Ok(o) => o,
            Err(e) => return (1, format!("{PROVIDER_NAME:?} is registered, but: {e}")),
        };
        let listing: String = order
            .iter()
            .enumerate()
            .map(|(i, p)| format!("  {i}: {p}\n"))
            .collect();
        let fix = "Run 'secotron-akv-ksp install' (elevated) to repair the position.";
        match assess(&order, PROVIDER_NAME, &initializes) {
            ListHealth::Ok { position } => (
                0,
                format!(
                    "{PROVIDER_NAME:?} is registered (position {position}) and reachable by AD CS setup.\nKey storage provider order:\n{listing}"
                ),
            ),
            ListHealth::NotListed => (
                3,
                format!(
                    "WARNING: {PROVIDER_NAME:?} is registered but missing from the key storage provider list.\n{fix}\nKey storage provider order:\n{listing}"
                ),
            ),
            ListHealth::BehindFailing { position, failing } => (
                3,
                format!(
                    "WARNING: {PROVIDER_NAME:?} is registered (position {position}) but sits behind provider(s) that fail the probe AD CS setup makes: {}.\nAD CS setup stops at the first failing provider, so it will not offer this one.\n{fix}\nKey storage provider order:\n{listing}",
                    failing.join(", ")
                ),
            ),
        }
    }
}

/// `configure`: builds config.json from questions (no options) or options, checks it
/// offline and against Key Vault, shows the change and writes it atomically.
/// Exit codes: 0 written or unchanged, 5 a Key Vault check failed (nothing written unless
/// --force), 1 error, 2 usage.
mod configure {
    use secotron_akv_ksp::configure::{self as cf, Args, USAGE};

    pub fn run(rest: &[&str]) -> ! {
        if rest.iter().any(|a| matches!(*a, "--help" | "-h" | "/?")) {
            println!("{USAGE}");
            std::process::exit(0)
        }
        let args = Args::parse(rest).unwrap_or_else(|e| {
            eprintln!("error: {e}\n{USAGE}");
            std::process::exit(2)
        });
        #[cfg(windows)]
        {
            win::run(&args)
        }
        #[cfg(not(windows))]
        {
            let _ = (args, cf::EXIT_CHECK_FAILED);
            super::fail("configure runs on Windows only")
        }
    }

    #[cfg(windows)]
    mod win {
        use super::*;
        use secotron_akv_ksp::config::Config;
        use secotron_akv_ksp::configure::checks;
        use secotron_akv_ksp::configure::interactive::{self, Hooks, Prompter};
        use secotron_akv_ksp::keyvault::KeyVaultBackend;
        use std::io::{BufRead, IsTerminal};

        struct CliHooks;

        impl Hooks for CliHooks {
            fn pin(&self, doc: &cf::Doc, uri: &str) -> Result<String, String> {
                let auth = Config::parse(&cf::render(doc))
                    .map_err(|e| e.to_string())?
                    .effective_auth()?;
                let backend = KeyVaultBackend::from_auth(&auth).map_err(|e| e.to_string())?;
                checks::pin(&backend, uri)
            }
            fn resolve(&self, who: &str) -> Result<String, String> {
                cf::win::resolve_account(who)
            }
            fn has_secret(&self, client_id: &str) -> bool {
                secotron_akv_ksp::lsa::retrieve(client_id).is_ok()
            }
            fn store_secret(&self, client_id: &str, secret: &str) -> Result<(), String> {
                secotron_akv_ksp::lsa::store(client_id, secret)
            }
            fn echo(&self, on: bool) {
                cf::win::set_echo(on)
            }
        }

        fn exit(code: i32, msg: impl std::fmt::Display) -> ! {
            eprintln!("error: {msg}");
            std::process::exit(code)
        }

        pub fn run(args: &Args) -> ! {
            if !secotron_akv_ksp::access::is_elevated() {
                exit(
                    1,
                    "configure needs an elevated prompt (Run as administrator)",
                );
            }
            let path =
                secotron_akv_ksp::secure_config::config_path().unwrap_or_else(|e| exit(1, e));
            let current = cf::write::read_current(&path).unwrap_or_else(|e| exit(1, e));
            // --from replaces the whole file, so a broken current file does not matter then.
            let mut doc = match (&current, args.replace || args.from.is_some()) {
                (Some(text), false) => cf::parse_doc(text).unwrap_or_else(|e| {
                    exit(1, format!("{e}; fix it, or start over with --replace"))
                }),
                _ => cf::Doc::new(),
            };
            if let Some(from) = &args.from {
                let source = cf::unattended::Source::parse(from).unwrap_or_else(|e| exit(2, e));
                doc = cf::unattended::load(&source).unwrap_or_else(|e| exit(1, e));
                println!("Configuration taken from {}.", source.describe());
            }
            let interactive = !args.edits();

            // Migration: what an older or hand-edited file needs (offline part first).
            let mut migrated = doc.clone();
            let fixes = cf::migrate::offline(&mut migrated);
            let unpinned = cf::migrate::unpinned(&migrated);
            let report = |fixes: &[String]| {
                for f in fixes {
                    println!("  - {f}");
                }
            };
            if args.check {
                report(&fixes);
                for (s, n, _) in &unpinned {
                    println!("  - {} {n:?}: the key URI has no version", s.as_str());
                }
                if fixes.is_empty() && unpinned.is_empty() {
                    println!("{} is current; nothing to migrate.", path.display());
                    std::process::exit(0)
                }
                println!("Run secotron-akv-ksp configure --migrate to apply.");
                std::process::exit(cf::EXIT_MIGRATION_NEEDED)
            }
            let pin_all = |doc: &mut cf::Doc| {
                let doc_now = doc.clone();
                cf::migrate::pin_all(doc, &|uri| CliHooks.pin(&doc_now, uri))
            };

            let mut prompter = None;
            if interactive {
                if !std::io::stdin().is_terminal() {
                    exit(
                        2,
                        "no options given and stdin is not a terminal: pass options \
                         (secotron-akv-ksp configure --help)",
                    );
                }
                let p = prompter.insert(Prompter::new(std::io::stdin().lock(), std::io::stdout()));
                if !fixes.is_empty() || !unpinned.is_empty() {
                    println!("This config.json is from an older version or edited by hand:");
                    report(&fixes);
                    if !unpinned.is_empty() {
                        println!(
                            "  - {} key URI(s) without a version can be pinned",
                            unpinned.len()
                        );
                    }
                    if p.yes_no("Apply these fixes first?", true)
                        .unwrap_or_else(|e| exit(1, e))
                    {
                        doc = migrated;
                        report(&pin_all(&mut doc));
                    }
                }
                if let Err(e) = interactive::run(p, &mut doc, &CliHooks) {
                    exit(1, e);
                }
            } else {
                if args.migrate {
                    if current.is_none() {
                        exit(
                            1,
                            format!("{} does not exist; nothing to migrate", path.display()),
                        );
                    }
                    doc = migrated;
                    let mut done = fixes;
                    if args.validate {
                        done.extend(pin_all(&mut doc));
                    } else if !unpinned.is_empty() {
                        done.push(format!(
                            "{} key URI(s) without a version left as they are (--no-validate: pinning needs Key Vault)",
                            unpinned.len()
                        ));
                    }
                    if done.is_empty() {
                        println!("Nothing to migrate.");
                    } else {
                        println!("Migration:");
                        report(&done);
                    }
                }
                let app_insights = if args.app_insights_stdin {
                    if std::io::stdin().is_terminal() {
                        eprintln!(
                            "Paste the Application Insights connection string and press Enter:"
                        );
                    }
                    let mut line = String::new();
                    if std::io::stdin().lock().read_line(&mut line).is_err()
                        || line.trim().is_empty()
                    {
                        exit(2, "--app-insights-stdin: no connection string on stdin");
                    }
                    Some(line.trim().to_string())
                } else {
                    None
                };
                args.apply(&mut doc, &cf::win::resolve_account, app_insights)
                    .unwrap_or_else(|e| exit(2, e));
            }

            let text = cf::render(&doc);
            let cfg = cf::check_offline(&text).unwrap_or_else(|e| exit(1, e));
            if let Some(w) = cfg.unknown_fields_warning() {
                println!("note: {w}");
            }
            let old = current.clone().unwrap_or_default();
            let changes = cf::diff::lines(&old, &text);
            let unchanged = current.is_some() && changes.is_empty();
            if unchanged {
                println!("{} is up to date; nothing to change.", path.display());
            } else {
                println!(
                    "\nChanges to {}:\n{}",
                    path.display(),
                    cf::diff::redact(&changes)
                );
            }

            let mut failed = false;
            if args.validate {
                println!("Checking against Key Vault (as this computer's identity):");
                let backend = cfg
                    .effective_auth()
                    .and_then(|a| KeyVaultBackend::from_auth(&a).map_err(|e| e.to_string()));
                match backend {
                    Ok(b) => {
                        for c in checks::run(&cfg, &b, args.sign_test) {
                            failed |= c.failed();
                            println!("  {c}");
                        }
                    }
                    Err(e) => {
                        failed = true;
                        println!("  [FAIL] authentication: {e}");
                    }
                }
                if cfg.keys.is_empty() && cfg.new_keys.is_empty() && cfg.create.is_empty() {
                    println!("  (no keys configured)");
                }
            } else {
                println!("Key Vault checks skipped (--no-validate).");
            }
            let code = if failed { cf::EXIT_CHECK_FAILED } else { 0 };
            if args.dry_run {
                println!("Dry run: nothing written.");
                std::process::exit(code)
            }
            if unchanged {
                std::process::exit(code)
            }
            if failed && !args.force {
                exit(
                    code,
                    "a Key Vault check failed; nothing written (fix it, or write anyway with --force)",
                );
            }
            if let Some(p) = prompter.as_mut() {
                if !args.yes
                    && !p
                        .yes_no(&format!("Write {}?", path.display()), true)
                        .unwrap_or(false)
                {
                    println!("Nothing written.");
                    std::process::exit(0)
                }
            }
            match cf::write::write_config(&path, &text, std::time::SystemTime::now()) {
                Ok(backup) => {
                    println!("Wrote {}.", path.display());
                    if let Some(b) = backup {
                        println!("Previous version kept as {}.", b.display());
                    }
                }
                Err(e) => exit(1, e),
            }
            println!();
            super::super::windows::print_status();
            println!(
                "\nThe provider reads config.json once per process: restart the services that \
                 use it, e.g. Restart-Service certsvc."
            );
            std::process::exit(code)
        }
    }
}
