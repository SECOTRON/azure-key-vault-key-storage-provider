//! The questions `configure` asks when it is run without options. Plain prompts on
//! stdin/stdout (works over remote PowerShell and on Server Core); every answer has a default
//! taken from the current config.json, so Enter keeps what is there.

use super::{
    add_allowed_caller, allowed_callers_of, auth_of, create_processes, diagnostic_flag, keys_of,
    remove_allowed_caller, remove_create, remove_key, set_auth, set_create, set_diagnostic,
    set_key, AuthSpec, CreateSpec, Doc, Section,
};
use crate::keyvault::KeyRef;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

/// What the questions need from the machine.
pub trait Hooks {
    /// The URI with the key's current version, looked up in Key Vault with the
    /// authentication configured so far in `doc`.
    fn pin(&self, doc: &Doc, uri: &str) -> Result<String, String>;
    /// A SID for a SID or an account name (`CONTOSO\svc-ocsp$`).
    fn resolve(&self, who: &str) -> Result<String, String>;
    /// Whether LSA holds a client secret for this service principal.
    fn has_secret(&self, client_id: &str) -> bool;
    /// Stores a client secret in LSA.
    fn store_secret(&self, client_id: &str, secret: &str) -> Result<(), String>;
    /// Turns terminal echo off (for the secret) and back on.
    fn echo(&self, on: bool);
}

pub struct Prompter<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> Prompter<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Self { input, output }
    }

    pub fn say(&mut self, text: &str) -> io::Result<()> {
        writeln!(self.output, "{text}")
    }

    fn line(&mut self) -> io::Result<String> {
        let mut s = String::new();
        if self.input.read_line(&mut s)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "input ended before the questions were answered",
            ));
        }
        let out = s.trim().to_string();
        // The line may be a client secret: do not leave the untrimmed copy behind.
        // SAFETY: zeros keep the String valid UTF-8.
        unsafe { s.as_bytes_mut().fill(0) };
        Ok(out)
    }

    /// A free-text answer; Enter gives `default`.
    pub fn ask(&mut self, question: &str, default: &str) -> io::Result<String> {
        if default.is_empty() {
            write!(self.output, "{question}: ")?;
        } else {
            write!(self.output, "{question} [{default}]: ")?;
        }
        self.output.flush()?;
        let a = self.line()?;
        Ok(if a.is_empty() { default.to_string() } else { a })
    }

    pub fn yes_no(&mut self, question: &str, default: bool) -> io::Result<bool> {
        loop {
            let d = if default { "Y/n" } else { "y/N" };
            write!(self.output, "{question} [{d}]: ")?;
            self.output.flush()?;
            match self.line()?.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.say("  Answer y or n.")?,
            }
        }
    }

    /// One of `choices` (by number or text); Enter gives `default`.
    pub fn choose(
        &mut self,
        question: &str,
        choices: &[&str],
        default: usize,
    ) -> io::Result<usize> {
        self.say(question)?;
        for (i, c) in choices.iter().enumerate() {
            self.say(&format!("  {}) {c}", i + 1))?;
        }
        loop {
            let a = self.ask("Choice", &(default + 1).to_string())?;
            if let Ok(n) = a.parse::<usize>() {
                if (1..=choices.len()).contains(&n) {
                    return Ok(n - 1);
                }
            }
            if let Some(i) = choices.iter().position(|c| c.eq_ignore_ascii_case(&a)) {
                return Ok(i);
            }
            self.say(&format!("  Enter a number from 1 to {}.", choices.len()))?;
        }
    }

    /// Asks until `check` accepts the answer (empty is allowed if `default` is empty).
    fn ask_valid(
        &mut self,
        question: &str,
        default: &str,
        check: &dyn Fn(&str) -> Result<String, String>,
    ) -> io::Result<String> {
        loop {
            let a = self.ask(question, default)?;
            if a.is_empty() {
                return Ok(a);
            }
            match check(&a) {
                Ok(v) => return Ok(v),
                Err(e) => self.say(&format!("  {e}"))?,
            }
        }
    }
}

fn guid(s: &str) -> Result<String, String> {
    if crate::url::is_guid(s) {
        Ok(s.to_string())
    } else {
        Err("enter a GUID like 11111111-2222-3333-4444-555555555555".into())
    }
}

fn key_uri(s: &str) -> Result<String, String> {
    KeyRef::parse(s, false)
        .map(|_| s.to_string())
        .map_err(|e| format!("{e}; expected https://<vault>.vault.azure.net/keys/<name>/<version>"))
}

fn auth<R: BufRead, W: Write>(
    p: &mut Prompter<R, W>,
    doc: &mut Doc,
    hooks: &dyn Hooks,
) -> io::Result<()> {
    p.say("\n== Authentication to Key Vault ==")?;
    let current = auth_of(doc);
    let sp_now = matches!(current, AuthSpec::ServicePrincipal { .. });
    let choice = p.choose(
        "How does this server sign in to Key Vault?",
        &[
            "managed identity of this Azure VM or Arc server (recommended)",
            "service principal (an app registration with a certificate or secret)",
        ],
        usize::from(sp_now),
    )?;
    let spec = if choice == 0 {
        let (cid, src) = match &current {
            AuthSpec::ManagedIdentity { client_id, source } => (
                client_id.clone().unwrap_or_default(),
                source.clone().unwrap_or_else(|| "auto".into()),
            ),
            _ => (String::new(), "auto".into()),
        };
        let client_id = p.ask_valid(
            "Client id of a user-assigned identity (Enter for the system-assigned one, - to clear)",
            &cid,
            &|s| if s == "-" { Ok(String::new()) } else { guid(s) },
        )?;
        let sources = ["auto", "imds", "arc"];
        let src = p.choose(
            "Token source (auto: the Arc agent if installed, else the Azure VM metadata service)",
            &sources,
            sources.iter().position(|s| *s == src).unwrap_or(0),
        )?;
        AuthSpec::ManagedIdentity {
            client_id: Some(client_id).filter(|c| !c.is_empty()),
            source: Some(sources[src].to_string()),
        }
    } else {
        let (t, c, th) = match &current {
            AuthSpec::ServicePrincipal {
                tenant_id,
                client_id,
                certificate_thumbprint,
            } => (
                tenant_id.clone(),
                client_id.clone(),
                certificate_thumbprint.clone(),
            ),
            _ => (String::new(), String::new(), None),
        };
        let tenant_id = loop {
            let v = p.ask("Directory (tenant) id or domain", &t)?;
            if crate::url::is_dns_name(&v) {
                break v;
            }
            p.say("  Enter the tenant GUID or a domain like contoso.onmicrosoft.com.")?;
        };
        let client_id = loop {
            let v = p.ask_valid("Application (client) id", &c, &guid)?;
            if !v.is_empty() {
                break v;
            }
        };
        let cred = p.choose(
            "Credential",
            &[
                "certificate in LocalMachine\\My (recommended)",
                "client secret kept in LSA",
            ],
            usize::from(th.is_none() && !t.is_empty()),
        )?;
        let certificate_thumbprint = if cred == 0 {
            Some(loop {
                let v = p.ask("Certificate SHA-1 thumbprint", th.as_deref().unwrap_or(""))?;
                let hex = v.replace([' ', ':'], "");
                if hex.len() == 40 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    break hex;
                }
                p.say("  Enter the 40 hex digits of the thumbprint.")?;
            })
        } else {
            let replace = !hooks.has_secret(&client_id)
                || p.yes_no("A client secret is stored in LSA. Replace it?", false)?;
            if replace {
                p.say("Client secret (not shown, Enter to skip and use set-secret later):")?;
                hooks.echo(false);
                let secret = p.line();
                hooks.echo(true);
                p.say("")?;
                let mut secret = secret?;
                if !secret.is_empty() {
                    let r = hooks.store_secret(&client_id, &secret);
                    // SAFETY: zeros keep the String valid UTF-8.
                    unsafe { secret.as_bytes_mut().fill(0) };
                    match r {
                        Ok(()) => p.say("  Stored in LSA private data.")?,
                        Err(e) => p.say(&format!("  Not stored: {e}"))?,
                    }
                } else {
                    p.say(&format!(
                        "  Run later: secotron-akv-ksp set-secret {client_id}"
                    ))?;
                }
            }
            None
        };
        AuthSpec::ServicePrincipal {
            tenant_id,
            client_id,
            certificate_thumbprint,
        }
    };
    set_auth(doc, &spec);
    Ok(())
}

fn key_section<R: BufRead, W: Write>(
    p: &mut Prompter<R, W>,
    doc: &mut Doc,
    hooks: &dyn Hooks,
    section: Section,
) -> io::Result<()> {
    loop {
        let keys = keys_of(doc, section);
        if keys.is_empty() {
            p.say("  (none)")?;
        }
        for (n, u) in &keys {
            p.say(&format!("  {n:?} -> {u}"))?;
        }
        let action = p.choose(
            "Keys",
            &["done", "add or change a key", "remove a key"],
            usize::from(keys.is_empty() && section == Section::Keys),
        )?;
        match action {
            0 => return Ok(()),
            1 => {
                let name = p.ask(
                    "Key name as the application uses it (for AD CS: the CA name)",
                    "",
                )?;
                if name.is_empty() {
                    continue;
                }
                let current = keys
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, u)| u.clone())
                    .unwrap_or_default();
                let mut uri = p.ask_valid("Key Vault key URI", &current, &key_uri)?;
                if uri.is_empty() {
                    continue;
                }
                if KeyRef::parse(&uri, false).is_ok_and(|k| k.version.is_none())
                    && p.yes_no(
                        "The URI has no version. Pin it to the current version (recommended)?",
                        true,
                    )?
                {
                    match hooks.pin(doc, &uri) {
                        Ok(pinned) => {
                            p.say(&format!("  Pinned: {pinned}"))?;
                            uri = pinned;
                        }
                        Err(e) => p.say(&format!("  Cannot look up the version: {e}"))?,
                    }
                }
                set_key(doc, section, &name, &uri);
            }
            _ => {
                let name = p.ask("Key name to remove", "")?;
                if !name.is_empty() && !remove_key(doc, &name) {
                    p.say(&format!("  {name:?} is not configured."))?;
                }
            }
        }
    }
}

fn create<R: BufRead, W: Write>(p: &mut Prompter<R, W>, doc: &mut Doc) -> io::Result<()> {
    p.say("\n== Key creation (create) ==")?;
    p.say("For software that creates its own keys, such as the DNSSEC key master (dns.exe).")?;
    loop {
        let processes = create_processes(doc);
        for proc_ in &processes {
            p.say(&format!("  {proc_}: {}", doc["create"][proc_]))?;
        }
        if processes.is_empty() {
            p.say("  (off)")?;
        }
        match p.choose(
            "Key creation",
            &["done", "add or change a process", "remove a process"],
            0,
        )? {
            0 => return Ok(()),
            1 => {
                let process = p.ask(
                    "Executable name (e.g. dns.exe, or * for any allowed process)",
                    "",
                )?;
                if process.is_empty() {
                    continue;
                }
                let vault = p.ask("Dedicated vault (https://<name>.vault.azure.net)", "")?;
                if let Err(e) = crate::config::create_vault_host(&vault) {
                    p.say(&format!("  {e}"))?;
                    continue;
                }
                let kty = p.ask(
                    "Allowed key types (RSA, RSA-HSM, EC, EC-HSM; comma-separated)",
                    "RSA-HSM",
                )?;
                let prefix = p.ask("Key name prefix in Key Vault (optional)", "")?;
                set_create(
                    doc,
                    &CreateSpec {
                        process,
                        vault,
                        kty: kty
                            .split(',')
                            .map(|k| k.trim().to_string())
                            .filter(|k| !k.is_empty())
                            .collect(),
                        prefix,
                    },
                );
            }
            _ => {
                let process = p.ask("Process to remove", "")?;
                if !process.is_empty() && !remove_create(doc, &process) {
                    p.say(&format!("  {process:?} is not listed."))?;
                }
            }
        }
    }
}

fn callers<R: BufRead, W: Write>(
    p: &mut Prompter<R, W>,
    doc: &mut Doc,
    hooks: &dyn Hooks,
) -> io::Result<()> {
    p.say("\n== Allowed callers ==")?;
    p.say("LocalSystem and elevated administrators may always use the keys. Add accounts or groups (e.g. a gMSA) that also may.")?;
    loop {
        let list = allowed_callers_of(doc);
        if list.is_empty() {
            p.say("  (none)")?;
        }
        for s in &list {
            p.say(&format!("  {s}"))?;
        }
        let action = p.choose("Allowed callers", &["done", "add", "remove"], 0)?;
        if action == 0 {
            return Ok(());
        }
        let who = p.ask("Account, group or SID", "")?;
        if who.is_empty() {
            continue;
        }
        match hooks.resolve(&who) {
            Ok(sid) if action == 1 => add_allowed_caller(doc, &sid),
            Ok(sid) => {
                if !remove_allowed_caller(doc, &sid) {
                    p.say(&format!("  {sid} is not listed."))?;
                }
            }
            Err(e) => p.say(&format!("  {e}"))?,
        }
    }
}

fn diagnostics<R: BufRead, W: Write>(p: &mut Prompter<R, W>, doc: &mut Doc) -> io::Result<()> {
    p.say("\n== Diagnostics ==")?;
    for (field, question) in [
        (
            "event_log",
            "Write warnings and errors to the Application event log?",
        ),
        (
            "audit",
            "Log every signature and decryption (events 410/420)?",
        ),
        (
            "verbose",
            "Trace every provider call (event 500, troubleshooting only)?",
        ),
    ] {
        let default = field == "event_log";
        let v = p.yes_no(question, diagnostic_flag(doc, field))?;
        set_diagnostic(
            doc,
            field,
            if v == default { Value::Null } else { json!(v) },
        );
    }
    let has_ai = doc
        .get("diagnostics")
        .and_then(|d| d.get("app_insights_connection_string"))
        .is_some_and(|v| !v.is_null());
    if p.yes_no("Send events to Application Insights?", has_ai)? {
        let cs = p.ask(
            if has_ai {
                "Connection string (Enter keeps the current one)"
            } else {
                "Connection string"
            },
            "",
        )?;
        if !cs.is_empty() {
            set_diagnostic(doc, "app_insights_connection_string", json!(cs));
        }
    } else {
        set_diagnostic(doc, "app_insights_connection_string", Value::Null);
    }
    Ok(())
}

/// Runs every question, editing `doc` in place.
pub fn run<R: BufRead, W: Write>(
    p: &mut Prompter<R, W>,
    doc: &mut Doc,
    hooks: &dyn Hooks,
) -> io::Result<()> {
    p.say("SECOTRON Azure Key Vault KSP configuration. Enter keeps the value in [brackets].")?;
    auth(p, doc, hooks)?;
    p.say("\n== Keys ==")?;
    key_section(p, doc, hooks, Section::Keys)?;
    let has_new = !keys_of(doc, Section::NewKeys).is_empty();
    if p.yes_no(
        "\nConfigure new_keys (a key AD CS will create when renewing a CA with a new key)?",
        has_new,
    )? {
        p.say("\n== New keys ==")?;
        key_section(p, doc, hooks, Section::NewKeys)?;
    }
    if p.yes_no(
        "\nLet processes create keys in Key Vault (create)?",
        !create_processes(doc).is_empty(),
    )? {
        create(p, doc)?;
    }
    callers(p, doc, hooks)?;
    diagnostics(p, doc)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configure::{check_offline, parse_doc, render};
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        stored: RefCell<Vec<(String, String)>>,
        echo: RefCell<Vec<bool>>,
    }

    impl Hooks for Fake {
        fn pin(&self, _: &Doc, uri: &str) -> Result<String, String> {
            Ok(format!("{uri}/0123456789abcdef0123456789abcdef"))
        }
        fn resolve(&self, who: &str) -> Result<String, String> {
            match who {
                "CONTOSO\\svc$" => Ok("S-1-5-21-1-2-3-1105".into()),
                _ => crate::configure::sid_only(who),
            }
        }
        fn has_secret(&self, _: &str) -> bool {
            false
        }
        fn store_secret(&self, c: &str, s: &str) -> Result<(), String> {
            self.stored.borrow_mut().push((c.into(), s.into()));
            Ok(())
        }
        fn echo(&self, on: bool) {
            self.echo.borrow_mut().push(on);
        }
    }

    fn answer(start: &str, answers: &[&str], hooks: &Fake) -> (Doc, String) {
        let input = answers.join("\n") + "\n";
        let mut out = Vec::new();
        let mut doc = parse_doc(start).unwrap();
        {
            let mut p = Prompter::new(input.as_bytes(), &mut out);
            run(&mut p, &mut doc, hooks).unwrap();
        }
        (doc, String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_new_ca_configuration_from_answers() {
        let hooks = Fake::default();
        let (doc, out) = answer(
            "{}",
            &[
                "", // managed identity
                "", // system-assigned
                "", // source auto
                "", // keys: add (default when empty)
                "SECOTRON Root CA R1",
                "not a uri",
                "https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1",
                "",  // pin: yes
                "1", // done
                "",  // new_keys: no
                "",  // create: no
                "2", // allowed callers: add
                "CONTOSO\\svc$",
                "1", // done
                "",
                "y",
                "", // event log yes, audit yes, verbose no
                "", // app insights no
            ],
            &hooks,
        );
        assert!(out.contains("expected https://"), "{out}");
        let c = check_offline(&render(&doc)).unwrap();
        assert_eq!(
            c.key_uri("SECOTRON Root CA R1"),
            Some("https://kv-pki.vault.azure.net/keys/secotron-root-ca-r1/0123456789abcdef0123456789abcdef")
        );
        assert_eq!(c.allowed_callers, ["S-1-5-21-1-2-3-1105"]);
        assert!(c.diagnostics.audit);
        assert_eq!(doc["auth"], json!({"method": "managed_identity"}));
    }

    #[test]
    fn enter_keeps_an_existing_configuration() {
        let start = r#"{"auth":{"method":"managed_identity","client_id":"11111111-1111-1111-1111-111111111111"},"keys":{"CA":"https://kv.vault.azure.net/keys/ca/0123456789abcdef0123456789abcdef"},"diagnostics":{"audit":true},"zz":1}"#;
        let (doc, _) = answer(
            start,
            &["", "", "", "", "", "", "", "", "", "", ""],
            &Fake::default(),
        );
        assert_eq!(doc, parse_doc(start).unwrap());
    }

    #[test]
    fn a_service_principal_secret_goes_to_lsa_with_echo_off() {
        let hooks = Fake::default();
        let (doc, out) = answer(
            r#"{"keys":{}}"#,
            &[
                "2",
                "contoso.onmicrosoft.com",
                "22222222-2222-2222-2222-222222222222",
                "2", // secret in LSA
                "s3cret",
                "1", // keys done
                "",
                "",
                "1",
                "",
                "",
                "",
                "",
            ],
            &hooks,
        );
        assert_eq!(doc["auth"]["client_secret"], json!("lsa"));
        assert_eq!(
            *hooks.stored.borrow(),
            [(
                "22222222-2222-2222-2222-222222222222".to_string(),
                "s3cret".to_string()
            )]
        );
        assert_eq!(*hooks.echo.borrow(), [false, true]);
        assert!(!out.contains("s3cret"));
    }

    #[test]
    fn running_out_of_answers_is_an_error_not_a_loop() {
        let mut out = Vec::new();
        let mut doc = Doc::new();
        let mut p = Prompter::new(&b"\n"[..], &mut out);
        assert!(run(&mut p, &mut doc, &Fake::default()).is_err());
    }
}
