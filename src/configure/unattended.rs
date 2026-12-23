//! `configure --from`: the whole configuration from an answers file or from the Azure VM's
//! user data / custom data, for unattended deployment (Intune, GPO, images, Terraform /
//! Bicep, `msiexec AKV_CONFIG_SOURCE=...`).
//!
//! The payload is a config.json object, or any JSON object with a `secotron_akv_ksp` member
//! holding one, so the same user data can carry other tools' settings. It never holds
//! secrets: user data is readable by every process on the VM (IMDS) and by anyone who may
//! read the VM in Azure.

use super::Doc;
use base64::Engine;
use serde_json::Value;
use std::path::PathBuf;

/// Member that holds the configuration inside a larger payload.
pub const SECTION: &str = "secotron_akv_ksp";
const IMDS_USER_DATA: &str =
    "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-01-01&format=text";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    /// Azure VM user data (IMDS, base64).
    AzureUserData,
    /// Azure VM custom data, written at provisioning to `%SystemDrive%\AzureData\CustomData.bin`.
    AzureCustomData,
}

impl Source {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "azure-user-data" => Ok(Source::AzureUserData),
            "azure-custom-data" => Ok(Source::AzureCustomData),
            "" => Err("--from needs a file, azure-user-data or azure-custom-data".into()),
            path => Ok(Source::File(PathBuf::from(path))),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Source::File(p) => p.display().to_string(),
            Source::AzureUserData => "the VM's user data".into(),
            Source::AzureCustomData => "the VM's custom data".into(),
        }
    }
}

/// The configuration inside a payload.
pub fn payload_doc(text: &str) -> Result<Doc, String> {
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("it is empty".into());
    }
    let v: Value = serde_json::from_str(text).map_err(|_| {
        format!(
            "it is not JSON (a script or cloud-init payload?); put the configuration in a JSON \
             object, alone or under \"{SECTION}\""
        )
    })?;
    let Value::Object(mut obj) = v else {
        return Err("it is not a JSON object".into());
    };
    match obj.remove(SECTION) {
        Some(Value::Object(inner)) => Ok(inner),
        Some(_) => Err(format!("\"{SECTION}\" is not a JSON object")),
        None if obj.contains_key("keys") || obj.contains_key("create") => Ok(obj),
        None => Err(format!(
            "it has neither a \"{SECTION}\" object nor config.json settings (keys)"
        )),
    }
}

/// Decodes IMDS user data (base64 of the bytes the VM was given).
pub fn decode_user_data(b64: &str) -> Result<String, String> {
    let b64 = b64.trim();
    if b64.is_empty() {
        return Err("this VM has no user data".into());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("user data is not base64: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "user data is not UTF-8 text".into())
}

fn user_data() -> Result<String, String> {
    let agent = crate::keyvault::build_imds_agent().map_err(|e| e.to_string())?;
    let mut resp = agent
        .get(IMDS_USER_DATA)
        .header("Metadata", "true")
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .call()
        .map_err(|e| {
            format!("the Azure Instance Metadata Service is unreachable (not an Azure VM?): {e}")
        })?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("reading user data: {e}"))?;
    if status != 200 {
        return Err(format!("the metadata service answered HTTP {status}"));
    }
    decode_user_data(&body)
}

fn custom_data() -> Result<String, String> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let path = PathBuf::from(format!("{drive}\\AzureData\\CustomData.bin"));
    std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "cannot read {} ({e}); custom data is only there if the VM was created with it",
            path.display()
        )
    })
}

/// Reads the configuration from `source`.
pub fn load(source: &Source) -> Result<Doc, String> {
    let text = match source {
        Source::File(p) => {
            std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?
        }
        Source::AzureUserData => user_data()?,
        Source::AzureCustomData => custom_data()?,
    };
    payload_doc(&text).map_err(|e| format!("{}: {e}", source.describe()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sources() {
        assert_eq!(Source::parse("azure-user-data"), Ok(Source::AzureUserData));
        assert_eq!(
            Source::parse("azure-custom-data"),
            Ok(Source::AzureCustomData)
        );
        assert_eq!(
            Source::parse("C:\\deploy\\answers.json"),
            Ok(Source::File("C:\\deploy\\answers.json".into()))
        );
        assert!(Source::parse("").is_err());
    }

    #[test]
    fn a_plain_config_or_a_section_of_a_larger_payload() {
        let plain = payload_doc(r#"{"keys":{"CA":"x"}}"#).unwrap();
        assert_eq!(plain["keys"], json!({"CA":"x"}));
        let nested =
            payload_doc(r#"{"other_tool":{"a":1},"secotron_akv_ksp":{"keys":{"CA":"y"}}}"#)
                .unwrap();
        assert_eq!(nested["keys"], json!({"CA":"y"}));
        assert!(!nested.contains_key("other_tool"));
        assert!(payload_doc("\u{feff}  {\"keys\":{}}\n").is_ok());
    }

    #[test]
    fn other_payloads_are_refused_with_a_reason() {
        assert!(payload_doc("").unwrap_err().contains("empty"));
        assert!(payload_doc("#cloud-config\nruncmd: []")
            .unwrap_err()
            .contains("not JSON"));
        assert!(payload_doc("[1]")
            .unwrap_err()
            .contains("not a JSON object"));
        assert!(payload_doc(r#"{"other":1}"#).unwrap_err().contains(SECTION));
        assert!(payload_doc(r#"{"secotron_akv_ksp":"x"}"#).is_err());
    }

    #[test]
    fn user_data_is_base64() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(r#"{"keys":{}}"#);
        assert_eq!(
            decode_user_data(&format!("{b64}\n")).unwrap(),
            r#"{"keys":{}}"#
        );
        assert!(decode_user_data("").unwrap_err().contains("no user data"));
        assert!(decode_user_data("not base64!").is_err());
    }
}
