pub const HTTP_MARKER: &str = "HTTP ";
pub const PLACEHOLDER: &str = "{}";
const CODE_PROJECT_REQUIRED: &str = "project_required";
const CODE_PROJECT_NOT_EMPTY: &str = "project_not_empty";
const REASON_KEY_CHANGED: &str = "device_key_changed";
const TRANSPORT_PREFIXES: [&str; 6] =
    ["resolve ", "connect ", "tls ", "send:", "read:", "invalid host "];

pub const ERR_EXPIRED: &str = "Your session has expired. Sign in again.";
pub const ERR_NOT_IN_NETWORK: &str =
    "This device is no longer in {}. Ask a project admin for a new join token.";
pub const ERR_KEY_CHANGED: &str =
    "This device's key changed since it joined {}. Join again with a new token from a project admin.";
pub const ERR_FORBIDDEN: &str = "This project does not let this device do that.";
pub const ERR_PLAN: &str = "Your plan does not include this.";
pub const ERR_PROJECT_REQUIRED: &str = "Choose a project first.";
pub const ERR_PROJECT_NOT_EMPTY: &str = "That project still has devices in it.";
pub const ERR_SERVICE: &str = "The service is having trouble. Try again in a moment.";
pub const ERR_OFFLINE: &str = "Could not reach the control plane. Check your connection.";
pub const ERR_GENERIC: &str = "Something went wrong. Try again.";
pub const NETWORK_FALLBACK: &str = "this project's network";

pub fn http_status(raw: &str) -> Option<u16> {
    let rest = raw.split(HTTP_MARKER).nth(1)?;
    rest.chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

fn body_field(raw: &str, keys: &[&str]) -> String {
    raw.find('{')
        .and_then(|i| serde_json::from_str::<serde_json::Value>(raw[i..].trim()).ok())
        .and_then(|v| {
            keys.iter()
                .find_map(|key| v.get(*key).and_then(|e| e.as_str()).map(str::to_string))
        })
        .unwrap_or_default()
}

pub fn error_code(raw: &str) -> String {
    body_field(raw, &["error", "status"])
}

pub fn reason_code(raw: &str) -> String {
    body_field(raw, &["code"])
}

fn already_friendly(raw: &str) -> bool {
    raw.ends_with('.') && raw.chars().next().is_some_and(|c| c.is_uppercase())
}

pub fn membership_lost(raw: &str, network: &str) -> Option<String> {
    if http_status(raw) != Some(401) {
        return None;
    }
    let network = if network.trim().is_empty() { NETWORK_FALLBACK } else { network };
    let template = match reason_code(raw).as_str() {
        REASON_KEY_CHANGED => ERR_KEY_CHANGED,
        _ => ERR_NOT_IN_NETWORK,
    };
    Some(template.replacen(PLACEHOLDER, network, 1))
}

pub fn explain(raw: &str, missing: &str) -> String {
    explain_for(raw, missing, None)
}

pub fn explain_for(raw: &str, missing: &str, joined: Option<&str>) -> String {
    if let Some(network) = joined {
        if let Some(message) = membership_lost(raw, network) {
            return message;
        }
        if http_status(raw) == Some(403) {
            return ERR_FORBIDDEN.to_string();
        }
    }
    match (http_status(raw), error_code(raw).as_str()) {
        (Some(404), _) => missing.to_string(),
        (Some(401) | Some(403), _) => ERR_EXPIRED.to_string(),
        (Some(402), _) => ERR_PLAN.to_string(),
        (Some(409), CODE_PROJECT_REQUIRED) => ERR_PROJECT_REQUIRED.to_string(),
        (Some(409), CODE_PROJECT_NOT_EMPTY) => ERR_PROJECT_NOT_EMPTY.to_string(),
        (Some(status), _) if status >= 500 => ERR_SERVICE.to_string(),
        (Some(_), _) => ERR_GENERIC.to_string(),
        (None, CODE_PROJECT_REQUIRED) => ERR_PROJECT_REQUIRED.to_string(),
        (None, _) if already_friendly(raw) => raw.to_string(),
        (None, _) if TRANSPORT_PREFIXES.iter().any(|p| raw.starts_with(p)) => ERR_OFFLINE.to_string(),
        _ => ERR_GENERIC.to_string(),
    }
}
