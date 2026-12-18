use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub ssid: String,
    pub password: String,
}
#[derive(Serialize)]
pub struct Matrix {
    pub width: usize,
    pub modules: Vec<bool>,
}
fn escape(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| {
            if matches!(c, '\\' | ';' | ',' | '"' | ':') {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect()
}
pub fn encode(input: Credentials) -> Result<Matrix> {
    ensure!(
        !input.ssid.is_empty() && input.ssid.len() <= 32,
        "invalid SSID length"
    );
    ensure!(
        (8..=63).contains(&input.password.len()),
        "invalid WPA password length"
    );
    let payload = format!(
        "WIFI:T:WPA;S:{};P:{};;",
        escape(&input.ssid),
        escape(&input.password)
    );
    let code = qrcode::QrCode::with_error_correction_level(payload.as_bytes(), qrcode::EcLevel::M)?;
    Ok(Matrix {
        width: code.width(),
        modules: code
            .to_colors()
            .into_iter()
            .map(|c| c == qrcode::Color::Dark)
            .collect(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wifi_escape_preserves_special_characters() {
        assert_eq!(escape("a;b:c\\d,\"e"), "a\\;b\\:c\\\\d\\,\\\"e");
    }
    #[test]
    fn matrix_has_complete_square() {
        let qr = encode(Credentials {
            ssid: "test wifi".into(),
            password: "sample1234".into(),
        })
        .unwrap();
        assert_eq!(qr.modules.len(), qr.width * qr.width);
        assert!(qr.width >= 21);
    }
}
