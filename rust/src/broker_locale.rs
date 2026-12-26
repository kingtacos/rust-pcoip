//! Application language choices recovered from macOS client settings.
pub fn configured(value: &str) -> Option<&'static str> {
    match value {
        "cn" | "zh_CN" => Some("zh_CN"),
        "tw" | "zh_TW" => Some("zh_TW"),
        "en" | "en_US" => Some("en_US"),
        "fr" | "fr_FR" => Some("fr_FR"),
        "de" | "de_DE" => Some("de_DE"),
        "it" | "it_IT" => Some("it_IT"),
        "ja" | "ja_JP" => Some("ja_JP"),
        "ko" | "ko_KR" => Some("ko_KR"),
        "pt" | "pt_PT" => Some("pt_PT"),
        "es" | "es_MX" => Some("es_MX"),
        "el" | "el_GR" => Some("el_GR"),
        _ => None,
    }
}
/// Native startup0x1646c takes two case-sensitive bytes from AppleLanguages.
/// This deliberately maps Spanish to Mexico and Chinese to simplified Chinese.
pub fn preferred(language: &str) -> &'static str {
    match language.as_bytes().get(..2) {
        Some(b"fr") => "fr_FR",
        Some(b"de") => "de_DE",
        Some(b"el") => "el_GR",
        Some(b"es") => "es_MX",
        Some(b"ja") => "ja_JP",
        Some(b"zh") => "zh_CN",
        Some(b"ko") => "ko_KR",
        Some(b"pt") => "pt_PT",
        Some(b"it") => "it_IT",
        _ => "en_US",
    }
}
/// Unsupported nonempty settings leave Qt's system locale active. Convert the
/// CoreFoundation identifier for ordinary language/territory locales; unusual
/// Qt-specific territory defaults remain outside the recovered mapping.
pub fn system(identifier: &str) -> String {
    let name = identifier.split('@').next().unwrap_or("");
    let mut parts = name.split(['_', '-']);
    let language = parts.next().unwrap_or("");
    if !(2..=3).contains(&language.len()) || !language.bytes().all(|b| b.is_ascii_alphabetic()) {
        return "en_US".into();
    }
    let territory = parts.find(|part| {
        (part.len() == 2 && part.bytes().all(|b| b.is_ascii_alphabetic()))
            || (part.len() == 3 && part.bytes().all(|b| b.is_ascii_digit()))
    });
    territory.map_or_else(
        || "en_US".into(),
        |territory| {
            format!(
                "{}_{}",
                language.to_ascii_lowercase(),
                territory.to_ascii_uppercase()
            )
        },
    )
}
