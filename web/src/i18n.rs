use rust_i18n::t;
use std::borrow::Cow;

pub(crate) fn text(key: &'static str) -> Cow<'static, str> {
    t!(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_the_english_catalog() {
        let locales = rust_i18n::available_locales!();
        assert_eq!(locales.len(), 1);
        assert_eq!(locales[0].as_ref(), "en");
        assert_eq!(
            text("dashboard.subtitle").as_ref(),
            "Self-hosted uptime monitor"
        );
        assert_eq!(text("auth.sign_in").as_ref(), "Sign in");
    }

    #[test]
    fn every_catalog_entry_has_a_key_and_english_text() {
        let messages = crate::_rust_i18n_backend()
            .messages_for_locale("en")
            .unwrap();
        assert!(!messages.is_empty());
        for (key, value) in messages {
            assert!(!key.is_empty());
            assert!(!value.trim().is_empty(), "empty translation for {key}");
        }
    }

    #[test]
    fn missing_translations_fall_back_to_english_without_crashing() {
        assert_eq!(
            t!("dashboard.subtitle", locale = "fr").as_ref(),
            "Self-hosted uptime monitor"
        );
        assert_eq!(t!("missing.key", locale = "fr").as_ref(), "missing.key");
    }
}
