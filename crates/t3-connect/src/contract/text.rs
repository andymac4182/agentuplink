//! `TrimmedNonEmptyString`: the contract's text field.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

/// Text with no blank edges and at least one character.  Anything else fails
/// to decode, as it does in T3 Code.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Text(String);

impl Text {
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        (!value.is_empty() && value.trim() == value).then_some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `TrimmedString` decodes by trimming, and only blank text is refused.
        let value = String::deserialize(deserializer)?;
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(serde::de::Error::custom("expected non-blank text"));
        }
        // Published states already contain trimmed text. Reuse each owned
        // field, keeping a compact copy only when normalization changed it.
        if trimmed.len() == value.len() {
            Ok(Self(value))
        } else {
            Ok(Self(trimmed.to_owned()))
        }
    }
}

impl std::ops::Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Text {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<Text> for String {
    fn from(value: Text) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, StringDeserializer};

    #[test]
    fn decoding_reuses_trimmed_text_and_preserves_unicode_whitespace_rules() {
        let source = String::from("ready");
        let address = source.as_ptr();
        let text = Text::deserialize(StringDeserializer::<Error>::new(source)).unwrap();
        assert_eq!(text.as_str().as_ptr(), address);
        assert_eq!(text.as_str(), "ready");

        let padded: Text = serde_json::from_str(r#""\u2002 prêt \t""#).unwrap();
        assert_eq!(padded.as_str(), "prêt");
        assert!(serde_json::from_str::<Text>(r#"" \t\u2002""#).is_err());
    }
}
