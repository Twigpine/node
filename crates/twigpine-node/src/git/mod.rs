pub(crate) mod dns_pin;
pub mod issues;
pub mod publish;
pub mod push_delta;
pub mod repo_store;
pub mod smart_http;
pub mod store;
pub mod tigris;
pub(crate) mod version;
pub mod visibility_pack;

/// Git's two object formats. A push negotiates one with the `object-format`
/// capability; when the capability is absent the protocol assumes sha1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    /// The format named by an `object-format=<name>` capability value.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    /// The format whose full hex object id `s` is, or `None` when `s` is not
    /// ASCII hex of either width.
    pub fn of_hex_oid(s: &str) -> Option<Self> {
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        match s.len() {
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            _ => None,
        }
    }
}

/// Git's all-zeros object id in either format: the create/delete sentinel in a
/// ref update. A sha256 repo spells it with 64 zeros, not 40.
pub fn is_zero_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod object_format_tests {
    use super::{is_zero_oid, ObjectFormat};

    #[test]
    fn hex_oids_map_to_their_format_by_width() {
        assert_eq!(
            ObjectFormat::of_hex_oid(&"a".repeat(40)),
            Some(ObjectFormat::Sha1)
        );
        assert_eq!(
            ObjectFormat::of_hex_oid(&"A".repeat(64)),
            Some(ObjectFormat::Sha256)
        );
        assert_eq!(ObjectFormat::of_hex_oid(&"a".repeat(41)), None);
        assert_eq!(ObjectFormat::of_hex_oid(&"g".repeat(40)), None);
        assert_eq!(ObjectFormat::of_hex_oid(""), None);
    }

    #[test]
    fn the_zero_oid_is_recognized_at_both_widths_only() {
        assert!(is_zero_oid(&"0".repeat(40)));
        assert!(is_zero_oid(&"0".repeat(64)));
        assert!(!is_zero_oid(&"0".repeat(39)));
        assert!(!is_zero_oid(&"0".repeat(65)));
        assert!(!is_zero_oid(&format!("{}1", "0".repeat(63))));
        assert!(!is_zero_oid(""));
    }
}
