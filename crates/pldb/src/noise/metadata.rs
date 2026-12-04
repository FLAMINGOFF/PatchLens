//! Recognize changed operands backed by explicitly labeled metadata strings.

use differ::InstructionView;
use features::{Operand, normalize_insn};
use plx::{Program, Reference};
use serde_json::Value;

pub(super) fn changed_resources(old: &Program, new: &Program) -> bool {
    match (resource_versions(old), resource_versions(new)) {
        (Some(before), Some(after)) => before != after,
        _ => false,
    }
}

fn resource_versions(program: &Program) -> Option<Value> {
    if program.format != "pe" {
        return None;
    }
    parse_resource_versions(program.version_info.as_deref()?)
}

fn parse_resource_versions(text: &str) -> Option<Value> {
    let mut info = serde_json::from_str::<Value>(text).ok()?;
    if info["format"].as_str() != Some("pe_resource_versions/v1") {
        return None;
    }
    let fields = info.get_mut("fields")?.take();
    let entries = fields.as_object()?;
    (!entries.is_empty()
        && entries.iter().all(|(key, value)| {
            matches!(key.as_str(), "FileVersion" | "ProductVersion")
                && value
                    .as_str()
                    .is_some_and(|version| !version.is_empty() && version.len() <= 256)
        }))
    .then_some(fields)
}

pub(super) fn changed_string(
    old: &InstructionView,
    new: &InstructionView,
    old_refs: &[&Reference],
    new_refs: &[&Reference],
) -> bool {
    let mut changed = false;
    let same_text = old.text == new.text;
    let mut after = new.normalized.split_whitespace();
    for old in old.normalized.split_whitespace() {
        let Some(new) = after.next() else {
            return false;
        };
        if old == new {
            if old == "imm" && !same_text {
                return false;
            }
            continue;
        }
        let Some(previous) = referenced_field(old, old_refs) else {
            return false;
        };
        if referenced_field(new, new_refs) != Some(previous) {
            return false;
        }
        changed = true;
    }
    // A moved, added, or removed operand is not a metadata-value replacement.
    changed && after.next().is_none()
}

fn referenced_field<'a>(token: &str, references: &[&'a Reference]) -> Option<&'a str> {
    if !token.starts_with("str:") {
        return None;
    }
    let mut keys = references.iter().filter_map(|reference| {
        if reference.kind != "string" {
            return None;
        }
        let key = metadata_key(&reference.value)?;
        let normalized = normalize_insn("ref", &[Operand::String(&reference.value)], &[]).ok()?;
        (normalized.strip_prefix("ref ") == Some(token)).then_some((key, &reference.value))
    });
    let first = keys.next()?;
    keys.all(|entry| entry == first).then_some(first.0)
}

fn metadata_key(text: &str) -> Option<&str> {
    let (key, value) = text.split_once('=')?;
    if !(1..=64).contains(&key.len())
        || !key.starts_with(|char: char| char.is_ascii_uppercase())
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    let field = ["BUILD_TIMESTAMP", "BUILD_DATE", "BUILD_NUMBER", "VERSION"]
        .into_iter()
        .find(|field| {
            key == *field
                || key
                    .strip_suffix(field)
                    .is_some_and(|prefix| prefix.ends_with('_'))
        })?;
    let valid = match field {
        "VERSION" => version(value),
        "BUILD_DATE" => date(value),
        "BUILD_TIMESTAMP" => timestamp(value),
        "BUILD_NUMBER" => digits(value, 18),
        _ => false,
    };
    valid.then_some(key)
}

fn digits(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn version(value: &str) -> bool {
    let mut count = 0;
    for component in value.strip_prefix('v').unwrap_or(value).split('.') {
        count += 1;
        if count > 4 || !digits(component, 8) {
            return false;
        }
    }
    count >= 2
}

fn date(value: &str) -> bool {
    let mut parts = value.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    year.len() == 4 && digits(year, 4) && two_digits(month, 1, 12) && two_digits(day, 1, 31)
}

fn timestamp(value: &str) -> bool {
    let Some((day, time)) = value.strip_suffix('Z').and_then(|utc| utc.split_once('T')) else {
        return false;
    };
    let mut parts = time.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    date(day) && two_digits(hour, 0, 23) && two_digits(minute, 0, 59) && two_digits(second, 0, 59)
}

fn two_digits(value: &str, min: u8, max: u8) -> bool {
    value.len() == 2
        && digits(value, 2)
        && value
            .parse::<u8>()
            .is_ok_and(|number| (min..=max).contains(&number))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plx::FuncId;

    fn string_ref(value: &str) -> Reference {
        Reference {
            function_id: FuncId(1),
            block_id: 1,
            insn_rva: 16,
            kind: "string".into(),
            value: value.into(),
        }
    }

    fn instruction(register: &str, value: &str) -> InstructionView {
        InstructionView {
            block: 1,
            rva: 16,
            mnemonic: "lea".into(),
            text: String::new(),
            normalized: normalize_insn(
                "lea",
                &[Operand::Register(register), Operand::String(value)],
                &[],
            )
            .unwrap(),
        }
    }

    #[test]
    fn reads_only_explicit_pe_version_resource_fields() {
        assert_eq!(
            parse_resource_versions(
                r#"{"format":"pe_resource_versions/v1","fields":{"FileVersion":"1.2.3"}}"#
            ),
            Some(serde_json::json!({"FileVersion": "1.2.3"}))
        );
        assert_eq!(parse_resource_versions("1.2.3"), None);
        assert_eq!(
            parse_resource_versions(
                r#"{"format":"pe_resource_versions/v1","fields":{"OtherText":"1.2.3"}}"#
            ),
            None
        );
    }

    #[test]
    fn accepts_only_recognized_metadata_fields_and_values() {
        for value in [
            "PACKAGE_VERSION=1.2.3",
            "PRODUCT_BUILD_NUMBER=123",
            "PRODUCT_BUILD_DATE=2026-12-04",
            "BUILD_TIMESTAMP=2026-12-04T13:24:00Z",
        ] {
            assert!(metadata_key(value).is_some(), "{value}");
        }
        for value in [
            "1.2.3",
            "LIMIT=1.2.3",
            "PRODUCT_VERSION=modern",
            "BUILD_NUMBER=-12",
            "BUILD_DATE=2026-19-10",
            "BUILD_TIMESTAMP=2026-12-04T24:00:00Z",
        ] {
            assert!(metadata_key(value).is_none(), "{value}");
        }
    }

    #[test]
    fn requires_the_same_field_and_unchanged_surrounding_operands() {
        let old = string_ref("PACKAGE_VERSION=1.2.3");
        let new = string_ref("PACKAGE_VERSION=1.2.4");
        let different_field = string_ref("FILE_VERSION=1.2.4");
        let previous = instruction("rdx", &old.value);
        let current = instruction("rdx", &new.value);
        assert!(changed_string(&previous, &current, &[&old], &[&new]));
        assert!(!changed_string(&previous, &current, &[&old], &[]));
        assert!(!changed_string(
            &previous,
            &instruction("rcx", &new.value),
            &[&old],
            &[&new],
        ));
        assert!(!changed_string(
            &previous,
            &instruction("rdx", &different_field.value),
            &[&old],
            &[&different_field],
        ));
        let mut additional = current;
        additional.normalized.push_str(" 0x5");
        assert!(!changed_string(&previous, &additional, &[&old], &[&new]));
    }

    #[test]
    fn a_changed_large_immediate_is_not_hidden_by_normalization() {
        let old = string_ref("FILE_VERSION=1.2.3");
        let new = string_ref("FILE_VERSION=1.2.4");
        let mut previous = instruction("rdx", &old.value);
        let mut current = instruction("rdx", &new.value);
        previous.normalized.push_str(" imm");
        previous.text = "op rdx, [metadata], 0x10000".into();
        current.normalized.push_str(" imm");
        current.text = "op rdx, [metadata], 0x20000".into();
        assert!(!changed_string(&previous, &current, &[&old], &[&new]));
    }
}
