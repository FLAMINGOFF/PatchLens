use cpp_demangle::Symbol;
use msvc_demangler::DemangleFlags;
use plx::FunctionInfo;

/// Returns an address-independent name suitable for an exact anchor.
pub(crate) fn canonical_name(function: &FunctionInfo) -> Option<String> {
    if !matches!(
        function.name_source.as_str(),
        "pdb" | "dwarf" | "export" | "import" | "fid"
    ) {
        return None;
    }

    let raw = function
        .name
        .as_deref()
        .map(strip_clone_suffixes)
        .filter(|name| !name.is_empty());
    if raw.is_some_and(is_address_placeholder) {
        return None;
    }

    let supplied = function
        .demangled
        .as_deref()
        .map(strip_clone_suffixes)
        .filter(|name| !name.is_empty() && !is_address_placeholder(name) && !is_mangled(name));
    if let Some(name) = supplied
        && (!raw.is_some_and(|name| is_mangled(name) || has_signature(name)) || has_signature(name))
    {
        return Some(name.to_owned());
    }
    raw.map(|name| demangle(name).unwrap_or_else(|| name.to_owned()))
}

fn is_mangled(name: &str) -> bool {
    name.starts_with("_Z") || name.starts_with('?')
}

fn has_signature(name: &str) -> bool {
    // A bare operator() label still lacks the overload's parameter list.
    let declaration = name
        .split_once("operator()")
        .map_or(name, |(_, parameters)| parameters);
    declaration.contains('(') && declaration.contains(')')
}

fn demangle(name: &str) -> Option<String> {
    if name.starts_with("_Z") {
        Symbol::new(name.as_bytes()).ok()?.demangle().ok()
    } else if name.starts_with('?') {
        msvc_demangler::demangle(name, DemangleFlags::llvm()).ok()
    } else {
        None
    }
}

fn is_address_placeholder(name: &str) -> bool {
    let leaf = name.rsplit_once("::").map_or(name, |(_, leaf)| leaf);
    let lower = leaf.to_ascii_lowercase();
    let name = lower.strip_prefix("thunk_").unwrap_or(&lower);
    name.bytes().all(|byte| byte.is_ascii_digit())
        || ["fun_", "sub_", "loc_", "lab_", "dat_", "unk_", "off_", "0x"]
            .into_iter()
            .filter_map(|prefix| name.strip_prefix(prefix))
            .any(|offset| !offset.is_empty() && offset.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || name.strip_prefix("nullsub_").is_some_and(|index| {
            !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn strip_clone_suffixes(name: &str) -> &str {
    let mut stem = name.trim();
    while let Some(prefix) = strip_one_clone_suffix(stem)
        .or_else(|| strip_displayed_clone(stem))
        .filter(|prefix| !prefix.is_empty())
    {
        stem = prefix;
    }
    stem
}

fn strip_displayed_clone(name: &str) -> Option<&str> {
    let (prefix, suffix) = name.strip_suffix(']')?.rsplit_once(" [clone ")?;
    // Demanglers can render a compiler suffix as a bracketed annotation.
    (strip_one_clone_suffix(suffix) == Some("")).then_some(prefix)
}

fn strip_one_clone_suffix(name: &str) -> Option<&str> {
    if let Some(prefix) = name.strip_suffix(".cold") {
        return Some(prefix);
    }

    let (prefix, suffix) = name.rsplit_once('.')?;
    if suffix.is_empty() {
        return None;
    }
    if suffix.bytes().all(|byte| byte.is_ascii_digit())
        && let Some(base) = [".isra", ".constprop", ".part", ".cold"]
            .into_iter()
            .find_map(|marker| prefix.strip_suffix(marker))
    {
        return Some(base);
    }
    if suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return prefix.strip_suffix(".llvm");
    }
    None
}

#[cfg(test)]
mod tests {
    use plx::FuncId;

    use super::*;

    fn function(name: Option<&str>, source: &str, demangled: Option<&str>) -> FunctionInfo {
        FunctionInfo {
            id: FuncId(1),
            entry_rva: 0x1000,
            name: name.map(str::to_owned),
            name_source: source.to_owned(),
            demangled: demangled.map(str::to_owned),
            size: 1,
            n_blocks: 1,
            n_insns: 1,
            flags: 0,
        }
    }

    #[test]
    fn accepts_trusted_names_and_preserves_case() {
        for source in ["pdb", "dwarf", "export", "import", "fid"] {
            assert_eq!(
                canonical_name(&function(Some("ReadRecord"), source, None)).as_deref(),
                Some("ReadRecord")
            );
        }
        assert_eq!(
            canonical_name(&function(Some("ReadRecord"), "inferred", None)),
            None
        );
        assert_eq!(canonical_name(&function(None, "dwarf", None)), None);
    }

    #[test]
    fn rejects_address_placeholders_even_with_trusted_source() {
        for name in [
            "FUN_00101000",
            "sub_401000",
            "thunk_FUN_1234",
            "ns::FUN_401000",
            "0x401000",
            "nullsub_4",
        ] {
            assert_eq!(canonical_name(&function(Some(name), "pdb", None)), None);
        }
        assert_eq!(
            canonical_name(&function(Some("sub_component"), "pdb", None)).as_deref(),
            Some("sub_component")
        );
    }

    #[test]
    fn strips_only_recognized_compiler_suffixes() {
        for name in [
            "read_record.isra.2",
            "read_record.constprop.0",
            "read_record.part.9",
            "read_record.cold",
            "read_record.cold.3",
            "read_record.llvm.a2c3",
            "read_record.constprop.1.isra.0.cold",
            "read_record [clone .isra.1]",
        ] {
            assert_eq!(
                canonical_name(&function(Some(name), "dwarf", None)).as_deref(),
                Some("read_record")
            );
        }
        for name in [
            "read_record.isra.named",
            "read_record.part.2.extra",
            "read_record.llvm.profile",
            "read_record.v2",
        ] {
            assert_eq!(
                canonical_name(&function(Some(name), "dwarf", None)).as_deref(),
                Some(name)
            );
        }
    }

    #[test]
    fn decodes_itanium_overloads_without_dropping_namespaces() {
        let integer = function(Some("_ZN2ns6decodeEi.constprop.2"), "dwarf", None);
        let double = function(Some("_ZN2ns6decodeEd"), "dwarf", None);
        assert_eq!(canonical_name(&integer).as_deref(), Some("ns::decode(int)"));
        assert_eq!(
            canonical_name(&double).as_deref(),
            Some("ns::decode(double)")
        );
    }

    #[test]
    fn decodes_msvc_overloads_without_dropping_namespaces() {
        let integer = function(Some("?decode@ns@@YAHH@Z"), "pdb", None);
        let double = function(Some("?decode@ns@@YAHN@Z"), "pdb", None);
        assert_eq!(
            canonical_name(&integer).as_deref(),
            Some("int __cdecl ns::decode(int)")
        );
        assert_eq!(
            canonical_name(&double).as_deref(),
            Some("int __cdecl ns::decode(double)")
        );

        let member = function(Some("?decode@Decoder@ns@@QEAAHH@Z"), "pdb", None);
        let const_member = function(Some("?decode@Decoder@ns@@QEBAHH@Z"), "pdb", None);
        assert_eq!(
            canonical_name(&member).as_deref(),
            Some("public: int __cdecl ns::Decoder::decode(int)")
        );
        assert_eq!(
            canonical_name(&const_member).as_deref(),
            Some("public: int __cdecl ns::Decoder::decode(int) const")
        );
    }

    #[test]
    fn prefers_complete_supplied_demangling_without_discarding_parameters() {
        let preferred = function(Some("_ZN2ns6decodeEi"), "dwarf", Some("ns::decode(int)"));
        assert_eq!(
            canonical_name(&preferred).as_deref(),
            Some("ns::decode(int)")
        );
        let incomplete = function(Some("_ZN2ns6decodeEi"), "dwarf", Some("ns::decode"));
        assert_eq!(
            canonical_name(&incomplete).as_deref(),
            Some("ns::decode(int)")
        );
        let qualified = function(Some("decode"), "pdb", Some("ns::decode(int) [clone .cold]"));
        assert_eq!(
            canonical_name(&qualified).as_deref(),
            Some("ns::decode(int)")
        );
        let inferred = function(Some("decode"), "inferred", Some("ns::decode(int)"));
        assert_eq!(canonical_name(&inferred), None);
    }
}
