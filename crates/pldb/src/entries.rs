//! Attack-surface entry points and local call distances for reachability scoring.

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

use plx::{FuncId, FunctionDetail};

const EXPORTED_FUNCTION_FLAG: i64 = 64;
const PROGRAM_ENTRY_FLAG: i64 = 128;
const IMPORT_STUB_FLAG: i64 = 4;

/// Entry kinds in the order they are reported.
pub(crate) const KINDS: [&str; 6] = [
    "export",
    "program_entry",
    "ioctl",
    "rpc",
    "syscall",
    "parser",
];

const SYSCALL_PREFIXES: [&str; 8] = [
    "__x64_sys_",
    "__ia32_sys_",
    "__arm64_sys_",
    "__se_sys_",
    "__do_sys_",
    "__x64_compat_sys_",
    "compat_sys_",
    "sys_",
];
const IOCTL_WORDS: [&str; 3] = ["devicecontrol", "ioctl", "fsctl"];
const PARSER_WORDS: [&str; 6] = [
    "parse",
    "recv",
    "receive",
    "decode",
    "deserializ",
    "unmarshal",
];

pub(crate) struct EntryPoints {
    /// Shortest local distance from any entry point, counting calls and address-taking.
    pub(crate) distances: BTreeMap<FuncId, usize>,
    /// The kinds that made each entry function an entry.
    pub(crate) kinds: BTreeMap<FuncId, Vec<&'static str>>,
}

/// Classify a function as an attack-surface entry from its flags and symbol name.
pub(crate) fn entry_kinds(detail: &FunctionDetail) -> Vec<&'static str> {
    let function = &detail.function;
    if function.flags & IMPORT_STUB_FLAG != 0 {
        return Vec::new();
    }
    let mut kinds = BTreeSet::new();
    if function.flags & EXPORTED_FUNCTION_FLAG != 0 || function.name_source == "export" {
        kinds.insert("export");
    }
    if function.flags & PROGRAM_ENTRY_FLAG != 0 {
        kinds.insert("program_entry");
    }
    // Inferred names such as FUN_00401000 carry no meaning.
    let named = !matches!(function.name_source.as_str(), "inferred" | "none");
    for name in [function.name.as_deref(), function.demangled.as_deref()]
        .into_iter()
        .flatten()
        .filter(|_| named)
    {
        let method = name
            .rsplit("::")
            .next()
            .unwrap_or(name)
            .split('(')
            .next()
            .unwrap_or_default();
        let lower = method.to_ascii_lowercase();
        if SYSCALL_PREFIXES
            .iter()
            .any(|prefix| method.starts_with(prefix))
        {
            kinds.insert("syscall");
        }
        if IOCTL_WORDS.iter().any(|word| lower.contains(word)) {
            kinds.insert("ioctl");
        }
        if method.starts_with("s_")
            || method
                .strip_prefix("Rpc")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
        {
            kinds.insert("rpc");
        }
        if PARSER_WORDS.iter().any(|word| lower.contains(word)) {
            kinds.insert("parser");
        }
    }
    KINDS
        .into_iter()
        .filter(|kind| kinds.contains(kind))
        .collect()
}

/// Find entry points and their breadth-first distances inside one binary.
///
/// Resolved local calls and function pointers taken by reached code are both
/// treated as edges, so dispatch routines registered by an entry (for example
/// IRP handlers stored by DriverEntry) are one step from it.
pub(crate) fn entry_points(functions: &BTreeMap<FuncId, &FunctionDetail>) -> EntryPoints {
    let by_rva: BTreeMap<i64, FuncId> = functions
        .iter()
        .map(|(&id, detail)| (detail.function.entry_rva, id))
        .collect();
    let mut distances = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    let mut frontier = VecDeque::new();
    for (&id, detail) in functions {
        let found = entry_kinds(detail);
        if !found.is_empty() {
            kinds.insert(id, found);
            distances.insert(id, 0);
            frontier.push_back(id);
        }
    }
    while let Some(id) = frontier.pop_front() {
        let distance = distances[&id] + 1;
        let detail = functions[&id];
        let calls = detail
            .calls
            .iter()
            .filter(|call| call.callee_ext.is_none() && call.kind != "import")
            .filter_map(|call| call.callee_id);
        let pointers = detail
            .references
            .iter()
            .filter(|reference| reference.kind == "func_ptr")
            .filter_map(|reference| parse_rva(&reference.value))
            .filter_map(|rva| by_rva.get(&rva).copied());
        for next in calls.chain(pointers) {
            if functions.contains_key(&next)
                && let Entry::Vacant(entry) = distances.entry(next)
            {
                entry.insert(distance);
                frontier.push_back(next);
            }
        }
    }
    EntryPoints { distances, kinds }
}

fn parse_rva(value: &str) -> Option<i64> {
    let digits = value.strip_prefix("0x")?;
    i64::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plx::{Call, FunctionInfo, Reference};

    fn function(id: i64, name: &str, name_source: &str, flags: i64) -> FunctionDetail {
        FunctionDetail {
            function: FunctionInfo {
                id: FuncId(id),
                entry_rva: id * 0x10,
                name: Some(name.to_owned()),
                name_source: name_source.to_owned(),
                demangled: None,
                size: 0,
                n_blocks: 0,
                n_insns: 0,
                flags,
            },
            chunks: Vec::new(),
            blocks: Vec::new(),
            instructions: Vec::new(),
            edges: Vec::new(),
            calls: Vec::new(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        }
    }

    fn call(caller: i64, callee: i64) -> Call {
        Call {
            caller_id: FuncId(caller),
            site_index: 0,
            site_rva: caller * 0x10,
            callee_id: Some(FuncId(callee)),
            callee_ext: None,
            kind: "direct".to_owned(),
        }
    }

    #[test]
    fn names_and_flags_select_entry_kinds() {
        let kinds =
            |name: &str, source: &str, flags: i64| entry_kinds(&function(1, name, source, flags));
        assert_eq!(
            kinds("DriverEntry", "pdb", PROGRAM_ENTRY_FLAG),
            ["program_entry"]
        );
        assert_eq!(kinds("exported", "export", 0), ["export"]);
        assert_eq!(kinds("__x64_sys_openat", "dwarf", 0), ["syscall"]);
        assert_eq!(kinds("CDevice::DispatchDeviceControl", "pdb", 0), ["ioctl"]);
        assert_eq!(kinds("s_RAiLaunchAdminProcess", "pdb", 0), ["rpc"]);
        assert_eq!(kinds("RpcEnumJobs", "pdb", 0), ["rpc"]);
        assert!(kinds("Rpcgen", "pdb", 0).is_empty());
        assert_eq!(
            kinds("ParseRecord", "pdb", EXPORTED_FUNCTION_FLAG),
            ["export", "parser"]
        );
        // Inferred names and import stubs are never entries by name.
        assert!(kinds("ParseRecord", "inferred", 0).is_empty());
        assert!(
            kinds(
                "ParseRecord",
                "pdb",
                IMPORT_STUB_FLAG | EXPORTED_FUNCTION_FLAG
            )
            .is_empty()
        );
    }

    #[test]
    fn dispatch_routines_registered_by_an_entry_are_reachable() {
        let mut entry = function(1, "DriverEntry", "pdb", PROGRAM_ENTRY_FLAG);
        entry.calls.push(call(1, 2));
        entry.references.push(Reference {
            function_id: FuncId(1),
            block_id: 1,
            insn_rva: 0x10,
            kind: "func_ptr".to_owned(),
            value: "0x30".to_owned(),
        });
        let helper = function(2, "InitTables", "pdb", 0);
        let mut dispatch = function(3, "HandleIrp", "pdb", 0);
        dispatch.calls.push(call(3, 4));
        let worker = function(4, "CopyBuffer", "pdb", 0);
        let unrelated = function(5, "Unused", "pdb", 0);
        let details = [entry, helper, dispatch, worker, unrelated];
        let functions = details
            .iter()
            .map(|detail| (detail.function.id, detail))
            .collect();
        let found = entry_points(&functions);
        assert_eq!(
            found.distances,
            BTreeMap::from([
                (FuncId(1), 0),
                (FuncId(2), 1),
                (FuncId(3), 1),
                (FuncId(4), 2)
            ])
        );
        assert_eq!(
            found.kinds,
            BTreeMap::from([(FuncId(1), vec!["program_entry"])])
        );
    }
}
