use super::*;

fn tree(rows: &[(Option<i64>, &str, Option<&str>, i64)]) -> Vec<AstNode> {
    rows.iter()
        .enumerate()
        .map(|(id, &(parent, kind, label, line))| AstNode {
            id: i64::try_from(id).unwrap(),
            parent,
            kind: kind.to_owned(),
            label: label.map(str::to_owned),
            line: Some(line),
            min_rva: None,
            max_rva: None,
        })
        .collect()
}

fn show(edits: &[AstEdit]) -> String {
    fn side(id: Option<i64>, line: Option<i64>, endpoint: &Option<AstEditEndpoint>) -> String {
        match (id, line, endpoint) {
            (Some(id), Some(line), Some(endpoint)) => {
                format!(
                    "{id}@{line} {}[{}]",
                    endpoint.kind,
                    endpoint.label.as_deref().unwrap_or("")
                )
            }
            _ => "-".to_owned(),
        }
    }
    edits
        .iter()
        .map(|edit| {
            format!(
                "{} {} -> {}",
                edit.op.as_str(),
                side(edit.old_node, edit.old_line, &edit.detail.old),
                side(edit.new_node, edit.new_line, &edit.detail.new)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn inserts_a_guard_and_keeps_the_existing_statement() {
    let old = tree(&[
        (None, "function", None, 1),
        (Some(0), "return", None, 2),
        (Some(1), "var", Some("input"), 2),
    ]);
    let new = tree(&[
        (None, "function", None, 1),
        (Some(0), "if", None, 2),
        (Some(1), "binop", Some("<"), 2),
        (Some(2), "var", Some("input"), 2),
        (Some(2), "const", Some("33"), 2),
        (Some(0), "return", None, 3),
        (Some(5), "var", Some("input"), 3),
    ]);
    let edits = diff_ast(&old, &new);
    insta::assert_snapshot!(show(&edits), @r"
    insert - -> 1@2 if[]
    insert - -> 2@2 binop[<]
    insert - -> 3@2 var[input]
    insert - -> 4@2 const[33]
    ");
    let mut reordered = new.clone();
    reordered.reverse();
    assert_eq!(diff_ast(&old, &reordered), edits);
}

#[test]
fn retains_constants_operators_call_targets_and_globals() {
    let old = tree(&[
        (None, "function", None, 1),
        (Some(0), "statement", None, 2),
        (Some(1), "binop", Some("<"), 2),
        (Some(1), "const", Some("10"), 2),
        (Some(1), "call", Some("prepare"), 2),
        (Some(1), "global", Some("active"), 2),
    ]);
    let new = tree(&[
        (None, "function", None, 1),
        (Some(0), "statement", None, 2),
        (Some(1), "binop", Some("<="), 2),
        (Some(1), "const", Some("11"), 2),
        (Some(1), "call", Some("finish"), 2),
        (Some(1), "global", Some("ready"), 2),
    ]);
    insta::assert_snapshot!(show(&diff_ast(&old, &new)), @r"
    update 2@2 binop[<] -> 2@2 binop[<=]
    update 3@2 const[10] -> 3@2 const[11]
    update 4@2 call[prepare] -> 4@2 call[finish]
    update 5@2 global[active] -> 5@2 global[ready]
    ");
}

fn parameters(first: &str, second: &str, swapped: bool) -> Vec<AstNode> {
    let (left, right) = if swapped {
        (second, first)
    } else {
        (first, second)
    };
    tree(&[
        (None, "function", None, 1),
        (Some(0), "prototype", None, 1),
        (Some(1), "declaration", None, 1),
        (Some(2), "var", Some(first), 1),
        (Some(1), "declaration", None, 1),
        (Some(4), "var", Some(second), 1),
        (Some(0), "return", None, 2),
        (Some(6), "binop", Some("-"), 2),
        (Some(7), "call", Some("measure"), 2),
        (Some(8), "var", Some(left), 2),
        (Some(7), "call", Some("measure"), 2),
        (Some(10), "var", Some(right), 2),
    ])
}

#[test]
fn a_prototype_distinguishes_a_rename_from_a_swap_of_uses() {
    let old = parameters("x", "y", false);
    let renamed = parameters("a", "b", false);
    assert!(diff_ast(&old, &renamed).is_empty());
    let swapped = diff_ast(&old, &parameters("x", "y", true));
    assert_eq!(swapped.len(), 2);
    assert!(
        swapped
            .iter()
            .all(|edit| edit.op == AstEditKind::Update && edit.old_line == Some(2))
    );
}

#[test]
fn a_rename_cannot_turn_one_repeated_variable_into_two() {
    let old = tree(&[
        (None, "binop", Some("+"), 1),
        (Some(0), "var", Some("x"), 1),
        (Some(0), "var", Some("x"), 1),
    ]);
    let mut new = old.clone();
    new[1].label = Some("a".into());
    new[2].label = Some("b".into());
    insta::assert_snapshot!(show(&diff_ast(&old, &new)), @"update 2@1 var[x] -> 2@1 var[b]");
}

#[test]
fn an_earlier_new_local_does_not_rename_existing_uses_again() {
    let old = tree(&[
        (None, "function", None, 1),
        (Some(0), "return", None, 2),
        (Some(1), "var", Some("x"), 2),
    ]);
    let new = tree(&[
        (None, "function", None, 1),
        (Some(0), "declaration", None, 2),
        (Some(1), "var", Some("extra"), 2),
        (Some(0), "return", None, 3),
        (Some(3), "var", Some("renamed"), 3),
    ]);
    insta::assert_snapshot!(show(&diff_ast(&old, &new)), @r"
    insert - -> 1@2 declaration[]
    insert - -> 2@2 var[extra]
    ");
}

#[test]
fn matches_legacy_control_tokens_and_ignores_layout_leaves() {
    let old = tree(&[
        (None, "function", None, 1),
        (Some(0), "line_break", None, 1),
        (Some(0), "operator", Some("return"), 2),
        (Some(0), "syntax", None, 2),
        (Some(0), "const", Some("1"), 2),
    ]);
    let new = tree(&[
        (None, "function", None, 1),
        (Some(0), "return", Some("return"), 3),
        (Some(0), "const", Some("1"), 3),
        (Some(0), "line_break", None, 4),
    ]);
    assert!(diff_ast(&old, &new).is_empty());
}

#[test]
fn reparents_a_statement_before_deleting_its_old_container() {
    let old = tree(&[
        (None, "function", None, 1),
        (Some(0), "group", None, 2),
        (Some(1), "statement", None, 3),
        (Some(2), "call", Some("visit"), 3),
    ]);
    let new = tree(&[
        (None, "function", None, 1),
        (Some(0), "statement", None, 2),
        (Some(1), "call", Some("visit"), 2),
    ]);
    let edits = diff_ast(&old, &new);
    insta::assert_snapshot!(show(&edits), @r"
    move 2@3 statement[] -> 1@2 statement[]
    delete 1@2 group[] -> -
    ");
    assert_eq!(edits[0].detail.old.as_ref().unwrap().parent, Some(1));
    assert_eq!(edits[0].detail.new.as_ref().unwrap().parent, Some(0));
}

#[test]
fn moves_only_one_of_two_reordered_statements() {
    fn ordered(first: &str, second: &str) -> Vec<AstNode> {
        tree(&[
            (None, "function", None, 1),
            (Some(0), "statement", None, 2),
            (Some(1), "call", Some(first), 2),
            (Some(0), "statement", None, 3),
            (Some(3), "call", Some(second), 3),
        ])
    }
    let old = ordered("prepare", "finish");
    let new = ordered("finish", "prepare");
    insta::assert_snapshot!(show(&diff_ast(&old, &new)), @"move 1@2 statement[] -> 3@3 statement[]");
}
