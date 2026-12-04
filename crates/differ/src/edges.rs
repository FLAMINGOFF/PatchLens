//! Compare directed CFG edges in the coordinate system of matched blocks.

use std::collections::BTreeMap;

use plx::Edge;

use crate::{EdgeChange, EdgeChangeKind};

type Pairs = BTreeMap<i64, (i64, f64)>;
type Route<'a> = (i64, &'a str, i64);

pub(crate) fn changes(old: &[Edge], new: &[Edge], pairs: &Pairs) -> Vec<EdgeChange> {
    let mut comparison = Comparison {
        old,
        new,
        used_old: vec![false; old.len()],
        used_new: vec![false; new.len()],
        result: Vec::new(),
    };
    comparison.consume_unchanged(pairs);
    comparison.record_inversions(pairs);
    comparison.record_retargets(pairs);
    comparison.finish()
}

struct Comparison<'a> {
    old: &'a [Edge],
    new: &'a [Edge],
    used_old: Vec<bool>,
    used_new: Vec<bool>,
    result: Vec<EdgeChange>,
}

impl Comparison<'_> {
    fn consume_unchanged(&mut self, pairs: &Pairs) {
        let mut new_edges: BTreeMap<_, _> = self
            .new
            .iter()
            .enumerate()
            .map(|(index, edge)| (edge_order(edge), index))
            .collect();
        for (index, edge) in self.old.iter().enumerate() {
            let (Some(&(source, _)), Some(&(target, _))) =
                (pairs.get(&edge.src_block), pairs.get(&edge.dst_block))
            else {
                continue;
            };
            if let Some(other) =
                new_edges.remove(&(source, target, edge.kind.as_str(), edge.case_idx))
            {
                self.used_old[index] = true;
                self.used_new[other] = true;
            }
        }
    }

    fn record_inversions(&mut self, pairs: &Pairs) {
        let old_branches = binary_branches(self.old);
        let new_branches = binary_branches(self.new);
        for (source, branches) in old_branches {
            let Some(&(new_source, _)) = pairs.get(&source) else {
                continue;
            };
            let Some(([old_true, old_false], [new_true, new_false])) = branches
                .pair()
                .zip(new_branches.get(&new_source).and_then(Branches::pair))
            else {
                continue;
            };
            let old_true_target = mapped_target(&self.old[old_true], pairs);
            let old_false_target = mapped_target(&self.old[old_false], pairs);
            if !self.used_old[old_true]
                && !self.used_old[old_false]
                && !self.used_new[new_true]
                && !self.used_new[new_false]
                && old_true_target == Some(self.new[new_false].dst_block)
                && old_false_target == Some(self.new[new_true].dst_block)
                && old_true_target != old_false_target
            {
                // Record the structural swap only. Its semantic equivalence
                // also depends on the caller checking the branch instructions.
                self.record(old_true, new_false, EdgeChangeKind::Inverted);
                self.record(old_false, new_true, EdgeChangeKind::Inverted);
            }
        }
    }

    fn record_retargets(&mut self, pairs: &Pairs) {
        let old_routes = unique_routes(self.old, &self.used_old, |source| {
            pairs.get(&source).map(|&(target, _)| target)
        });
        let new_routes = unique_routes(self.new, &self.used_new, Some);
        for (route, old) in old_routes {
            if let (Some(old), Some(new)) = (old, new_routes.get(&route).copied().flatten()) {
                self.record(old, new, EdgeChangeKind::Retargeted);
            }
        }
    }

    fn record(&mut self, old: usize, new: usize, kind: EdgeChangeKind) {
        self.used_old[old] = true;
        self.used_new[new] = true;
        self.result.push(EdgeChange {
            kind,
            old: Some(self.old[old].clone()),
            new: Some(self.new[new].clone()),
        });
    }

    fn finish(mut self) -> Vec<EdgeChange> {
        for (edge, used) in self.old.iter().zip(self.used_old) {
            if !used {
                self.result.push(EdgeChange {
                    kind: EdgeChangeKind::Removed,
                    old: Some(edge.clone()),
                    new: None,
                });
            }
        }
        for (edge, used) in self.new.iter().zip(self.used_new) {
            if !used {
                self.result.push(EdgeChange {
                    kind: EdgeChangeKind::Added,
                    old: None,
                    new: Some(edge.clone()),
                });
            }
        }
        self.result.sort_by(|a, b| {
            let a = (
                a.old.as_ref().map(edge_order),
                a.new.as_ref().map(edge_order),
            );
            let b = (
                b.old.as_ref().map(edge_order),
                b.new.as_ref().map(edge_order),
            );
            a.cmp(&b)
        });
        self.result
    }
}

fn edge_order(edge: &Edge) -> (i64, i64, &str, i64) {
    (edge.src_block, edge.dst_block, &edge.kind, edge.case_idx)
}

fn mapped_target(edge: &Edge, pairs: &Pairs) -> Option<i64> {
    pairs.get(&edge.dst_block).map(|&(target, _)| target)
}

#[derive(Default)]
struct Branches {
    on_true: Option<usize>,
    on_false: Option<usize>,
    ambiguous: bool,
}

impl Branches {
    fn pair(&self) -> Option<[usize; 2]> {
        (!self.ambiguous).then_some([self.on_true?, self.on_false?])
    }
}

fn binary_branches(edges: &[Edge]) -> BTreeMap<i64, Branches> {
    let mut result: BTreeMap<_, Branches> = BTreeMap::new();
    for (index, edge) in edges.iter().enumerate() {
        match edge.kind.as_str() {
            "true" | "false" if edge.case_idx == -1 => {
                let branches = result.entry(edge.src_block).or_default();
                let slot = if edge.kind == "true" {
                    &mut branches.on_true
                } else {
                    &mut branches.on_false
                };
                branches.ambiguous |= slot.replace(index).is_some();
            }
            _ => {}
        }
    }
    result
}

fn unique_routes<'a>(
    edges: &'a [Edge],
    used: &[bool],
    map_source: impl Fn(i64) -> Option<i64>,
) -> BTreeMap<Route<'a>, Option<usize>> {
    let mut result = BTreeMap::new();
    for (index, edge) in edges.iter().enumerate() {
        if !used[index]
            && let Some(source) = map_source(edge.src_block)
        {
            result
                .entry((source, edge.kind.as_str(), edge.case_idx))
                .and_modify(|candidate| *candidate = None)
                .or_insert(Some(index));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(ids: &[(i64, i64)]) -> Pairs {
        ids.iter().map(|&(old, new)| (old, (new, 0.0))).collect()
    }

    fn edge(src: i64, dst: i64, kind: &str, case_idx: i64) -> Edge {
        Edge {
            src_block: src,
            dst_block: dst,
            kind: kind.to_owned(),
            case_idx,
        }
    }

    #[test]
    fn matches_edges_by_paired_ids_and_case_indices() {
        let old = [
            edge(1, 2, "true", -1),
            edge(1, 3, "false", -1),
            edge(2, 3, "switch", 0),
            edge(2, 3, "switch", 1),
        ];
        let new = [
            edge(70, 20, "switch", 1),
            edge(40, 20, "false", -1),
            edge(70, 20, "switch", 0),
            edge(40, 70, "true", -1),
        ];
        assert!(changes(&old, &new, &pairs(&[(1, 40), (2, 70), (3, 20)])).is_empty());
    }

    #[test]
    fn recognizes_a_complete_binary_swap_and_retains_both_endpoints() {
        let old = [edge(1, 2, "true", -1), edge(1, 3, "false", -1)];
        let new = [edge(10, 30, "true", -1), edge(10, 20, "false", -1)];
        let pairs = pairs(&[(1, 10), (2, 20), (3, 30)]);
        let expected = vec![
            EdgeChange {
                kind: EdgeChangeKind::Inverted,
                old: Some(old[0].clone()),
                new: Some(new[1].clone()),
            },
            EdgeChange {
                kind: EdgeChangeKind::Inverted,
                old: Some(old[1].clone()),
                new: Some(new[0].clone()),
            },
        ];
        assert_eq!(changes(&old, &new, &pairs), expected);
        let old = [old[1].clone(), old[0].clone()];
        let new = [new[1].clone(), new[0].clone()];
        assert_eq!(changes(&old, &new, &pairs), expected);
    }

    #[test]
    fn reports_a_single_polarity_relabel_as_added_and_removed() {
        let old = [edge(1, 2, "true", -1)];
        let new = [edge(10, 20, "false", -1)];
        let output = changes(&old, &new, &pairs(&[(1, 10), (2, 20)]));
        assert_eq!(
            output,
            [
                EdgeChange {
                    kind: EdgeChangeKind::Added,
                    old: None,
                    new: Some(new[0].clone()),
                },
                EdgeChange {
                    kind: EdgeChangeKind::Removed,
                    old: Some(old[0].clone()),
                    new: None,
                },
            ]
        );
    }

    #[test]
    fn retargets_one_case_without_consuming_another_case_or_the_added_source() {
        let old = [edge(1, 2, "switch", 0), edge(1, 2, "switch", 1)];
        let new = [
            edge(10, 90, "switch", 0),
            edge(10, 20, "switch", 1),
            edge(90, 20, "jump", -1),
        ];
        let output = changes(&old, &new, &pairs(&[(1, 10), (2, 20)]));
        assert_eq!(
            output,
            [
                EdgeChange {
                    kind: EdgeChangeKind::Added,
                    old: None,
                    new: Some(new[2].clone()),
                },
                EdgeChange {
                    kind: EdgeChangeKind::Retargeted,
                    old: Some(old[0].clone()),
                    new: Some(new[0].clone()),
                },
            ]
        );
    }

    #[test]
    fn preserves_ambiguous_routes_as_separate_edge_changes() {
        let old = [edge(1, 2, "jump", -1), edge(1, 3, "jump", -1)];
        let new = [edge(10, 90, "jump", -1)];
        let output = changes(&old, &new, &pairs(&[(1, 10)]));
        assert_eq!(output.len(), 3);
        assert_eq!(output[0].kind, EdgeChangeKind::Added);
        assert_eq!(output[1].kind, EdgeChangeKind::Removed);
        assert_eq!(output[2].kind, EdgeChangeKind::Removed);
    }
}
