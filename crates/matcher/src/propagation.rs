use std::collections::{BTreeMap, BTreeSet};

use plx::{CallGraph, FuncId};

use crate::Evidence;

// Larger neighborhoods still supply call-site evidence without a Cartesian scan.
const MAX_CROSS_NEIGHBORS: usize = 32;

#[derive(Default)]
struct Neighbors {
    callers: BTreeSet<FuncId>,
    callees: BTreeSet<FuncId>,
    by_site: BTreeMap<i64, Option<FuncId>>,
}

pub(crate) struct Graph {
    nodes: BTreeMap<FuncId, Neighbors>,
}

impl Graph {
    pub(crate) fn new(calls: &CallGraph) -> Self {
        let mut nodes: BTreeMap<_, Neighbors> = calls
            .function_ids
            .iter()
            .map(|&id| (id, Neighbors::default()))
            .collect();
        for call in &calls.calls {
            let Some(callee) = call.callee_id else {
                continue;
            };
            if call.caller_id == callee || call.callee_ext.is_some() || !nodes.contains_key(&callee)
            {
                continue;
            }
            let Some(caller) = nodes.get_mut(&call.caller_id) else {
                continue;
            };
            caller.callees.insert(callee);
            if call.site_index >= 0 {
                // Distinct ordinals stay independent even when the callee repeats.
                // Contradictory targets at one ordinal give no positional evidence.
                caller
                    .by_site
                    .entry(call.site_index)
                    .and_modify(|target| {
                        if *target != Some(callee) {
                            *target = None;
                        }
                    })
                    .or_insert(Some(callee));
            }
            nodes
                .get_mut(&callee)
                .unwrap()
                .callers
                .insert(call.caller_id);
        }
        Self { nodes }
    }

    pub(crate) fn callers_of(&self, id: FuncId) -> impl Iterator<Item = FuncId> + '_ {
        self.nodes
            .get(&id)
            .into_iter()
            .flat_map(|node| node.callers.iter().copied())
    }

    pub(crate) fn callees_of(&self, id: FuncId) -> impl Iterator<Item = FuncId> + '_ {
        self.nodes
            .get(&id)
            .into_iter()
            .flat_map(|node| node.callees.iter().copied())
    }

    pub(crate) fn calls(&self, caller: FuncId, callee: FuncId) -> bool {
        self.nodes
            .get(&caller)
            .is_some_and(|node| node.callees.contains(&callee))
    }

    pub(crate) fn sites_of(&self, caller: FuncId) -> impl Iterator<Item = (i64, FuncId)> + '_ {
        self.nodes
            .get(&caller)
            .into_iter()
            .flat_map(|node| node.by_site.iter())
            .filter_map(|(&site, &callee)| callee.map(|callee| (site, callee)))
    }
}

pub(crate) fn nearby(
    old: &Graph,
    new: &Graph,
    seeds: &[(FuncId, FuncId)],
    matched_old: &BTreeMap<FuncId, FuncId>,
    matched_new: &BTreeMap<FuncId, FuncId>,
) -> BTreeMap<(FuncId, FuncId), Vec<Evidence>> {
    let mut proposals: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (old_seed, new_seed) in seeds.iter().copied().collect::<BTreeSet<_>>() {
        let (Some(old_links), Some(new_links)) =
            (old.nodes.get(&old_seed), new.nodes.get(&new_seed))
        else {
            continue;
        };
        for (old_neighbors, new_neighbors, evidence) in [
            (
                &old_links.callers,
                &new_links.callers,
                Evidence::Callee(old_seed, new_seed),
            ),
            (
                &old_links.callees,
                &new_links.callees,
                Evidence::Caller(old_seed, new_seed),
            ),
        ] {
            let Some((old_candidates, new_candidates)) =
                bounded_unmatched(old_neighbors, matched_old)
                    .zip(bounded_unmatched(new_neighbors, matched_new))
            else {
                continue;
            };
            for old_target in old_candidates {
                for &new_target in &new_candidates {
                    proposals
                        .entry((old_target, new_target))
                        .or_default()
                        .push(evidence.clone());
                }
            }
        }

        let mut new_sites = new_links.by_site.iter().peekable();
        for (&index, &old_target) in &old_links.by_site {
            while new_sites.next_if(|(other, _)| **other < index).is_some() {}
            let Some((_, &new_target)) = new_sites.next_if(|(other, _)| **other == index) else {
                continue;
            };
            let (Some(old_target), Some(new_target)) = (old_target, new_target) else {
                continue;
            };
            if !matched_old.contains_key(&old_target) && !matched_new.contains_key(&new_target) {
                proposals
                    .entry((old_target, new_target))
                    .or_default()
                    .push(Evidence::CallSite {
                        old_caller: old_seed,
                        new_caller: new_seed,
                        index,
                    });
            }
        }
    }
    proposals
}

fn bounded_unmatched(
    neighbors: &BTreeSet<FuncId>,
    matched: &BTreeMap<FuncId, FuncId>,
) -> Option<Vec<FuncId>> {
    let unmatched: Vec<_> = neighbors
        .iter()
        .copied()
        .filter(|id| !matched.contains_key(id))
        .take(MAX_CROSS_NEIGHBORS + 1)
        .collect();
    // Skip a large neighborhood as a whole to avoid a layout-dependent prefix.
    (unmatched.len() <= MAX_CROSS_NEIGHBORS).then_some(unmatched)
}

/// Fraction of directed relationships to paired neighbors preserved on both sides.
/// Repeated calls count as one relationship and unpaired neighbors do not count.
pub(crate) fn agreement(
    old: &Graph,
    new: &Graph,
    (old_id, new_id): (FuncId, FuncId),
    matched_old: &BTreeMap<FuncId, FuncId>,
    matched_new: &BTreeMap<FuncId, FuncId>,
) -> f64 {
    let (Some(old_links), Some(new_links)) = (old.nodes.get(&old_id), new.nodes.get(&new_id))
    else {
        return 0.0;
    };
    let mut preserved = 0;
    let mut considered = 0;
    for (old_neighbors, new_neighbors) in [
        (&old_links.callers, &new_links.callers),
        (&old_links.callees, &new_links.callees),
    ] {
        for other in old_neighbors.iter().filter_map(|id| matched_old.get(id)) {
            considered += 1;
            preserved += usize::from(new_neighbors.contains(other));
        }
        considered += new_neighbors
            .iter()
            .filter_map(|id| matched_new.get(id))
            .filter(|id| !old_neighbors.contains(id))
            .count();
    }
    if considered == 0 {
        0.0
    } else {
        preserved as f64 / considered as f64
    }
}

#[cfg(test)]
mod tests {
    use plx::Call;

    use super::*;

    fn call(from: i64, index: i64, to: i64) -> Call {
        Call {
            caller_id: FuncId(from),
            callee_id: Some(FuncId(to)),
            callee_ext: None,
            site_index: index,
            site_rva: 0,
            kind: "direct".into(),
        }
    }

    fn graph(ids: impl IntoIterator<Item = i64>, calls: Vec<Call>) -> Graph {
        Graph::new(&CallGraph {
            function_ids: ids.into_iter().map(FuncId).collect(),
            calls,
        })
    }

    #[test]
    fn follows_both_directions_and_retains_repeated_call_sites() {
        let mut old_calls = vec![
            call(1, 4, 2),
            call(1, 1, 1),
            call(1, 0, 2),
            call(1, 2, 3),
            call(1, 7, 2),
            call(1, 7, 3),
            call(4, 0, 1),
            call(5, 0, 1),
            call(8, 0, 1),
            call(1, 6, 8),
            Call {
                callee_id: None,
                ..call(1, 5, 7)
            },
            Call {
                callee_ext: Some("fixture!helper".into()),
                ..call(1, 3, 7)
            },
        ];
        let old = graph(1..=7, old_calls.clone());
        let new = graph(
            [10, 20, 30, 40, 50],
            vec![
                call(10, 0, 20),
                call(10, 2, 30),
                call(10, 3, 20),
                call(10, 4, 20),
                call(10, 7, 20),
                call(40, 0, 10),
                call(50, 0, 10),
            ],
        );
        let seeds = [(FuncId(1), FuncId(10))];
        let old_matches = [seeds[0], (FuncId(5), FuncId(50))].into();
        let new_matches = [(FuncId(10), FuncId(1)), (FuncId(50), FuncId(5))].into();
        let proposals = nearby(&old, &new, &seeds, &old_matches, &new_matches);
        let caller = Evidence::Caller(FuncId(1), FuncId(10));
        let site = |index| Evidence::CallSite {
            old_caller: FuncId(1),
            new_caller: FuncId(10),
            index,
        };
        assert_eq!(
            proposals,
            [
                (
                    (FuncId(2), FuncId(20)),
                    vec![caller.clone(), site(0), site(4)]
                ),
                ((FuncId(2), FuncId(30)), vec![caller.clone()]),
                ((FuncId(3), FuncId(20)), vec![caller.clone()]),
                ((FuncId(3), FuncId(30)), vec![caller, site(2)]),
                (
                    (FuncId(4), FuncId(40)),
                    vec![Evidence::Callee(FuncId(1), FuncId(10))]
                ),
            ]
            .into()
        );

        old_calls.reverse();
        let reordered = graph((1..=7).rev(), old_calls);
        assert_eq!(
            nearby(&reordered, &new, &seeds, &old_matches, &new_matches),
            proposals
        );
    }

    #[test]
    fn retains_late_call_sites_without_crossing_large_neighborhoods() {
        let old = graph(1..=35, (2..=35).map(|id| call(1, id - 2, id)).collect());
        let new = graph(
            101..=135,
            (102..=135)
                .rev()
                .map(|id| call(101, 135 - id, id))
                .collect(),
        );
        let pair = (FuncId(1), FuncId(101));
        let proposals = nearby(
            &old,
            &new,
            &[pair],
            &[pair].into(),
            &[(pair.1, pair.0)].into(),
        );
        assert_eq!(proposals.len(), 34);
        assert_eq!(
            proposals[&(FuncId(35), FuncId(102))],
            [Evidence::CallSite {
                old_caller: pair.0,
                new_caller: pair.1,
                index: 33
            }]
        );
    }

    #[test]
    fn agreement_is_the_fraction_of_preserved_directed_paired_relationships() {
        let old = graph(
            1..=6,
            vec![
                call(1, 0, 2),
                call(1, 1, 2),
                call(1, 2, 3),
                call(1, 3, 6),
                call(2, 0, 1),
                call(5, 0, 1),
            ],
        );
        let new = graph(
            [10, 20, 30, 40, 50, 60],
            vec![
                call(10, 0, 20),
                call(10, 1, 40),
                call(10, 2, 60),
                call(20, 0, 10),
                call(40, 0, 10),
                call(50, 0, 10),
            ],
        );
        let pairs = [(2, 20), (3, 30), (4, 40), (5, 50)];
        let old_matches = pairs.map(|(a, b)| (FuncId(a), FuncId(b))).into();
        let new_matches = pairs.map(|(a, b)| (FuncId(b), FuncId(a))).into();
        assert_eq!(
            agreement(
                &old,
                &new,
                (FuncId(1), FuncId(10)),
                &old_matches,
                &new_matches
            ),
            0.5
        );
        assert_eq!(
            agreement(
                &new,
                &old,
                (FuncId(10), FuncId(1)),
                &new_matches,
                &old_matches
            ),
            0.5
        );
        assert_eq!(
            agreement(
                &old,
                &new,
                (FuncId(1), FuncId(10)),
                &BTreeMap::new(),
                &BTreeMap::new()
            ),
            0.0
        );
    }
}
