//! Solve independent components of the sparse, bipartite candidate graph.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plx::FuncId;

use crate::Candidate;

// Bound both the cost matrix and cubic solve by the total number of endpoints.
const EXACT_ENDPOINT_LIMIT: usize = 48;
// A runner-up must score at most 90% of the best choice on each side.
const MAX_RUNNER_UP_RATIO: f64 = 0.90;

pub(crate) fn assign(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut matched = Vec::new();
    for component in components(candidates).into_values() {
        if component.len() == 1 {
            matched.extend(component);
            continue;
        }
        let old: BTreeSet<_> = component.iter().map(|candidate| candidate.old).collect();
        let new: BTreeSet<_> = component.iter().map(|candidate| candidate.new).collect();
        if old.len() + new.len() <= EXACT_ENDPOINT_LIMIT {
            let old: Vec<_> = old.into_iter().collect();
            let new: Vec<_> = new.into_iter().collect();
            matched.extend(exact(component, &old, &new));
        } else {
            matched.extend(greedy(component));
        }
    }
    matched.sort_unstable_by_key(|candidate| (candidate.old, candidate.new));
    matched
}

fn components(candidates: Vec<Candidate>) -> BTreeMap<usize, Vec<Candidate>> {
    // Candidates are connected if they share an endpoint on the same side.
    let mut parents: Vec<_> = (0..candidates.len()).collect();
    let mut sizes = vec![1; candidates.len()];
    let mut old_edges = BTreeMap::new();
    let mut new_edges = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let neighbors = [
            old_edges.insert(candidate.old, index),
            new_edges.insert(candidate.new, index),
        ];
        for neighbor in neighbors.into_iter().flatten() {
            let mut left = root(&mut parents, index);
            let mut right = root(&mut parents, neighbor);
            if left == right {
                continue;
            }
            if sizes[left] < sizes[right] {
                std::mem::swap(&mut left, &mut right);
            }
            parents[right] = left;
            sizes[left] += sizes[right];
        }
    }

    let mut components = BTreeMap::<_, Vec<_>>::new();
    for (index, candidate) in candidates.into_iter().enumerate() {
        components
            .entry(root(&mut parents, index))
            .or_default()
            .push(candidate);
    }
    components
}

fn root(parents: &mut [usize], mut index: usize) -> usize {
    while parents[index] != index {
        parents[index] = parents[parents[index]];
        index = parents[index];
    }
    index
}

fn exact(candidates: Vec<Candidate>, old: &[FuncId], new: &[FuncId]) -> Vec<Candidate> {
    // Each row can choose one real candidate or a zero-cost dummy column.
    // Missing edges cost more than a dummy; unused real columns stay unmatched.
    let mut costs = vec![vec![0.0; new.len() + old.len()]; old.len()];
    for row in &mut costs {
        row[..new.len()].fill(1.0);
    }
    for candidate in &candidates {
        let row = old
            .binary_search(&candidate.old)
            .expect("old candidate endpoint");
        let column = new
            .binary_search(&candidate.new)
            .expect("new candidate endpoint");
        costs[row][column] = -candidate.confidence;
    }

    let pairs: BTreeSet<_> = hungarian(&costs)
        .into_iter()
        .filter_map(|(row, column)| new.get(column).map(|&new| (old[row], new)))
        .collect();
    candidates
        .into_iter()
        .filter(|candidate| pairs.contains(&(candidate.old, candidate.new)))
        .collect()
}

fn hungarian(costs: &[Vec<f64>]) -> Vec<(usize, usize)> {
    // Shortest augmenting paths with reduced costs. Index 0 is the temporary
    // column from which the new row starts its search for a free column.
    let rows = costs.len();
    let columns = costs[0].len();
    let mut row_potentials = vec![0.0; rows + 1];
    let mut column_potentials = vec![0.0; columns + 1];
    let mut row_at_column = vec![0; columns + 1];
    let mut previous_column = vec![0; columns + 1];
    for row in 1..=rows {
        row_at_column[0] = row;
        let mut slack = vec![f64::INFINITY; columns + 1];
        let mut visited = vec![false; columns + 1];
        let mut current = 0;
        loop {
            visited[current] = true;
            let row = row_at_column[current];
            let mut delta = f64::INFINITY;
            let mut next = 0;
            for column in 1..=columns {
                if visited[column] {
                    continue;
                }
                let reduced =
                    costs[row - 1][column - 1] - row_potentials[row] - column_potentials[column];
                if reduced < slack[column] {
                    slack[column] = reduced;
                    previous_column[column] = current;
                }
                if slack[column] < delta {
                    delta = slack[column];
                    next = column;
                }
            }

            for column in 0..=columns {
                if visited[column] {
                    row_potentials[row_at_column[column]] += delta;
                    column_potentials[column] -= delta;
                } else {
                    slack[column] -= delta;
                }
            }
            current = next;
            if row_at_column[current] == 0 {
                break;
            }
        }

        while current != 0 {
            let previous = previous_column[current];
            row_at_column[current] = row_at_column[previous];
            current = previous;
        }
    }

    row_at_column
        .into_iter()
        .skip(1)
        .enumerate()
        .filter_map(|(column, row)| row.checked_sub(1).map(|row| (row, column)))
        .collect()
}

fn greedy(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_unstable_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.similarity.total_cmp(&a.similarity))
            .then_with(|| (a.old, a.new).cmp(&(b.old, b.new)))
    });

    let mut old_choices = BTreeMap::<_, VecDeque<_>>::new();
    let mut new_choices = BTreeMap::<_, VecDeque<_>>::new();
    for (index, candidate) in candidates.iter().enumerate() {
        old_choices
            .entry(candidate.old)
            .or_default()
            .push_back(index);
        new_choices
            .entry(candidate.new)
            .or_default()
            .push_back(index);
    }

    let mut matched_old = BTreeSet::new();
    let mut matched_new = BTreeSet::new();
    let mut selected = vec![false; candidates.len()];
    for (index, candidate) in candidates.iter().enumerate() {
        if matched_old.contains(&candidate.old) || matched_new.contains(&candidate.new) {
            continue;
        }
        if unambiguous(
            old_choices
                .get_mut(&candidate.old)
                .expect("old candidate choices"),
            index,
            &candidates,
            &matched_new,
            |candidate| candidate.new,
        ) && unambiguous(
            new_choices
                .get_mut(&candidate.new)
                .expect("new candidate choices"),
            index,
            &candidates,
            &matched_old,
            |candidate| candidate.old,
        ) {
            matched_old.insert(candidate.old);
            matched_new.insert(candidate.new);
            selected[index] = true;
        }
    }

    candidates
        .into_iter()
        .zip(selected)
        .filter_map(|(candidate, selected)| selected.then_some(candidate))
        .collect()
}

fn unambiguous(
    choices: &mut VecDeque<usize>,
    current: usize,
    candidates: &[Candidate],
    matched: &BTreeSet<FuncId>,
    opposite: impl Fn(&Candidate) -> FuncId,
) -> bool {
    let assigned = |&index: &usize| matched.contains(&opposite(&candidates[index]));
    // Prune assigned alternatives lazily. A removed choice never becomes
    // available again in this pass, and only the two strongest are needed.
    while choices.front().is_some_and(assigned) {
        choices.pop_front();
    }
    if choices.front() != Some(&current) {
        return false;
    }
    while choices.get(1).is_some_and(assigned) {
        choices.remove(1);
    }
    choices.get(1).is_none_or(|&rival| {
        candidates[rival].confidence <= MAX_RUNNER_UP_RATIO * candidates[current].confidence
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn candidate(old: i64, new: i64, confidence: f64) -> Candidate {
        Candidate {
            old: FuncId(old),
            new: FuncId(new),
            similarity: confidence,
            confidence,
            inputs: crate::ConfidenceInputs::default(),
            evidence: Vec::new(),
        }
    }

    fn pairs(candidates: &[Candidate]) -> Vec<(i64, i64)> {
        candidates
            .iter()
            .map(|candidate| (candidate.old.0, candidate.new.0))
            .collect()
    }

    #[test]
    fn exact_maximizes_total_confidence() {
        let mut tempting = candidate(1, 1, 0.90);
        tempting.similarity = 0.99;
        let mut weak = candidate(2, 2, 0.10);
        weak.similarity = 0.98;
        let matched = assign(vec![
            tempting,
            weak,
            candidate(1, 2, 0.71),
            candidate(2, 1, 0.65),
        ]);
        assert_eq!(pairs(&matched), vec![(1, 2), (2, 1)]);
    }

    #[test]
    fn exact_can_leave_functions_unmatched() {
        let matched = assign(vec![
            candidate(1, 1, 0.95),
            candidate(1, 2, 0.20),
            candidate(2, 1, 0.30),
            candidate(3, 2, 0.10),
            candidate(5, 3, 0.50),
        ]);
        assert_eq!(pairs(&matched), vec![(1, 1), (3, 2), (5, 3)]);
    }

    #[test]
    fn large_components_reject_ambiguity_on_either_side() {
        let mut candidates: Vec<_> = (0..25).map(|id| candidate(id, id, 0.90)).collect();
        candidates.push(candidate(0, 1, 0.85));
        candidates.extend((1..24).map(|id| candidate(id, id + 1, 0.40)));
        assert_eq!(
            pairs(&assign(candidates)),
            (2..25).map(|id| (id, id)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn greedy_drops_alternatives_whose_endpoints_are_assigned() {
        let candidates = vec![
            candidate(1, 1, 0.99),
            candidate(1, 2, 0.85),
            candidate(2, 1, 0.85),
            candidate(2, 2, 0.80),
        ];
        assert_eq!(pairs(&greedy(candidates)), vec![(1, 1), (2, 2)]);
    }

    fn exhaustive(cells: &[u8], used: u8) -> u32 {
        let Some((row, rest)) = cells.split_first_chunk::<4>() else {
            return 0;
        };
        let best_match = row.iter().enumerate().filter_map(|(column, &score)| {
            let bit = 1 << column;
            (score != 0 && used & bit == 0).then(|| u32::from(score) + exhaustive(rest, used | bit))
        });
        best_match
            .chain([exhaustive(rest, used)])
            .max()
            .unwrap_or(0)
    }

    proptest! {
        #[test]
        fn exact_agrees_with_exhaustive_matching_and_ignores_candidate_order(
            cells in prop::array::uniform16(0u8..=16),
            priorities in any::<[u16; 16]>(),
        ) {
            let make_candidates = |order: &[usize]| {
                order.iter().filter_map(|&i| {
                    let score = cells[i];
                    (score != 0).then(|| candidate((i / 4) as i64, (i % 4) as i64, f64::from(score) / 16.0))
                }).collect()
            };
            let mut order: Vec<_> = (0..16).collect();
            let matched = assign(make_candidates(&order));
            order.sort_by_key(|&index| priorities[index]);
            prop_assert_eq!(pairs(&matched), pairs(&assign(make_candidates(&order))));
            prop_assert_eq!(matched.len(), matched.iter().map(|candidate| candidate.old).collect::<BTreeSet<_>>().len());
            prop_assert_eq!(matched.len(), matched.iter().map(|candidate| candidate.new).collect::<BTreeSet<_>>().len());
            let score: f64 = matched.iter().map(|candidate| candidate.confidence).sum();
            prop_assert_eq!(score, f64::from(exhaustive(&cells, 0)) / 16.0);
        }
    }
}
