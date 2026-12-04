//! Minimum-cost partial assignment of sparse block candidates.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Claim {
    pub(crate) old: i64,
    pub(crate) new: i64,
    pub(crate) cost: f64,
}

pub(crate) fn assign(mut candidates: Vec<Claim>, deletion_cost: f64) -> Vec<Claim> {
    // A substitution replaces one deletion and one insertion, saving 2τ
    // minus its cost. Charging 2τ to unmatched old rows captures the same
    // savings and lets unassigned new columns stay implicit.
    let unmatched_cost = 2.0 * deletion_cost;
    if !unmatched_cost.is_finite() || unmatched_cost <= 0.0 {
        return Vec::new();
    }
    candidates.retain(|candidate| (0.0..unmatched_cost).contains(&candidate.cost));
    candidates.sort_unstable_by(|a, b| {
        (a.old, a.new)
            .cmp(&(b.old, b.new))
            .then_with(|| a.cost.total_cmp(&b.cost))
    });
    candidates.dedup_by_key(|candidate| (candidate.old, candidate.new));

    let column_ids: BTreeSet<_> = candidates.iter().map(|candidate| candidate.new).collect();
    let columns: BTreeMap<_, _> = column_ids.into_iter().zip(0..).collect();
    let rows: Vec<Vec<_>> = candidates
        .chunk_by(|a, b| a.old == b.old)
        .map(|row| {
            row.iter()
                .map(|&claim| Edge {
                    column: columns[&claim.new],
                    claim,
                })
                .collect()
        })
        .collect();

    hungarian(&rows, columns.len(), unmatched_cost)
        .into_iter()
        .zip(rows)
        .filter_map(|(assigned, edges)| {
            let column = assigned?;
            edges
                .into_iter()
                .find(|edge| edge.column == column)
                .map(|edge| edge.claim)
        })
        .collect()
}

struct Edge {
    column: usize,
    claim: Claim,
}

#[derive(Clone, Copy)]
struct Step {
    distance: f64,
    occupied: bool,
    column: usize,
}

impl Ord for Step {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap. At equal distance, try a free column first.
        other
            .distance
            .total_cmp(&self.distance)
            .then_with(|| other.occupied.cmp(&self.occupied))
            .then_with(|| other.column.cmp(&self.column))
    }
}

impl PartialOrd for Step {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Step {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Step {}

enum Terminal {
    FreeColumn(usize),
    UnmatchedRow(usize),
}

fn hungarian(rows: &[Vec<Edge>], columns: usize, unmatched_cost: f64) -> Vec<Option<usize>> {
    let mut row_price = vec![0.0; rows.len()];
    let mut column_price = vec![0.0; columns];
    let mut assigned_row = vec![None; columns];
    let mut assigned_column = vec![None; rows.len()];
    let mut distances = vec![f64::INFINITY; columns];
    let mut predecessor = vec![0; columns];
    let mut queue = BinaryHeap::<Step>::new();
    let mut visited = Vec::new();
    let mut touched = Vec::new();

    for start in 0..rows.len() {
        // Each row has its own implicit dummy column. An augmenting path can
        // end at a free real column or leave the last row on the path unmatched.
        let mut terminal = Terminal::UnmatchedRow(start);
        let mut terminal_distance = unmatched_cost;
        let mut row = start;
        let mut distance = 0.0;
        loop {
            let dummy_distance = distance + (unmatched_cost - row_price[row]).max(0.0);
            if dummy_distance < terminal_distance {
                terminal = Terminal::UnmatchedRow(row);
                terminal_distance = dummy_distance;
            }
            for edge in &rows[row] {
                let column = edge.column;
                let reduced = edge.claim.cost - row_price[row] - column_price[column];
                // The reduced cost is nonnegative, apart from rounding error.
                let candidate = distance + reduced.max(0.0);
                if candidate <= terminal_distance && candidate < distances[column] {
                    if distances[column].is_infinite() {
                        touched.push(column);
                    }
                    distances[column] = candidate;
                    predecessor[column] = row;
                    queue.push(Step {
                        distance: candidate,
                        occupied: assigned_row[column].is_some(),
                        column,
                    });
                }
            }

            let step = loop {
                let Some(step) = queue.pop() else { break None };
                if step.distance == distances[step.column] {
                    break Some(step);
                }
            };
            let Some(step) = step.filter(|step| step.distance <= terminal_distance) else {
                break;
            };
            let Some(owner) = assigned_row[step.column] else {
                terminal = Terminal::FreeColumn(step.column);
                terminal_distance = step.distance;
                break;
            };
            visited.push((step.column, owner));
            row = owner;
            distance = step.distance;
        }

        // Adjust the dual potentials along the reached part of the shortest
        // path tree, then flip the path to update the primal assignment.
        row_price[start] += terminal_distance;
        for (column, owner) in visited.drain(..) {
            let adjustment = terminal_distance - distances[column];
            row_price[owner] += adjustment;
            column_price[column] -= adjustment;
        }
        let mut column = match terminal {
            Terminal::FreeColumn(column) => Some(column),
            Terminal::UnmatchedRow(row) => assigned_column[row].take(),
        };
        while let Some(current) = column {
            let row = predecessor[current];
            assigned_row[current] = Some(row);
            column = assigned_column[row].replace(current);
        }

        queue.clear();
        for column in touched.drain(..) {
            distances[column] = f64::INFINITY;
        }
    }

    assigned_column
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(old: i64, new: i64, cost: f64) -> Claim {
        Claim { old, new, cost }
    }

    #[test]
    fn minimizes_total_cost_instead_of_choosing_the_best_single_pair() {
        let candidates = vec![claim(2, 1, 0.4), claim(1, 2, 0.4), claim(1, 1, 0.1)];
        assert_eq!(
            assign(candidates, 0.5),
            vec![claim(1, 2, 0.4), claim(2, 1, 0.4)]
        );
    }

    #[test]
    fn prefers_removal_and_insertion_when_substitution_saves_nothing() {
        let candidates = vec![
            claim(1, 1, 0.1),
            claim(1, 1, 0.4),
            claim(1, 2, 0.8),
            claim(2, 1, 0.8),
            claim(3, 3, 1.0),
            claim(4, 4, 1.1),
            claim(5, 5, f64::NAN),
        ];
        assert_eq!(assign(candidates, 0.5), vec![claim(1, 1, 0.1)]);
    }

    fn exhaustive(weights: &[u8], used: u8) -> u8 {
        let Some((row, rest)) = weights.split_first_chunk::<3>() else {
            return 0;
        };
        let mut best = exhaustive(rest, used);
        for (column, &weight) in row.iter().enumerate() {
            let bit = 1 << column;
            if weight != 0 && used & bit == 0 {
                best = best.max(weight + exhaustive(rest, used | bit));
            }
        }
        best
    }

    #[test]
    fn agrees_with_exhaustive_partial_matching_and_ignores_input_order() {
        // Vary each of the nine potential edges independently among absent,
        // low, and high weights. Binary fractions keep objective sums exact.
        for mut encoding in 0..3usize.pow(9) {
            let mut weights = [0u8; 9];
            let mut candidates = Vec::new();
            for (index, slot) in weights.iter_mut().enumerate() {
                let weight = (encoding % 3) as u8;
                encoding /= 3;
                *slot = weight;
                if weight > 0 {
                    candidates.push(claim(
                        (index / 3) as i64,
                        (index % 3) as i64,
                        1.0 - f64::from(weight) / 4.0,
                    ));
                }
            }
            let selected = assign(candidates.clone(), 0.5);
            assert_eq!(
                selected,
                assign(candidates.into_iter().rev().collect(), 0.5)
            );
            assert_eq!(
                selected.len(),
                selected
                    .iter()
                    .map(|edge| edge.old)
                    .collect::<BTreeSet<_>>()
                    .len()
            );
            assert_eq!(
                selected.len(),
                selected
                    .iter()
                    .map(|edge| edge.new)
                    .collect::<BTreeSet<_>>()
                    .len()
            );
            let saving: f64 = selected.iter().map(|edge| 1.0 - edge.cost).sum();
            assert_eq!(
                saving,
                f64::from(exhaustive(&weights, 0)) / 4.0,
                "{weights:?}"
            );
        }
    }

    #[test]
    fn finds_a_long_augmenting_path_in_a_sparse_two_thousand_block_graph() {
        let mut candidates = Vec::new();
        for id in 0..1_999 {
            candidates.push(claim(id, id, 0.0));
            candidates.push(claim(id, id + 1, 0.0001));
        }
        candidates.push(claim(1_999, 0, 0.0));
        let selected = assign(candidates, 0.5);
        assert_eq!(selected.len(), 2_000);
        assert!(selected.iter().enumerate().all(|(row, edge)| edge.old == row as i64
            && edge.new == ((row + 1) % 2_000) as i64));
    }
}
