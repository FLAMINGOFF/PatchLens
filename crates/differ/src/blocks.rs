//! Match function-local blocks using content, directed edges, and structure.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

use petgraph::algo::kosaraju_scc;
use petgraph::graph::DiGraph;

use crate::assignment::{Claim, assign};
use crate::instructions::normalized_edit_distance;
use crate::{DiffConfig, Prepared, RefKey};

const INSTRUCTION_WEIGHT: f64 = 0.80;
const POSITION_WEIGHT: f64 = 0.12;
const NEIGHBOR_WEIGHT: f64 = 0.08;

type BlockId = i64;
type Pair = (BlockId, BlockId);
type Links<'a> = BTreeSet<((&'a str, i64), BlockId)>;
type Unique<K> = BTreeMap<K, Option<BlockId>>;
type BlockMatches = BTreeMap<BlockId, (BlockId, f64)>;

#[derive(Clone, Copy, Default)]
struct Position {
    from_entry: Option<usize>,
    to_exit: Option<usize>,
    incoming: usize,
    outgoing: usize,
    cyclic: bool,
}

type PositionKey = (bool, usize, usize, usize, usize);

impl Position {
    fn key(self) -> PositionKey {
        (
            self.cyclic,
            self.incoming,
            self.outgoing,
            self.from_entry.unwrap_or(usize::MAX),
            self.to_exit.unwrap_or(usize::MAX),
        )
    }

    fn distance(self, other: Self) -> f64 {
        fn count_distance(a: usize, b: usize) -> f64 {
            a.abs_diff(b) as f64 / a.max(b).max(1) as f64
        }
        fn depth_distance(a: Option<usize>, b: Option<usize>) -> f64 {
            match (a, b) {
                (Some(a), Some(b)) => count_distance(a, b),
                (None, None) => 0.0,
                _ => 1.0,
            }
        }
        (depth_distance(self.from_entry, other.from_entry)
            + depth_distance(self.to_exit, other.to_exit)
            + count_distance(self.incoming, other.incoming)
            + count_distance(self.outgoing, other.outgoing)
            + f64::from(self.cyclic != other.cyclic))
            / 5.0
    }
}

struct Node<'a> {
    tokens: Vec<&'a str>,
    hash: u64,
    incoming: Links<'a>,
    outgoing: Links<'a>,
    position: Position,
    layout_rank: usize,
}

impl<'a> Node<'a> {
    fn mnemonic(&self) -> Option<&'a str> {
        self.tokens.first()?.split_ascii_whitespace().next()
    }
}

struct Graph<'a> {
    nodes: BTreeMap<BlockId, Node<'a>>,
    entry: Option<BlockId>,
}

impl<'a> Graph<'a> {
    fn new(prepared: &'a Prepared<'_>) -> Self {
        let mut layout: Vec<_> = prepared.blocks.values().collect();
        layout.sort_unstable_by_key(|item| (item.block.start_rva, item.block.id));
        let entry_rva = prepared.detail.function.entry_rva;
        let entry = layout
            .iter()
            .find(|item| item.block.start_rva <= entry_rva && entry_rva < item.block.end_rva)
            .map(|item| item.block.id);

        let mut nodes = BTreeMap::new();
        let mut graph =
            DiGraph::<BlockId, ()>::with_capacity(layout.len(), prepared.detail.edges.len());
        let mut index = BTreeMap::new();
        for (layout_rank, item) in layout.into_iter().enumerate() {
            let id = item.block.id;
            let tokens: Vec<_> = item
                .instructions
                .iter()
                .map(|insn| insn.token.as_str())
                .collect();
            let mut hasher = DefaultHasher::new();
            tokens.hash(&mut hasher);
            index.insert(id, graph.add_node(id));
            nodes.insert(
                id,
                Node {
                    tokens,
                    hash: hasher.finish(),
                    incoming: BTreeSet::new(),
                    outgoing: BTreeSet::new(),
                    position: Position::default(),
                    layout_rank,
                },
            );
        }
        for edge in &prepared.detail.edges {
            let (Some(&src), Some(&dst)) = (index.get(&edge.src_block), index.get(&edge.dst_block))
            else {
                continue;
            };
            let label = (edge.kind.as_str(), edge.case_idx);
            nodes
                .get_mut(&edge.src_block)
                .unwrap()
                .outgoing
                .insert((label, edge.dst_block));
            nodes
                .get_mut(&edge.dst_block)
                .unwrap()
                .incoming
                .insert((label, edge.src_block));
            graph.add_edge(src, dst, ());
        }
        let exits = nodes
            .iter()
            .filter_map(|(&id, node)| node.outgoing.is_empty().then_some(id));
        let from_entry = distances(&nodes, entry, |node| &node.outgoing);
        let to_exit = distances(&nodes, exits, |node| &node.incoming);
        for (&id, node) in &mut nodes {
            node.position = Position {
                from_entry: from_entry.get(&id).copied(),
                to_exit: to_exit.get(&id).copied(),
                incoming: node.incoming.len(),
                outgoing: node.outgoing.len(),
                cyclic: false,
            };
        }
        for component in kosaraju_scc(&graph) {
            if component.len() > 1 || graph.contains_edge(component[0], component[0]) {
                for member in component {
                    nodes.get_mut(&graph[member]).unwrap().position.cyclic = true;
                }
            }
        }
        Self { nodes, entry }
    }

    fn hashes(&self) -> Unique<u64> {
        unique(
            self.nodes
                .iter()
                .filter_map(|(&id, node)| (!node.tokens.is_empty()).then_some((node.hash, id))),
        )
    }
}

fn distances<'a>(
    nodes: &BTreeMap<BlockId, Node<'a>>,
    starts: impl IntoIterator<Item = BlockId>,
    links: impl for<'b> Fn(&'b Node<'a>) -> &'b Links<'a>,
) -> BTreeMap<BlockId, usize> {
    let mut distances = BTreeMap::new();
    let mut queue = VecDeque::new();
    for start in starts {
        distances.insert(start, 0);
        queue.push_back(start);
    }
    while let Some(id) = queue.pop_front() {
        let next = distances[&id] + 1;
        for &(_, neighbor) in links(&nodes[&id]) {
            if let std::collections::btree_map::Entry::Vacant(entry) = distances.entry(neighbor) {
                entry.insert(next);
                queue.push_back(neighbor);
            }
        }
    }
    distances
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum ReferenceKey<'a> {
    Data(&'a RefKey),
    Call(&'a str),
}

fn references<'a>(prepared: &'a Prepared<'_>) -> Unique<ReferenceKey<'a>> {
    unique(prepared.blocks.iter().flat_map(|(&id, node)| {
        node.references
            .iter()
            .filter(|reference| {
                !reference.value.is_empty()
                    && matches!(reference.kind.as_str(), "string" | "const" | "import")
            })
            .map(move |reference| (ReferenceKey::Data(reference), id))
            .chain(
                node.calls
                    .iter()
                    .filter(|call| call.as_str() != "unresolved" && !call.is_empty())
                    .map(move |call| (ReferenceKey::Call(call.as_str()), id)),
            )
    }))
}

fn unique<K: Ord>(items: impl IntoIterator<Item = (K, BlockId)>) -> Unique<K> {
    let mut index = BTreeMap::new();
    for (key, id) in items {
        index
            .entry(key)
            .and_modify(|value| *value = None)
            .or_insert(Some(id));
    }
    index
}

fn shared<K: Ord>(old: Unique<K>, new: Unique<K>) -> impl Iterator<Item = Pair> {
    old.into_iter()
        .filter_map(move |(key, old)| Some((old?, new.get(&key).copied().flatten()?)))
}

#[derive(Default)]
struct Matches {
    old: BlockMatches,
    new: BTreeMap<BlockId, BlockId>,
    frontier: Vec<Pair>,
}

impl Matches {
    fn available(&self, (old, new): Pair) -> bool {
        !self.old.contains_key(&old) && !self.new.contains_key(&new)
    }

    fn record(&mut self, (old, new): Pair, cost: f64) {
        self.old.insert(old, (new, cost));
        self.new.insert(new, old);
        self.frontier.push((old, new));
    }

    fn unambiguous(
        &mut self,
        pairs: impl IntoIterator<Item = Pair>,
        old: &Graph<'_>,
        new: &Graph<'_>,
        limit: f64,
    ) {
        let pairs: BTreeSet<_> = pairs
            .into_iter()
            .filter(|&pair| self.available(pair))
            .collect();
        let by_old = unique(pairs.iter().copied());
        let by_new = unique(pairs.iter().map(|&(old, new)| (new, old)));
        let confirmed: Vec<_> = pairs
            .into_iter()
            .filter_map(|pair @ (a, b)| {
                if by_old[&a].is_none() || by_new[&b].is_none() {
                    return None;
                }
                let cost = block_cost(&old.nodes[&a], &new.nodes[&b], self);
                (cost < limit).then_some((pair, cost))
            })
            .collect();
        for (pair, cost) in confirmed {
            self.record(pair, cost);
        }
    }
}

fn neighborhood_distance(old: &Node<'_>, new: &Node<'_>, matches: &Matches) -> f64 {
    let mut shared = 0;
    let mut union = 0;
    for (old_links, new_links) in [
        (&old.incoming, &new.incoming),
        (&old.outgoing, &new.outgoing),
    ] {
        for &(label, id) in old_links {
            if let Some(&(target, _)) = matches.old.get(&id) {
                union += 1;
                shared += usize::from(new_links.contains(&(label, target)));
            }
        }
        union += new_links
            .iter()
            .filter(|&&(label, id)| {
                matches
                    .new
                    .get(&id)
                    .is_some_and(|&source| !old_links.contains(&(label, source)))
            })
            .count();
    }
    if union == 0 {
        0.5
    } else {
        1.0 - shared as f64 / union as f64
    }
}

fn block_cost(old: &Node<'_>, new: &Node<'_>, matches: &Matches) -> f64 {
    let instruction_distance = if old.tokens == new.tokens {
        0.0
    } else {
        normalized_edit_distance(&old.tokens, &new.tokens) as f64
            / (old.tokens.len() + new.tokens.len()) as f64
    };
    INSTRUCTION_WEIGHT * instruction_distance
        + POSITION_WEIGHT * old.position.distance(new.position)
        + NEIGHBOR_WEIGHT * neighborhood_distance(old, new, matches)
}

fn propagate(old: &Graph<'_>, new: &Graph<'_>, matches: &mut Matches, limit: f64) {
    while !matches.frontier.is_empty() {
        let frontier = std::mem::take(&mut matches.frontier);
        let mut proposals = BTreeSet::new();
        for (a, b) in frontier {
            let left = &old.nodes[&a];
            let right = &new.nodes[&b];
            // Keep the direction in the lookup, then match edge type and case exactly.
            for (old_links, new_links) in [
                (&left.incoming, &right.incoming),
                (&left.outgoing, &right.outgoing),
            ] {
                let from = unique(
                    old_links
                        .iter()
                        .copied()
                        .filter(|(_, id)| !matches.old.contains_key(id)),
                );
                let to = unique(
                    new_links
                        .iter()
                        .copied()
                        .filter(|(_, id)| !matches.new.contains_key(id)),
                );
                proposals.extend(shared(from, to));
            }
        }
        matches.unambiguous(proposals, old, new, limit);
    }
}

type RankedBlock = (PositionKey, usize, BlockId);

#[derive(Default)]
struct Recall<'a> {
    ordered: Vec<RankedBlock>,
    by_content: BTreeMap<u64, Vec<RankedBlock>>,
    by_opcode: BTreeMap<&'a str, Vec<RankedBlock>>,
    by_token: BTreeMap<&'a str, Vec<RankedBlock>>,
}

impl<'a> Recall<'a> {
    fn new(graph: &Graph<'a>, matches: &Matches) -> Self {
        let mut index = Self::default();
        index
            .ordered
            .extend(graph.nodes.iter().filter_map(|(&id, node)| {
                (!matches.new.contains_key(&id)).then_some((
                    node.position.key(),
                    node.layout_rank,
                    id,
                ))
            }));
        index.ordered.sort_unstable();
        for &item @ (_, _, id) in &index.ordered {
            let node = &graph.nodes[&id];
            index.by_content.entry(node.hash).or_default().push(item);
            if let Some(mnemonic) = node.mnemonic() {
                index.by_opcode.entry(mnemonic).or_default().push(item);
            }
            for &token in &node.tokens {
                let bucket = index.by_token.entry(token).or_default();
                if bucket.last() != Some(&item) {
                    bucket.push(item);
                }
            }
        }
        index
    }

    fn candidates(
        &self,
        node: &Node<'_>,
        projected_layout: usize,
        limit: usize,
    ) -> BTreeSet<BlockId> {
        if self.ordered.len() <= limit.saturating_mul(4) {
            return self.ordered.iter().map(|&(_, _, id)| id).collect();
        }
        let target = (node.position.key(), projected_layout);
        let content = self
            .by_content
            .get(&node.hash)
            .map_or(&[][..], Vec::as_slice);
        let opcode = node
            .mnemonic()
            .and_then(|opcode| self.by_opcode.get(opcode))
            .map_or(&[][..], Vec::as_slice);
        // A distinctive surviving instruction can recall a moved block even
        // when its full hash and layout have both changed.
        let token = node
            .tokens
            .iter()
            .filter_map(|token| self.by_token.get(token))
            .min_by_key(|bucket| bucket.len())
            .map_or(&[][..], Vec::as_slice);
        let mut candidates = BTreeSet::new();
        for group in [&self.ordered, content, opcode, token] {
            let center = group.partition_point(|&(position, rank, _)| (position, rank) < target);
            let start = center
                .saturating_sub(limit / 2)
                .min(group.len().saturating_sub(limit));
            candidates.extend(group[start..].iter().take(limit).map(|&(_, _, id)| id));
        }
        candidates
    }
}

fn claims(old: &Graph<'_>, new: &Graph<'_>, matches: &Matches, config: &DiffConfig) -> Vec<Claim> {
    if config.top_k == 0
        || matches.old.len() == old.nodes.len()
        || matches.new.len() == new.nodes.len()
    {
        return Vec::new();
    }
    let recall = Recall::new(new, matches);
    let mut claims = Vec::new();
    for (&id, node) in &old.nodes {
        if matches.old.contains_key(&id) {
            continue;
        }
        // Relative layout only breaks ties in the candidate shortlist. It is not a cost term.
        let projected_layout = node.layout_rank.saturating_mul(new.nodes.len()) / old.nodes.len();
        let mut candidates: Vec<_> = recall
            .candidates(node, projected_layout, config.top_k)
            .into_iter()
            .map(|other| Claim {
                old: id,
                new: other,
                cost: block_cost(node, &new.nodes[&other], matches),
            })
            .collect();
        candidates.sort_unstable_by(|left, right| {
            left.cost.total_cmp(&right.cost).then_with(|| {
                let rank = |claim: &Claim| {
                    (
                        new.nodes[&claim.new].layout_rank.abs_diff(projected_layout),
                        claim.new,
                    )
                };
                rank(left).cmp(&rank(right))
            })
        });
        claims.extend(candidates.into_iter().take(config.top_k));
    }
    claims
}

pub(crate) fn match_blocks(
    old: &Prepared<'_>,
    new: &Prepared<'_>,
    config: &DiffConfig,
) -> BlockMatches {
    let mut matches = Matches::default();
    let old_graph = Graph::new(old);
    let new_graph = Graph::new(new);
    if let Some(pair @ (entry, target)) = old_graph.entry.zip(new_graph.entry) {
        let cost = block_cost(
            &old_graph.nodes[&entry],
            &new_graph.nodes[&target],
            &matches,
        );
        matches.record(pair, cost);
    }
    let hashes = shared(old_graph.hashes(), new_graph.hashes())
        .filter(|&(a, b)| old_graph.nodes[&a].tokens == new_graph.nodes[&b].tokens);
    matches.unambiguous(hashes, &old_graph, &new_graph, f64::INFINITY);
    let limit = 2.0 * config.deletion_cost;
    matches.unambiguous(
        shared(references(old), references(new)),
        &old_graph,
        &new_graph,
        limit,
    );
    propagate(&old_graph, &new_graph, &mut matches, limit);
    let remaining = claims(&old_graph, &new_graph, &matches, config);
    for claim in assign(remaining, config.deletion_cost) {
        matches.old.insert(claim.old, (claim.new, claim.cost));
    }
    matches.old
}

#[cfg(test)]
mod tests {
    use plx::{Block, Edge, FuncId, FunctionDetail, FunctionInfo, Instruction, Reference};

    use super::*;
    use crate::{CalleeMap, prepare::prepare};

    fn function(bodies: &[(i64, &[&str])], edges: &[(i64, i64, &str, i64)]) -> FunctionDetail {
        let owner = FuncId(1);
        let mut blocks = Vec::new();
        let mut instructions = Vec::new();
        for (index, &(id, tokens)) in bodies.iter().enumerate() {
            let start_rva = (index * 16) as i64;
            blocks.push(Block {
                id,
                function_id: owner,
                start_rva,
                end_rva: start_rva + tokens.len() as i64,
                n_insns: tokens.len() as i64,
                flags: 0,
            });
            instructions.extend(tokens.iter().enumerate().map(|(index, token)| Instruction {
                block_id: id,
                idx: index as i64,
                rva: start_rva + index as i64,
                bytes: vec![0x90],
                mnemonic: token.split_ascii_whitespace().next().unwrap().into(),
                operands: String::new(),
                norm: (*token).into(),
            }));
        }
        FunctionDetail {
            function: FunctionInfo {
                id: owner,
                entry_rva: 0,
                name: None,
                name_source: "inferred".into(),
                demangled: None,
                size: blocks.last().map_or(0, |block| block.end_rva),
                n_blocks: blocks.len() as i64,
                n_insns: instructions.len() as i64,
                flags: 0,
            },
            chunks: vec![],
            blocks,
            instructions,
            edges: edges
                .iter()
                .map(|&(src_block, dst_block, kind, case_idx)| Edge {
                    src_block,
                    dst_block,
                    kind: kind.to_owned(),
                    case_idx,
                })
                .collect(),
            calls: vec![],
            references: vec![],
            ir_summary: None,
            tags: vec![],
        }
    }

    fn anchor_pairs(old: &FunctionDetail, new: &FunctionDetail) -> Vec<Pair> {
        let (old, new) = prepare(old, new, &CalleeMap::default().lookup());
        let config = DiffConfig {
            top_k: 0,
            ..DiffConfig::default()
        };
        match_blocks(&old, &new, &config)
            .into_iter()
            .map(|(a, (b, _))| (a, b))
            .collect()
    }

    #[test]
    fn propagates_shared_switch_cases_across_reordered_duplicate_blocks() {
        let old = function(
            &[(1, &["jmp bb:1"]), (2, &["ret"]), (3, &["ret"])],
            &[(1, 2, "switch", 0), (1, 3, "switch", 1)],
        );
        let new = function(
            &[(10, &["jmp bb:2"]), (20, &["ret"]), (30, &["ret"])],
            &[(10, 20, "switch", 1), (10, 30, "switch", 0)],
        );
        assert_eq!(anchor_pairs(&old, &new), [(1, 10), (2, 30), (3, 20)]);
    }

    #[test]
    fn unique_references_anchor_changed_blocks_across_layout() {
        let mut old = function(
            &[
                (1, &["ret"]),
                (2, &["mov eax 0x10", "ret"]),
                (3, &["mov eax 0x10", "ret"]),
            ],
            &[],
        );
        let mut new = function(
            &[
                (10, &["ret"]),
                (20, &["mov eax 0x20", "ret"]),
                (30, &["mov eax 0x20", "ret"]),
            ],
            &[],
        );
        for (detail, order) in [
            (&mut old, [(2, "left"), (3, "right")]),
            (&mut new, [(20, "right"), (30, "left")]),
        ] {
            detail.references = order
                .into_iter()
                .map(|(id, value)| Reference {
                    function_id: detail.function.id,
                    block_id: id,
                    insn_rva: detail
                        .blocks
                        .iter()
                        .find(|block| block.id == id)
                        .unwrap()
                        .start_rva,
                    kind: "string".into(),
                    value: value.into(),
                })
                .collect();
        }
        assert_eq!(anchor_pairs(&old, &new), [(1, 10), (2, 30), (3, 20)]);
    }

    #[test]
    fn common_edge_does_not_force_entirely_different_blocks_to_match() {
        let old = function(
            &[(1, &["jmp bb:1"]), (2, &["mov eax 0x15"])],
            &[(1, 2, "jump", -1)],
        );
        let new = function(
            &[(10, &["jmp bb:1"]), (20, &["cmp ecx 0x20"])],
            &[(10, 20, "jump", -1)],
        );
        let (old, new) = prepare(&old, &new, &CalleeMap::default().lookup());
        let pairs = match_blocks(&old, &new, &DiffConfig::default());
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[&1].0, 10);
    }

    #[test]
    fn sparse_claims_cover_each_layout_tie_and_keep_top_k() {
        let old_bodies: Vec<(i64, &[&str])> = (1..=64)
            .map(|id| (id, &["mov eax 0x10", "ret"][..]))
            .collect();
        let new_bodies: Vec<(i64, &[&str])> = (101..=164)
            .map(|id| (id, &["mov eax 0x20", "ret"][..]))
            .collect();
        let old = function(&old_bodies, &[]);
        let new = function(&new_bodies, &[]);
        let (old, new) = prepare(&old, &new, &CalleeMap::default().lookup());
        let old = Graph::new(&old);
        let new = Graph::new(&new);
        let result = claims(
            &old,
            &new,
            &Matches::default(),
            &DiffConfig {
                top_k: 3,
                ..DiffConfig::default()
            },
        );
        assert_eq!(result.len(), 64 * 3);
        assert!((1..=64).all(|id| {
            result
                .iter()
                .any(|claim| claim.old == id && claim.new == id + 100)
        }));
    }

    #[test]
    fn sparse_recall_finds_a_changed_block_by_surviving_content_after_reordering() {
        let markers: Vec<_> = (1..=64).map(|id| format!("mov eax 0x{id:x}")).collect();
        let old_tokens: Vec<_> = markers
            .iter()
            .map(|mark| [mark.as_str(), "add ebx 0x10", "ret"])
            .collect();
        let new_tokens: Vec<_> = markers
            .iter()
            .map(|mark| [mark.as_str(), "add ebx 0x20", "ret"])
            .collect();
        let old_bodies: Vec<_> = (1..=64)
            .zip(old_tokens.iter().map(|tokens| &tokens[..]))
            .collect();
        let mut new_bodies: Vec<_> = (101..=164)
            .zip(new_tokens.iter().map(|tokens| &tokens[..]))
            .collect();
        new_bodies.reverse();
        let old = function(&old_bodies, &[]);
        let new = function(&new_bodies, &[]);
        let (old, new) = prepare(&old, &new, &CalleeMap::default().lookup());
        let old = Graph::new(&old);
        let new = Graph::new(&new);
        let result = claims(
            &old,
            &new,
            &Matches::default(),
            &DiffConfig {
                top_k: 1,
                ..DiffConfig::default()
            },
        );
        assert_eq!(result.len(), 64);
        assert!(result.iter().all(|claim| claim.new == claim.old + 100));
    }
}
