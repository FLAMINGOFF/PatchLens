//! GumTree-style differencing over saved pseudocode trees.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use plx::AstNode;
use similar::{Algorithm, DiffTag, capture_diff_slices};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AstEditKind {
    Insert,
    Delete,
    Update,
    Move,
}

impl AstEditKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Delete => "delete",
            Self::Update => "update",
            Self::Move => "move",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AstEditEndpoint {
    pub kind: String,
    pub label: Option<String>,
    pub parent: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AstEditDetail {
    pub old: Option<AstEditEndpoint>,
    pub new: Option<AstEditEndpoint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AstEdit {
    pub op: AstEditKind,
    pub old_node: Option<i64>,
    pub new_node: Option<i64>,
    pub old_line: Option<i64>,
    pub new_line: Option<i64>,
    pub detail: AstEditDetail,
}

/// Derive edits from two forests with stable preorder IDs, ignoring layout-only
/// leaves and consistent local-variable renames. Invalid trees have no script.
pub fn diff_ast(old: &[AstNode], new: &[AstNode]) -> Vec<AstEdit> {
    let (Some(old), Some(new)) = (Tree::read(old), Tree::read(new)) else {
        return Vec::new();
    };
    let mut matching = Matching::new(old.nodes.len(), new.nodes.len());
    exact_subtrees(&old, &new, &mut matching);
    if let ([left], [right]) = (old.roots.as_slice(), new.roots.as_slice())
        && kind(old.nodes[*left]) == kind(new.nodes[*right])
        && matching.available(*left, *right)
    {
        matching.bind(*left, *right);
    }
    containers(&old, &new, &mut matching);
    refine(&old, &new, &mut matching);
    for (left, right) in matching.old.iter().enumerate() {
        if let Some(right) = right
            && let Some((before, after)) = variables(old.nodes[left], new.nodes[*right])
        {
            matching.alpha.observe(before, after);
        }
    }
    script(&old, &new, &matching)
}

struct Tree<'a> {
    nodes: Vec<&'a AstNode>,
    parents: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    roots: Vec<usize>,
    ends: Vec<usize>,
}

impl<'a> Tree<'a> {
    fn read(source: &'a [AstNode]) -> Option<Self> {
        let referenced: BTreeSet<_> = source.iter().filter_map(|node| node.parent).collect();
        let mut nodes: Vec<_> = source.iter().collect();
        nodes.sort_by_key(|node| node.id);
        if nodes.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return None;
        }
        nodes.retain(|node| {
            !matches!(
                (node.kind.as_str(), node.label.as_deref()),
                ("line_break", _) | ("syntax", None)
            ) || referenced.contains(&node.id)
        });

        let mut positions = BTreeMap::new();
        let mut parents = Vec::with_capacity(nodes.len());
        let mut children = vec![Vec::new(); nodes.len()];
        let mut roots = Vec::new();
        for (index, node) in nodes.iter().enumerate() {
            let parent = if let Some(parent) = node.parent {
                let parent: usize = *positions.get(&parent)?;
                children[parent].push(index);
                Some(parent)
            } else {
                roots.push(index);
                None
            };
            positions.insert(node.id, index);
            parents.push(parent);
        }

        let mut ends = vec![0; nodes.len()];
        for index in (0..nodes.len()).rev() {
            let mut end = index + 1;
            for &child in &children[index] {
                if child != end {
                    return None;
                }
                end = ends[child];
            }
            ends[index] = end;
        }
        Some(Self {
            nodes,
            parents,
            children,
            roots,
            ends,
        })
    }
}

fn kind(node: &AstNode) -> &str {
    match (node.kind.as_str(), node.label.as_deref()) {
        (
            "operator",
            Some(
                label @ ("if" | "else" | "while" | "for" | "switch" | "return" | "break"
                | "continue" | "goto"),
            ),
        ) => label,
        (name, _) => name,
    }
}

fn variables<'a>(old: &'a AstNode, new: &'a AstNode) -> Option<(&'a str, &'a str)> {
    if old.kind == "var" && new.kind == "var" {
        Some((old.label.as_deref()?, new.label.as_deref()?))
    } else {
        None
    }
}

#[derive(Default)]
struct Alpha<'a> {
    old: BTreeMap<&'a str, &'a str>,
    new: BTreeMap<&'a str, &'a str>,
}

impl<'a> Alpha<'a> {
    fn compatible(&self, old: &str, new: &str) -> bool {
        self.old.get(old).is_none_or(|label| *label == new)
            && self.new.get(new).is_none_or(|label| *label == old)
    }

    fn observe(&mut self, old: &'a str, new: &'a str) -> bool {
        if !self.compatible(old, new) {
            return false;
        }
        self.old.insert(old, new);
        self.new.insert(new, old);
        true
    }
}

struct Matching<'a> {
    old: Vec<Option<usize>>,
    new: Vec<Option<usize>>,
    alpha: Alpha<'a>,
}

impl Matching<'_> {
    fn new(old: usize, new: usize) -> Self {
        Self {
            old: vec![None; old],
            new: vec![None; new],
            alpha: Alpha::default(),
        }
    }

    fn available(&self, old: usize, new: usize) -> bool {
        self.old[old].is_none() && self.new[new].is_none()
    }

    fn bind(&mut self, old: usize, new: usize) {
        debug_assert!(self.available(old, new));
        self.old[old] = Some(new);
        self.new[new] = Some(old);
    }
}

type Shape<'a> = (&'a str, Option<&'a str>, Vec<usize>);

fn shapes<'a>(
    tree: &Tree<'a>,
    index: &mut BTreeMap<Shape<'a>, usize>,
    label: impl Fn(&'a AstNode) -> Option<&'a str>,
) -> Vec<usize> {
    let mut shapes = vec![0; tree.nodes.len()];
    for (position, node) in tree.nodes.iter().enumerate().rev() {
        let descendants = tree.children[position]
            .iter()
            .map(|&child| shapes[child])
            .collect();
        let token = (kind(node), label(node), descendants);
        let next_id = index.len();
        shapes[position] = *index.entry(token).or_insert(next_id);
    }
    shapes
}

fn shape_label(node: &AstNode) -> Option<&str> {
    if node.kind == "var" {
        None
    } else {
        node.label.as_deref()
    }
}

fn exact_subtrees<'a>(old: &Tree<'a>, new: &Tree<'a>, matching: &mut Matching<'a>) {
    let mut shapes_index = BTreeMap::new();
    let old_shapes = shapes(old, &mut shapes_index, shape_label);
    let new_shapes = shapes(new, &mut shapes_index, shape_label);
    let mut groups = vec![(Vec::new(), Vec::new()); shapes_index.len()];
    for (index, key) in old_shapes.into_iter().enumerate() {
        if !old.children[index].is_empty() {
            groups[key].0.push(index);
        }
    }
    for (index, key) in new_shapes.into_iter().enumerate() {
        if !new.children[index].is_empty() {
            groups[key].1.push(index);
        }
    }
    groups.retain(|(left, right)| !left.is_empty() && !right.is_empty());
    groups.sort_by_key(|(left, _)| {
        let start = left[0];
        // Parameter bindings take precedence over their uses in a larger body.
        (
            kind(old.nodes[start]) != "prototype",
            Reverse(old.ends[start] - start),
            start,
        )
    });

    for (left, right) in groups {
        let mut left = left
            .into_iter()
            .filter(|&node| matching.old[node].is_none());
        let mut right = right
            .into_iter()
            .filter(|&node| matching.new[node].is_none());
        // Repeated subtrees are resolved later within their matched containers.
        if let (Some(left), Some(right), None, None) =
            (left.next(), right.next(), left.next(), right.next())
        {
            match_subtree(old, new, matching, left, right);
        }
    }
}

fn match_subtree<'a>(
    old: &Tree<'a>,
    new: &Tree<'a>,
    matching: &mut Matching<'a>,
    left: usize,
    right: usize,
) {
    let pairs = (left..old.ends[left]).zip(right..new.ends[right]);
    let mut pending = Alpha::default();
    for (left, right) in pairs.clone() {
        if matching.old[left] == Some(right) {
            continue;
        }
        if !matching.available(left, right) {
            return;
        }
        let (before, after) = (old.nodes[left], new.nodes[right]);
        if let Some((before, after)) = variables(before, after) {
            if !matching.alpha.compatible(before, after) || !pending.observe(before, after) {
                return;
            }
        } else if before.kind == "var" && before.label != after.label {
            return;
        }
    }
    for (left, right) in pairs {
        if matching.available(left, right) {
            matching.bind(left, right);
        }
    }
    matching.alpha.old.extend(pending.old);
    matching.alpha.new.extend(pending.new);
}

/// Recover changed containers by the overlap of their anchored descendants.
fn containers(old: &Tree<'_>, new: &Tree<'_>, matching: &mut Matching<'_>) {
    let anchors: Vec<_> = matching
        .old
        .iter()
        .enumerate()
        .filter_map(|(old, new)| new.map(|new| (old, new)))
        .collect();
    for left in (0..old.nodes.len()).rev() {
        if matching.old[left].is_some() || old.children[left].is_empty() {
            continue;
        }
        let begin = anchors.partition_point(|&(node, _)| node <= left);
        let end = anchors.partition_point(|&(node, _)| node < old.ends[left]);
        let left_kind = kind(old.nodes[left]);
        let mut votes = BTreeMap::<usize, u128>::new();
        for &(_, anchor) in &anchors[begin..end] {
            let mut ancestor = new.parents[anchor];
            while let Some(right) = ancestor {
                if matching.new[right].is_none() && kind(new.nodes[right]) == left_kind {
                    *votes.entry(right).or_default() += 1;
                }
                ancestor = new.parents[right];
            }
        }
        let parent = old.parents[left].and_then(|parent| matching.old[parent]);
        let denominator =
            |right| (old.ends[left] - left - 1) as u128 + (new.ends[right] - right - 1) as u128;
        let same_parent =
            |right: usize| parent.is_some_and(|parent| new.parents[right] == Some(parent));
        let winner = votes
            .into_iter()
            .filter(|&(right, common)| 4 * common >= denominator(right))
            .max_by(|&(a, x), &(b, y)| {
                same_parent(a)
                    .cmp(&same_parent(b))
                    .then_with(|| (x * denominator(b)).cmp(&(y * denominator(a))))
                    .then_with(|| x.cmp(&y))
                    .then_with(|| b.cmp(&a))
            });
        if let Some((right, _)) = winner {
            matching.bind(left, right);
        }
    }
}

fn refine<'a>(old: &Tree<'a>, new: &Tree<'a>, matching: &mut Matching<'a>) {
    let mut index = BTreeMap::new();
    let old_shapes = shapes(old, &mut index, |node| {
        node.label.as_deref().map(|label| {
            if node.kind == "var" {
                matching.alpha.old.get(label).copied().unwrap_or(label)
            } else {
                label
            }
        })
    });
    let new_shapes = shapes(new, &mut index, |node| node.label.as_deref());
    refine_siblings(
        (&old.roots, &new.roots),
        (old, new),
        (&old_shapes, &new_shapes),
        matching,
    );
    for left in 0..old.nodes.len() {
        if let Some(right) = matching.old[left] {
            refine_siblings(
                (&old.children[left], &new.children[right]),
                (old, new),
                (&old_shapes, &new_shapes),
                matching,
            );
        }
    }
}

fn refine_siblings(
    siblings: (&[usize], &[usize]),
    trees: (&Tree<'_>, &Tree<'_>),
    shapes: (&[usize], &[usize]),
    matching: &mut Matching<'_>,
) {
    let (old, new) = siblings;
    if old.is_empty() || new.is_empty() {
        return;
    }
    let paired = sibling_pairs(old, new, matching);
    let anchors = increasing(&paired);
    let mut start = (0, 0);
    for (left, right) in anchors
        .into_iter()
        .map(|index| paired[index])
        .chain(std::iter::once((old.len(), new.len())))
    {
        let unmatched_old: Vec<_> = old[start.0..left]
            .iter()
            .copied()
            .filter(|&node| matching.old[node].is_none())
            .collect();
        let unmatched_new: Vec<_> = new[start.1..right]
            .iter()
            .copied()
            .filter(|&node| matching.new[node].is_none())
            .collect();
        align_gap(&unmatched_old, &unmatched_new, trees, shapes, matching);
        start = (left + 1, right + 1);
    }
}

fn align_gap(
    old: &[usize],
    new: &[usize],
    trees: (&Tree<'_>, &Tree<'_>),
    shapes: (&[usize], &[usize]),
    matching: &mut Matching<'_>,
) {
    if old.len() == new.len()
        && old
            .iter()
            .zip(new)
            .all(|(&left, &right)| kind(trees.0.nodes[left]) == kind(trees.1.nodes[right]))
    {
        // Known sibling anchors bound this region. Keep corresponding operand
        // positions when its grammar is intact, even if their labels changed.
        for (&left, &right) in old.iter().zip(new) {
            matching.bind(left, right);
        }
        return;
    }
    let a: Vec<_> = old.iter().map(|&node| shapes.0[node]).collect();
    let b: Vec<_> = new.iter().map(|&node| shapes.1[node]).collect();
    for exact in capture_diff_slices(Algorithm::Myers, &a, &b) {
        let (tag, left, right) = exact.as_tag_tuple();
        let (left, right) = (&old[left], &new[right]);
        if tag == DiffTag::Equal {
            for (&left, &right) in left.iter().zip(right) {
                matching.bind(left, right);
            }
        } else if tag == DiffTag::Replace {
            let a: Vec<_> = left.iter().map(|&node| kind(trees.0.nodes[node])).collect();
            let b: Vec<_> = right
                .iter()
                .map(|&node| kind(trees.1.nodes[node]))
                .collect();
            for op in capture_diff_slices(Algorithm::Myers, &a, &b) {
                let (tag, aa, bb) = op.as_tag_tuple();
                if tag == DiffTag::Equal {
                    for (&left, &right) in left[aa].iter().zip(&right[bb]) {
                        matching.bind(left, right);
                    }
                }
            }
        }
    }
}

fn sibling_pairs(old: &[usize], new: &[usize], matching: &Matching<'_>) -> Vec<(usize, usize)> {
    old.iter()
        .enumerate()
        .filter_map(|(index, &node)| {
            let target = matching.old[node]?;
            Some((index, new.binary_search(&target).ok()?))
        })
        .collect()
}

/// Find a deterministic longest increasing subsequence of destination indices.
fn increasing(pairs: &[(usize, usize)]) -> Vec<usize> {
    let mut tails: Vec<usize> = Vec::new();
    let mut previous = vec![None; pairs.len()];
    for (index, &(_, right)) in pairs.iter().enumerate() {
        let slot = tails.partition_point(|&prior| pairs[prior].1 < right);
        previous[index] = slot.checked_sub(1).map(|prior| tails[prior]);
        if slot == tails.len() {
            tails.push(index);
        } else {
            tails[slot] = index;
        }
    }
    let mut reverse = Vec::new();
    let mut next = tails.last().copied();
    while let Some(index) = next {
        reverse.push(index);
        next = previous[index];
    }
    reverse.reverse();
    reverse
}

fn ordered(old: &Tree<'_>, new: &Tree<'_>, matching: &Matching<'_>) -> BTreeSet<usize> {
    let mut ordered = BTreeSet::new();
    let containers = matching.old.iter().enumerate().filter_map(|(left, right)| {
        Some((
            old.children[left].as_slice(),
            new.children[(*right)?].as_slice(),
        ))
    });
    for (left, right) in
        std::iter::once((old.roots.as_slice(), new.roots.as_slice())).chain(containers)
    {
        let pairs = sibling_pairs(left, right, matching);
        ordered.extend(
            increasing(&pairs)
                .into_iter()
                .map(|index| left[pairs[index].0]),
        );
    }
    ordered
}

fn script(old: &Tree<'_>, new: &Tree<'_>, matching: &Matching<'_>) -> Vec<AstEdit> {
    let ordered = ordered(old, new, matching);
    let mut edits = Vec::new();
    for (right, &after) in new.nodes.iter().enumerate() {
        if let Some(left) = matching.new[right] {
            let before = old.nodes[left];
            if !ordered.contains(&left) {
                edits.push(edit(AstEditKind::Move, Some(before), Some(after)));
            }
            let same = if let Some((a, b)) = variables(before, after) {
                matching.alpha.old.get(a) == Some(&b)
            } else {
                before.label == after.label
            };
            if !same {
                edits.push(edit(AstEditKind::Update, Some(before), Some(after)));
            }
        } else {
            edits.push(edit(AstEditKind::Insert, None, Some(after)));
        }
    }
    for (index, node) in old.nodes.iter().enumerate().rev() {
        if matching.old[index].is_none() {
            edits.push(edit(AstEditKind::Delete, Some(node), None));
        }
    }
    edits
}

fn edit(op: AstEditKind, old: Option<&AstNode>, new: Option<&AstNode>) -> AstEdit {
    fn endpoint(node: &AstNode) -> AstEditEndpoint {
        AstEditEndpoint {
            kind: kind(node).into(),
            label: node.label.clone(),
            parent: node.parent,
        }
    }
    AstEdit {
        op,
        old_node: old.map(|node| node.id),
        new_node: new.map(|node| node.id),
        old_line: old.and_then(|node| node.line),
        new_line: new.and_then(|node| node.line),
        detail: AstEditDetail {
            old: old.map(endpoint),
            new: new.map(endpoint),
        },
    }
}

#[cfg(test)]
mod tests;
