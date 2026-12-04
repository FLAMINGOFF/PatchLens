//! Structural measurements of directed control-flow and call graphs.

use std::collections::{BTreeMap, VecDeque};

use petgraph::Direction::{Incoming, Outgoing};
use petgraph::algo::{connected_components, kosaraju_scc};
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use plx::{CallGraph, FunctionDetail};
use xxhash_rust::xxh3::Xxh3;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GraphFeatures {
    pub blocks: usize,
    pub edges: usize,
    pub cyclomatic: usize,
    /// Number of strongly connected regions containing a directed cycle.
    pub loops: usize,
    pub md_index: f64,
    pub wl_hash: u64,
}

pub(crate) fn graph_features(
    detail: &FunctionDetail,
    labels: &BTreeMap<i64, u64>,
    rounds: usize,
) -> GraphFeatures {
    let mut graph = DiGraph::with_capacity(detail.blocks.len(), detail.edges.len());
    let indices: BTreeMap<_, _> = detail
        .blocks
        .iter()
        .map(|block| {
            let label = labels.get(&block.id).copied().unwrap_or_default();
            (block.id, graph.add_node(label))
        })
        .collect();
    for edge in &detail.edges {
        if let (Some(&source), Some(&target)) =
            (indices.get(&edge.src_block), indices.get(&edge.dst_block))
        {
            let mut label = Xxh3::new();
            label.update(&edge.case_idx.to_le_bytes());
            label.update(edge.kind.as_bytes());
            graph.add_edge(source, target, label.digest());
        }
    }

    let blocks = graph.node_count();
    let edges = graph.edge_count();
    let components = kosaraju_scc(&graph);
    let loops = components
        .iter()
        .filter(|nodes| nodes.len() > 1 || graph.contains_edge(nodes[0], nodes[0]))
        .count();
    GraphFeatures {
        blocks,
        edges,
        cyclomatic: edges + 2 * connected_components(&graph) - blocks,
        loops,
        md_index: md_index(&graph, &components),
        wl_hash: wl_hash(&graph, rounds),
    }
}

pub(crate) fn call_graph_md_index(calls: &CallGraph) -> f64 {
    let mut graph = DiGraph::with_capacity(calls.function_ids.len(), calls.calls.len());
    let nodes: BTreeMap<_, _> = calls
        .function_ids
        .iter()
        .map(|id| (*id, graph.add_node(())))
        .collect();
    for call in &calls.calls {
        if call.callee_ext.is_none()
            && let Some(callee) = call.callee_id
            && let (Some(&source), Some(&target)) = (nodes.get(&call.caller_id), nodes.get(&callee))
        {
            graph.add_edge(source, target, ());
        }
    }
    md_index(&graph, &kosaraju_scc(&graph))
}

fn component_depths<N, E>(graph: &DiGraph<N, E>, components: &[Vec<NodeIndex>]) -> Vec<usize> {
    let mut component_for = vec![0; graph.node_count()];
    for (component, nodes) in components.iter().enumerate() {
        for node in nodes {
            component_for[node.index()] = component;
        }
    }

    let mut successors = vec![Vec::new(); components.len()];
    let mut has_incoming_edge = vec![false; components.len()];
    for edge in graph.edge_references() {
        let source = component_for[edge.source().index()];
        let target = component_for[edge.target().index()];
        if source != target {
            successors[source].push(target);
            has_incoming_edge[target] = true;
        }
    }

    // A multi-source BFS gives shortest depth on the condensation DAG. All
    // vertices in a recursive component receive the same structural depth.
    let mut depths = vec![usize::MAX; components.len()];
    let mut queue = VecDeque::new();
    for (component, has_incoming_edge) in has_incoming_edge.into_iter().enumerate() {
        if !has_incoming_edge {
            depths[component] = 0;
            queue.push_back(component);
        }
    }
    while let Some(source) = queue.pop_front() {
        for &target in &successors[source] {
            if depths[target] == usize::MAX {
                depths[target] = depths[source] + 1;
                queue.push_back(target);
            }
        }
    }
    component_for.into_iter().map(|id| depths[id]).collect()
}

fn md_index<N, E>(graph: &DiGraph<N, E>, components: &[Vec<NodeIndex>]) -> f64 {
    if graph.edge_count() == 0 {
        return 0.0;
    }
    let depths = component_depths(graph, components);
    let degrees: Vec<_> = graph
        .node_indices()
        .map(|node| {
            (
                graph.edges_directed(node, Incoming).count() as f64,
                graph.edges_directed(node, Outgoing).count() as f64,
            )
        })
        .collect();
    // BinDiff's graph MD-index weights the degrees and depths of each edge's
    // endpoints using square roots of distinct primes.
    let [
        w_in_src,
        w_out_src,
        w_in_dst,
        w_out_dst,
        w_src_depth,
        w_dst_depth,
    ] = [2.0_f64, 3.0, 5.0, 7.0, 11.0, 13.0].map(f64::sqrt);
    let mut terms: Vec<_> = graph
        .edge_references()
        .map(|edge| {
            let source = edge.source().index();
            let target = edge.target().index();
            let (in_src, out_src) = degrees[source];
            let (in_dst, out_dst) = degrees[target];
            1.0 / (w_in_src * in_src
                + w_out_src * out_src
                + w_in_dst * in_dst
                + w_out_dst * out_dst
                + w_src_depth * depths[source] as f64
                + w_dst_depth * depths[target] as f64)
        })
        .collect();
    // Fixed summand order prevents renumbering from changing float rounding.
    terms.sort_unstable_by(f64::total_cmp);
    terms.into_iter().sum()
}

fn wl_hash(graph: &DiGraph<u64, u64>, rounds: usize) -> u64 {
    let mut colors: Vec<_> = graph.node_weights().copied().collect();
    let mut next = Vec::with_capacity(colors.len());
    let mut neighbors = Vec::new();
    for _ in 0..rounds {
        for node in graph.node_indices() {
            neighbors.extend(
                graph
                    .edges_directed(node, Incoming)
                    .map(|edge| (0_u8, *edge.weight(), colors[edge.source().index()])),
            );
            neighbors.extend(
                graph
                    .edges_directed(node, Outgoing)
                    .map(|edge| (1_u8, *edge.weight(), colors[edge.target().index()])),
            );
            neighbors.sort_unstable();
            let mut color = Xxh3::new();
            color.update(&colors[node.index()].to_le_bytes());
            for (direction, label, neighbor) in neighbors.drain(..) {
                color.update(&[direction]);
                color.update(&label.to_le_bytes());
                color.update(&neighbor.to_le_bytes());
            }
            next.push(color.digest());
        }
        std::mem::swap(&mut colors, &mut next);
        next.clear();
    }
    colors.sort_unstable();
    let mut hash = Xxh3::new();
    hash.update(b"patchlens-cfg-wl-v1");
    hash.update(&(graph.edge_count() as u64).to_le_bytes());
    for color in colors {
        hash.update(&color.to_le_bytes());
    }
    hash.digest()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plx::{Block, Call, Edge, FuncId, FunctionInfo};
    use proptest::prelude::*;

    fn cfg(nodes: &[i64], edges: &[(i64, i64, &str, i64)]) -> FunctionDetail {
        FunctionDetail {
            function: FunctionInfo {
                id: FuncId(1),
                entry_rva: 0,
                name: None,
                name_source: "inferred".to_owned(),
                demangled: None,
                size: nodes.len() as i64,
                n_blocks: nodes.len() as i64,
                n_insns: 0,
                flags: 0,
            },
            chunks: Vec::new(),
            blocks: nodes
                .iter()
                .enumerate()
                .map(|(position, &id)| Block {
                    id,
                    function_id: FuncId(1),
                    start_rva: position as i64,
                    end_rva: position as i64 + 1,
                    n_insns: 0,
                    flags: 0,
                })
                .collect(),
            instructions: Vec::new(),
            edges: edges
                .iter()
                .map(|&(src_block, dst_block, kind, case_idx)| Edge {
                    src_block,
                    dst_block,
                    kind: kind.to_owned(),
                    case_idx,
                })
                .collect(),
            calls: Vec::new(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn directed_chain_matches_hand_calculated_md_index() {
        let detail = cfg(
            &[10, 20, 30],
            &[(10, 20, "fallthrough", -1), (20, 30, "jump", -1)],
        );
        let features = graph_features(&detail, &BTreeMap::new(), 2);
        assert_eq!(
            (
                features.blocks,
                features.edges,
                features.cyclomatic,
                features.loops
            ),
            (3, 2, 1, 0)
        );
        let first = (3.0_f64.sqrt() + 5.0_f64.sqrt() + 7.0_f64.sqrt() + 13.0_f64.sqrt()).recip();
        let second = (2.0_f64.sqrt()
            + 3.0_f64.sqrt()
            + 5.0_f64.sqrt()
            + 11.0_f64.sqrt()
            + 2.0 * 13.0_f64.sqrt())
        .recip();
        assert!((features.md_index - (first + second)).abs() < 1e-12);
    }

    #[test]
    fn cyclic_and_disconnected_regions_count_and_have_stable_depth() {
        let detail = cfg(
            &[1, 2, 3, 4],
            &[
                (1, 2, "jump", -1),
                (2, 1, "true", -1),
                (2, 3, "false", -1),
                (4, 4, "jump", -1),
            ],
        );
        let features = graph_features(&detail, &BTreeMap::new(), 2);
        assert_eq!(
            (
                features.blocks,
                features.edges,
                features.cyclomatic,
                features.loops
            ),
            (4, 4, 4, 2)
        );
        let (a, b, c, d, depth) = (
            2.0_f64.sqrt(),
            3.0_f64.sqrt(),
            5.0_f64.sqrt(),
            7.0_f64.sqrt(),
            13.0_f64.sqrt(),
        );
        // The edge from the two-vertex SCC to node 3 increases the depth.
        let expected = 1.0 / (a + b + c + 2.0 * d)
            + 1.0 / (a + 2.0 * b + c + d)
            + 1.0 / (a + 2.0 * b + c + depth)
            + 1.0 / (a + b + c + d);
        assert!((features.md_index - expected).abs() < 1e-12);
    }

    #[test]
    fn empty_cfg_has_zero_structural_counts() {
        let features = graph_features(&cfg(&[], &[]), &BTreeMap::new(), 2);
        assert_eq!(features.blocks, 0);
        assert_eq!(features.edges, 0);
        assert_eq!(features.cyclomatic, 0);
        assert_eq!(features.loops, 0);
        assert_eq!(features.md_index, 0.0);
    }

    #[test]
    fn wl_distinguishes_direction_names_and_switch_indices() {
        let labels = BTreeMap::from([(11, 0x1c), (22, 0x2c)]);
        let hash = |edge| graph_features(&cfg(&[11, 22], &[edge]), &labels, 2).wl_hash;
        let original = hash((11, 22, "switch", 0));
        assert_ne!(original, hash((22, 11, "switch", 0)));
        assert_ne!(original, hash((11, 22, "jump", -1)));
        assert_ne!(original, hash((11, 22, "switch", 1)));
    }

    #[test]
    fn call_graph_md_index_excludes_external_and_unresolved_calls() {
        let call = |site_index, callee_id, callee_ext| Call {
            caller_id: FuncId(1),
            site_index,
            site_rva: site_index,
            callee_id,
            callee_ext,
            kind: "direct".to_owned(),
        };
        let calls = CallGraph {
            function_ids: vec![FuncId(1), FuncId(2), FuncId(3)],
            calls: vec![
                call(0, Some(FuncId(2)), None),
                call(1, None, Some("example.dll!outside".to_owned())),
                call(2, None, None),
            ],
        };
        let expected = (3.0_f64.sqrt() + 5.0_f64.sqrt() + 13.0_f64.sqrt()).recip();
        assert!((call_graph_md_index(&calls) - expected).abs() < 1e-12);
    }

    proptest! {
        #[test]
        fn isomorphic_cfg_ids_and_iteration_order_do_not_matter(
            edges in prop::collection::vec((0usize..6, 0usize..6, 0u8..3, 0i64..5), 0..32),
            labels in prop::array::uniform6(any::<u64>()),
            priorities in prop::array::uniform6(any::<u16>()),
            rounds in 0usize..5,
        ) {
            let mut order = [0, 1, 2, 3, 4, 5];
            order.sort_unstable_by_key(|&index| (priorities[index], index));
            let original_ids = [1, 2, 3, 4, 5, 6];
            let renamed_ids = order.map(|index| 100 + index as i64 * 19);
            let relabel = |ids: &[i64]| ids.iter().copied().zip(labels).collect();
            let with_ids = |ids: &[i64]| {
                edges.iter().map(|&(source, target, kind, case)| {
                    let (kind, case) = match kind {
                        0 => ("true", -1),
                        1 => ("false", -1),
                        _ => ("switch", case),
                    };
                    (ids[source], ids[target], kind, case)
                }).collect::<Vec<_>>()
            };
            let original = cfg(&original_ids, &with_ids(&original_ids));
            let mut shuffled_edges = with_ids(&renamed_ids);
            shuffled_edges.reverse();
            let shuffled_nodes = order.map(|index| renamed_ids[index]);
            let renamed = cfg(&shuffled_nodes, &shuffled_edges);

            prop_assert_eq!(
                graph_features(&original, &relabel(&original_ids), rounds),
                graph_features(&renamed, &relabel(&renamed_ids), rounds),
            );
        }
    }
}
