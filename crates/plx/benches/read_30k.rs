use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use plx::Plx;

#[path = "support/synthetic_30k.rs"]
mod synthetic_30k;

use synthetic_30k::{FUNCTION_COUNT, generate};

const READ_BUDGET: Duration = Duration::from_secs(3);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = tempfile::tempdir()?;
    let path = scratch.path().join("read-30k.plx");
    generate(&path)?;

    let start = Instant::now();
    let plx = Plx::open(&path)?;
    let (function_count, graph_nodes, call_count, block_count, instruction_count) = plx
        .with_snapshot(|reader| {
            black_box(reader.program()?);
            let functions = reader.functions()?;
            let graph = reader.call_graph()?;
            let details = reader.all_details()?;
            assert_eq!(details.len(), functions.len());
            let mut blocks = 0;
            let mut instructions = 0;
            for (function, detail) in functions.iter().zip(details) {
                assert_eq!(detail.function, *function);
                blocks += detail.blocks.len();
                instructions += detail.instructions.len();
                black_box(detail);
            }
            Ok((
                functions.len(),
                graph.function_ids.len(),
                graph.calls.len(),
                blocks,
                instructions,
            ))
        })?;
    let elapsed = start.elapsed();

    assert_eq!(function_count, FUNCTION_COUNT);
    assert_eq!(graph_nodes, FUNCTION_COUNT);
    assert_eq!(call_count, FUNCTION_COUNT - 1);
    assert_eq!(block_count, 2 * FUNCTION_COUNT);
    assert_eq!(instruction_count, 3 * FUNCTION_COUNT);
    println!(
        "Read {function_count} functions, {block_count} blocks, {instruction_count} instructions and {call_count} calls in {:.3} s",
        elapsed.as_secs_f64()
    );
    if !cfg!(debug_assertions) {
        assert!(
            elapsed <= READ_BUDGET,
            "PLX read budget exceeded: {elapsed:?}"
        );
    }
    Ok(())
}
