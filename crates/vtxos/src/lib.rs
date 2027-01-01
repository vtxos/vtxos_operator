//! Runs the channel against Bitcoin Core on regtest.

pub mod bench;
pub mod enclave;
pub mod node;
pub mod scenarios;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// Runs independent jobs, each with a node of its own, four at a time. Results keep their order.
pub fn in_parallel<J: Sync, T: Send>(
    jobs: &[J],
    run: impl Fn(&J) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let mut results = vec![];
    for batch in jobs.chunks(4) {
        results.extend(std::thread::scope(|scope| {
            let threads: Vec<_> = batch.iter().map(|job| scope.spawn(|| run(job))).collect();
            let join = |thread: std::thread::ScopedJoinHandle<'_, _>| {
                thread
                    .join()
                    .unwrap_or_else(|_| Err("a run panicked".into()))
            };
            threads.into_iter().map(join).collect::<Result<Vec<T>>>()
        })?);
    }
    Ok(results)
}
