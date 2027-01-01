//! An enclave for the `vtxos` command line, on this machine. Run it in the folder of `vtxos up`.
//!
//! It reads the node's address there and writes what a wallet has to know of the enclave. Its
//! bucket is in memory: stop it, and the operator and everything it knew are gone.

use std::fs;
use std::time::Duration;

use enclave_runtime::store::backend::memory::MemoryBackend;
use vtxos::enclave::TARGET;
use vtxos::node::URL;
use vtxos::Result;

/// Often enough that whoever mines a block by hand need not wait.
const TICK: Duration = Duration::from_secs(1);

#[tokio::main]
async fn main() -> Result<()> {
    let node = fs::read_to_string(URL)
        .map_err(|error| format!("{URL}: {error}; run `vtxos up` in this folder first"))?;
    let enclave = dev_enclave::start(&node, &MemoryBackend::new(), "1", TICK).await?;
    let target = dev_enclave::target(&enclave);
    // Renamed, so that whoever waits for the file finds all of it.
    fs::write("data/enclave.tmp", serde_json::to_vec_pretty(&target)?)?;
    fs::rename("data/enclave.tmp", TARGET)?;
    println!("the enclave serves {}", target.url);
    std::future::pending().await
}
