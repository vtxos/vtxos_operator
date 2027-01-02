//! Both guests in the real enclave runtime, in this process.
//!
//! Real here: the runtime and the guests, attestation and pinning, registration and sign-in,
//! signing, and the KV store's encryption. Not real: the chain the attestation goes back to, the
//! operator's master key, and the bucket, which is in memory.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::hex::DisplayHex;
use channel::fixture::{example_agreement, fee_key, SEEDS};
use channel::own_key;
use enclave_runtime::env::with_settings_section;
use enclave_runtime::serve::egress::admit_dev_host;
use enclave_runtime::store::backend::memory::MemoryBackend;
use enclave_runtime::testing::Enclave;
use enclave_runtime::{Guest, GUEST_ID_SETTING};
use serde_json::json;
use vtxos::enclave::Target;
use vtxos::node::LOGIN;
use vtxos::Result;

/// A guest as `scripts/build-guests.sh` built it.
fn built(guest: &str) -> Result<Vec<u8>> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/target/wasm32-wasip2");
    let path = folder.join(format!("release/{guest}.wasm"));
    std::fs::read(&path).map_err(|error| {
        let path = path.display();
        format!("{path}: {error}; run scripts/build-guests.sh first").into()
    })
}

/// Starts an enclave that settles through the node at this URL. What it keeps goes to `bucket`,
/// where the next one finds it. Another `release` has another build of the settlement guest.
pub async fn start(
    node_url: &str,
    bucket: &MemoryBackend,
    release: &str,
    tick_every: Duration,
) -> Result<Enclave> {
    // The host's own address, which a runtime built for tests can let guests reach.
    admit_dev_host(vec![]);
    let settings = [
        (GUEST_ID_SETTING, "settlement"),
        ("RELEASE", release),
        ("TERMS", &json!(example_agreement()).to_string()),
        ("NODE_URL", node_url),
        ("MAX_BUMP_SATS", "20000"),
        // Secrets in a deployment. There is no KMS here to keep them.
        ("NODE_AUTH", LOGIN),
        ("FEE_KEY", &fee_key().display_secret().to_string()),
        (
            "RECEIPT_KEY",
            &own_key(SEEDS[1]).display_secret().to_string(),
        ),
    ];
    let settlement = with_settings_section(&built("settlement")?, &settings);
    let enclave = Enclave::builder(built("operator")?)
        .guest(Guest::new(settlement)?)
        .key_value(Arc::new(bucket.clone()))
        .tick_every(tick_every);
    Ok(enclave.start().await?)
}

/// What a wallet has to know of an enclave.
pub fn target(enclave: &Enclave) -> Target {
    Target {
        url: enclave.url(),
        trust_root: enclave.trust_root().to_lower_hex_string(),
        pcr0: enclave.pcr0().to_lower_hex_string(),
        guests: (enclave.guests().iter())
            .map(|guest| guest.to_lower_hex_string())
            .collect(),
    }
}
