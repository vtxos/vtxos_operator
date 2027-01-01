//! The README's walkthrough, one process per command.

use std::fs;
use std::process::Command;

use channel::fixture::TempDir;

/// A folder with a node of its own.
struct Shell(TempDir);

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.run("down");
    }
}

impl Shell {
    fn new() -> Self {
        let shell = Self(TempDir::new().unwrap());
        shell.ok("up");
        shell.ok("address 29");
        shell.ok("board 100000");
        shell
    }

    fn run(&self, command: &str) -> Result<String, String> {
        let output = Command::new(env!("CARGO_BIN_EXE_vtxos"))
            .args(command.split(' '))
            .current_dir(&*self.0)
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        if output.status.success() {
            Ok(text(output.stdout))
        } else {
            Err(text(output.stderr))
        }
    }

    fn ok(&self, command: &str) -> String {
        self.run(command)
            .unwrap_or_else(|error| panic!("vtxos {command}: {error}"))
    }

    fn refused(&self, command: &str, reason: &str) {
        let error = self.run(command).unwrap_err();
        assert!(error.contains(reason), "vtxos {command}: {error}");
    }

    fn shows(&self, command: &str, lines: &[&str]) {
        let output = self.ok(command);
        for line in lines {
            assert!(output.contains(line), "vtxos {command}: {output}");
        }
    }
}

#[test]
fn pay_settle_renew_and_recover() {
    let shell = Shell::new();
    shell.refused("up", "already running");
    shell.refused("address 29", "already exists");
    shell.refused("board 100000", "already has its deposit");
    for payment in ["pay A 20000", "pay B 10000", "pay C 10000"] {
        shell.ok(payment);
    }
    let receipt = shell.ok("pay A 5000 lunch");
    assert!(receipt.contains("\"cumulative_sats\": 25000"));
    assert_eq!(shell.ok("pay A 5000 lunch"), receipt);
    shell.refused("pay A 5001 lunch", "ReusedRequestId");
    shell.refused("pay A -5", "invalid digit");
    shell.refused("pay D 1000", "UnknownService");
    let left = [
        "S4",
        "A   25,000",
        "change      54,000",
        "266 vB",
        "28 left",
    ];
    shell.shows("status", &left);

    let settled = ["settled S4", "266 vB", "54,000 sats", "from block 131"];
    shell.shows("settle", &settled);
    shell.ok("pay B 4000");
    shell.shows("renew 160", &["settled S1", "from block 161"]);

    fs::remove_file(shell.0.join("data/operator.json")).unwrap();
    shell.refused("recover", "vtxos mine 56");
    shell.ok("mine 56");
    shell.shows("recover", &["block 161", "recovered 48,500 sats"]);
    shell.refused("recover", "NotFunded");
    shell.ok("down");
    shell.refused("status", "vtxos up");
    shell.refused("up", "rm -r data");
}

#[test]
fn a_stale_settlement_is_flagged() {
    let shell = Shell::new();
    shell.ok("pay A 20000");
    shell.ok("pay B 10000");
    let flagged = [
        "STALE: S2 was accepted",
        "service B holds receipts for 10,000",
    ];
    shell.shows("settle 1", &flagged);
    // Anyone who looks later is told too.
    shell.shows("status", &flagged);
}
