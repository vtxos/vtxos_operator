//! The README's walkthrough: one process for each command, and one for the enclave. It uses the
//! `vtxos` that `scripts/test-enclave.sh` has built.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use channel::fixture::TempDir;

const VTXOS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/debug/vtxos");

/// A folder with a node and an enclave of its own.
struct Shell {
    folder: TempDir,
    enclave: Child,
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.stop_the_enclave();
        let _ = self.run("down");
    }
}

impl Shell {
    fn new() -> Self {
        let folder = TempDir::new().unwrap();
        let up = run(&folder, "up");
        let enclave = Command::new(env!("CARGO_BIN_EXE_dev-enclave"))
            .current_dir(&*folder)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let shell = Self { folder, enclave };
        up.unwrap();
        wait_until("the enclave is up", || {
            shell.folder.join("data/enclave.json").exists()
        });
        shell.ok("address 29");
        shell.shows("board 100000", &["block 130", "from block 131"]);
        shell
    }

    fn stop_the_enclave(&mut self) {
        let _ = self.enclave.kill();
        let _ = self.enclave.wait();
    }

    fn run(&self, command: &str) -> Result<String, String> {
        run(&self.folder, command)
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

fn run(folder: &TempDir, command: &str) -> Result<String, String> {
    let output = Command::new(VTXOS)
        .args(command.split(' '))
        .current_dir(&**folder)
        .output()
        .unwrap_or_else(|error| panic!("{VTXOS}: {error}"));
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() {
        Ok(text(output.stdout))
    } else {
        Err(text(output.stderr))
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(60), "waiting until {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_user_pays_and_stays_away_and_then_leaves_without_an_operator() {
    let mut shell = Shell::new();
    for payment in ["pay A 20000", "pay B 10000", "pay C 10000", "pay A 5000"] {
        shell.ok(payment);
    }
    let known = ["S4", "A   25,000", "change      53,760", "279 vB", "agrees"];
    shell.shows("status", &known);

    // Six blocks before the last safe one, the operator settles of its own accord.
    shell.ok("mine 21");
    shell.shows("status", &["at block 123", "agrees"]);
    shell.ok("mine 1");
    wait_until("the operator settles", || {
        shell.ok("status").contains("settling with")
    });
    shell.ok("mine 1");
    shell.shows("status", &["block 125: settled S4", "value         53,760"]);

    shell.stop_the_enclave();
    shell.refused("pay A 1000", "connect");
    shell.shows("status", &["no answer"]);
    shell.refused("recover", "vtxos mine 5");
    shell.ok("mine 5");
    shell.shows("recover", &["block 131", "recovered 53,260 sats"]);
    shell.refused("recover", "NotFunded");
    shell.ok("down");
    shell.refused("status", "vtxos up");
    shell.refused("up", "rm -r data");
}

#[test]
fn what_else_the_commands_do() {
    let shell = Shell::new();
    shell.refused("up", "already running");
    shell.refused("address 29", "already exists");
    shell.refused("board 100000", "already has its deposit");
    let receipt = shell.ok("pay A 5000 lunch");
    assert!(receipt.contains("\"cumulative_sats\": 5000"));
    assert_eq!(shell.ok("pay A 5000 lunch"), receipt);
    shell.refused("pay A 5001 lunch", "ReusedRequestId");
    shell.refused("pay A -5", "invalid digit");
    shell.refused("pay D 1000", "UnknownService");

    let settled = ["settled S1", "193 vB", "93,760 sats", "from block 131"];
    shell.shows("settle", &settled);
    shell.ok("pay B 4000");
    let renewed = ["settled S1", "88,520 sats", "from block 161"];
    shell.shows("renew 160", &renewed);
    shell.ok("pay C 2000");
    shell.shows("status", &["settle by     block 160", "S1", "agrees"]);
}
