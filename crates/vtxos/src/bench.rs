//! How a channel grows with the number of payments and services, and what stops it.

use std::fmt::Write;

use channel::fixture;
use channel::{Error, Limits};

use crate::scenarios::{thousands, World};
use crate::Result;

/// What every payment adds.
const SATS: u64 = 500;

pub struct Case {
    pub name: &'static str,
    /// Registered services. Payments go round them in order.
    pub services: usize,
    /// Stops here, or when a limit does.
    pub payments: usize,
    pub fee_sats: u64,
    pub limits: Limits,
}

/// The last accepted state, settled. Size and fee are what Bitcoin Core reports for it.
#[derive(Debug, PartialEq)]
pub struct Row {
    pub payments: usize,
    pub outputs: usize,
    pub vsize: u64,
    pub fee_sats: u64,
    /// The limit that refused one more payment.
    pub stopped_by: Option<Error>,
}

pub fn cases() -> [Case; 5] {
    let all = usize::MAX;
    let roomy = Limits {
        max_fee_sats: 5_000,
        ..Limits::default()
    };
    let none = Limits {
        min_feerate: 0,
        max_vsize: 100_000,
        ..Limits::default()
    };
    let case = |name, services, payments, fee_sats, limits| Case {
        name,
        services,
        payments,
        fee_sats,
        limits,
    };
    let default = Limits::default;
    [
        case("100 payments to one service", 1, 100, 1_000, default()),
        case("One service, until refused", 1, all, 1_000, default()),
        case(
            "New service each time, until refused",
            101,
            all,
            1_000,
            default(),
        ),
        case("The same with a 5,000 sat fee", 101, all, 5_000, roomy),
        case(
            "100 services, size and feerate limits lifted",
            100,
            100,
            1_000,
            none,
        ),
    ]
}

pub fn run(case: &Case) -> Result<Row> {
    let services = fixture::numbered_services(case.services);
    let mut agreement = fixture::agreement(&services);
    agreement.fee_sats = case.fee_sats;
    agreement.limits = case.limits.clone();
    let mut world = World::with(agreement, 0, &[])?;
    let tip = world.node.height()?;

    let (mut payments, mut stopped_by) = (0, None);
    while payments < case.payments {
        let (wallet, operator) = (&mut world.wallet, &mut world.operator);
        let service = &services[payments % services.len()];
        let id = format!("payment-{payments}");
        match channel::pay(wallet, operator, &id, service, SATS, tip) {
            Ok(_) => payments += 1,
            Err(error) => {
                stopped_by = Some(error);
                break;
            }
        }
    }
    let (settlement, report) = world.settle(None)?;
    if !report.shortfall.is_empty() {
        return Err("the last accepted state left a shortfall".into());
    }
    let (vsize, fee_sats) = world.node.measure(&settlement, report.height)?;
    Ok(Row {
        payments,
        outputs: settlement.output.len(),
        vsize,
        fee_sats,
        stopped_by,
    })
}

pub fn table() -> Result<String> {
    let cases = cases();
    let rows = crate::in_parallel(&cases, run)?;
    let mut table = String::from(
        "| Run, 500 sats a payment | Payments | Outputs | vB | Fee | sat/vB | Stopped by |\n\
         |---|---:|---:|---:|---:|---:|---|\n",
    );
    for (case, row) in cases.iter().zip(rows) {
        writeln!(
            table,
            "| {} | {} | {} | {} | {} | {:.2} | {} |",
            case.name,
            row.payments,
            row.outputs,
            thousands(row.vsize),
            thousands(row.fee_sats),
            row.fee_sats as f64 / row.vsize as f64,
            row.stopped_by
                .map_or("nothing".into(), |error| format!("`{error}`")),
        )?;
    }
    Ok(table)
}
