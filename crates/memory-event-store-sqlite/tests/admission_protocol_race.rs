//! RT-19: the cross-connection CAS race moved here from `memory-compiler`.
//!
//! `final_publication_gate` and `install_fence` share one serialization domain:
//! a transaction may only advance the protocol sequence it observed. Two
//! independent connections racing the same observation must produce exactly one
//! winner. That is a property of this adapter's `BEGIN IMMEDIATE` transaction,
//! not of compiler policy, so it is asserted here without depending on
//! `memory-compiler`.

use memory_event_store::admission::{AdmissionLedgerPort, AdmissionPortError, MetaRow};
use memory_event_store_sqlite::SqliteAdmissionLedger;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

#[derive(Debug)]
enum RaceError {
    Port(AdmissionPortError),
    StaleProtocol { expected: u64, actual: u64 },
}

impl From<AdmissionPortError> for RaceError {
    fn from(error: AdmissionPortError) -> Self {
        Self::Port(error)
    }
}

fn temp_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "admission-protocol-race-{}.sqlite",
        std::process::id()
    ))
}

fn cleanup(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(sidecar));
    }
}

/// Wins only if the observed protocol sequence is still current. Advances both
/// counters, exactly like `AdmissionLedger::install_fence`.
fn install_fence(ledger: &mut SqliteAdmissionLedger, expected: u64) -> Result<MetaRow, RaceError> {
    ledger.with_immediate_tx(|tx| {
        let current = tx.meta()?;
        if current.protocol_sequence != expected {
            return Err(RaceError::StaleProtocol {
                expected,
                actual: current.protocol_sequence,
            });
        }
        let next = MetaRow {
            fence_generation: current.fence_generation + 1,
            protocol_sequence: current.protocol_sequence + 1,
        };
        tx.update_meta(next.fence_generation, next.protocol_sequence)?;
        Ok(next)
    })
}

/// Wins only if the observed protocol sequence is still current, and keeps the
/// fence generation, exactly like `AdmissionLedger::final_publication_gate`.
fn final_gate(ledger: &mut SqliteAdmissionLedger, expected: u64) -> Result<MetaRow, RaceError> {
    ledger.with_immediate_tx(|tx| {
        let current = tx.meta()?;
        if current.protocol_sequence != expected {
            return Err(RaceError::StaleProtocol {
                expected,
                actual: current.protocol_sequence,
            });
        }
        let next = MetaRow {
            fence_generation: current.fence_generation,
            protocol_sequence: current.protocol_sequence + 1,
        };
        tx.update_meta(next.fence_generation, next.protocol_sequence)?;
        Ok(next)
    })
}

#[test]
fn gate_and_fence_compete_on_one_protocol_sequence_exactly_one_wins() {
    let path = temp_path();
    cleanup(&path);

    let observed = {
        let setup = SqliteAdmissionLedger::open(&path).expect("ledger should open");
        setup.meta().expect("meta should read")
    };

    let barrier = Arc::new(Barrier::new(3));

    let gate_barrier = barrier.clone();
    let gate_path = path.clone();
    let gate_thread = thread::spawn(move || {
        let mut db = SqliteAdmissionLedger::open(&gate_path).expect("gate connection");
        gate_barrier.wait();
        final_gate(&mut db, observed.protocol_sequence)
    });

    let fence_barrier = barrier.clone();
    let fence_path = path.clone();
    let fence_thread = thread::spawn(move || {
        let mut db = SqliteAdmissionLedger::open(&fence_path).expect("fence connection");
        fence_barrier.wait();
        install_fence(&mut db, observed.protocol_sequence)
    });

    barrier.wait();
    let gate_result = gate_thread.join().expect("gate thread");
    let fence_result = fence_thread.join().expect("fence thread");

    assert_ne!(
        gate_result.is_ok(),
        fence_result.is_ok(),
        "same observed protocol sequence must have exactly one CAS winner"
    );

    let after = SqliteAdmissionLedger::open(&path)
        .expect("reopen")
        .meta()
        .expect("meta after race");
    assert_eq!(after.protocol_sequence, observed.protocol_sequence + 1);

    match (gate_result, fence_result) {
        (Ok(gate), Err(RaceError::StaleProtocol { expected, actual })) => {
            assert_eq!(gate.protocol_sequence, observed.protocol_sequence + 1);
            assert_eq!(gate.fence_generation, observed.fence_generation);
            assert_eq!(expected, observed.protocol_sequence);
            assert_eq!(actual, observed.protocol_sequence + 1);
            assert_eq!(after.fence_generation, observed.fence_generation);
        }
        (Err(RaceError::StaleProtocol { expected, actual }), Ok(fence)) => {
            assert_eq!(fence.protocol_sequence, observed.protocol_sequence + 1);
            assert_eq!(fence.fence_generation, observed.fence_generation + 1);
            assert_eq!(expected, observed.protocol_sequence);
            assert_eq!(actual, observed.protocol_sequence + 1);
            assert_eq!(after.fence_generation, observed.fence_generation + 1);
        }
        (Err(RaceError::Port(error)), _) | (_, Err(RaceError::Port(error))) => {
            panic!("port failure during race: {error:?}")
        }
        other => panic!("unexpected race outcome: {other:?}"),
    }

    cleanup(&path);
}
