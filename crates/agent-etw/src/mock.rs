//! Deterministic synthetic telemetry source for unit/integration tests.

use crate::decoder::{RawProcEvent, RawTelemetryEvent};
use agent_core::TelemetrySource;
use crossbeam_channel::Sender;

pub struct MockTelemetrySource {
    proc_tx: Option<Sender<RawProcEvent>>,
    raw_tx: Option<Sender<RawTelemetryEvent>>,
}

impl MockTelemetrySource {
    pub fn new(
        proc_tx: Sender<RawProcEvent>,
        raw_tx: Sender<RawTelemetryEvent>,
    ) -> Self {
        Self {
            proc_tx: Some(proc_tx),
            raw_tx: Some(raw_tx),
        }
    }

    pub fn emit_proc(&self, ev: RawProcEvent) -> bool {
        self.proc_tx.as_ref().is_some_and(|tx| tx.try_send(ev).is_ok())
    }

    pub fn emit_raw(&self, ev: RawTelemetryEvent) -> bool {
        self.raw_tx.as_ref().is_some_and(|tx| tx.try_send(ev).is_ok())
    }
}

impl TelemetrySource for MockTelemetrySource {
    fn stop(&mut self) {
        self.proc_tx.take();
        self.raw_tx.take();
    }
}
