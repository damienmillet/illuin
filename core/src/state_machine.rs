//! State machine for monitor state transitions and incident management.

use crate::model::{CheckResult, Incident, IncidentCause, Monitor, MonitorState};
use std::collections::HashMap;
use uuid::Uuid;

/// Tracks consecutive failures/successes for a monitor.
#[derive(Debug, Clone, Default)]
pub struct MonitorStatus {
    pub state: MonitorState,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub current_incident_id: Option<Uuid>,
}

/// State machine that processes check results and manages incidents.
pub struct StateMachine {
    statuses: HashMap<Uuid, MonitorStatus>,
}

impl StateMachine {
    pub fn new() -> Self {
        Self {
            statuses: HashMap::new(),
        }
    }

    /// Process a check result and return state transition info.
    ///
    /// Returns: (new_state, incident_to_create, incident_to_resolve)
    pub fn process_result(&mut self, monitor: &Monitor, result: &CheckResult) -> StateTransition {
        let status = self.statuses.entry(monitor.id).or_default();
        let old_state = status.state;

        if result.details.state == Some(MonitorState::Degraded) {
            if old_state == MonitorState::Up {
                status.consecutive_failures += 1;
                status.consecutive_successes = 0;
                if status.consecutive_failures >= monitor.retries {
                    status.state = MonitorState::Degraded;
                    let mut incident = Incident::new(
                        monitor.id,
                        result.cause.unwrap_or(IncidentCause::Unknown),
                        result
                            .error
                            .clone()
                            .unwrap_or_else(|| "Check degraded".to_string()),
                    );
                    incident.state = MonitorState::Degraded;
                    status.current_incident_id = Some(incident.id);
                    status.consecutive_failures = 0;
                    return StateTransition {
                        monitor_id: monitor.id,
                        old_state,
                        new_state: MonitorState::Degraded,
                        create_incident: Some(incident),
                        resolve_incident: None,
                    };
                }
            }
            return StateTransition {
                monitor_id: monitor.id,
                old_state,
                new_state: status.state,
                create_incident: None,
                resolve_incident: None,
            };
        }

        if result.success {
            status.consecutive_successes += 1;
            status.consecutive_failures = 0;
            if matches!(old_state, MonitorState::Down | MonitorState::Degraded)
                && status.consecutive_successes >= 1
            {
                let incident_id = status.current_incident_id.take();
                status.state = MonitorState::Up;
                status.consecutive_successes = 0;
                return StateTransition {
                    monitor_id: monitor.id,
                    old_state,
                    new_state: MonitorState::Up,
                    create_incident: None,
                    resolve_incident: incident_id,
                };
            }
        } else {
            status.consecutive_failures += 1;
            status.consecutive_successes = 0;
            if matches!(old_state, MonitorState::Up | MonitorState::Degraded)
                && status.consecutive_failures >= monitor.retries
            {
                let resolve_incident = if old_state == MonitorState::Degraded {
                    status.current_incident_id.take()
                } else {
                    None
                };
                status.state = MonitorState::Down;
                let incident = Incident::new(
                    monitor.id,
                    result.cause.unwrap_or(IncidentCause::Unknown),
                    result
                        .error
                        .clone()
                        .unwrap_or_else(|| "Check failed".to_string()),
                );
                status.current_incident_id = Some(incident.id);
                status.consecutive_failures = 0;
                return StateTransition {
                    monitor_id: monitor.id,
                    old_state,
                    new_state: MonitorState::Down,
                    create_incident: Some(incident),
                    resolve_incident,
                };
            }
        }

        StateTransition {
            monitor_id: monitor.id,
            old_state,
            new_state: status.state,
            create_incident: None,
            resolve_incident: None,
        }
    }

    /// Get the current state of a monitor.
    pub fn get_state(&self, monitor_id: Uuid) -> MonitorState {
        self.statuses
            .get(&monitor_id)
            .map(|s| s.state)
            .unwrap_or(MonitorState::Up)
    }

    /// Manually set a monitor to maintenance mode.
    pub fn set_maintenance(&mut self, monitor_id: Uuid, maintenance: bool) {
        let status = self.statuses.entry(monitor_id).or_default();
        if maintenance {
            status.state = MonitorState::Maintenance;
        } else if status.state == MonitorState::Maintenance {
            status.state = MonitorState::Up;
        }
    }

    /// Pause a monitor (silence without changing config).
    pub fn pause(&mut self, monitor_id: Uuid) {
        let status = self.statuses.entry(monitor_id).or_default();
        status.state = MonitorState::Maintenance;
    }

    /// Resume a paused monitor.
    pub fn resume(&mut self, monitor_id: Uuid) {
        let status = self.statuses.entry(monitor_id).or_default();
        if status.state == MonitorState::Maintenance {
            status.state = MonitorState::Up;
        }
    }

    pub fn restore_state(
        &mut self,
        monitor_id: Uuid,
        state: MonitorState,
        current_incident_id: Option<Uuid>,
    ) {
        let status = self.statuses.entry(monitor_id).or_default();
        status.state = state;
        status.consecutive_failures = 0;
        status.consecutive_successes = 0;
        status.current_incident_id = current_incident_id;
    }
}

impl Default for StateMachine {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of processing a check result through the state machine.
#[derive(Debug, Clone)]
pub struct StateTransition {
    pub monitor_id: Uuid,
    pub old_state: MonitorState,
    pub new_state: MonitorState,
    pub create_incident: Option<Incident>,
    pub resolve_incident: Option<Uuid>,
}

impl StateTransition {
    /// Returns true if the state changed.
    pub fn state_changed(&self) -> bool {
        self.old_state != self.new_state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CheckDetails, MonitorConfig, MonitorType};

    fn create_test_monitor(retries: u32) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Test".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://example.com".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn test_state_transition_up_to_down() {
        let mut sm = StateMachine::new();
        let monitor = create_test_monitor(3);

        // First two failures: no transition
        for _ in 0..2 {
            let result = CheckResult::failure(
                monitor.id,
                100,
                "Timeout".to_string(),
                IncidentCause::Timeout,
                CheckDetails::default(),
            );
            let transition = sm.process_result(&monitor, &result);
            assert!(!transition.state_changed());
            assert!(transition.create_incident.is_none());
        }

        // Third failure: transition to Down with incident
        let result = CheckResult::failure(
            monitor.id,
            100,
            "Timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        let transition = sm.process_result(&monitor, &result);
        assert!(transition.state_changed());
        assert_eq!(transition.new_state, MonitorState::Down);
        assert!(transition.create_incident.is_some());
    }

    #[test]
    fn test_state_transition_down_to_up() {
        let mut sm = StateMachine::new();
        let monitor = create_test_monitor(1);

        // Fail once to go Down
        let fail_result = CheckResult::failure(
            monitor.id,
            100,
            "Timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        sm.process_result(&monitor, &fail_result);
        assert_eq!(sm.get_state(monitor.id), MonitorState::Down);

        // Success to recover
        let success_result = CheckResult::success(monitor.id, 50, CheckDetails::default());
        let transition = sm.process_result(&monitor, &success_result);
        assert!(transition.state_changed());
        assert_eq!(transition.new_state, MonitorState::Up);
        assert!(transition.resolve_incident.is_some());
    }

    #[test]
    fn test_pause_resume() {
        let mut sm = StateMachine::new();
        let monitor = create_test_monitor(3);

        sm.pause(monitor.id);
        assert_eq!(sm.get_state(monitor.id), MonitorState::Maintenance);

        sm.resume(monitor.id);
        assert_eq!(sm.get_state(monitor.id), MonitorState::Up);
    }

    #[test]
    fn test_restore_state_preserves_incident_deduplication() {
        let mut sm = StateMachine::new();
        let monitor = create_test_monitor(1);
        let failure = CheckResult::failure(
            monitor.id,
            100,
            "Timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        let transition = sm.process_result(&monitor, &failure);
        let incident_id = transition.create_incident.unwrap().id;

        sm.restore_state(monitor.id, MonitorState::Maintenance, Some(incident_id));
        sm.restore_state(monitor.id, MonitorState::Down, Some(incident_id));
        let success = CheckResult::success(monitor.id, 50, CheckDetails::default());
        let transition = sm.process_result(&monitor, &success);

        assert_eq!(transition.resolve_incident, Some(incident_id));
        assert!(transition.create_incident.is_none());
    }

    #[test]
    fn test_degraded_escalation_and_recovery() {
        let mut sm = StateMachine::new();
        let monitor = create_test_monitor(2);
        let details = CheckDetails {
            state: Some(MonitorState::Degraded),
            ..Default::default()
        };
        let degraded = CheckResult {
            monitor_id: monitor.id,
            timestamp: jiff::Timestamp::now(),
            success: true,
            latency_ms: 1,
            error: Some("Certificate expires soon".to_string()),
            cause: Some(IncidentCause::Ssl),
            details,
        };

        let first = sm.process_result(&monitor, &degraded);
        assert!(!first.state_changed());
        let second = sm.process_result(&monitor, &degraded);
        assert_eq!(second.new_state, MonitorState::Degraded);
        let degraded_incident = second.create_incident.unwrap();
        assert_eq!(degraded_incident.state, MonitorState::Degraded);
        assert!(!sm.process_result(&monitor, &degraded).state_changed());

        let failure = CheckResult::failure(
            monitor.id,
            1,
            "Certificate expired".to_string(),
            IncidentCause::Ssl,
            CheckDetails::default(),
        );
        assert!(!sm.process_result(&monitor, &failure).state_changed());
        let escalated = sm.process_result(&monitor, &failure);
        assert_eq!(escalated.new_state, MonitorState::Down);
        assert_eq!(escalated.resolve_incident, Some(degraded_incident.id));
        let down_incident = escalated.create_incident.unwrap();

        let recovered = sm.process_result(
            &monitor,
            &CheckResult::success(monitor.id, 1, CheckDetails::default()),
        );
        assert_eq!(recovered.new_state, MonitorState::Up);
        assert_eq!(recovered.resolve_incident, Some(down_incident.id));
    }
}
