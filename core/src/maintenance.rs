use crate::model::{FieldError, MaintenanceRecurrence, MaintenanceWindow};
use jiff::{civil::DateTime, tz::TimeZone, Timestamp, ToSpan};

impl MaintenanceWindow {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let errors = self
            .validate_fields()
            .into_iter()
            .map(|error| error.message)
            .collect::<Vec<_>>();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub(crate) fn validate_fields(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();

        if self.name.trim().is_empty() {
            errors.push(FieldError::new(
                "name",
                "Maintenance window name cannot be empty",
            ));
        }

        match (&self.monitor_id, &self.group) {
            (None, None) => {
                errors.push(FieldError::new(
                    "",
                    "Maintenance window must target a monitor or a group",
                ));
            }
            (Some(_), Some(_)) => {
                errors.push(FieldError::new(
                    "",
                    "Maintenance window cannot target both a monitor and a group",
                ));
            }
            (None, Some(group)) if group.trim().is_empty() => {
                errors.push(FieldError::new(
                    "group",
                    "Maintenance window group cannot be empty",
                ));
            }
            _ => {}
        }

        if self.start >= self.end {
            errors.push(FieldError::new(
                "start",
                "Maintenance window start must be before its end",
            ));
        } else {
            let duration = self.end.duration_since(self.start);
            let maximum_seconds = match self.recurrence {
                MaintenanceRecurrence::None => None,
                MaintenanceRecurrence::Daily => Some(86_400),
                MaintenanceRecurrence::Weekly => Some(604_800),
            };
            if maximum_seconds
                .is_some_and(|maximum| duration > jiff::SignedDuration::from_secs(maximum))
            {
                errors.push(FieldError::new(
                    "recurrence",
                    match self.recurrence {
                        MaintenanceRecurrence::Daily => {
                            "Daily maintenance windows cannot exceed 24 hours".to_string()
                        }
                        MaintenanceRecurrence::Weekly => {
                            "Weekly maintenance windows cannot exceed 7 days".to_string()
                        }
                        MaintenanceRecurrence::None => unreachable!(),
                    },
                ));
            }
        }

        if let Err(error) = TimeZone::get(&self.timezone) {
            errors.push(FieldError::new(
                "timezone",
                format!("Invalid maintenance window timezone: {error}"),
            ));
        }

        errors
    }

    pub fn is_active_at(&self, now: Timestamp) -> Result<bool, jiff::Error> {
        if self.recurrence == MaintenanceRecurrence::None {
            return Ok(self.start <= now && now < self.end);
        }

        let timezone = TimeZone::get(&self.timezone)?;
        let local_start = self.start.to_zoned(timezone.clone()).datetime();
        let local_end = self.end.to_zoned(timezone.clone()).datetime();
        let day_offset = local_end.date().since(local_start.date())?.get_days();
        let local_today = now.to_zoned(timezone.clone()).date();
        let lookback_days = match self.recurrence {
            MaintenanceRecurrence::None => unreachable!(),
            MaintenanceRecurrence::Daily => 2,
            MaintenanceRecurrence::Weekly => 8,
        };

        for offset in -lookback_days..=1 {
            let candidate_date = local_today.saturating_add(offset.days());
            if candidate_date < local_start.date()
                || (self.recurrence == MaintenanceRecurrence::Weekly
                    && candidate_date.weekday() != local_start.weekday())
            {
                continue;
            }

            let (occurrence_start, occurrence_end) = if candidate_date == local_start.date() {
                (self.start, self.end)
            } else {
                let occurrence_start = at_same_time(candidate_date, local_start);
                let occurrence_end =
                    at_same_time(candidate_date.saturating_add(day_offset.days()), local_end);
                (
                    timezone.to_zoned(occurrence_start)?.timestamp(),
                    timezone.to_zoned(occurrence_end)?.timestamp(),
                )
            };

            if occurrence_start < occurrence_end && occurrence_start <= now && now < occurrence_end
            {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

fn at_same_time(date: jiff::civil::Date, time: DateTime) -> DateTime {
    date.at(
        time.hour(),
        time.minute(),
        time.second(),
        time.subsec_nanosecond(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;
    use uuid::Uuid;

    fn window(
        start: &str,
        end: &str,
        recurrence: MaintenanceRecurrence,
        timezone: &str,
    ) -> MaintenanceWindow {
        MaintenanceWindow {
            id: Uuid::new_v4(),
            name: "Maintenance".to_string(),
            monitor_id: Some(Uuid::new_v4()),
            group: None,
            start: start.parse().unwrap(),
            end: end.parse().unwrap(),
            recurrence,
            timezone: timezone.to_string(),
        }
    }

    fn timestamp(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    #[test]
    fn validation_rejects_invalid_targets_times_and_timezones() {
        let mut value = window(
            "2024-01-02T00:00:00Z",
            "2024-01-01T00:00:00Z",
            MaintenanceRecurrence::None,
            "Not/A_Zone",
        );
        value.name = " ".to_string();
        value.monitor_id = None;
        value.group = Some(" ".to_string());

        let errors = value.validate().unwrap_err().join("\n");
        assert!(errors.contains("name cannot be empty"));
        assert!(errors.contains("group cannot be empty"));
        assert!(errors.contains("start must be before"));
        assert!(errors.contains("Invalid maintenance window timezone"));

        value.monitor_id = Some(Uuid::new_v4());
        assert!(value
            .validate()
            .unwrap_err()
            .join("\n")
            .contains("cannot target both"));
    }

    #[test]
    fn validation_limits_recurring_durations() {
        let daily = window(
            "2024-01-01T00:00:00.100Z",
            "2024-01-02T00:00:00.900Z",
            MaintenanceRecurrence::Daily,
            "UTC",
        );
        assert!(daily
            .validate()
            .unwrap_err()
            .join("\n")
            .contains("cannot exceed 24 hours"));

        let weekly = window(
            "2024-01-01T00:00:00Z",
            "2024-01-08T00:00:01Z",
            MaintenanceRecurrence::Weekly,
            "UTC",
        );
        assert!(weekly
            .validate()
            .unwrap_err()
            .join("\n")
            .contains("cannot exceed 7 days"));
    }

    #[test]
    fn one_time_window_uses_utc_instants_and_excludes_end() {
        let value = window(
            "2024-01-01T10:00:00Z",
            "2024-01-01T11:00:00Z",
            MaintenanceRecurrence::None,
            "America/New_York",
        );

        assert!(!value
            .is_active_at(timestamp("2024-01-01T09:59:59Z"))
            .unwrap());
        assert!(value
            .is_active_at(timestamp("2024-01-01T10:00:00Z"))
            .unwrap());
        assert!(value
            .is_active_at(timestamp("2024-01-01T10:59:59Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-01-01T11:00:00Z"))
            .unwrap());
    }

    #[test]
    fn daily_window_repeats_at_the_same_local_time() {
        let value = window(
            "2024-01-15T23:00:00Z",
            "2024-01-16T01:00:00Z",
            MaintenanceRecurrence::Daily,
            "America/New_York",
        );

        assert!(value
            .is_active_at(timestamp("2024-01-16T23:30:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-01-17T01:30:00Z"))
            .unwrap());
    }

    #[test]
    fn daily_window_can_cross_local_midnight() {
        let value = window(
            "2024-01-16T04:30:00Z",
            "2024-01-16T05:30:00Z",
            MaintenanceRecurrence::Daily,
            "America/New_York",
        );

        assert!(value
            .is_active_at(timestamp("2024-01-17T04:45:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-01-17T05:30:00Z"))
            .unwrap());
    }

    #[test]
    fn weekly_window_repeats_on_the_initial_local_weekday() {
        let value = window(
            "2024-01-01T14:00:00Z",
            "2024-01-01T15:00:00Z",
            MaintenanceRecurrence::Weekly,
            "UTC",
        );

        assert_eq!(date(2024, 1, 1).weekday(), jiff::civil::Weekday::Monday);
        assert!(value
            .is_active_at(timestamp("2024-01-08T14:30:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-01-09T14:30:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2023-12-25T14:30:00Z"))
            .unwrap());
    }

    #[test]
    fn daily_window_uses_compatible_disambiguation_in_dst_gap() {
        let value = window(
            "2024-03-09T07:30:00Z",
            "2024-03-09T09:30:00Z",
            MaintenanceRecurrence::Daily,
            "America/New_York",
        );

        assert!(value
            .is_active_at(timestamp("2024-03-10T07:45:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-03-10T08:45:00Z"))
            .unwrap());
    }

    #[test]
    fn daily_window_uses_first_fold_occurrence_and_local_end() {
        let value = window(
            "2024-11-02T05:30:00Z",
            "2024-11-02T06:30:00Z",
            MaintenanceRecurrence::Daily,
            "America/New_York",
        );

        assert!(value
            .is_active_at(timestamp("2024-11-03T05:45:00Z"))
            .unwrap());
        assert!(value
            .is_active_at(timestamp("2024-11-03T06:45:00Z"))
            .unwrap());
        assert!(!value
            .is_active_at(timestamp("2024-11-03T07:30:00Z"))
            .unwrap());
    }
}
