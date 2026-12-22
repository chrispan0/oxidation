use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use crate::{format_timestamp_us, json::write_string, priority_name, Entry};

#[derive(Debug, Default)]
pub struct Stats {
    total: usize,
    priorities: BTreeMap<&'static str, usize>,
    units: HashMap<String, usize>,
    earliest_us: Option<i64>,
    latest_us: Option<i64>,
}

/// Summarize entries after filtering and applying any line limit.
pub fn summarize(entries: impl IntoIterator<Item = Entry>) -> Stats {
    let mut stats = Stats::default();
    for entry in entries {
        stats.record(entry);
    }
    stats
}

impl Stats {
    pub fn record(&mut self, entry: Entry) {
        self.total += 1;
        *self
            .priorities
            .entry(priority_name(entry.priority))
            .or_default() += 1;
        if let Some(unit) = entry.unit.or(entry.identifier) {
            *self.units.entry(unit).or_default() += 1;
        }
        if let Some(timestamp) = entry.timestamp_us {
            self.earliest_us = Some(self.earliest_us.map_or(timestamp, |old| old.min(timestamp)));
            self.latest_us = Some(self.latest_us.map_or(timestamp, |old| old.max(timestamp)));
        }
    }

    fn top_units(&self) -> Vec<(&String, &usize)> {
        let mut units: Vec<_> = self.units.iter().collect();
        units.sort_unstable_by(|(left_name, left_count), (right_name, right_count)| {
            right_count
                .cmp(left_count)
                .then_with(|| left_name.cmp(right_name))
        });
        units.truncate(10);
        units
    }

    pub fn to_text(&self) -> String {
        let mut text = format!("Total: {}\nPriorities:\n", self.total);
        for (priority, count) in &self.priorities {
            let _ = writeln!(text, "  {priority}: {count}");
        }
        text.push_str("Top units:\n");
        for (unit, count) in self.top_units() {
            let _ = writeln!(text, "  {}: {count}", unit.escape_debug());
        }
        for (label, timestamp) in [("Earliest", self.earliest_us), ("Latest", self.latest_us)] {
            if let Some(timestamp) = timestamp {
                let _ = writeln!(text, "{label}: {}", format_timestamp_us(timestamp));
            }
        }
        text
    }

    pub fn to_json(&self) -> String {
        let mut json = format!("{{\"total\":{},\"priorities\":{{", self.total);
        for (index, (priority, count)) in self.priorities.iter().enumerate() {
            if index != 0 {
                json.push(',');
            }
            let _ = write!(json, "\"{priority}\":{count}");
        }
        json.push_str("},\"top_units\":[");
        for (index, (unit, count)) in self.top_units().into_iter().enumerate() {
            if index != 0 {
                json.push(',');
            }
            json.push_str("{\"unit\":");
            write_string(&mut json, unit);
            let _ = write!(json, ",\"count\":{count}}}");
        }
        json.push(']');
        for (field, timestamp) in [
            ("earliest_us", self.earliest_us),
            ("latest_us", self.latest_us),
        ] {
            if let Some(timestamp) = timestamp {
                let _ = write!(json, ",\"{field}\":{timestamp}");
            }
        }
        json.push('}');
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_summary() {
        let stats = summarize([]);
        assert_eq!(
            stats.to_json(),
            "{\"total\":0,\"priorities\":{},\"top_units\":[]}"
        );
        assert_eq!(stats.to_text(), "Total: 0\nPriorities:\nTop units:\n");
    }

    #[test]
    fn top_units_sort_by_count_then_name_and_stop_at_ten() {
        let entries = ('a'..='k').rev().chain(['k']).map(|name| Entry {
            unit: Some(name.to_string()),
            identifier: Some("unused".into()),
            ..Entry::default()
        });
        let stats = summarize(entries);
        let units: Vec<_> = stats
            .top_units()
            .into_iter()
            .map(|(unit, count)| (unit.as_str(), *count))
            .collect();
        assert_eq!(
            units,
            [
                ("k", 2),
                ("a", 1),
                ("b", 1),
                ("c", 1),
                ("d", 1),
                ("e", 1),
                ("f", 1),
                ("g", 1),
                ("h", 1),
                ("i", 1)
            ]
        );
    }

    #[test]
    fn missing_timestamps_do_not_affect_bounds() {
        let stats = summarize([Some(1_000_000), None, Some(-1)].map(|timestamp_us| Entry {
            timestamp_us,
            ..Entry::default()
        }));
        assert_eq!(stats.earliest_us, Some(-1));
        assert_eq!(stats.latest_us, Some(1_000_000));
        assert_eq!(stats.priorities["info"], 3);
        assert!(stats.units.is_empty());
        assert!(stats
            .to_text()
            .ends_with("Earliest: 1969-12-31 23:59:59Z\nLatest: 1970-01-01 00:00:01Z\n"));
    }

    #[test]
    fn summary_json_escapes_unit_names() {
        let stats = summarize([Entry {
            identifier: Some("\"path\\\n\t\0🔥".into()),
            priority: 4,
            ..Entry::default()
        }]);
        assert_eq!(
            stats.to_json(),
            r#"{"total":1,"priorities":{"warning":1},"top_units":[{"unit":"\"path\\\n\t\u0000🔥","count":1}]}"#
        );
    }
}
