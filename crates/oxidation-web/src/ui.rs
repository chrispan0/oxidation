use crate::probes::*;
use crate::{fmt_uptime, html_escape, Status};

/// The dashboard's only script, inlined verbatim between `<script>` and
/// `</script>`; the CSP pins it by hash (see `http::content_security_policy`).
pub(crate) const SCRIPT: &str = include_str!("index.js");

fn row(id: &str, label: &str, value: &str) -> String {
    format!(
        r#"<div class="row"><dt>{label}</dt><dd id="{id}">{}</dd></div>"#,
        html_escape(value)
    )
}

fn level(value: Level) -> String {
    let label = value.label();
    format!(
        r#"<span class="level {label}">{}</span>"#,
        label.to_ascii_uppercase()
    )
}

/// Render the host page with unavailable placeholders for uncollected probes.
pub fn render_index(s: &Status) -> String {
    let services = Err("Service probe has not been run".into());
    index(
        s,
        &services,
        &health(&services, HealthInputs::default()),
        &Update {
            bootc_present: false,
            ostree_booted: false,
            status: Err("Update probe has not been run".into()),
        },
    )
}

pub(crate) fn index(
    s: &Status,
    services: &Probe<ServiceList>,
    health: &Health,
    update: &Update,
) -> String {
    let host = html_escape(&s.hostname);
    let rows = [
        row("hostname", "Hostname", &s.hostname),
        row("os", "Operating system", &s.os),
        row("os_id", "OS ID", &s.os_id),
        row("os_version", "OS version", &s.os_version),
        row("kernel", "Kernel", &s.kernel),
        row("arch", "Architecture", &s.arch),
        row(
            "uptime",
            "Uptime",
            &s.uptime_secs.map_or_else(|| "unknown".into(), fmt_uptime),
        ),
    ]
    .concat();
    let checks = health
        .checks
        .iter()
        .map(|c| {
            format!(
                "<li>{} <strong>{}</strong> — {}</li>",
                level(c.level),
                c.name,
                html_escape(&c.detail)
            )
        })
        .collect::<String>();
    let health = format!(
        r#"<p>Overall {}</p><ul class="checks">{checks}</ul>"#,
        level(health.level)
    );
    let services = match services {
        Ok(list) => {
            let c = &list.counts;
            let note = if list.counts_partial {
                " Counts are partial because probe output was capped."
            } else if list.truncated {
                " The table is capped at 500 units."
            } else {
                ""
            };
            format!(
                "{} total · {} active · {} failed · {} inactive · {} other.{note}",
                c.total, c.active, c.failed, c.inactive, c.other
            )
        }
        Err(error) => format!("Unavailable — {}", html_escape(error)),
    };
    let flags = format!(
        "<p>bootc {} · OSTree boot marker {}</p>",
        if update.bootc_present {
            "present"
        } else {
            "absent"
        },
        if update.ostree_booted {
            "present"
        } else {
            "absent"
        }
    );
    let update = match &update.status {
        Ok(status) => {
            let images = [
                row(
                    "booted",
                    "Booted image",
                    status.booted.as_deref().unwrap_or("Unavailable"),
                ),
                row(
                    "staged",
                    "Staged image",
                    status.staged.as_deref().unwrap_or("Unavailable"),
                ),
                row(
                    "rollback",
                    "Rollback image",
                    status.rollback.as_deref().unwrap_or("Unavailable"),
                ),
            ]
            .concat();
            let summary = html_escape(&status.summary.lines.join("\n"));
            let truncation = if status.summary.truncated {
                " (truncated)"
            } else {
                ""
            };
            format!("{flags}<dl>{images}</dl><details><summary>bootc status{truncation}</summary><pre>{summary}</pre></details>")
        }
        Err(error) => format!("{flags}<p>Unavailable — {}</p>", html_escape(error)),
    };
    let mut html = String::new();
    for (i, part) in include_str!("index.html").split("@@").enumerate() {
        html.push_str(if i % 2 == 0 {
            part
        } else {
            match part {
                "host" => &host,
                "rows" => &rows,
                "health" => &health,
                "services" => &services,
                "journal" => JOURNAL_NOTE,
                "update" => &update,
                "mutations" => MUTATIONS_NOTE,
                "script" => SCRIPT,
                _ => "",
            }
        });
    }
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> String {
        let s = Status {
            hostname: "ox".into(),
            os: "Oxidation".into(),
            os_id: "oxidation".into(),
            os_version: "1".into(),
            kernel: "6".into(),
            arch: "x86_64".into(),
            uptime_secs: Some(60),
        };
        render_index(&s)
    }

    #[test]
    fn polish_controls_and_handlers_present() {
        let html = page();
        for needle in [
            r#"id="search""#,
            r#"id="failed-banner""#,
            r#"id="failed-text" role="status""#,
            r#"id="failed-show""#,
            r#"id="auto-refresh" type="checkbox""#,
            "Auto-refresh (30s)",
            r#"id="health-body""#,
            r#"addEventListener("input", renderServices)"#,
            "toLowerCase().includes(needle)",
            " of \" + loaded.units.length + \" units",
            "setInterval(autoTick, 30000)",
            "if (document.hidden) return;",
            "clearInterval(autoTimer)",
            "if (!servicesBusy) loadServices(true)",
        ] {
            assert!(html.contains(needle), "missing {needle}");
        }
        assert!(
            !html.contains(r#"type="checkbox" checked"#),
            "auto-refresh must default off"
        );
        assert!(
            !html.contains("innerHTML"),
            "probe data must use textContent"
        );
    }

    #[test]
    fn deployments_panel_is_on_demand_and_uses_text_content() {
        let html = page();
        for needle in [
            r#"id="load-deployments">Load deployments"#,
            r#"id="deployment-images" hidden"#,
            r#"id="deployment-booted""#,
            r#"id="deployment-staged""#,
            r#"id="deployment-rollback""#,
        ] {
            assert!(html.contains(needle), "missing {needle}");
        }
        let script = include_str!("index.js");
        let (_, after_click) = script
            .split_once(r#"byId("load-deployments").addEventListener("click""#)
            .expect("deployment click handler");
        let handler = after_click.split_once("\n});").unwrap().0;
        assert!(handler.contains(r#"get("/api/deployments")"#));
        assert!(handler.contains(r#"byId("deployment-" + slot).textContent"#));
        assert_eq!(script.matches("/api/deployments").count(), 1);
        assert!(!handler.contains("innerHTML"));
    }

    #[test]
    fn filter_change_clears_cached_services_before_loading() {
        // Regression: a failed load for a new state filter kept the
        // previous filter's rows in `loaded`, so editing Search
        // rendered them under the new filter and replaced the failure
        // message with a row count.
        let script = include_str!("index.js");
        let (_, load) = script
            .split_once("async function loadServices")
            .expect("loadServices");
        let non_quiet = load.split_once("try {").unwrap().0;
        assert!(non_quiet.contains("loaded = {units: [], truncated: false};"));
        assert!(non_quiet.contains("updateBanner();"));
        assert!(load.contains("if (!quiet) servicesError = note.textContent;"));
        let (_, render) = script
            .split_once("function renderServices()")
            .expect("renderServices");
        let render = render.split_once("\n}\n").unwrap().0;
        assert!(render.contains("if (servicesError)"));
        assert!(render.contains("note.textContent = servicesError;"));
    }

    #[test]
    fn executed_but_unrecorded_mutation_warns_and_refreshes() {
        // Regression: postMutation threw away the structured body, so
        // an executed-but-unrecorded mutation showed the same generic
        // failure as a refusal, with no state refresh and nothing
        // telling the operator to verify before retrying.
        let script = include_str!("index.js");
        let (_, post) = script
            .split_once("async function postMutation")
            .expect("postMutation");
        let post = post.split_once("\n}\n").unwrap().0;
        assert!(post.contains("error.data = data;"));
        assert!(post.contains("if (!error.data?.executed) throw error;"));
        assert!(post.contains("error.data.audit_recorded === false"));
        assert!(post.contains("audit outcome could not"));
        assert!(post.contains("Do not retry yet"));
        assert!(post.contains("verify the unit's current state first"));
        assert!(post.contains("loadServices();"));
    }

    #[test]
    fn polish_adds_no_external_urls_or_gradients() {
        let html = page();
        assert!(!html.contains("gradient"));
        assert!(!html.contains("animation") && !html.contains("transition"));
        for scheme in ["http://", "https://", "//cdn", "src=\"http"] {
            assert!(!html.contains(scheme), "external reference {scheme}");
        }
    }
}
