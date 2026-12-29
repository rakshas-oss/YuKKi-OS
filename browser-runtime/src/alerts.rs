use super::RuntimeEvent;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tao::event_loop::EventLoopProxy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Alert {
    pub label: &'static str,
    pub data: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    target: String,
    asset: String,
    cve: String,
    priority: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    generated: u64,
    ok: bool,
    total: usize,
    rows: Vec<Row>,
}

fn parse(data: &[u8], now: u64) -> Option<Alert> {
    let s: Snapshot = serde_json::from_slice(data).ok()?;
    if !s.ok
        || s.schema != "stovecoil.alerts.v1"
        || now.checked_sub(s.generated)? > 86_400
        || s.total > 100_000
        || s.rows.len() != s.total.min(100)
        || s.rows.iter().any(|row| {
            row.priority > 100
                || [&row.target, &row.asset, &row.cve]
                    .iter()
                    .any(|id| id.trim().is_empty() || id.len() > 4096)
        })
    {
        return None;
    }
    Some(Alert {
        label: if s.total == 0 { "Alerts" } else { "Alerts !" },
        data: serde_json::to_string(&s).ok()?.replace('<', "\\u003c"),
    })
}

fn read(path: &Path) -> Option<Alert> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > 262144 {
        return None;
    }
    let mut data = Vec::new();
    File::open(path)
        .ok()?
        .take(262145)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() > 262144 {
        return None;
    }
    parse(
        &data,
        SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs(),
    )
}

pub(super) fn watch(proxy: EventLoopProxy<RuntimeEvent>) {
    let Some(path) = std::env::var_os("YUKKI_STOVECOIL_ALERTS") else {
        return;
    };
    std::thread::spawn(move || {
        let mut previous = None;
        loop {
            let alert = read(Path::new(&path)).unwrap_or_else(|| Alert {
                label: "Alerts ?",
                data: r#"{"ok":false,"rows":[]}"#.into(),
            });
            if previous.as_ref() != Some(&alert) {
                previous = Some(alert.clone());
                if proxy.send_event(RuntimeEvent::Alerts(alert)).is_err() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

pub(super) fn render(alert: &Alert) -> String {
    include_str!("../assets/alerts.html").replace("__SNAPSHOT__", &alert.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_are_text_and_expire() {
        let data = br#"{"schema":"stovecoil.alerts.v1","generated":10,"ok":true,"total":1,"rows":[{"asset":"</script>","target":"n","cve":"CVE-2026-1234","priority":88}]}"#;
        let alert = parse(data, 11).unwrap();
        assert_eq!(alert.label, "Alerts !");
        assert!(render(&alert).contains(r"\u003c/script>"));
        assert!(!alert.data.contains('<'));
        assert!(parse(data, 86411).is_none());
        assert!(parse(data, 9).is_none());
        assert!(parse(b"{}", 11).is_none());
    }
}
