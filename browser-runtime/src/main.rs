#[cfg(target_os = "linux")]
use gtk::prelude::*;
use serde::Deserialize;
use std::{
    env,
    error::Error,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use tao::platform::unix::WindowExtUnix;
use tao::{
    dpi::{LogicalSize, PhysicalSize},
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::{Window, WindowBuilder},
};
use url::Url;
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;
use wry::{
    dpi::{LogicalPosition, LogicalSize as WebViewLogicalSize},
    NewWindowResponse, PageLoadEvent, PermissionResponse, ProxyConfig, ProxyEndpoint, Rect,
    WebView, WebViewBuilder,
};
#[cfg(target_os = "windows")]
use wry::{WebViewBuilderExtWindows, WebViewExtWindows};

mod alerts;
mod failure_history;

use yukki_browser_runtime::{
    accelerator::{rgba_gain_cpu, BrowserAcceleratorScheduler},
    policy::{resolve_address, validate_navigation},
    store::{self, BrowserState},
    EngineAdapter, MAX_TABS,
};
use yukkios::{
    crawler::{CrawlEvent, Crawler, CrawlerConfig},
    stream_observation::{
        publish_observation_batch, MultivariateObservation, OBSERVATION_SCHEMA_VERSION,
    },
};

const DEFAULT_URL: &str = "https://example.com";

// Compact atomic diagnostic ring. Records contain only enums and numeric codes.
static FAILURE_HISTORY: failure_history::FailureHistory = failure_history::FailureHistory::new();
const TOOLBAR_HEIGHT: f64 = 122.0;
const MAX_TITLE_BYTES: usize = 512;
static LAST_TITLE_EVENT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static NEXT_CRAWL_RUN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxDisplayBackend {
    Auto,
    Wayland,
    X11,
    XWayland,
}

#[cfg(target_os = "linux")]
fn parse_linux_display_backend(value: Option<&str>) -> Result<LinuxDisplayBackend, String> {
    match value.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(LinuxDisplayBackend::Auto),
        "wayland" => Ok(LinuxDisplayBackend::Wayland),
        "x11" => Ok(LinuxDisplayBackend::X11),
        "xwayland" => Ok(LinuxDisplayBackend::XWayland),
        other => Err(format!(
            "Unsupported YUKKI_BROWSER_DISPLAY_BACKEND '{other}'; use auto, wayland, x11, or xwayland"
        )),
    }
}

#[cfg(target_os = "linux")]
fn has_display_value(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
}

#[cfg(target_os = "linux")]
fn resolve_linux_gdk_backend(
    requested: Option<&str>,
    wayland_display: Option<&str>,
    x_display: Option<&str>,
    session_type: Option<&str>,
) -> Result<Option<&'static str>, String> {
    match parse_linux_display_backend(requested)? {
        LinuxDisplayBackend::Auto => {
            // Keep GDK_BACKEND untouched so GTK can honor desktop/session policy.
            Ok(None)
        }
        LinuxDisplayBackend::Wayland => {
            if !has_display_value(wayland_display) {
                return Err(
                    "YUKKI_BROWSER_DISPLAY_BACKEND=wayland requires a non-empty WAYLAND_DISPLAY"
                        .to_owned(),
                );
            }
            Ok(Some("wayland"))
        }
        LinuxDisplayBackend::X11 => {
            if !has_display_value(x_display) {
                return Err(
                    "YUKKI_BROWSER_DISPLAY_BACKEND=x11 requires a non-empty DISPLAY (Xorg or XWayland)"
                        .to_owned(),
                );
            }
            Ok(Some("x11"))
        }
        LinuxDisplayBackend::XWayland => {
            if !has_display_value(x_display) {
                return Err(
                    "YUKKI_BROWSER_DISPLAY_BACKEND=xwayland requires a non-empty DISPLAY supplied by XWayland"
                        .to_owned(),
                );
            }
            let wayland_session = has_display_value(wayland_display)
                || session_type.is_some_and(|value| value.trim().eq_ignore_ascii_case("wayland"));
            if !wayland_session {
                return Err(
                    "YUKKI_BROWSER_DISPLAY_BACKEND=xwayland requires a Wayland session (WAYLAND_DISPLAY or XDG_SESSION_TYPE=wayland)"
                        .to_owned(),
                );
            }
            Ok(Some("x11"))
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_linux_display_backend() -> Result<(), Box<dyn Error>> {
    let backend = resolve_linux_gdk_backend(
        env::var("YUKKI_BROWSER_DISPLAY_BACKEND").ok().as_deref(),
        env::var("WAYLAND_DISPLAY").ok().as_deref(),
        env::var("DISPLAY").ok().as_deref(),
        env::var("XDG_SESSION_TYPE").ok().as_deref(),
    )
    .map_err(std::io::Error::other)?;

    if let Some(backend) = backend {
        // GDK reads this during initialization. Set it before GTK/Tao creates
        // any display objects so the requested transport is selected reliably.
        env::set_var("GDK_BACKEND", backend);
    }
    gtk::init()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_linux_webview_hosts(window: &Window) -> Result<(gtk::Fixed, gtk::Fixed), Box<dyn Error>> {
    let root = window.default_vbox().ok_or_else(|| {
        std::io::Error::other("Tao did not create its default GTK vertical container")
    })?;
    let toolbar_host = gtk::Fixed::new();
    toolbar_host.set_size_request(-1, TOOLBAR_HEIGHT.ceil() as i32);
    let page_host = gtk::Fixed::new();

    // Wry's GTK-container integration is the supported path for both native
    // Wayland and X11/XWayland. A shared Fixed host also lets tabs overlap and
    // switch visibility without creating unsupported Wayland child surfaces.
    root.pack_start(&toolbar_host, false, false, 0);
    root.pack_start(&page_host, true, true, 0);
    toolbar_host.show();
    page_host.show();
    Ok((toolbar_host, page_host))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrawlerUiMessage {
    action: String,
    seeds: Option<Vec<String>>,
    allowed_domains: Option<Vec<String>>,
    max_pages: Option<usize>,
    publish_to_control_plane: Option<bool>,
    url: Option<String>,
    title: Option<String>,
    summary: Option<String>,
    fetched_at_unix_ms: Option<u128>,
    status_code: Option<u16>,
    document_bytes: Option<u64>,
    depth: Option<usize>,
    sha256: Option<String>,
    links: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UiMessage {
    action: String,
    url: Option<String>,
    tab_id: Option<u64>,
}

fn valid_crawler_ui_message(message: &CrawlerUiMessage) -> bool {
    match message.action.as_str() {
        "ready" => {
            message.seeds.is_none()
                && message.allowed_domains.is_none()
                && message.max_pages.is_none()
                && message.publish_to_control_plane.is_none()
                && message.url.is_none()
                && message.title.is_none()
                && message.summary.is_none()
                && message.fetched_at_unix_ms.is_none()
                && message.status_code.is_none()
                && message.document_bytes.is_none()
                && message.depth.is_none()
                && message.sha256.is_none()
                && message.links.is_none()
        }
        "start_crawl" => {
            let seeds_ok = message.seeds.as_ref().is_some_and(|items| {
                !items.is_empty()
                    && items.len() <= 16
                    && items.iter().all(|item| {
                        item == item.trim()
                            && !item.is_empty()
                            && item.len() <= 2048
                            && !item.chars().any(char::is_whitespace)
                    })
            });
            let domains_ok = message.allowed_domains.as_ref().is_some_and(|items| {
                !items.is_empty()
                    && items.len() <= 256
                    && items.iter().all(|item| {
                        item == item.trim()
                            && !item.is_empty()
                            && item.len() <= 253
                            && !item.contains('/')
                            && !item.contains(':')
                            && !item.contains('*')
                            && !item.chars().any(char::is_whitespace)
                    })
            });
            seeds_ok
                && domains_ok
                && message
                    .max_pages
                    .is_some_and(|pages| (1..=1000).contains(&pages))
                && message.url.is_none()
                && message.title.is_none()
                && message.summary.is_none()
                && message.fetched_at_unix_ms.is_none()
                && message.status_code.is_none()
                && message.document_bytes.is_none()
                && message.depth.is_none()
                && message.sha256.is_none()
                && message.links.is_none()
        }
        "open_summary" => {
            message.seeds.is_none()
                && message.allowed_domains.is_none()
                && message.max_pages.is_none()
                && message.publish_to_control_plane.is_none()
                && message
                    .url
                    .as_ref()
                    .is_some_and(|value| !value.trim().is_empty() && value.len() <= 2048)
                && message
                    .title
                    .as_ref()
                    .is_some_and(|value| value.len() <= 256)
                && message
                    .summary
                    .as_ref()
                    .is_some_and(|value| value.len() <= 480)
                && message.sha256.as_ref().is_some_and(|value| {
                    value.is_empty()
                        || (value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit()))
                })
                && message.links.as_ref().is_some_and(|items| {
                    items.len() <= 8
                        && items.iter().all(|item| {
                            !item.trim().is_empty()
                                && item.len() <= 1024
                                && !item.chars().any(char::is_whitespace)
                        })
                })
                && message.depth.is_none_or(|depth| depth <= 1000)
        }
        _ => false,
    }
}

fn valid_ui_message(message: &UiMessage) -> bool {
    let url_valid = message
        .url
        .as_ref()
        .is_none_or(|url| !url.trim().is_empty() && url.len() <= 2048);
    match message.action.as_str() {
        "navigate" => url_valid && message.url.is_some() && message.tab_id.is_none(),
        "new_tab" => url_valid && message.tab_id.is_none(),
        "switch_tab" => message.url.is_none() && message.tab_id.is_some(),
        "close_tab" => message.url.is_none() && message.tab_id.is_none(),
        "ready" | "back" | "forward" | "reload" | "bookmark" | "graphics_test" | "crawler_tab"
        | "alerts_tab" => message.url.is_none() && message.tab_id.is_none(),
        _ => false,
    }
}

fn is_wasm_failure(message: &str) -> bool {
    let normalized = message.to_ascii_lowercase();
    normalized.contains("wasm")
        || normalized.contains("webassembly")
        || normalized.contains("fuel")
        || normalized.contains("trap")
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn truncate_json_string(value: &mut serde_json::Value, key: &str, max_bytes: usize) {
    let bounded = value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|text| text.len() > max_bytes)
        .map(|text| truncate_utf8(text, max_bytes));
    if let (Some(bounded), Some(object)) = (bounded, value.as_object_mut()) {
        if let Some(field) = object.get_mut(key) {
            *field = serde_json::Value::String(bounded);
        }
    }
}

fn bound_crawler_payload(payload: &mut serde_json::Value) {
    truncate_json_string(payload, "message", 2048);
    if let Some(page) = payload.get_mut("page") {
        truncate_json_string(page, "url", 2048);
        truncate_json_string(page, "title", 256);
        truncate_json_string(page, "summary", 480);
        truncate_json_string(page, "error", 256);
        if let Some(links) = page
            .get_mut("links")
            .and_then(serde_json::Value::as_array_mut)
        {
            links.truncate(8);
            for link in links {
                if let Some(value) = link.as_str() {
                    *link = serde_json::Value::String(truncate_utf8(value, 1024));
                }
            }
        }
    }
}

enum RuntimeEvent {
    Ui(UiMessage),
    CrawlerUi {
        tab_id: u64,
        message: CrawlerUiMessage,
    },
    CrawlerUpdate {
        tab_id: u64,
        payload: String,
        acknowledgement: tokio::sync::oneshot::Sender<()>,
    },
    Visited {
        tab_id: u64,
        url: String,
    },
    TitleChanged {
        tab_id: u64,
        title: String,
    },
    LoadFinished {
        tab_id: u64,
        url: String,
        duration_ms: u128,
    },
    Alerts(alerts::Alert),
    Notice(String),
    Exit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TabKind {
    Page,
    CrawlerUtility,
    Alerts,
}

struct Tab {
    id: u64,
    kind: TabKind,
    engine: WryEngineAdapter,
    url: String,
    title: String,
    last_load_ms: Option<u128>,
}

struct WryEngineAdapter {
    view: WebView,
}

struct CrawlerRunningGuard {
    running: Arc<AtomicBool>,
    proxy: EventLoopProxy<RuntimeEvent>,
    tab_id: u64,
    run_id: u64,
    completed: bool,
}

impl Drop for CrawlerRunningGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        if self.completed {
            return;
        }
        let panicking = std::thread::panicking();
        FAILURE_HISTORY.record_for_run(
            self.run_id,
            if panicking {
                failure_history::FailureKind::Panic
            } else {
                failure_history::FailureKind::RunFailed
            },
            4,
            panicking,
        );
        let (acknowledgement, _receiver) = tokio::sync::oneshot::channel();
        let _ = self.proxy.send_event(RuntimeEvent::CrawlerUpdate {
            tab_id: self.tab_id,
            payload: r#"{"kind":"history_flush"}"#.to_owned(),
            acknowledgement,
        });
    }
}

impl EngineAdapter for WryEngineAdapter {
    fn navigate(&self, url: &Url) -> Result<(), String> {
        self.view
            .load_url(url.as_str())
            .map_err(|error| error.to_string())
    }

    fn back(&self) -> Result<(), String> {
        self.view.go_back().map_err(|error| error.to_string())
    }

    fn forward(&self) -> Result<(), String> {
        self.view.go_forward().map_err(|error| error.to_string())
    }

    fn reload(&self) -> Result<(), String> {
        self.view.reload().map_err(|error| error.to_string())
    }

    fn can_go_back(&self) -> Result<bool, String> {
        self.view.can_go_back().map_err(|error| error.to_string())
    }

    fn can_go_forward(&self) -> Result<bool, String> {
        self.view
            .can_go_forward()
            .map_err(|error| error.to_string())
    }
}

fn logical_rect(width: f64, height: f64, y: f64) -> Rect {
    Rect {
        position: LogicalPosition::new(0.0, y).into(),
        size: WebViewLogicalSize::new(width, height.max(1.0)).into(),
    }
}

fn page_rect(size: PhysicalSize<u32>, scale_factor: f64) -> Rect {
    let logical = size.to_logical::<f64>(scale_factor);
    #[cfg(target_os = "linux")]
    let y = 0.0;
    #[cfg(not(target_os = "linux"))]
    let y = TOOLBAR_HEIGHT;
    logical_rect(logical.width, logical.height - TOOLBAR_HEIGHT, y)
}

fn toolbar_rect(size: PhysicalSize<u32>, scale_factor: f64) -> Rect {
    let logical = size.to_logical::<f64>(scale_factor);
    logical_rect(logical.width, TOOLBAR_HEIGHT, 0.0)
}

fn configured_proxy() -> Result<Option<ProxyConfig>, String> {
    let Some(raw) = env::var_os("YUKKI_BROWSER_PROXY") else {
        return Ok(None);
    };
    let raw = raw.to_string_lossy();
    let url = Url::parse(&raw).map_err(|_| {
        "YUKKI_BROWSER_PROXY must be an explicit http://host:port or socks5://host:port URL"
            .to_owned()
    })?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "YUKKI_BROWSER_PROXY cannot contain credentials, paths, queries, or fragments"
                .to_owned(),
        );
    }
    let host = url
        .host_str()
        .ok_or_else(|| "Proxy URL is missing a host".to_owned())?;
    let port = url
        .port()
        .ok_or_else(|| "Proxy URL must include an explicit port".to_owned())?;
    let endpoint = ProxyEndpoint {
        host: host.to_owned(),
        port: port.to_string(),
    };
    match url.scheme() {
        "http" => Ok(Some(ProxyConfig::Http(endpoint))),
        "socks5" => Ok(Some(ProxyConfig::Socks5(endpoint))),
        _ => Err("Only HTTP CONNECT and SOCKS5 browser proxies are supported".to_owned()),
    }
}

fn build_page(
    _window: &Window,
    #[cfg(target_os = "windows")] toolbar: &WebView,
    #[cfg(target_os = "linux")] page_host: &gtk::Fixed,
    proxy: &EventLoopProxy<RuntimeEvent>,
    tab_id: u64,
    url: &str,
    bounds: Rect,
    visible: bool,
) -> Result<WryEngineAdapter, Box<dyn Error>> {
    let navigation_proxy = proxy.clone();
    let title_proxy = proxy.clone();
    let popup_proxy = proxy.clone();
    let load_proxy = proxy.clone();
    let proxy_config = configured_proxy().map_err(std::io::Error::other)?;
    let load_started = Arc::new(Mutex::new(None::<(String, Instant)>));
    let started_state = Arc::clone(&load_started);
    let finished_state = Arc::clone(&load_started);

    let mut builder = WebViewBuilder::new()
        .with_url(url)
        .with_bounds(bounds)
        .with_visible(visible)
        .with_incognito(true)
        .with_autoplay(false)
        .with_clipboard(false)
        .with_devtools(cfg!(debug_assertions))
        .with_navigation_handler(move |candidate| match validate_navigation(&candidate) {
            Ok(validated) => {
                let _ = navigation_proxy.send_event(RuntimeEvent::Visited {
                    tab_id,
                    url: validated.to_string(),
                });
                true
            }
            Err(error) => {
                let _ = navigation_proxy.send_event(RuntimeEvent::Notice(error.to_string()));
                false
            }
        })
        .with_new_window_req_handler(move |candidate, _features| {
            if validate_navigation(&candidate).is_ok() {
                let _ = popup_proxy.send_event(RuntimeEvent::Ui(UiMessage {
                    action: "new_tab".to_owned(),
                    url: Some(candidate),
                    tab_id: None,
                }));
            }
            NewWindowResponse::Deny
        })
        // Keep the engine's platform-native prompt behavior. The UI does not
        // receive privileged host APIs or silently approve site capabilities.
        .with_permission_handler(|_kind| PermissionResponse::Default)
        // Downloads are intentionally denied until a byte-quota and safe
        // destination manager exists. Never silently permit unbounded writes.
        .with_download_started_handler(|_url, _path| false)
        .with_document_title_changed_handler(move |mut title| {
            if title.len() > MAX_TITLE_BYTES {
                FAILURE_HISTORY.record(failure_history::FailureKind::BoundsViolation, 1);
                while !title.is_char_boundary(MAX_TITLE_BYTES) {
                    title.pop();
                }
                title.truncate(MAX_TITLE_BYTES);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let previous = LAST_TITLE_EVENT_MS.load(Ordering::Relaxed);
            if now.saturating_sub(previous) < 100 {
                FAILURE_HISTORY.record(failure_history::FailureKind::QueueOverflow, 1);
                return;
            }
            if LAST_TITLE_EVENT_MS
                .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                let _ = title_proxy.send_event(RuntimeEvent::TitleChanged { tab_id, title });
            } else {
                FAILURE_HISTORY.record(failure_history::FailureKind::QueueOverflow, 2);
            }
        })
        .with_on_page_load_handler(move |event, url| {
            if matches!(event, PageLoadEvent::Started) {
                if let Ok(mut started) = started_state.lock() {
                    *started = Some((url, Instant::now()));
                }
            } else if let Some((started_url, started_at)) = finished_state
                .lock()
                .ok()
                .and_then(|mut started| started.take())
            {
                let _ = load_proxy.send_event(RuntimeEvent::LoadFinished {
                    tab_id,
                    url: if started_url.is_empty() {
                        url
                    } else {
                        started_url
                    },
                    duration_ms: started_at.elapsed().as_millis(),
                });
            }
        });
    #[cfg(target_os = "windows")]
    {
        // Reuse the toolbar's environment: WebView2 requires sibling controllers
        // to share one environment when they share the same runtime profile.
        builder = builder.with_environment(toolbar.environment());
    }
    if let Some(proxy) = proxy_config {
        builder = builder.with_proxy_config(proxy);
    }
    #[cfg(target_os = "linux")]
    let view = builder.build_gtk(page_host).map_err(|error| {
        std::io::Error::other(format!("WebView page initialization failed: {error}"))
    })?;
    #[cfg(not(target_os = "linux"))]
    let view = builder.build_as_child(_window).map_err(|error| {
        std::io::Error::other(format!("WebView page initialization failed: {error}"))
    })?;

    Ok(WryEngineAdapter { view })
}

fn build_alert_utility(
    _window: &Window,
    #[cfg(target_os = "windows")] toolbar: &WebView,
    #[cfg(target_os = "linux")] page_host: &gtk::Fixed,
    alert: &alerts::Alert,
    bounds: Rect,
    visible: bool,
) -> Result<WryEngineAdapter, Box<dyn Error>> {
    let builder = WebViewBuilder::new()
        .with_html(alerts::render(alert))
        .with_bounds(bounds)
        .with_visible(visible)
        .with_incognito(true)
        .with_autoplay(false)
        .with_clipboard(false)
        .with_devtools(false)
        .with_navigation_handler(|url| url == "about:blank" || url.starts_with("data:text/html"))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_permission_handler(|_kind| PermissionResponse::Default)
        .with_download_started_handler(|_url, _path| false);
    #[cfg(target_os = "windows")]
    let builder = builder.with_environment(toolbar.environment());
    #[cfg(target_os = "linux")]
    let view = builder.build_gtk(page_host).map_err(|error| {
        std::io::Error::other(format!(
            "WebView alert utility initialization failed: {error}"
        ))
    })?;
    #[cfg(not(target_os = "linux"))]
    let view = builder.build_as_child(_window).map_err(|error| {
        std::io::Error::other(format!(
            "WebView alert utility initialization failed: {error}"
        ))
    })?;
    Ok(WryEngineAdapter { view })
}

fn build_crawler_utility(
    _window: &Window,
    #[cfg(target_os = "windows")] toolbar: &WebView,
    #[cfg(target_os = "linux")] page_host: &gtk::Fixed,
    proxy: &EventLoopProxy<RuntimeEvent>,
    tab_id: u64,
    bounds: Rect,
    visible: bool,
) -> Result<WryEngineAdapter, Box<dyn Error>> {
    let ipc_proxy = proxy.clone();
    let builder = WebViewBuilder::new()
        .with_html(include_str!("../assets/crawler.html"))
        .with_bounds(bounds)
        .with_visible(visible)
        .with_incognito(true)
        .with_autoplay(false)
        .with_clipboard(false)
        .with_devtools(cfg!(debug_assertions))
        .with_ipc_handler(move |request| {
            if request.body().len() > 16 * 1024 {
                FAILURE_HISTORY.record(failure_history::FailureKind::BoundsViolation, 2);
                return;
            }
            if let Ok(message) = serde_json::from_str::<CrawlerUiMessage>(request.body()) {
                if valid_crawler_ui_message(&message) {
                    let _ = ipc_proxy.send_event(RuntimeEvent::CrawlerUi { tab_id, message });
                } else {
                    FAILURE_HISTORY.record(failure_history::FailureKind::MessageRejected, 1);
                }
            } else {
                FAILURE_HISTORY.record(failure_history::FailureKind::MessageRejected, 2);
            }
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_permission_handler(|_kind| PermissionResponse::Default)
        .with_download_started_handler(|_url, _path| false);
    #[cfg(target_os = "windows")]
    let builder = builder.with_environment(toolbar.environment());
    #[cfg(target_os = "linux")]
    let view = builder.build_gtk(page_host).map_err(|error| {
        std::io::Error::other(format!(
            "WebView crawler utility initialization failed: {error}"
        ))
    })?;
    #[cfg(not(target_os = "linux"))]
    let view = builder.build_as_child(_window).map_err(|error| {
        std::io::Error::other(format!(
            "WebView crawler utility initialization failed: {error}"
        ))
    })?;
    Ok(WryEngineAdapter { view })
}

fn build_toolbar(
    #[cfg(not(target_os = "linux"))] window: &Window,
    #[cfg(target_os = "linux")] toolbar_host: &gtk::Fixed,
    proxy: &EventLoopProxy<RuntimeEvent>,
    size: PhysicalSize<u32>,
    scale_factor: f64,
) -> Result<WebView, Box<dyn Error>> {
    let ipc_proxy = proxy.clone();
    let proxy_config = configured_proxy().map_err(std::io::Error::other)?;
    let mut builder = WebViewBuilder::new()
        .with_html(include_str!("../assets/shell.html"))
        .with_bounds(toolbar_rect(size, scale_factor))
        // Keep the toolbar, page, and crawler WebViews on the same WebView2
        // controller mode. Mixing private and non-private controllers while
        // sharing the runtime profile can fail with ERROR_INVALID_STATE.
        .with_incognito(true)
        .with_ipc_handler(move |request| {
            // The toolbar is local, but still treat its IPC as untrusted input:
            // cap the body before JSON parsing and constrain the command schema.
            if request.body().len() > 4096 {
                FAILURE_HISTORY.record(failure_history::FailureKind::BoundsViolation, 3);
                return;
            }
            if let Ok(message) = serde_json::from_str::<UiMessage>(request.body()) {
                let known_action = matches!(
                    message.action.as_str(),
                    "ready"
                        | "navigate"
                        | "back"
                        | "forward"
                        | "reload"
                        | "bookmark"
                        | "new_tab"
                        | "close_tab"
                        | "switch_tab"
                        | "graphics_test"
                        | "crawler_tab"
                        | "alerts_tab"
                );
                if known_action && message.action.len() <= 32 && valid_ui_message(&message) {
                    let _ = ipc_proxy.send_event(RuntimeEvent::Ui(message));
                } else {
                    FAILURE_HISTORY.record(failure_history::FailureKind::MessageRejected, 3);
                }
            } else {
                FAILURE_HISTORY.record(failure_history::FailureKind::MessageRejected, 4);
            }
        });
    if let Some(proxy) = proxy_config {
        builder = builder.with_proxy_config(proxy);
    }
    #[cfg(target_os = "linux")]
    let toolbar = builder.build_gtk(toolbar_host).map_err(|error| {
        std::io::Error::other(format!("WebView toolbar initialization failed: {error}"))
    })?;
    #[cfg(not(target_os = "linux"))]
    let toolbar = builder.build_as_child(window).map_err(|error| {
        std::io::Error::other(format!("WebView toolbar initialization failed: {error}"))
    })?;
    Ok(toolbar)
}

fn sync_chrome(
    toolbar: &WebView,
    window: &Window,
    tabs: &[Tab],
    selected_tab_id: u64,
    state: &BrowserState,
    status: &str,
) {
    let tab_data: Vec<_> = tabs
        .iter()
        .map(|tab| {
            serde_json::json!({
                "id": tab.id,
                "url": tab.url,
                "title": if tab.title.is_empty() { tab.url.as_str() } else { tab.title.as_str() },
                "load_ms": tab.last_load_ms
            })
        })
        .collect();

    let active = tabs.iter().find(|tab| tab.id == selected_tab_id);
    let can_go_back = active
        .and_then(|tab| tab.engine.can_go_back().ok())
        .unwrap_or(false);
    let can_go_forward = active
        .and_then(|tab| tab.engine.can_go_forward().ok())
        .unwrap_or(false);

    let payload = serde_json::json!({
        "active_tab_id": selected_tab_id,
        "tabs": tab_data,
        "bookmarks": state.bookmarks,
        "history": state.history,
        "can_go_back": can_go_back,
        "can_go_forward": can_go_forward,
        "status": status
    });

    if let Ok(json) = serde_json::to_string(&payload) {
        let script = format!("window.yukkiBrowser && window.yukkiBrowser.render({json});");
        let _ = toolbar.evaluate_script(&script);
    }

    if let Some(tab) = active {
        let title = if tab.title.is_empty() {
            &tab.url
        } else {
            &tab.title
        };
        window.set_title(&format!("YuKKi Browser — {title}"));
    }
}

fn resize_views(toolbar: &WebView, tabs: &[Tab], size: PhysicalSize<u32>, scale_factor: f64) {
    let _ = toolbar.set_bounds(toolbar_rect(size, scale_factor));
    let bounds = page_rect(size, scale_factor);
    for tab in tabs {
        let _ = tab.engine.view.set_bounds(bounds);
    }
}

fn set_active_tab(tabs: &mut [Tab], selected_tab_id: u64) {
    for tab in tabs {
        let _ = tab.engine.view.set_visible(tab.id == selected_tab_id);
    }
}

fn add_tab(
    window: &Window,
    #[cfg(target_os = "windows")] toolbar: &WebView,
    #[cfg(target_os = "linux")] page_host: &gtk::Fixed,
    proxy: &EventLoopProxy<RuntimeEvent>,
    tabs: &mut Vec<Tab>,
    next_tab_id: &mut u64,
    selected_tab_id: &mut u64,
    url: &str,
    size: PhysicalSize<u32>,
) -> Result<(), String> {
    if tabs.len() >= MAX_TABS {
        return Err(format!(
            "The browser tab limit is {MAX_TABS}. Close a tab before opening another."
        ));
    }
    let url = resolve_address(url).map_err(|error| error.to_string())?;
    let id = *next_tab_id;
    *next_tab_id += 1;
    let bounds = page_rect(size, window.scale_factor());
    #[cfg(target_os = "linux")]
    let engine = build_page(window, page_host, proxy, id, url.as_str(), bounds, true)
        .map_err(|error| error.to_string())?;
    #[cfg(target_os = "windows")]
    let engine = build_page(window, toolbar, proxy, id, url.as_str(), bounds, true)
        .map_err(|error| error.to_string())?;
    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    let engine = build_page(window, proxy, id, url.as_str(), bounds, true)
        .map_err(|error| error.to_string())?;

    for tab in tabs.iter() {
        let _ = tab.engine.view.set_visible(false);
    }
    tabs.push(Tab {
        id,
        kind: TabKind::Page,
        engine,
        url: url.to_string(),
        title: String::new(),
        last_load_ms: None,
    });
    *selected_tab_id = id;
    Ok(())
}

fn add_utility_tab(
    window: &Window,
    #[cfg(target_os = "windows")] toolbar: &WebView,
    #[cfg(target_os = "linux")] page_host: &gtk::Fixed,
    proxy: &EventLoopProxy<RuntimeEvent>,
    alert: Option<&alerts::Alert>,
    tabs: &mut Vec<Tab>,
    next_tab_id: &mut u64,
    selected_tab_id: &mut u64,
    size: PhysicalSize<u32>,
) -> Result<(), String> {
    let (kind, url, title) = if alert.is_some() {
        (TabKind::Alerts, "yukki://alerts", "Stovecoil Alerts")
    } else {
        (
            TabKind::CrawlerUtility,
            "yukki://crawler",
            "Crawler Utility",
        )
    };
    if let Some(existing) = tabs.iter().find(|tab| tab.kind == kind) {
        *selected_tab_id = existing.id;
        set_active_tab(tabs, *selected_tab_id);
        return Ok(());
    }
    if tabs.len() >= MAX_TABS {
        return Err(format!(
            "The browser tab limit is {MAX_TABS}. Close a tab before opening the utility."
        ));
    }
    let id = *next_tab_id;
    *next_tab_id += 1;
    let bounds = page_rect(size, window.scale_factor());
    let engine = if let Some(alert) = alert {
        build_alert_utility(
            window,
            #[cfg(target_os = "windows")]
            toolbar,
            #[cfg(target_os = "linux")]
            page_host,
            alert,
            bounds,
            true,
        )
    } else {
        build_crawler_utility(
            window,
            #[cfg(target_os = "windows")]
            toolbar,
            #[cfg(target_os = "linux")]
            page_host,
            proxy,
            id,
            bounds,
            true,
        )
    }
    .map_err(|error| error.to_string())?;

    for tab in tabs.iter() {
        let _ = tab.engine.view.set_visible(false);
    }
    tabs.push(Tab {
        id,
        kind,
        engine,
        url: url.to_owned(),
        title: title.to_owned(),
        last_load_ms: None,
    });
    *selected_tab_id = id;
    Ok(())
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn crawler_publish_config(enabled: bool) -> Result<Option<(String, String, String)>, String> {
    if !enabled {
        return Ok(None);
    }
    let token = env::var("YUKKI_GATEWAY_TOKEN")
        .map_err(|_| "Control-plane publishing is unavailable: this YuKKi process has no YUKKI_GATEWAY_TOKEN configured.".to_owned())?;
    if token.is_empty() || token.len() > 4096 {
        return Err(
            "Control-plane publishing is unavailable: the configured gateway token is invalid."
                .to_owned(),
        );
    }

    let base = if let Ok(url) = env::var("YUKKI_GATEWAY_URL") {
        let parsed = Url::parse(&url)
            .map_err(|_| "YUKKI_GATEWAY_URL is not a valid gateway URL.".to_owned())?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "YUKKI_GATEWAY_URL is missing a host.".to_owned())?;
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if (parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback))
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("YUKKI_GATEWAY_URL must use HTTPS (or localhost HTTP) and contain no credentials, query, or fragment.".to_owned());
        }
        parsed
    } else {
        let address = env::var("YUKKI_GATEWAY_LISTEN")
            .or_else(|_| env::var("YUKKI_GATEWAY_ENDPOINT"))
            .unwrap_or_else(|_| "127.0.0.1:7670".to_owned());
        let mut address = address.parse::<std::net::SocketAddr>().map_err(|_| {
            "YUKKI_GATEWAY_LISTEN/YUKKI_GATEWAY_ENDPOINT must be a socket address.".to_owned()
        })?;
        if address.ip().is_unspecified() {
            address.set_ip(match address.ip() {
                std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            });
        }
        if !address.ip().is_loopback() {
            return Err("A non-local gateway requires YUKKI_GATEWAY_URL with HTTPS.".to_owned());
        }
        Url::parse(&format!("http://{address}"))
            .map_err(|_| "Could not construct the local gateway URL.".to_owned())?
    };

    let source_id = format!("crawler-{}", uuid::Uuid::new_v4());
    Ok(Some((base.to_string(), token, source_id)))
}

async fn send_crawler_update(
    proxy: &EventLoopProxy<RuntimeEvent>,
    tab_id: u64,
    run_id: u64,
    mut payload: serde_json::Value,
) {
    bound_crawler_payload(&mut payload);
    if let Some(object) = payload.as_object_mut() {
        object.insert("run_id".to_owned(), serde_json::json!(run_id));
    }
    let Ok(payload) = serde_json::to_string(&payload) else {
        return;
    };
    if payload.len() > 16 * 1024 {
        FAILURE_HISTORY.record_for_run(
            run_id,
            failure_history::FailureKind::BoundsViolation,
            1,
            false,
        );
        return;
    }
    let (acknowledgement, acknowledged) = tokio::sync::oneshot::channel();
    if proxy
        .send_event(RuntimeEvent::CrawlerUpdate {
            tab_id,
            payload,
            acknowledgement,
        })
        .is_ok()
    {
        let _ = acknowledged.await;
    }
}

fn crawler_summary_html(message: &CrawlerUiMessage) -> Result<String, String> {
    let source = message
        .url
        .as_deref()
        .ok_or("summary is missing its source URL")?;
    if source.len() > 2048 {
        return Err("summary source URL exceeds 2,048 bytes".to_owned());
    }
    let source = validate_navigation(source).map_err(|error| error.to_string())?;
    let title = message.title.as_deref().unwrap_or("Untitled page");
    let summary = message
        .summary
        .as_deref()
        .unwrap_or("No text preview was extracted.");
    if title.len() > 256 || summary.len() > 480 {
        return Err("summary title or preview exceeds its size limit".to_owned());
    }
    let original = html_escape(source.as_str());
    let mut discovered = String::new();
    for raw in message.links.as_deref().unwrap_or_default().iter().take(8) {
        if raw.len() > 2048 {
            continue;
        }
        if let Ok(url) = validate_navigation(raw) {
            let href = html_escape(url.as_str());
            let label = html_escape(url.as_str());
            discovered.push_str(&format!(
                "<li><a href=\"{href}\" rel=\"noopener noreferrer\">{label}</a></li>"
            ));
        }
    }
    let links_section = if discovered.is_empty() {
        "<p>No additional links were extracted.</p>".to_owned()
    } else {
        format!("<ul>{discovered}</ul>")
    };
    let status = message
        .status_code
        .map(|code| format!("HTTP {code}"))
        .unwrap_or_else(|| "Fetch failed".to_owned());
    let timestamp = message.fetched_at_unix_ms.unwrap_or_default();
    let bytes = message.document_bytes.unwrap_or_default();
    let depth = message.depth.unwrap_or_default();
    let digest = html_escape(message.sha256.as_deref().unwrap_or(""));
    Ok(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><title>Page summary</title><style>body{{font:16px system-ui,sans-serif;line-height:1.55;max-width:820px;margin:36px auto;padding:0 20px;color:#1d2930}}.eyebrow{{color:#55717e;font-size:12px;letter-spacing:.08em;font-weight:700}}h1{{line-height:1.2}}.summary{{font-size:18px;white-space:pre-wrap}}a{{color:#075f83;overflow-wrap:anywhere}}.meta{{color:#52636c;font-size:13px}}li{{margin:8px 0}}</style></head><body><p class="eyebrow">YUKKI-OS · CRAWLER PAGE SUMMARY</p><h1>{}</h1><p class="meta">{}</p><p class="summary">{}</p><p><a href="{}" rel="noopener noreferrer">Open original HTML</a></p><h2>Discovered links</h2>{}<hr><p class="meta">{} · {} bytes · depth {} · fetched {} Unix ms</p><p class="meta">SHA-256: {}</p></body></html>"#,
        html_escape(title),
        original,
        html_escape(summary),
        original,
        links_section,
        status,
        bytes,
        depth,
        timestamp,
        digest
    ))
}

fn persist_state(path: &PathBuf, state: &BrowserState) {
    if let Err(error) = store::save(path, state) {
        eprintln!("Unable to save YuKKi browser state: {error}");
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let previous_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        FAILURE_HISTORY.record_for_run(0, failure_history::FailureKind::Panic, 0, true);
        previous_panic_hook(panic_info);
    }));

    #[cfg(target_os = "linux")]
    configure_linux_display_backend()?;

    let requested = env::args()
        .skip(1)
        .next()
        .unwrap_or_else(|| DEFAULT_URL.to_owned());
    let initial_url = resolve_address(&requested)?;

    let event_loop = EventLoopBuilder::<RuntimeEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("YuKKi Browser")
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(720.0, 480.0))
        .build(&event_loop)?;

    let initial_size = window.inner_size();
    let scale_factor = window.scale_factor();
    #[cfg(target_os = "linux")]
    let (toolbar_host, page_host) = create_linux_webview_hosts(&window)?;
    #[cfg(target_os = "linux")]
    let toolbar = build_toolbar(&toolbar_host, &proxy, initial_size, scale_factor)?;
    #[cfg(not(target_os = "linux"))]
    let toolbar = build_toolbar(&window, &proxy, initial_size, scale_factor)?;
    let state_path = store::default_state_path();
    let mut browser_state = store::load(&state_path);
    let mut tabs = Vec::new();
    let mut next_tab_id = 1_u64;
    let mut selected_tab_id = 0_u64;
    let mut main_page_tab_id;
    #[cfg(target_os = "linux")]
    let initial_tab_result = add_tab(
        &window,
        &page_host,
        &proxy,
        &mut tabs,
        &mut next_tab_id,
        &mut selected_tab_id,
        initial_url.as_str(),
        initial_size,
    );
    #[cfg(not(target_os = "linux"))]
    let initial_tab_result = add_tab(
        &window,
        #[cfg(target_os = "windows")]
        &toolbar,
        &proxy,
        &mut tabs,
        &mut next_tab_id,
        &mut selected_tab_id,
        initial_url.as_str(),
        initial_size,
    );
    initial_tab_result.map_err(std::io::Error::other)?;
    main_page_tab_id = selected_tab_id;

    sync_chrome(
        &toolbar,
        &window,
        &tabs,
        selected_tab_id,
        &browser_state,
        "Ready · private page storage",
    );

    // Runtime construction is intentionally non-fatal: page browsing still
    // works when broker configuration is absent. The toolbar diagnostic reports
    // configuration errors instead of blocking ordinary navigation.
    let accelerator_scheduler = Arc::new(BrowserAcceleratorScheduler::from_env());
    let graphics_test_running = Arc::new(AtomicBool::new(false));
    let crawler_running = Arc::new(AtomicBool::new(false));
    let async_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    // CI can exercise the real native WebView host on every supported desktop
    // platform without leaving a GUI process running after the smoke check.
    if let Some(raw_delay) = env::var_os("YUKKI_BROWSER_SMOKE_EXIT_AFTER_MS") {
        let delay_ms = raw_delay
            .to_string_lossy()
            .parse::<u64>()
            .map_err(|_| "YUKKI_BROWSER_SMOKE_EXIT_AFTER_MS must be an integer")?;
        if !(100..=60_000).contains(&delay_ms) {
            return Err("YUKKI_BROWSER_SMOKE_EXIT_AFTER_MS must be between 100 and 60000".into());
        }
        let exit_proxy = proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(delay_ms));
            let _ = exit_proxy.send_event(RuntimeEvent::Exit);
        });
    }

    let mut latest_alert = alerts::Alert {
        label: "Alerts ?",
        data: r#"{"ok":false,"rows":[]}"#.into(),
    };
    alerts::watch(proxy.clone());
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(size),
                ..
            } => resize_views(&toolbar, &tabs, size, window.scale_factor()),
            Event::UserEvent(RuntimeEvent::Visited { tab_id, url }) => {
                if let Some(tab) = tabs.iter_mut().find(|tab| tab.id == tab_id) {
                    tab.url = url.clone();
                    tab.last_load_ms = None;
                    browser_state.record_visit(&url);
                    persist_state(&state_path, &browser_state);
                }
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, "Page navigation");
            }
            Event::UserEvent(RuntimeEvent::TitleChanged { tab_id, title }) => {
                if let Some(tab) = tabs.iter_mut().find(|tab| tab.id == tab_id) {
                    tab.title = title;
                }
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, "Page title updated");
            }
            Event::UserEvent(RuntimeEvent::LoadFinished { tab_id, url, duration_ms }) => {
                if let Some(tab) = tabs.iter_mut().find(|tab| tab.id == tab_id) {
                    tab.url = url;
                    tab.last_load_ms = Some(duration_ms);
                }
                let message = format!("Page load completed in {duration_ms} ms");
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, &message);
            }
            Event::UserEvent(RuntimeEvent::Alerts(alert)) => {
                latest_alert = alert;
                let _ = toolbar.evaluate_script(&format!(
                    "document.getElementById('alerts-tab').textContent = '{}';", latest_alert.label
                ));
                if let Some(tab) = tabs.iter().find(|tab| tab.kind == TabKind::Alerts) {
                    if tab.engine.view.load_html(&alerts::render(&latest_alert)).is_err() {
                        sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, "Alerts refresh failed. Reopen Alerts.");
                    }
                }
            }
            Event::UserEvent(RuntimeEvent::Notice(message)) => {
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, &message);
            }
            Event::UserEvent(RuntimeEvent::CrawlerUpdate { tab_id, payload, acknowledgement }) => {
                if let Some(tab) = tabs.iter().find(|tab| tab.id == tab_id && tab.kind == TabKind::CrawlerUtility) {
                    let script = format!("window.yukkiCrawler && window.yukkiCrawler.append({payload});");
                    let _ = tab.engine.view.evaluate_script(&script);

                    let records =
                        FAILURE_HISTORY.snapshot_latest(failure_history::MAX_HISTORY_BATCH);
                    let (dropped_critical, dropped_normal) = FAILURE_HISTORY.dropped_counts();
                    if !records.is_empty() || dropped_critical > 0 || dropped_normal > 0 {
                        let diagnostic_event = serde_json::json!({
                            "kind": "diagnostics",
                            "events": records,
                            "dropped_critical": dropped_critical,
                            "dropped_normal": dropped_normal,
                        });
                        if let Ok(json) = serde_json::to_string(&diagnostic_event) {
                            let script = format!(
                                "window.yukkiCrawler && window.yukkiCrawler.append({json});"
                            );
                            let _ = tab.engine.view.evaluate_script(&script);
                        }
                    }
                }
                let _ = acknowledgement.send(());
            }
            Event::UserEvent(RuntimeEvent::CrawlerUi { tab_id, message })
                if message.action == "ready" =>
            {
                let (acknowledgement, _receiver) = tokio::sync::oneshot::channel();
                let _ = proxy.send_event(RuntimeEvent::CrawlerUpdate {
                    tab_id,
                    payload: r#"{"kind":"history_flush"}"#.to_owned(),
                    acknowledgement,
                });
            }
            Event::UserEvent(RuntimeEvent::CrawlerUi { tab_id, message }) => {
                match message.action.as_str() {
                    "start_crawl" => {
                        let seeds = message.seeds.unwrap_or_default();
                        let domains = message.allowed_domains.unwrap_or_default();
                        let max_pages = message.max_pages.unwrap_or(100);
                        let valid_seeds = !seeds.is_empty() && seeds.len() <= 16
                            && seeds.iter().all(|seed| !seed.trim().is_empty() && seed.len() <= 2048);
                        let valid_domains = !domains.is_empty() && domains.len() <= 256
                            && domains.iter().all(|domain| {
                                let value = domain.trim();
                                !value.is_empty() && value.len() <= 253
                                    && !value.contains('/') && !value.contains(':')
                                    && !value.contains('*') && !value.chars().any(char::is_whitespace)
                            });
                        if !valid_seeds || !valid_domains || !(1..=1000).contains(&max_pages) {
                            let payload = serde_json::json!({"kind":"error","message":"Provide 1–16 valid seed URLs, 1–256 DNS allowlist domains, and 1–1,000 maximum pages."});
                            if let Some(tab) = tabs.iter().find(|tab| tab.id == tab_id) {
                                let _ = tab.engine.view.evaluate_script(&format!(
                                    "window.yukkiCrawler && window.yukkiCrawler.append({});", payload
                                ));
                            }
                        } else if crawler_running.swap(true, Ordering::AcqRel) {
                            let payload = serde_json::json!({"kind":"status","message":"A crawl is already running."});
                            if let Some(tab) = tabs.iter().find(|tab| tab.id == tab_id) {
                                let _ = tab.engine.view.evaluate_script(&format!(
                                    "window.yukkiCrawler && window.yukkiCrawler.append({});", payload
                                ));
                            }
                        } else {
                            let run_id = NEXT_CRAWL_RUN_ID.fetch_add(1, Ordering::Relaxed);
                            let setup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let wasm_path = env::var_os("YUKKI_CRAWLER_WASM").map(PathBuf::from);
                                wasm_path
                                    .ok_or_else(|| "Set YUKKI_CRAWLER_WASM to the compiled crawler extraction guest.".to_owned())
                                    .and_then(|path| fs::read(&path).map_err(|error| format!("Cannot read crawler guest {}: {error}", path.display())))
                                    .and_then(|wasm| {
                                        let mut config = CrawlerConfig::default();
                                        config.allowed_domains = domains;
                                        config.max_pages = max_pages;
                                        Crawler::new(config, &wasm).map_err(|error| error.to_string())
                                    })
                            }))
                            .unwrap_or_else(|_| {
                                FAILURE_HISTORY.record_for_run(
                                    run_id,
                                    failure_history::FailureKind::Panic,
                                    5,
                                    true,
                                );
                                Err("Crawler setup panicked; see the run history.".to_owned())
                            });
                            match setup {
                                Ok(crawler) => {
                                    FAILURE_HISTORY.record_for_run(
                                        run_id,
                                        failure_history::FailureKind::RunStarted,
                                        0,
                                        false,
                                    );
                                    let publish_enabled = message.publish_to_control_plane.unwrap_or(false);
                                    let (publisher, publish_warning) = match crawler_publish_config(publish_enabled) {
                                        Ok(config) => (config, None),
                                        Err(error) => (None, Some(error)),
                                    };
                                    let startup_publish_warning = publish_warning.clone();
                                    let (event_sender, mut event_receiver) = tokio::sync::mpsc::channel(8);
                                    let event_proxy = proxy.clone();
                                    let guard_proxy = event_proxy.clone();
                                    let running = Arc::clone(&crawler_running);
                                    async_runtime.spawn(async move {
                                        let mut running_guard = CrawlerRunningGuard {
                                            running,
                                            proxy: guard_proxy,
                                            tab_id,
                                            run_id,
                                            completed: false,
                                        };
                                        let job = tokio::spawn(async move {
                                            crawler.crawl_with_events(&seeds, event_sender).await
                                        });
                                        let mut publish_batch = Vec::with_capacity(16);
                                        let mut publish_sequence = 0_u64;
                                        let mut published_records = 0_usize;
                                        let mut publish_error = publish_warning;
                                        while let Some(event) = event_receiver.recv().await {
                                            let payload = match event {
                                                CrawlEvent::PageCompleted(page) => {
                                                    if let Some(error) = page.error.as_deref() {
                                                        let wasm_fault = is_wasm_failure(error);
                                                        FAILURE_HISTORY.record_for_run(
                                                            run_id,
                                                            if wasm_fault {
                                                                failure_history::FailureKind::WasmTrap
                                                            } else {
                                                                failure_history::FailureKind::PageFailed
                                                            },
                                                            0,
                                                            wasm_fault,
                                                        );
                                                    }
                                                    if let Some((_, _, source_id)) = publisher.as_ref() {
                                                        if publish_error.is_none() {
                                                            let timestamp = u64::try_from(page.fetched_at_unix_ms)
                                                                .unwrap_or(u64::MAX);
                                                            publish_batch.push(MultivariateObservation {
                                                                schema_version: OBSERVATION_SCHEMA_VERSION,
                                                                source_id: source_id.clone(),
                                                                sequence: publish_sequence,
                                                                timestamp_unix_ms: timestamp,
                                                                values: vec![
                                                                    Some(page.depth as f64),
                                                                    page.status_code.map(f64::from),
                                                                    Some(page.document_bytes as f64),
                                                                    Some(page.fetch_ms),
                                                                    Some(page.extraction_ms),
                                                                    Some(page.links.len() as f64),
                                                                    Some(page.title.chars().count() as f64),
                                                                    Some(page.summary.chars().count() as f64),
                                                                    Some(if page.error.is_some() { 1.0 } else { 0.0 }),
                                                                ],
                                                            });
                                                            publish_sequence = publish_sequence.saturating_add(1);
                                                            if publish_batch.len() >= 16 {
                                                                let (gateway, token, source) = publisher.as_ref().expect("publisher is present");
                                                                match publish_observation_batch(gateway, token, source, &publish_batch).await {
                                                                    Ok(()) => {
                                                                        published_records += publish_batch.len();
                                                                        publish_batch.clear();
                                                                    }
                                                                    Err(error) => {
                                                                        publish_error = Some(format!("Control-plane publishing stopped after {published_records} record(s): {error}"));
                                                                        publish_batch.clear();
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let page_payload =
                                                        serde_json::to_value(&page).unwrap_or(serde_json::Value::Null);
                                                    serde_json::json!({"kind":"page","page":page_payload})
                                                }
                                                CrawlEvent::Finished(metrics) => serde_json::json!({"kind":"finished","metrics":metrics}),
                                            };
                                            send_crawler_update(&event_proxy, tab_id, run_id, payload).await;
                                        }
                                        if publish_error.is_none() && !publish_batch.is_empty() {
                                            if let Some((gateway, token, source)) = publisher.as_ref() {
                                                match publish_observation_batch(gateway, token, source, &publish_batch).await {
                                                    Ok(()) => published_records += publish_batch.len(),
                                                    Err(error) => publish_error = Some(format!("Control-plane publishing stopped after {published_records} record(s): {error}")),
                                                }
                                            }
                                        }
                                        if let Some(message) = publish_error {
                                            if publish_enabled {
                                                send_crawler_update(
                                                    &event_proxy,
                                                    tab_id,
                                                    run_id,
                                                    serde_json::json!({"kind":"publish","message":message}),
                                                ).await;
                                            }
                                        } else if publish_enabled {
                                            let message = match publisher.as_ref() {
                                                Some((_, _, source_id)) if published_records > 0 => {
                                                    format!("Published {published_records} numeric crawl observation(s) to data stream {source_id}.")
                                                }
                                                Some(_) => {
                                                    "No page metrics were produced; no control-plane data stream was created.".to_owned()
                                                }
                                                None => {
                                                    "Control-plane publishing was enabled but no publisher was configured.".to_owned()
                                                }
                                            };
                                            send_crawler_update(
                                                &event_proxy,
                                                tab_id,
                                                run_id,
                                                serde_json::json!({"kind":"publish","message":message}),
                                            ).await;
                                        }
                                        let failure = match job.await {
                                            Ok(Ok(_)) => {
                                                FAILURE_HISTORY.record_for_run(
                                                    run_id,
                                                    failure_history::FailureKind::RunCompleted,
                                                    0,
                                                    false,
                                                );
                                                None
                                            }
                                            Ok(Err(error)) => {
                                                let message = error.to_string();
                                                let wasm_fault = is_wasm_failure(&message);
                                                FAILURE_HISTORY.record_for_run(
                                                    run_id,
                                                    if wasm_fault {
                                                        failure_history::FailureKind::WasmTrap
                                                    } else {
                                                        failure_history::FailureKind::RunFailed
                                                    },
                                                    1,
                                                    wasm_fault,
                                                );
                                                Some(message)
                                            }
                                            Err(error) => {
                                                let panicked = error.is_panic();
                                                FAILURE_HISTORY.record_for_run(
                                                    run_id,
                                                    if panicked {
                                                        failure_history::FailureKind::Panic
                                                    } else {
                                                        failure_history::FailureKind::RunFailed
                                                    },
                                                    2,
                                                    panicked,
                                                );
                                                Some(format!("Crawler task failed: {error}"))
                                            }
                                        };
                                        if let Some(message) = failure {
                                            send_crawler_update(
                                                &event_proxy,
                                                tab_id,
                                                run_id,
                                                serde_json::json!({"kind":"error","message":message}),
                                            ).await;
                                        }
                                        send_crawler_update(
                                            &event_proxy,
                                            tab_id,
                                            run_id,
                                            serde_json::json!({"kind":"history_flush"}),
                                        ).await;
                                        running_guard.completed = true;
                                    });
                                    let message = if let Some(warning) = startup_publish_warning.as_deref() {
                                        format!("Crawl started. Publishing is unavailable: {warning}")
                                    } else if publish_enabled {
                                        "Crawl started. Results stream here; numeric metrics are being sent to the configured control plane.".to_owned()
                                    } else {
                                        "Crawl started. Results will stream here.".to_owned()
                                    };
                                    let payload = serde_json::json!({
                                        "kind":"status",
                                        "message":message,
                                        "run_id":run_id,
                                        "run_start":true
                                    });
                                    if let Some(tab) = tabs.iter().find(|tab| tab.id == tab_id) {
                                        let _ = tab.engine.view.evaluate_script(&format!(
                                            "window.yukkiCrawler && window.yukkiCrawler.append({});", payload
                                        ));
                                    }
                                }
                                Err(error) => {
                                    crawler_running.store(false, Ordering::Release);
                                    FAILURE_HISTORY.record_for_run(
                                        run_id,
                                        failure_history::FailureKind::RunFailed,
                                        3,
                                        false,
                                    );
                                    let payload = serde_json::json!({
                                        "kind":"error",
                                        "message":error,
                                        "run_id":run_id,
                                        "run_start":true
                                    });
                                    if let Some(tab) = tabs.iter().find(|tab| tab.id == tab_id) {
                                        let _ = tab.engine.view.evaluate_script(&format!(
                                            "window.yukkiCrawler && window.yukkiCrawler.append({});", payload
                                        ));
                                    }
                                    let (acknowledgement, _receiver) = tokio::sync::oneshot::channel();
                                    let _ = proxy.send_event(RuntimeEvent::CrawlerUpdate {
                                        tab_id,
                                        payload: r#"{"kind":"history_flush"}"#.to_owned(),
                                        acknowledgement,
                                    });
                                }
                            }
                        }
                    }
                    "open_summary" => {
                        match crawler_summary_html(&message) {
                            Ok(document) => {
                                let target_id = tabs.iter()
                                    .find(|tab| tab.id == main_page_tab_id && tab.kind == TabKind::Page)
                                    .map(|tab| tab.id)
                                    .or_else(|| tabs.iter().find(|tab| tab.kind == TabKind::Page).map(|tab| tab.id));
                                if let Some(target_id) = target_id {
                                    if let Some(tab) = tabs.iter_mut().find(|tab| tab.id == target_id) {
                                        match tab.engine.view.load_html(&document) {
                                            Ok(()) => {
                                                tab.url = message.url.clone().unwrap_or_else(|| "yukki://crawler-summary".to_owned());
                                                tab.title = format!("Summary: {}", message.title.as_deref().unwrap_or("Untitled page"));
                                                selected_tab_id = target_id;
                                                main_page_tab_id = target_id;
                                                set_active_tab(&mut tabs, selected_tab_id);
                                            }
                                            Err(error) => {
                                                let _ = proxy.send_event(RuntimeEvent::Notice(format!("Could not open crawler summary: {error}")));
                                            }
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                let _ = proxy.send_event(RuntimeEvent::Notice(format!("Crawler summary rejected: {error}")));
                            }
                        }
                    }
                    _ => {}
                }
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, "Crawler utility");
            }
            Event::UserEvent(RuntimeEvent::Exit) => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(RuntimeEvent::Ui(message)) => {
                let mut status = "Ready".to_owned();
                match message.action.as_str() {
                    "ready" => {
                        let _ = toolbar.evaluate_script(&format!(
                            "document.getElementById('alerts-tab').textContent = '{}';", latest_alert.label
                        ));
                    }
                    "navigate" | "back" | "forward" | "reload" | "bookmark"
                        if tabs.iter().any(|tab| tab.id == selected_tab_id && tab.kind == TabKind::Alerts) =>
                    {
                        status = "Alerts is read-only. Open a browsing tab for navigation.".to_owned();
                    }
                    "navigate" => {
                        let value = message.url.unwrap_or_default();
                        match resolve_address(&value) {
                            Ok(url) => {
                                if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id) {
                                    match tab.engine.navigate(&url) {
                                        Ok(()) => status = format!("Navigating to {url}"),
                                        Err(error) => status = format!("Navigation failed: {error}"),
                                    }
                                }
                            }
                            Err(error) => status = error.to_string(),
                        }
                    }
                    "back" => {
                        if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id) {
                            status = tab.engine.back().map(|_| "Back".to_owned()).unwrap_or_else(|error| error);
                        }
                    }
                    "forward" => {
                        if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id) {
                            status = tab.engine.forward().map(|_| "Forward".to_owned()).unwrap_or_else(|error| error);
                        }
                    }
                    "reload" => {
                        if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id) {
                            status = tab.engine.reload().map(|_| "Reloading".to_owned()).unwrap_or_else(|error| error);
                        }
                    }
                    "crawler_tab" | "alerts_tab" => {
                        let alert = (message.action == "alerts_tab").then_some(&latest_alert);
                        #[cfg(target_os = "linux")]
                        let result = add_utility_tab(
                            &window, &page_host, &proxy, alert, &mut tabs, &mut next_tab_id,
                            &mut selected_tab_id, window.inner_size(),
                        );
                        #[cfg(not(target_os = "linux"))]
                        let result = add_utility_tab(
                            &window,
                            #[cfg(target_os = "windows")]
                            &toolbar,
                            &proxy, alert, &mut tabs, &mut next_tab_id,
                            &mut selected_tab_id, window.inner_size(),
                        );
                        status = result.map(|_| "Utility opened".to_owned()).unwrap_or_else(|error| error);
                    }
                    "new_tab" => {
                        let destination = message.url.as_deref().unwrap_or(DEFAULT_URL);
                        #[cfg(target_os = "linux")]
                        let result = add_tab(
                            &window,
                            &page_host,
                            &proxy,
                            &mut tabs,
                            &mut next_tab_id,
                            &mut selected_tab_id,
                            destination,
                            window.inner_size(),
                        );
                        #[cfg(not(target_os = "linux"))]
                        let result = add_tab(
                            &window,
                            #[cfg(target_os = "windows")]
                            &toolbar,
                            &proxy,
                            &mut tabs,
                            &mut next_tab_id,
                            &mut selected_tab_id,
                            destination,
                            window.inner_size(),
                        );
                        status = result
                            .map(|_| "New tab".to_owned())
                            .unwrap_or_else(|error| error);
                        if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id && tab.kind == TabKind::Page) {
                            main_page_tab_id = tab.id;
                        }
                    }
                    "close_tab" => {
                        let selected_kind = tabs.iter()
                            .find(|tab| tab.id == selected_tab_id)
                            .map(|tab| tab.kind);
                        let page_count = tabs.iter()
                            .filter(|tab| tab.kind == TabKind::Page)
                            .count();
                        if tabs.len() > 1
                            && !(selected_kind == Some(TabKind::Page) && page_count <= 1)
                        {
                            if let Some(index) = tabs.iter().position(|tab| tab.id == selected_tab_id) {
                                tabs.remove(index);
                            }
                            selected_tab_id = tabs.last().map(|tab| tab.id).unwrap_or(0);
                            if let Some(page) = tabs.iter().find(|tab| tab.kind == TabKind::Page) {
                                main_page_tab_id = page.id;
                            }
                            set_active_tab(&mut tabs, selected_tab_id);
                            status = "Tab closed".to_owned();
                        } else if selected_kind == Some(TabKind::Page) {
                            if let Some(tab) = tabs.iter().find(|tab| tab.kind == TabKind::Page) {
                                if let Ok(url) = resolve_address(DEFAULT_URL) {
                                    let _ = tab.engine.navigate(&url);
                                }
                            }
                            status = "The last page tab cannot be closed".to_owned();
                        } else {
                            status = "The last tab cannot be closed".to_owned();
                        }
                    }
                    "switch_tab" => {
                        if let Some(id) = message.tab_id {
                            if tabs.iter().any(|tab| tab.id == id) {
                                selected_tab_id = id;
                                if tabs.iter().any(|tab| tab.id == id && tab.kind == TabKind::Page) {
                                    main_page_tab_id = id;
                                }
                                set_active_tab(&mut tabs, selected_tab_id);
                                status = "Tab selected".to_owned();
                            }
                        }
                    }
                    "bookmark" => {
                        if let Some(tab) = tabs.iter().find(|tab| tab.id == selected_tab_id) {
                            let added = browser_state.add_bookmark(&tab.url);
                            persist_state(&state_path, &browser_state);
                            status = if added { "Bookmark saved".to_owned() } else { "Already bookmarked".to_owned() };
                        }
                    }
                    "graphics_test" => {
                        if graphics_test_running.swap(true, Ordering::AcqRel) {
                            status = "A synthetic graphics check is already running".to_owned();
                        } else {
                            status = "Running synthetic graphics check; website pixels are not sent".to_owned();
                            let scheduler = Arc::clone(&accelerator_scheduler);
                            let running = Arc::clone(&graphics_test_running);
                            let completion_proxy = proxy.clone();
                            async_runtime.spawn(async move {
                                // Deliberately synthetic test input. This diagnostic
                                // never reads from a WebView, canvas, page screenshot,
                                // or user-selected image.
                                let mut tile = vec![0u8; 128 * 128 * 4];
                                for (index, pixel) in tile.chunks_exact_mut(4).enumerate() {
                                    pixel[0] = (index.wrapping_mul(17) & 0xff) as u8;
                                    pixel[1] = (index.wrapping_mul(31) & 0xff) as u8;
                                    pixel[2] = ((index ^ (index >> 3)) & 0xff) as u8;
                                    pixel[3] = 255;
                                }
                                let result = match scheduler.as_ref() {
                                    Ok(scheduler) => match scheduler
                                        .run_rgba_gain("browser-ui-synthetic-graphics-check", &tile)
                                        .await
                                    {
                                        Ok(report) if report.output == rgba_gain_cpu(&tile) => {
                                            let location = report.execution_node_id
                                                .map(|node| format!("peer {node}"))
                                                .unwrap_or_else(|| "local node".to_owned());
                                            format!(
                                                "Synthetic graphics check passed: requested {:?}, ran on {:?} at {location}, {} ms",
                                                report.requested_backend,
                                                report.actual_backend,
                                                report.elapsed_ms,
                                            )
                                        }
                                        Ok(report) => {
                                            format!(
                                                "Synthetic graphics check failed CPU comparison (reported backend {:?}, output {} bytes)",
                                                report.actual_backend,
                                                report.output.len(),
                                            )
                                        }
                                        Err(error) => format!("Synthetic graphics check failed: {error}"),
                                    },
                                    Err(error) => format!("Graphics scheduler unavailable: {error}"),
                                };
                                running.store(false, Ordering::Release);
                                let _ = completion_proxy.send_event(RuntimeEvent::Notice(result));
                            });
                        }
                    }
                    _ => status = "Unknown browser command".to_owned(),
                }

                set_active_tab(&mut tabs, selected_tab_id);
                sync_chrome(&toolbar, &window, &tabs, selected_tab_id, &browser_state, &status);
            }
            _ => {}
        }

        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration_do(false);
        }
    });
}

#[cfg(all(test, target_os = "linux"))]
mod linux_display_backend_tests {
    use super::{parse_linux_display_backend, LinuxDisplayBackend};

    #[test]
    fn display_backend_defaults_to_gtk_auto_selection() {
        assert_eq!(
            parse_linux_display_backend(None).unwrap(),
            LinuxDisplayBackend::Auto
        );
    }

    #[test]
    fn display_backend_distinguishes_x11_from_xwayland() {
        assert_eq!(
            parse_linux_display_backend(Some("wayland")).unwrap(),
            LinuxDisplayBackend::Wayland
        );
        assert_eq!(
            parse_linux_display_backend(Some("xwayland")).unwrap(),
            LinuxDisplayBackend::XWayland
        );
        assert_eq!(
            parse_linux_display_backend(Some("x11")).unwrap(),
            LinuxDisplayBackend::X11
        );
    }

    #[test]
    fn display_backend_resolves_native_wayland_x11_and_xwayland() {
        assert_eq!(
            super::resolve_linux_gdk_backend(Some("wayland"), Some("wayland-1"), None, None)
                .unwrap(),
            Some("wayland")
        );
        assert_eq!(
            super::resolve_linux_gdk_backend(Some("x11"), None, Some(":0"), Some("x11")).unwrap(),
            Some("x11")
        );
        assert_eq!(
            super::resolve_linux_gdk_backend(
                Some("xwayland"),
                Some("wayland-1"),
                Some(":1"),
                Some("wayland")
            )
            .unwrap(),
            Some("x11")
        );
        // Some launchers provide only the session marker alongside XWayland's
        // DISPLAY; the explicit session marker is a valid Wayland assertion.
        assert_eq!(
            super::resolve_linux_gdk_backend(Some("xwayland"), None, Some(":2"), Some("Wayland"))
                .unwrap(),
            Some("x11")
        );
    }

    #[test]
    fn display_backend_rejects_missing_or_empty_session_displays() {
        assert!(super::resolve_linux_gdk_backend(Some("wayland"), Some(" "), None, None).is_err());
        assert!(super::resolve_linux_gdk_backend(Some("x11"), None, Some(""), None).is_err());
        assert!(
            super::resolve_linux_gdk_backend(Some("xwayland"), None, Some(":1"), Some("x11"))
                .is_err()
        );
        assert!(
            super::resolve_linux_gdk_backend(Some("xwayland"), None, Some(":1"), None).is_err()
        );
    }

    #[test]
    fn auto_backend_leaves_gtk_session_selection_untouched() {
        assert_eq!(
            super::resolve_linux_gdk_backend(None, None, None, None).unwrap(),
            None
        );
    }

    #[test]
    fn display_backend_rejects_unknown_values() {
        assert!(parse_linux_display_backend(Some("nested")).is_err());
    }
}

#[cfg(test)]
mod crawler_security_tests {
    use super::*;

    #[test]
    fn crawler_ipc_rejects_unknown_and_cross_action_fields() {
        let valid: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"start_crawl","seeds":["https://example.org"],"allowed_domains":["example.org"],"max_pages":100}"#,
        )
        .expect("valid crawler message should deserialize");
        assert!(valid_crawler_ui_message(&valid));

        let mixed: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"start_crawl","seeds":["https://example.org"],"allowed_domains":["example.org"],"max_pages":100,"url":"https://attacker.invalid"}"#,
        )
        .expect("known cross-action fields deserialize before validation");
        assert!(!valid_crawler_ui_message(&mixed));

        let unknown = serde_json::from_str::<CrawlerUiMessage>(
            r#"{"action":"ready","unexpected_signal":true}"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn crawler_ipc_rejects_oversized_and_noncanonical_domains() {
        let oversized: CrawlerUiMessage = serde_json::from_value(serde_json::json!({
            "action": "start_crawl",
            "seeds": [format!("https://{}.example", "a".repeat(2050))],
            "allowed_domains": ["example.org"],
            "max_pages": 1
        }))
        .expect("oversized fields remain valid JSON");
        assert!(!valid_crawler_ui_message(&oversized));

        let wildcard: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"start_crawl","seeds":["https://example.org"],"allowed_domains":["*.example.org"],"max_pages":1}"#,
        )
        .expect("wildcard domain is valid JSON");
        assert!(!valid_crawler_ui_message(&wildcard));

        let padded: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"start_crawl","seeds":["https://example.org"],"allowed_domains":[" example.org "],"max_pages":1}"#,
        )
        .expect("padded domain is valid JSON");
        assert!(!valid_crawler_ui_message(&padded));
    }

    #[test]
    fn summary_ipc_accepts_missing_digest_but_rejects_bad_digest() {
        let valid: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"open_summary","url":"https://example.org/","title":"Example","summary":"Preview","sha256":"","links":[]}"#,
        )
        .expect("valid summary should deserialize");
        assert!(valid_crawler_ui_message(&valid));

        let invalid: CrawlerUiMessage = serde_json::from_str(
            r#"{"action":"open_summary","url":"https://example.org/","title":"Example","summary":"Preview","sha256":"not-a-digest","links":[]}"#,
        )
        .expect("invalid digest remains valid JSON");
        assert!(!valid_crawler_ui_message(&invalid));
    }

    #[test]
    fn toolbar_ipc_requires_exact_action_fields() {
        let valid: UiMessage = serde_json::from_str(r#"{"action":"switch_tab","tab_id":4}"#)
            .expect("valid switch-tab should deserialize");
        assert!(valid_ui_message(&valid));

        let mixed: UiMessage =
            serde_json::from_str(r#"{"action":"navigate","url":"https://example.org","tab_id":4}"#)
                .expect("known fields deserialize before shape validation");
        assert!(!valid_ui_message(&mixed));

        let unknown: UiMessage =
            serde_json::from_str(r#"{"action":"made_up"}"#).expect("valid JSON");
        assert!(!valid_ui_message(&unknown));
    }

    #[test]
    fn crawler_event_text_limits_are_utf8_safe_and_field_specific() {
        let original = "🦀".repeat(400);
        let truncated = truncate_utf8(&original, 1023);
        assert_eq!(truncated.len(), 1020);
        assert!(truncated.is_char_boundary(truncated.len()));

        let mut payload = serde_json::json!({
            "kind": "page",
            "page": {
                "url": "u".repeat(3000),
                "title": "t".repeat(400),
                "summary": original,
                "links": vec!["l".repeat(1500); 12]
            }
        });
        bound_crawler_payload(&mut payload);
        assert_eq!(payload["page"]["url"].as_str().unwrap().len(), 2048);
        assert_eq!(payload["page"]["title"].as_str().unwrap().len(), 256);
        assert_eq!(payload["page"]["summary"].as_str().unwrap().len(), 480);
        assert_eq!(payload["page"]["links"].as_array().unwrap().len(), 8);
        assert_eq!(payload["page"]["links"][0].as_str().unwrap().len(), 1024);
    }

    #[test]
    fn wasm_fault_classifier_distinguishes_guest_failures() {
        assert!(is_wasm_failure("WebAssembly unreachable trap"));
        assert!(is_wasm_failure("Wasmtime fuel exhausted"));
        assert!(!is_wasm_failure("connection refused"));
    }
}
