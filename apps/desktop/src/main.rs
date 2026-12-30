//! nymize for macOS: a menu bar app that cleans the clipboard with the
//! bundled `nymize` CLI, plus a window to redact and restore text and files.
//!
//! Nothing here logs or displays raw values: the tray and menu show counts
//! and categories; the window shows the user's own text and the CLI's
//! masked previews.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod clipboard;
mod install;
mod selftest;
mod settings;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};

use crate::cli::{Cli, Custom, ListChange, Opts, Redaction, Restoration, Skip, Term};
use crate::clipboard::Clipboard;
use crate::settings::{LEVELS, Settings};

const TRAY_ICON: &[u8] = include_bytes!("../icons/tray.png");
/// Files larger than this are not shown in the window, only redacted into
/// another file.
const SHOW_MAX: u64 = 2 << 20;

struct AppState {
    cli: Result<Cli, String>,
    clipboard: Clipboard,
    settings: Mutex<Settings>,
    settings_path: PathBuf,
    home: PathBuf,
    /// One clipboard action at a time.
    busy: Mutex<()>,
    status: MenuItem<Wry>,
    login: CheckMenuItem<Wry>,
    /// Bumped on every tray title change, so an old timer does not clear
    /// a newer title.
    title_gen: AtomicU64,
}

impl AppState {
    fn cli(&self) -> Result<Cli, String> {
        self.cli.clone()
    }

    fn opts(&self, cwd: Option<String>) -> Opts {
        let s = self.settings.lock().expect("settings lock");
        Opts {
            cwd: cwd
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| s.cwd(&self.home)),
            level: s.level.clone(),
        }
    }
}

fn redact_shortcut() -> Shortcut {
    Shortcut::new(
        Some(Modifiers::CONTROL | Modifiers::ALT | Modifiers::SUPER),
        Code::KeyR,
    )
}

fn restore_shortcut() -> Shortcut {
    Shortcut::new(
        Some(Modifiers::CONTROL | Modifiers::ALT | Modifiers::SUPER),
        Code::KeyU,
    )
}

#[derive(Clone, Copy)]
enum ClipAction {
    Redact,
    Restore,
}

/// Runs a clipboard action off the main thread and reports it in the menu
/// and the tray title.
fn clipboard_action(app: &AppHandle, action: ClipAction) {
    let app = app.clone();
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let Ok(_busy) = state.busy.try_lock() else {
            return;
        };
        let (status, title) = match run_clipboard_action(&state, action) {
            Ok(r) => r,
            Err(e) => (format!("Error: {}", shorten(&e, 90)), "!".to_owned()),
        };
        let _ = state.status.set_text(status);
        flash_title(&app, title);
    });
}

fn run_clipboard_action(state: &AppState, action: ClipAction) -> Result<(String, String), String> {
    let Some(text) = state.clipboard.read()? else {
        return Ok(("Clipboard has no text".into(), "–".into()));
    };
    let cli = state.cli()?;
    let opts = state.opts(None);
    match action {
        ClipAction::Redact => {
            let r = cli.redact(&text, &opts, &[], &[], &[])?;
            if r.output != text {
                state.clipboard.write(&r.output)?;
            }
            let title = if r.replaced == 0 {
                "✓ clean".to_owned()
            } else {
                format!("✓ {}", r.replaced)
            };
            Ok((cli::describe(&r.findings), title))
        }
        ClipAction::Restore => {
            let r = cli.restore(&text, &opts)?;
            if r.output != text {
                state.clipboard.write(&r.output)?;
            }
            let mut status = format!("Restored {} placeholder(s)", r.restored);
            if !r.unknown.is_empty() {
                status.push_str(&format!(", {} not in this vault", r.unknown.len()));
            }
            Ok((status, format!("↺ {}", r.restored)))
        }
    }
}

fn shorten(s: &str, max: usize) -> String {
    let line = s.lines().next().unwrap_or("");
    if line.chars().count() <= max {
        line.to_owned()
    } else {
        format!("{}…", line.chars().take(max).collect::<String>())
    }
}

/// Shows `title` next to the menu bar icon for three seconds.
fn flash_title(app: &AppHandle, title: String) {
    let state = app.state::<AppState>();
    let generation = state.title_gen.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_title(Some(title));
    }
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let state = app.state::<AppState>();
        if state.title_gen.load(Ordering::SeqCst) == generation
            && let Some(tray) = app.tray_by_id("main")
        {
            let _ = tray.set_title(None::<&str>);
        }
    });
}

fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("nymize")
        .inner_size(980.0, 700.0)
        .min_inner_size(640.0, 440.0)
        .build();
    if let Ok(w) = built {
        let _ = w.set_focus();
    }
}

fn message(app: &AppHandle, text: String) {
    app.dialog().message(text).title("nymize").show(|_| {});
}

fn install_cli_from_menu(app: &AppHandle) {
    let state = app.state::<AppState>();
    let result = state
        .cli()
        .and_then(|cli| install::install_cli(cli.path(), &state.home));
    message(
        app,
        match result {
            Ok(install::Installed::Created(p)) => format!(
                "Installed: {} now runs the nymize inside the app. Open a new terminal and run \
                 `nymize --version`. If the command is not found, add ~/.local/bin to your PATH.",
                p.display()
            ),
            Ok(install::Installed::AlreadyThere(p)) => {
                format!("{} already runs the nymize inside the app.", p.display())
            }
            Err(e) => e,
        },
    );
}

fn toggle_login(app: &AppHandle) {
    let state = app.state::<AppState>();
    let auto = app.autolaunch();
    let now = auto.is_enabled().unwrap_or(false);
    let result = if now { auto.disable() } else { auto.enable() };
    if let Err(e) = result {
        message(app, format!("Could not change Open at login: {e}"));
    }
    let _ = state.login.set_checked(auto.is_enabled().unwrap_or(false));
}

fn set_shortcuts(app: &AppHandle, on: bool) -> Result<(), String> {
    let gs = app.global_shortcut();
    for sc in [redact_shortcut(), restore_shortcut()] {
        let registered = gs.is_registered(sc);
        let r = match (on, registered) {
            (true, false) => gs.register(sc),
            (false, true) => gs.unregister(sc),
            _ => Ok(()),
        };
        r.map_err(|e| format!("shortcut: {e}"))?;
    }
    Ok(())
}

// ---- Commands for the window ------------------------------------------

#[tauri::command]
async fn redact_text(
    state: State<'_, AppState>,
    text: String,
    cwd: Option<String>,
    skip: Option<Vec<Skip>>,
    once: Option<Vec<Term>>,
    custom: Option<Vec<Custom>>,
) -> Result<Redaction, String> {
    let (cli, opts) = (state.cli()?, state.opts(cwd));
    let (skip, once) = (skip.unwrap_or_default(), once.unwrap_or_default());
    let custom = custom.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || cli.redact(&text, &opts, &skip, &once, &custom))
        .await
        .map_err(|e| e.to_string())?
}

/// "Always ignore": adds (or with `add: false` removes) the SHA-256 hashes
/// of `values` to the safe list in the user config.
#[tauri::command]
async fn set_safe(
    state: State<'_, AppState>,
    values: Vec<String>,
    add: bool,
) -> Result<ListChange, String> {
    let (cli, opts) = (state.cli()?, state.opts(None));
    tauri::async_runtime::spawn_blocking(move || cli.safe(&values, add, &opts))
        .await
        .map_err(|e| e.to_string())?
}

/// "Always redact": adds (or removes) a term in the user config.
#[tauri::command]
async fn set_term(state: State<'_, AppState>, term: Term, add: bool) -> Result<ListChange, String> {
    let (cli, opts) = (state.cli()?, state.opts(None));
    tauri::async_runtime::spawn_blocking(move || cli.term(&term, add, &opts))
        .await
        .map_err(|e| e.to_string())?
}

/// Turns a rule off (or back on) in the user config.
#[tauri::command]
async fn set_rule_enabled(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
    cwd: Option<String>,
) -> Result<ListChange, String> {
    // The rule may come from the project's .nymize.toml: check the id there.
    let (cli, opts) = (state.cli()?, state.opts(cwd));
    tauri::async_runtime::spawn_blocking(move || cli.toggle_rule(&id, enabled, &opts))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn restore_text(
    state: State<'_, AppState>,
    text: String,
    cwd: Option<String>,
) -> Result<Restoration, String> {
    let (cli, opts) = (state.cli()?, state.opts(cwd));
    tauri::async_runtime::spawn_blocking(move || cli.restore(&text, &opts))
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct FileView {
    path: String,
    name: String,
    dir: String,
    size: u64,
    /// `None` when the file is too large to show or not UTF-8 text.
    text: Option<String>,
    note: Option<String>,
}

#[tauri::command]
async fn open_file(path: String) -> Result<FileView, String> {
    tauri::async_runtime::spawn_blocking(move || read_file_view(Path::new(&path)))
        .await
        .map_err(|e| e.to_string())?
}

fn read_file_view(path: &Path) -> Result<FileView, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    let size = meta.len();
    let (text, note) = if size > SHOW_MAX {
        (
            None,
            Some("Too large to show here. Use “Save redacted copy…”.".to_owned()),
        )
    } else {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        match String::from_utf8(bytes) {
            Ok(t) => (Some(t), None),
            Err(_) => (
                None,
                Some("Not UTF-8 text. Use “Save redacted copy…”.".to_owned()),
            ),
        }
    };
    Ok(FileView {
        path: path.display().to_string(),
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        dir: path
            .parent()
            .map(|d| d.display().to_string())
            .unwrap_or_default(),
        size,
        text,
        note,
    })
}

#[tauri::command]
async fn save_redacted_copy(
    app: AppHandle,
    state: State<'_, AppState>,
    input: String,
) -> Result<Option<String>, String> {
    let input = PathBuf::from(input);
    let name = input
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = input
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let mut dialog = app
        .dialog()
        .file()
        .set_file_name(format!("{name}.redacted{ext}"));
    if let Some(dir) = input.parent() {
        dialog = dialog.set_directory(dir);
    }
    let Some(out) = dialog.blocking_save_file() else {
        return Ok(None);
    };
    let out = out.into_path().map_err(|e| e.to_string())?;
    if out == input {
        return Err("Choose another file name: the original would be overwritten.".into());
    }
    let cli = state.cli()?;
    let opts = state.opts(input.parent().map(|d| d.display().to_string()));
    let (i, o) = (input.clone(), out.clone());
    tauri::async_runtime::spawn_blocking(move || cli.redact_file(&i, &o, &opts))
        .await
        .map_err(|e| e.to_string())??;
    Ok(Some(out.display().to_string()))
}

#[tauri::command]
async fn save_text(app: AppHandle, text: String, name: String) -> Result<Option<String>, String> {
    let Some(out) = app.dialog().file().set_file_name(name).blocking_save_file() else {
        return Ok(None);
    };
    let out = out.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&out, text).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(Some(out.display().to_string()))
}

#[tauri::command]
async fn pick_file(app: AppHandle) -> Result<Option<String>, String> {
    Ok(app
        .dialog()
        .file()
        .blocking_pick_file()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string()))
}

#[tauri::command]
fn copy_text(state: State<'_, AppState>, text: String) -> Result<(), String> {
    state.clipboard.write(&text)
}

#[derive(Serialize)]
struct SettingsView {
    level: Option<String>,
    levels: [&'static str; 3],
    project: Option<String>,
    shortcuts: bool,
    version: String,
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> SettingsView {
    let s = state.settings.lock().expect("settings lock").clone();
    SettingsView {
        level: s.level,
        levels: LEVELS,
        project: s.project.map(|p| p.display().to_string()),
        shortcuts: s.shortcuts,
        version: state.cli().and_then(|c| c.version()).unwrap_or_else(|e| e),
    }
}

fn update_settings(state: &AppState, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
    let mut s = state.settings.lock().expect("settings lock");
    f(&mut s);
    s.save(&state.settings_path)
}

#[tauri::command]
fn set_level(state: State<'_, AppState>, level: Option<String>) -> Result<(), String> {
    if let Some(l) = &level
        && !LEVELS.contains(&l.as_str())
    {
        return Err(format!("unknown level {l}"));
    }
    update_settings(&state, |s| s.level = level)
}

#[tauri::command]
async fn choose_project(
    app: AppHandle,
    state: State<'_, AppState>,
    clear: bool,
) -> Result<Option<String>, String> {
    let folder = if clear {
        None
    } else {
        match app.dialog().file().blocking_pick_folder() {
            Some(p) => Some(p.into_path().map_err(|e| e.to_string())?),
            None => {
                return Ok(state
                    .settings
                    .lock()
                    .expect("settings lock")
                    .project
                    .as_ref()
                    .map(|p| p.display().to_string()));
            }
        }
    };
    let shown = folder.as_ref().map(|p| p.display().to_string());
    update_settings(&state, |s| s.project = folder)?;
    Ok(shown)
}

#[tauri::command]
fn set_shortcuts_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    on: bool,
) -> Result<(), String> {
    set_shortcuts(&app, on)?;
    update_settings(&state, |s| s.shortcuts = on)
}

// ---- Startup ------------------------------------------------------------

fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "macos")]
    app.set_activation_policy(tauri::ActivationPolicy::Accessory);

    let handle = app.handle();
    let settings_path = app.path().app_config_dir()?.join("settings.json");
    let settings = Settings::load(&settings_path);
    let home = app.path().home_dir()?;

    let status = MenuItem::with_id(handle, "status", "Ready", false, None::<&str>)?;
    let redact = MenuItem::with_id(
        handle,
        "redact",
        "Redact clipboard   ⌃⌥⌘R",
        true,
        None::<&str>,
    )?;
    let restore = MenuItem::with_id(
        handle,
        "restore",
        "Restore clipboard   ⌃⌥⌘U",
        true,
        None::<&str>,
    )?;
    let open = MenuItem::with_id(handle, "open", "Open nymize…", true, None::<&str>)?;
    let install = MenuItem::with_id(
        handle,
        "install",
        "Install command line tool…",
        true,
        None::<&str>,
    )?;
    let login_on = app.autolaunch().is_enabled().unwrap_or(false);
    let login = CheckMenuItem::with_id(
        handle,
        "login",
        "Open at login",
        true,
        login_on,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(handle, "quit", "Quit nymize", true, None::<&str>)?;
    let menu = Menu::with_items(
        handle,
        &[
            &status,
            &PredefinedMenuItem::separator(handle)?,
            &redact,
            &restore,
            &PredefinedMenuItem::separator(handle)?,
            &open,
            &install,
            &login,
            &PredefinedMenuItem::separator(handle)?,
            &quit,
        ],
    )?;

    let shortcuts = settings.shortcuts;
    app.manage(AppState {
        cli: Cli::bundled(),
        clipboard: Clipboard::default(),
        settings: Mutex::new(settings),
        settings_path,
        home,
        busy: Mutex::new(()),
        status,
        login,
        title_gen: AtomicU64::new(0),
    });

    TrayIconBuilder::with_id("main")
        .icon(Image::from_bytes(TRAY_ICON)?)
        .icon_as_template(true)
        .tooltip("nymize")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "redact" => clipboard_action(app, ClipAction::Redact),
            "restore" => clipboard_action(app, ClipAction::Restore),
            "open" => show_window(app),
            "install" => install_cli_from_menu(app),
            "login" => toggle_login(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;

    if shortcuts && let Err(e) = set_shortcuts(handle, true) {
        let state = app.state::<AppState>();
        let _ = state
            .status
            .set_text(format!("Shortcuts unavailable: {}", shorten(&e, 60)));
    }
    if let Err(e) = &app.state::<AppState>().cli {
        let _ = app.state::<AppState>().status.set_text(shorten(e, 90));
    }
    Ok(())
}

fn main() {
    if std::env::args().any(|a| a == "--self-test") {
        std::process::exit(selftest::run());
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, shortcut, event| {
                    if event.state() != ShortcutState::Pressed {
                        return;
                    }
                    if *shortcut == redact_shortcut() {
                        clipboard_action(app, ClipAction::Redact);
                    } else if *shortcut == restore_shortcut() {
                        clipboard_action(app, ClipAction::Restore);
                    }
                })
                .build(),
        )
        .invoke_handler(tauri::generate_handler![
            redact_text,
            restore_text,
            open_file,
            save_redacted_copy,
            save_text,
            pick_file,
            copy_text,
            get_settings,
            set_level,
            choose_project,
            set_shortcuts_enabled,
            set_safe,
            set_term,
            set_rule_enabled,
        ])
        .setup(setup)
        .build(tauri::generate_context!())
        .expect("nymize app failed to start");
    app.run(|_app, event| {
        // Closing the window keeps the menu bar app running; only Quit
        // (an explicit exit code) ends it.
        if let RunEvent::ExitRequested {
            code: None, api, ..
        } = event
        {
            api.prevent_exit();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_view_shows_small_text_only() {
        let d = tempfile::tempdir().unwrap();
        let small = d.path().join("app.log");
        std::fs::write(&small, "password=x\n").unwrap();
        let v = read_file_view(&small).unwrap();
        assert_eq!(v.text.as_deref(), Some("password=x\n"));
        assert_eq!((v.name.as_str(), v.size), ("app.log", 11));
        assert_eq!(v.dir, d.path().display().to_string());

        let bin = d.path().join("blob");
        std::fs::write(&bin, [0xff, 0x00, 0xfe]).unwrap();
        let v = read_file_view(&bin).unwrap();
        assert!(v.text.is_none() && v.note.unwrap().contains("UTF-8"));

        let big = d.path().join("big.log");
        std::fs::write(&big, vec![b'a'; (SHOW_MAX + 1) as usize]).unwrap();
        let v = read_file_view(&big).unwrap();
        assert!(v.text.is_none() && v.note.unwrap().contains("Too large"));

        assert!(read_file_view(d.path()).is_err());
    }

    #[test]
    fn shorten_keeps_the_first_line() {
        assert_eq!(shorten("abc\ndef", 10), "abc");
        assert_eq!(shorten("abcdef", 3), "abc…");
    }
}
