//! Native windows for the two UIs. Each app runs its server in-process on loopback and shows the page in the OS
//! webview (WKWebView on macOS, WebView2 on Windows, WebKitGTK on Linux): a window around the same UI, not a second
//! UI, and no bundled browser engine.

use std::time::{Duration, Instant};

use tao::dpi::LogicalSize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::{NewWindowResponse, WebViewBuilder};

enum UserEvent {
    Menu(String),
}

/// Shows `url` in a native window until it is closed. The webview never leaves `origin` (scheme, host, port and
/// trailing slash): links and redirects elsewhere are refused, and so are new windows.
pub fn run(title: &str, url: &str, origin: &str) -> Result<(), String> {
    run_with_icon(title, url, origin, None)
}

/// Shows `url` in a native window with an optional application dock/window icon.
pub fn run_with_icon(title: &str, url: &str, origin: &str, icon_png: Option<&'static [u8]>) -> Result<(), String> {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        let proxy = event_loop.create_proxy();
        muda::MenuEvent::set_event_handler(Some(move |ev: muda::MenuEvent| {
            let _ = proxy.send_event(UserEvent::Menu(ev.id().0.clone()));
        }));
    }
    let window = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(1280.0, 860.0))
        .with_min_inner_size(LogicalSize::new(380.0, 480.0))
        .build(&event_loop)
        .map_err(|e| e.to_string())?;
    let origin = origin.to_string();
    let builder = WebViewBuilder::new()
        .with_url(url)
        .with_navigation_handler(move |to| to.starts_with(&origin))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny);
    #[cfg(not(target_os = "linux"))]
    let webview = builder.build(&window);
    #[cfg(target_os = "linux")]
    let webview = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        builder.build_gtk(window.default_vbox().ok_or("no GTK container for the webview")?)
    };
    let webview = webview.map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    let menu = menu_bar().map_err(|e| e.to_string())?;
    // Smoke check for CI on each OS: TAME_APP_SMOKE=1 prints the start of the text the page shows after a few
    // seconds, then exits.
    // A webview that cannot run the page's scripts or reach its server prints the waiting text instead.
    let mut smoke = std::env::var_os("TAME_APP_SMOKE").map(|_| Instant::now() + Duration::from_secs(4));
    event_loop.run(move |event, _, control_flow| {
        *control_flow = smoke.map_or(ControlFlow::Wait, ControlFlow::WaitUntil);
        match event {
            // tao installs its own menu while the app launches; replace it once launching is done.
            #[cfg(target_os = "macos")]
            Event::NewEvents(StartCause::Init) => {
                let _ = menu.init_for_nsapp();
                if let Some(png) = icon_png {
                    set_app_icon(png);
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) => {
                window.set_focus();
                match id.as_str() {
                    "about" => {
                        let _ = webview.evaluate_script("window.openDeskAbout && window.openDeskAbout(false);");
                    }
                    "check-updates" => {
                        let _ = webview.evaluate_script("window.openDeskAbout && window.openDeskAbout(true);");
                    }
                    "settings" => {
                        let _ = webview.evaluate_script("window.openDeskSettings && window.openDeskSettings();");
                    }
                    _ => {}
                }
            }
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) if smoke.take().is_some() => {
                *control_flow = ControlFlow::Wait;
                let _ = webview.evaluate_script_with_callback("document.body.innerText.slice(0, 600)", |text| {
                    println!("{text}");
                    std::process::exit(0);
                });
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => *control_flow = ControlFlow::Exit,
            _ => {}
        }
    })
}

/// The standard macOS menus: copy and paste in the page, hide, close and quit all go through the menu bar.
#[cfg(target_os = "macos")]
fn menu_bar() -> muda::Result<muda::Menu> {
    use muda::accelerator::{Accelerator, Code, Modifiers};
    use muda::{Menu, MenuItem, PredefinedMenuItem as Item, Submenu};
    let about_item = MenuItem::with_id("about", "About AgentTame Desk", true, None);
    let check_updates_item = MenuItem::with_id("check-updates", "Check for Updates…", true, None);
    let settings_item = MenuItem::with_id("settings", "Settings…", true, Some(Accelerator::new(Modifiers::META, Code::Comma)));
    let app = Submenu::with_items("App", true, &[
        &about_item,
        &check_updates_item,
        &Item::separator(),
        &settings_item,
        &Item::separator(),
        &Item::services(None),
        &Item::separator(),
        &Item::hide(None),
        &Item::hide_others(None),
        &Item::show_all(None),
        &Item::separator(),
        &Item::quit(None),
    ])?;
    let edit = Submenu::with_items("Edit", true, &[
        &Item::undo(None),
        &Item::redo(None),
        &Item::separator(),
        &Item::cut(None),
        &Item::copy(None),
        &Item::paste(None),
        &Item::select_all(None),
    ])?;
    let window = Submenu::with_items("Window", true, &[&Item::minimize(None), &Item::fullscreen(None), &Item::separator(), &Item::close_window(None)])?;
    Menu::with_items(&[&app, &edit, &window])
}

/// Sets the macOS Dock icon from raw PNG bytes even when running directly from CLI (without .app bundle).
#[cfg(target_os = "macos")]
fn set_app_icon(png: &[u8]) {
    use objc2::AnyThread;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy, NSImage};
    use objc2_foundation::{MainThreadMarker, NSData};
    if let Some(mtm) = MainThreadMarker::new() {
        let data = NSData::with_bytes(png);
        if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
            let app = NSApplication::sharedApplication(mtm);
            unsafe {
                let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
                app.setApplicationIconImage(Some(&image));
                let tile = app.dockTile();
                tile.display();
            }
        }
    }
}
