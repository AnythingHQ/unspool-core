use std::{collections::HashMap, path::PathBuf, sync::Arc};

use anyhow::Result;
#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tao::{
    event::{Event, StartCause},
    event_loop::{ControlFlow, EventLoopBuilder},
};
use tokio::sync::watch;
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

use crate::{
    system,
    watch::{Agent, Status},
};

enum Ui {
    Refresh,
    Click(String),
}

fn icon() -> Result<Icon> {
    const SIZE: u32 = 36;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    let center = SIZE as f32 / 2.0;
    let ink = if cfg!(windows) { 255 } else { 0 };
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let shaft = (fx - center).abs() < 3.0 && (6.0..19.0).contains(&fy);
            let head = (15.0..=25.0).contains(&fy) && (fx - center).abs() <= (25.0 - fy);
            let tray = (27.0..31.0).contains(&fy) && (8.0..28.0).contains(&fx);
            if shaft || head || tray {
                let i = ((y * SIZE + x) * 4) as usize;
                rgba[i..i + 4].copy_from_slice(&[ink, ink, ink, 255]);
            }
        }
    }
    Ok(Icon::from_rgba(rgba, SIZE, SIZE)?)
}

fn build(status: &Status, paused: bool) -> Result<(Menu, HashMap<String, PathBuf>)> {
    let menu = Menu::new();
    let mut files = HashMap::new();
    menu.append(&MenuItem::with_id("status", status.line(), false, None))?;
    menu.append(&PredefinedMenuItem::separator())?;
    for (index, recent) in status.recent.iter().enumerate() {
        let name = recent
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let id = format!("recent:{index}");
        menu.append(&MenuItem::with_id(id.clone(), name, true, None))?;
        files.insert(id, recent.path.clone());
    }
    if !status.recent.is_empty() {
        menu.append(&PredefinedMenuItem::separator())?;
    }
    menu.append(&MenuItem::with_id(
        "open",
        "Open Unspool Folder",
        true,
        None,
    ))?;
    menu.append(&CheckMenuItem::with_id(
        "pause",
        "Pause Receiving",
        true,
        paused,
        None,
    ))?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&MenuItem::with_id("quit", "Quit Unspool", true, None))?;
    Ok((menu, files))
}

pub fn run(
    agent: Arc<Agent>,
    mut updates: watch::Receiver<Status>,
    paused: watch::Sender<bool>,
    dest: PathBuf,
    send_clipboard: Arc<dyn Fn() + Send + Sync>,
    runtime: tokio::runtime::Runtime,
) -> Result<()> {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut event_loop = EventLoopBuilder::<Ui>::with_user_event().build();
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    let proxy = event_loop.create_proxy();

    runtime.spawn(agent.run());
    let refresh = proxy.clone();
    let status = updates.clone();
    runtime.spawn(async move {
        while updates.changed().await.is_ok() {
            if refresh.send_event(Ui::Refresh).is_err() {
                break;
            }
        }
    });
    let clicks = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = clicks.send_event(Ui::Click(event.id.0));
    }));

    let mut tray: Option<TrayIcon> = None;
    let mut files = HashMap::new();
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        let _alive = &runtime;
        match event {
            Event::NewEvents(StartCause::Init) => {
                tray = icon().ok().and_then(|icon| {
                    let builder = TrayIconBuilder::new()
                        .with_icon(icon)
                        .with_tooltip("Unspool");
                    #[cfg(target_os = "macos")]
                    let builder = builder.with_icon_as_template(true);
                    builder.build().ok()
                });
                let _ = proxy.send_event(Ui::Refresh);
            }
            Event::UserEvent(Ui::Refresh) => {
                let snapshot = status.borrow().clone();
                if let (Some(tray), Ok((menu, map))) = (&tray, build(&snapshot, *paused.borrow())) {
                    tray.set_menu(Some(Box::new(menu)));
                    #[cfg(target_os = "macos")]
                    tray.set_title(snapshot.receiving.then_some("↓"));
                    tray.set_tooltip(Some(format!("Unspool: {}", snapshot.line())))
                        .ok();
                    files = map;
                }
            }
            Event::UserEvent(Ui::Click(id)) => match id.as_str() {
                "quit" => *flow = ControlFlow::Exit,
                "open" => system::open_folder(&dest),
                "clip" => {
                    let send = send_clipboard.clone();
                    std::thread::spawn(move || send());
                }
                "pause" => {
                    let now = !*paused.borrow();
                    let _ = paused.send(now);
                    let _ = proxy.send_event(Ui::Refresh);
                }
                other => {
                    if let Some(path) = files.get(other) {
                        system::reveal(path);
                    }
                }
            },
            _ => {}
        }
    })
}
