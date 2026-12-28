//! What makes the window a macOS app: the menu bar, the edit commands of the
//! responder chain, and closing to the Dock. Built on the AppKit bindings
//! winit already brings in; no AppleScript.
//!
//! AppKit takes a menu's key equivalent before the window sees the key, so
//! every menu command comes back to the app through [`take`].

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Imp, Sel};
use objc2::{define_class, msg_send, sel, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSEventModifierFlags as Mods, NSMenu, NSMenuItem, NSPasteboard,
    NSPasteboardTypeString, NSWindow,
};
use objc2_foundation::{NSDictionary, NSObject, NSString};
use std::cell::RefCell;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Cut,
    Copy,
    Paste,
    SelectAll,
    Settings,
    Refresh,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    Help,
    Quit,
    About,
    /// The page at this place of the sidebar, from 0.
    Page(usize),
}

/// The commands with a menu item of their own; pages follow them.
const TAGGED: [Command; 8] = [
    Command::Settings,
    Command::Refresh,
    Command::ZoomIn,
    Command::ZoomOut,
    Command::ZoomReset,
    Command::Help,
    Command::Quit,
    Command::About,
];
const PAGE_TAG: usize = 100;

static QUEUE: Mutex<Vec<Command>> = Mutex::new(Vec::new());
static CONTEXT: OnceLock<eframe::egui::Context> = OnceLock::new();

fn push(command: Command) {
    if let Ok(mut q) = QUEUE.lock() {
        q.push(command);
    }
    if let Some(ctx) = CONTEXT.get() {
        ctx.request_repaint();
    }
}

/// The menu commands chosen since the last call.
pub fn take() -> Vec<Command> {
    QUEUE
        .lock()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default()
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and MenuTarget does
    // not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "LabLinkMenuTarget"]
    struct MenuTarget;

    impl MenuTarget {
        #[unsafe(method(lablinkMenu:))]
        fn chosen(&self, sender: &NSMenuItem) {
            let tag = usize::try_from(sender.tag()).unwrap_or(usize::MAX);
            match tag.checked_sub(PAGE_TAG) {
                Some(page) => push(Command::Page(page)),
                None => match TAGGED.get(tag) {
                    Some(Command::About) => about(self.mtm()),
                    Some(c) => push(*c),
                    None => {}
                },
            }
        }
    }
);

thread_local! {
    /// Menu items do not retain their target.
    static TARGET: RefCell<Option<Retained<MenuTarget>>> = const { RefCell::new(None) };
}

unsafe extern "C-unwind" fn cut(_: &AnyObject, _: Sel, _: *mut AnyObject) {
    push(Command::Cut);
}
unsafe extern "C-unwind" fn copy(_: &AnyObject, _: Sel, _: *mut AnyObject) {
    push(Command::Copy);
}
unsafe extern "C-unwind" fn paste(_: &AnyObject, _: Sel, _: *mut AnyObject) {
    push(Command::Paste);
}
unsafe extern "C-unwind" fn select_all(_: &AnyObject, _: Sel, _: *mut AnyObject) {
    push(Command::SelectAll);
}

/// The Edit items send the standard selectors down the responder chain, so
/// they work in the system's own panels. winit's view does not implement
/// them; give it those four.
fn teach_edit_commands(class: &AnyClass) {
    type Action = unsafe extern "C-unwind" fn(&AnyObject, Sel, *mut AnyObject);
    for (selector, action) in [
        (sel!(cut:), cut as Action),
        (sel!(copy:), copy as Action),
        (sel!(paste:), paste as Action),
        (sel!(selectAll:), select_all as Action),
    ] {
        // SAFETY: `action` has the signature of an action method, which
        // "v@:@" describes; adding never replaces an existing method.
        unsafe {
            let imp: Imp = std::mem::transmute::<Action, Imp>(action);
            objc2::ffi::class_addMethod(
                (class as *const AnyClass).cast_mut(),
                selector,
                imp,
                c"v@:@".as_ptr(),
            );
        }
    }
}

struct Builder {
    mtm: MainThreadMarker,
    target: Retained<MenuTarget>,
}

impl Builder {
    fn menu(&self, bar: &NSMenu, title: &str) -> Retained<NSMenu> {
        let title = NSString::from_str(title);
        let menu = NSMenu::initWithTitle(NSMenu::alloc(self.mtm), &title);
        let holder = NSMenuItem::new(self.mtm);
        holder.setTitle(&title);
        holder.setSubmenu(Some(&menu));
        bar.addItem(&holder);
        menu
    }

    fn item(
        &self,
        menu: &NSMenu,
        title: &str,
        action: Sel,
        key: &str,
        mods: Mods,
    ) -> Retained<NSMenuItem> {
        // SAFETY: the selectors used here are standard AppKit actions or
        // `lablinkMenu:`, all taking the sender.
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(self.mtm),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            )
        };
        item.setKeyEquivalentModifierMask(mods);
        menu.addItem(&item);
        item
    }

    /// An item the app itself handles.
    fn own(&self, menu: &NSMenu, title: &str, tag: usize, key: &str, mods: Mods) {
        let item = self.item(menu, title, sel!(lablinkMenu:), key, mods);
        item.setTag(tag as isize);
        // SAFETY: the target implements `lablinkMenu:` and is kept in TARGET.
        unsafe { item.setTarget(Some(&self.target)) };
    }

    fn command(&self, menu: &NSMenu, title: &str, command: Command, key: &str) {
        if let Some(tag) = TAGGED.iter().position(|c| *c == command) {
            self.own(menu, title, tag, key, Mods::Command);
        }
    }

    fn separator(&self, menu: &NSMenu) {
        menu.addItem(&NSMenuItem::separatorItem(self.mtm));
    }
}

/// Install the menu bar. `pages` are the sidebar's pages that get Cmd+1
/// onwards. Call once, on the main thread, after the window exists.
pub fn install(ctx: &eframe::egui::Context, pages: &[&str]) {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let _ = CONTEXT.set(ctx.clone());
    let app = NSApplication::sharedApplication(mtm);
    for window in app.windows().iter() {
        if let Some(view) = window.contentView() {
            teach_edit_commands(view.class());
        }
    }
    // SAFETY: plain `new` of the class defined above.
    let target: Retained<MenuTarget> = unsafe { msg_send![MenuTarget::alloc(mtm), init] };
    let b = Builder {
        mtm,
        target: target.clone(),
    };
    TARGET.with_borrow_mut(|t| *t = Some(target));
    // One window: no tab bar, so no tab items in View and Window.
    NSWindow::setAllowsAutomaticWindowTabbing(false, mtm);
    let cmd = Mods::Command;
    let bar = NSMenu::new(mtm);

    let m = b.menu(&bar, "LabLink");
    b.command(&m, "About LabLink", Command::About, "");
    b.separator(&m);
    b.command(&m, "Settings\u{2026}", Command::Settings, ",");
    b.separator(&m);
    let services = b.menu(&m, "Services");
    app.setServicesMenu(Some(&services));
    b.separator(&m);
    b.item(&m, "Hide LabLink", sel!(hide:), "h", cmd);
    b.item(
        &m,
        "Hide Others",
        sel!(hideOtherApplications:),
        "h",
        cmd | Mods::Option,
    );
    b.item(&m, "Show All", sel!(unhideAllApplications:), "", cmd);
    b.separator(&m);
    b.command(&m, "Quit LabLink", Command::Quit, "q");

    let m = b.menu(&bar, "File");
    b.item(&m, "Close Window", sel!(performClose:), "w", cmd);

    let m = b.menu(&bar, "Edit");
    b.item(&m, "Cut", sel!(cut:), "x", cmd);
    b.item(&m, "Copy", sel!(copy:), "c", cmd);
    b.item(&m, "Paste", sel!(paste:), "v", cmd);
    b.item(&m, "Select All", sel!(selectAll:), "a", cmd);

    let m = b.menu(&bar, "View");
    for (i, page) in pages.iter().enumerate() {
        b.own(&m, page, PAGE_TAG + i, &(i + 1).to_string(), cmd);
    }
    b.separator(&m);
    b.command(&m, "Refresh", Command::Refresh, "r");
    b.separator(&m);
    b.command(&m, "Actual Size", Command::ZoomReset, "0");
    b.command(&m, "Zoom In", Command::ZoomIn, "+");
    b.command(&m, "Zoom Out", Command::ZoomOut, "-");
    b.separator(&m);
    b.item(
        &m,
        "Enter Full Screen",
        sel!(toggleFullScreen:),
        "f",
        cmd | Mods::Control,
    );

    let m = b.menu(&bar, "Window");
    b.item(&m, "Minimize", sel!(performMiniaturize:), "m", cmd);
    b.item(&m, "Zoom", sel!(performZoom:), "", cmd);
    b.separator(&m);
    b.item(&m, "Bring All to Front", sel!(arrangeInFront:), "", cmd);
    app.setWindowsMenu(Some(&m));

    let m = b.menu(&bar, "Help");
    b.command(&m, "LabLink Help", Command::Help, "");
    app.setHelpMenu(Some(&m));

    app.setMainMenu(Some(&bar));
}

/// The standard About panel, naming this build.
fn about(mtm: MainThreadMarker) {
    let keys = [
        NSString::from_str("ApplicationName"),
        NSString::from_str("ApplicationVersion"),
        NSString::from_str("Version"),
    ];
    let values = [
        NSString::from_str("LabLink"),
        NSString::from_str(lablink_core::VERSION),
        NSString::from_str(lablink_core::GIT_SHA.unwrap_or("")),
    ];
    let keys: Vec<&NSString> = keys.iter().map(|k| &**k).collect();
    let values: Vec<&AnyObject> = values.iter().map(|v| (**v).as_ref()).collect();
    let options = NSDictionary::from_slices(&keys, &values);
    // SAFETY: the documented option keys, each with a string value.
    unsafe {
        NSApplication::sharedApplication(mtm).orderFrontStandardAboutPanelWithOptions(&options)
    };
}

/// Plain text on the clipboard, for Edit, Paste.
pub fn clipboard_text() -> Option<String> {
    // SAFETY: the constant is a valid pasteboard type for the whole program.
    let kind = unsafe { NSPasteboardTypeString };
    NSPasteboard::generalPasteboard()
        .stringForType(kind)
        .map(|s| s.to_string())
}

/// Copy to the clipboard other apps see.
pub fn set_clipboard_text(text: &str) {
    // SAFETY: the constant is a valid pasteboard type for the whole program.
    let kind = unsafe { NSPasteboardTypeString };
    let board = NSPasteboard::generalPasteboard();
    board.clearContents();
    board.setString_forType(&NSString::from_str(text), kind);
}

/// Put the app away as closing its window does on macOS: it stays in the
/// Dock, and a click there brings it back.
pub fn hide() {
    if let Some(mtm) = MainThreadMarker::new() {
        NSApplication::sharedApplication(mtm).hide(None);
    }
}
