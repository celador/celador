//! The AppKit objects: the status item, the NSMenu built from the menu
//! nodes, and the one Objective-C class the app defines (the menu items'
//! target and the menu's delegate). The app never activates itself, never
//! opens a window and never takes focus; a status item's menu opens
//! without activating the app.

use crate::model::{Action, Node};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, sel, AnyThread, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{NSControlStateValueOn, NSFont, NSMenu, NSMenuDelegate, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength};
use objc2_foundation::{NSAttributedString, NSString};

define_class!(
    // SAFETY: NSObject has no subclassing requirements; Target has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "CeladorMenuTarget"]
    pub struct Target;

    impl Target {
        #[unsafe(method(menuAction:))]
        fn menu_action(&self, sender: &NSMenuItem) {
            crate::app::on_action(sender.tag());
        }
    }

    unsafe impl NSObjectProtocol for Target {}

    unsafe impl NSMenuDelegate for Target {
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, _menu: &NSMenu) {
            crate::app::on_menu_needs_update();
        }

        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, _menu: &NSMenu) {
            crate::app::on_menu_open(true);
        }

        #[unsafe(method(menuDidClose:))]
        fn menu_did_close(&self, _menu: &NSMenu) {
            crate::app::on_menu_open(false);
        }
    }
);

impl Target {
    pub fn new(mtm: MainThreadMarker) -> Retained<Target> {
        let this = Target::alloc(mtm).set_ivars(());
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

pub fn new_menu(mtm: MainThreadMarker, title: &str) -> Retained<NSMenu> {
    let m = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(title));
    m.setAutoenablesItems(false);
    m
}

/// Replace the menu's items with `nodes`. Each clickable item's tag indexes
/// `actions`.
pub fn fill(mtm: MainThreadMarker, menu: &NSMenu, nodes: &[Node], target: &Target, actions: &mut Vec<Action>) {
    menu.removeAllItems();
    for n in nodes {
        match n {
            Node::Sep => menu.addItem(&NSMenuItem::separatorItem(mtm)),
            Node::Header(t) => menu.addItem(&NSMenuItem::sectionHeaderWithTitle(&NSString::from_str(t), mtm)),
            Node::Item(i) => {
                let sel = i.action.as_ref().map(|_| sel!(menuAction:));
                // SAFETY: a valid selector that Target implements, or none.
                let it = unsafe { NSMenuItem::initWithTitle_action_keyEquivalent(NSMenuItem::alloc(mtm), &NSString::from_str(&i.title), sel, &NSString::from_str("")) };
                if let Some(a) = &i.action {
                    // SAFETY: Target lives as long as the app (held in App).
                    unsafe { it.setTarget(Some(target)) };
                    it.setTag(actions.len() as isize);
                    actions.push(a.clone());
                }
                it.setEnabled(i.enabled);
                if i.checked {
                    it.setState(NSControlStateValueOn);
                }
                if let Some(t) = &i.tip {
                    it.setToolTip(Some(&NSString::from_str(t)));
                }
                if !i.children.is_empty() {
                    let sub = new_menu(mtm, &i.title);
                    fill(mtm, &sub, &i.children, target, actions);
                    it.setSubmenu(Some(&sub));
                }
                menu.addItem(&it);
            }
        }
    }
}

pub fn status_item(_mtm: MainThreadMarker, menu: &NSMenu, target: &Target) -> Retained<NSStatusItem> {
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    menu.setDelegate(Some(ProtocolObject::from_ref(target)));
    item.setMenu(Some(menu));
    item
}

/// Show the icon state: the template eye, and a coloured dot for yellow
/// and red.
pub fn set_icon(mtm: MainThreadMarker, item: &NSStatusItem, icon: &str, tip: &str) {
    let Some(b) = item.button(mtm) else { return };
    b.setImage(Some(&crate::render::status_image(icon)));
    match crate::render::mark_color(icon) {
        Some(c) => {
            let a = crate::render::attrs(&NSFont::systemFontOfSize(9.0), &c);
            // SAFETY: font and colour attributes of the right types.
            let t = unsafe { NSAttributedString::initWithString_attributes(NSAttributedString::alloc(), &NSString::from_str("●"), Some(&a)) };
            b.setAttributedTitle(&t);
        }
        None => b.setTitle(&NSString::from_str("")),
    }
    b.setToolTip(Some(&NSString::from_str(tip)));
}

/// The status item's window number, for the WindowServer query.
pub fn window_number(mtm: MainThreadMarker, item: &NSStatusItem) -> i64 {
    item.button(mtm).and_then(|b| b.window()).map(|w| w.windowNumber() as i64).unwrap_or(0)
}
