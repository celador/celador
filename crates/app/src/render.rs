//! Drawing: the status icon (a small eye, with its marks) and the snapshot
//! mode's offscreen render of the real NSMenu to a PNG. Everything draws
//! into an NSBitmapImageRep through an NSGraphicsContext; nothing here needs
//! a window, a click or focus.

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{AnyThread, Message};
use objc2_app_kit::{
    NSBezierPath, NSBitmapImageFileType, NSBitmapImageRep, NSColor, NSControlStateValueOn, NSDeviceRGBColorSpace, NSFont, NSFontAttributeName, NSForegroundColorAttributeName, NSGraphicsContext, NSImage, NSMenu, NSStringDrawing,
};
use objc2_foundation::{NSDictionary, NSPoint, NSRect, NSSize, NSString};
use objc2_app_kit::{NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSBackingStoreType, NSView, NSWindow, NSWindowStyleMask};
use objc2::{MainThreadMarker, MainThreadOnly};

pub struct Canvas {
    pub rep: Retained<NSBitmapImageRep>,
    ctx: Retained<NSGraphicsContext>,
    pub w: f64,
    pub h: f64,
}

impl Canvas {
    pub fn new(w: f64, h: f64, scale: f64) -> Canvas {
        let (pw, ph) = ((w * scale).round() as isize, (h * scale).round() as isize);
        // SAFETY: null planes (AppKit allocates the buffer); 8 bits x 4
        // samples RGBA, meshed; a valid colour space name.
        let rep = unsafe {
            NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
                NSBitmapImageRep::alloc(),
                std::ptr::null_mut(),
                pw.max(1),
                ph.max(1),
                8,
                4,
                true,
                false,
                NSDeviceRGBColorSpace,
                0,
                0,
            )
        }
        .expect("bitmap");
        rep.setSize(NSSize::new(w, h));
        let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep).expect("bitmap context");
        Canvas { rep, ctx, w, h }
    }

    /// Draw with this canvas as the current context (points, origin at the
    /// bottom left).
    pub fn draw(&self, f: impl FnOnce()) {
        NSGraphicsContext::saveGraphicsState_class();
        NSGraphicsContext::setCurrentContext(Some(&self.ctx));
        f();
        self.ctx.flushGraphics();
        NSGraphicsContext::restoreGraphicsState_class();
    }

    pub fn png(&self) -> Vec<u8> {
        let props = NSDictionary::new();
        // SAFETY: an empty properties dictionary is valid for PNG.
        unsafe { self.rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &props) }.map(|d| d.to_vec()).unwrap_or_default()
    }

    pub fn image(&self) -> Retained<NSImage> {
        let img = NSImage::initWithSize(NSImage::alloc(), NSSize::new(self.w, self.h));
        img.addRepresentation(&self.rep);
        img
    }
}

fn rgb(r: f64, g: f64, b: f64, a: f64) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(r, g, b, a)
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

pub fn attrs(font: &NSFont, color: &NSColor) -> Retained<NSDictionary<NSString, AnyObject>> {
    // SAFETY: the attribute keys are AppKit's constants.
    let (kf, kc) = unsafe { (NSFontAttributeName, NSForegroundColorAttributeName) };
    let vals: [&AnyObject; 2] = [font.as_ref(), color.as_ref()];
    NSDictionary::from_slices(&[kf, kc], &vals)
}

pub fn text_width(t: &str, a: &NSDictionary<NSString, AnyObject>) -> f64 {
    // SAFETY: font and colour attributes of the right types.
    unsafe { NSString::from_str(t).sizeWithAttributes(Some(a)) }.width
}

pub fn text(t: &str, x: f64, y: f64, a: &NSDictionary<NSString, AnyObject>) {
    // SAFETY: as above; drawing into the current context.
    unsafe { NSString::from_str(t).drawAtPoint_withAttributes(NSPoint::new(x, y), Some(a)) }
}

/// The eye, in an 18 x 18 pt box at (ox, oy), times `k`. `paused` draws
/// pause bars for the pupil; `dim` draws it faint (the daemon can't be
/// reached).
pub fn draw_eye_scaled(ox: f64, oy: f64, k: f64, color: &NSColor, paused: bool, dim: bool) {
    let c: Retained<NSColor> = if dim { color.colorWithAlphaComponent(0.4) } else { color.retain() };
    c.setStroke();
    c.setFill();
    let pt = |x: f64, y: f64| NSPoint::new(ox + x * k, oy + y * k);
    let r = |x: f64, y: f64, w: f64, h: f64| rect(ox + x * k, oy + y * k, w * k, h * k);
    let p = NSBezierPath::bezierPath();
    p.moveToPoint(pt(1.2, 9.0));
    p.curveToPoint_controlPoint1_controlPoint2(pt(16.8, 9.0), pt(5.0, 15.8), pt(13.0, 15.8));
    p.curveToPoint_controlPoint1_controlPoint2(pt(1.2, 9.0), pt(13.0, 2.2), pt(5.0, 2.2));
    p.closePath();
    p.setLineWidth(1.5 * k);
    p.stroke();
    if paused {
        let ring = NSBezierPath::bezierPathWithOvalInRect(r(5.4, 5.4, 7.2, 7.2));
        ring.setLineWidth(1.3 * k);
        ring.stroke();
        NSBezierPath::fillRect(r(7.3, 7.2, 1.2, 3.6));
        NSBezierPath::fillRect(r(9.5, 7.2, 1.2, 3.6));
    } else {
        NSBezierPath::bezierPathWithOvalInRect(r(5.9, 5.9, 6.2, 6.2)).fill();
    }
}

pub fn draw_eye(ox: f64, oy: f64, color: &NSColor, paused: bool, dim: bool) {
    draw_eye_scaled(ox, oy, 1.0, color, paused, dim)
}

/// The status icon image: a template eye (AppKit tints it for the menu
/// bar). The yellow and red marks are a coloured dot in the button's title,
/// so the eye itself stays a template.
pub fn status_image(icon: &str) -> Retained<NSImage> {
    let cv = Canvas::new(18.0, 18.0, 2.0);
    cv.draw(|| draw_eye(0.0, 0.0, &NSColor::blackColor(), icon == "paused", icon == "off"));
    let img = cv.image();
    img.setTemplate(true);
    img
}

pub fn mark_color(icon: &str) -> Option<Retained<NSColor>> {
    match icon {
        "yellow" => Some(NSColor::systemYellowColor()),
        "red" => Some(NSColor::systemRedColor()),
        _ => None,
    }
}

/// The status item as it looks in a light and in a dark menu bar.
pub fn icon_png(icon: &str) -> Vec<u8> {
    let (w, h) = (150.0, 52.0);
    let cv = Canvas::new(w, h, 3.0);
    cv.draw(|| {
        for (i, (bg, fg, label)) in [(rgb(0.93, 0.93, 0.93, 1.0), NSColor::blackColor(), "light"), (rgb(0.16, 0.16, 0.17, 1.0), NSColor::whiteColor(), "dark")].iter().enumerate() {
            let y0 = h - 26.0 * (i as f64 + 1.0);
            bg.setFill();
            NSBezierPath::fillRect(rect(0.0, y0, w, 26.0));
            let small = NSFont::systemFontOfSize(10.0);
            text(&format!("{label}: {icon}"), 6.0, y0 + 7.0, &attrs(&small, &rgb(0.5, 0.5, 0.5, 1.0)));
            let x = w - 40.0;
            draw_eye(x, y0 + 4.0, fg, icon == "paused", icon == "off");
            if let Some(c) = mark_color(icon) {
                text("●", x + 18.0, y0 + 11.0, &attrs(&NSFont::systemFontOfSize(9.0), &c));
            }
        }
    });
    cv.png()
}

/// The app icon (Celador.app's .icns), `px` square.
pub fn app_icon_png(px: f64) -> Vec<u8> {
    let cv = Canvas::new(px, px, 1.0);
    cv.draw(|| {
        let m = px * 0.1;
        rgb(0.11, 0.36, 0.34, 1.0).setFill();
        NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect(m, m, px - 2.0 * m, px - 2.0 * m), px * 0.18, px * 0.18).fill();
        // The eye, scaled up from its 18 pt box.
        draw_eye_scaled(2.0 * m, 2.0 * m, (px - 4.0 * m) / 18.0, &NSColor::whiteColor(), false, false);
    });
    cv.png()
}

enum Row {
    Sep(usize),
    Header(usize, String),
    Item { depth: usize, title: String, enabled: bool, checked: bool, sub: bool },
}

fn rows_of(menu: &NSMenu, depth: usize, expand: bool, out: &mut Vec<Row>) {
    for i in 0..menu.numberOfItems() {
        let Some(it) = menu.itemAtIndex(i) else { continue };
        if it.isHidden() {
            continue;
        }
        if it.isSeparatorItem() {
            out.push(Row::Sep(depth));
            continue;
        }
        if it.isSectionHeader() {
            out.push(Row::Header(depth, it.title().to_string()));
            continue;
        }
        let sub = it.submenu();
        out.push(Row::Item { depth, title: it.title().to_string(), enabled: it.isEnabled(), checked: it.state() == NSControlStateValueOn, sub: sub.is_some() });
        // Expanded: every submenu under its item, two levels deep (finding
        // details and actions, inventory tiers and their items); deeper ones
        // (an item's confirm, an inventory row's details) stay folded.
        if expand && depth < 2 {
            if let Some(s) = sub {
                rows_of(&s, depth + 1, expand, out);
            }
        }
    }
}

/// The NSMenu as drawn: the top level only, or every submenu expanded
/// underneath its item (indented), for checking the whole menu at once.
pub fn menu_png(menu: &NSMenu, expand: bool, scale: f64) -> Vec<u8> {
    let mut rows = Vec::new();
    rows_of(menu, 0, expand, &mut rows);
    let font = NSFont::menuFontOfSize(13.0);
    let hfont = NSFont::boldSystemFontOfSize(11.0);
    let black = rgb(0.0, 0.0, 0.0, 0.88);
    let gray = rgb(0.0, 0.0, 0.0, 0.42);
    let a_en = attrs(&font, &black);
    let a_dis = attrs(&font, &gray);
    let a_head = attrs(&hfont, &gray);
    let indent = 18.0;
    let (pad, check_w, chev_w) = (8.0, 20.0, 26.0);
    let h_of = |r: &Row| match r {
        Row::Sep(_) => 11.0,
        Row::Header(..) => 22.0,
        Row::Item { .. } => 22.0,
    };
    let mut w: f64 = 280.0;
    for r in &rows {
        let need = match r {
            Row::Sep(_) => 0.0,
            Row::Header(d, t) => *d as f64 * indent + check_w + text_width(t, &a_head) + pad * 2.0,
            Row::Item { depth, title, .. } => *depth as f64 * indent + check_w + text_width(title, &a_en) + chev_w + pad * 2.0,
        };
        w = w.max(need);
    }
    let h: f64 = rows.iter().map(h_of).sum::<f64>() + 12.0;
    let cv = Canvas::new(w + 2.0, h + 2.0, scale);
    cv.draw(|| {
        rgb(0.97, 0.97, 0.97, 1.0).setFill();
        let bg = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect(1.0, 1.0, w, h), 8.0, 8.0);
        bg.fill();
        rgb(0.0, 0.0, 0.0, 0.18).setStroke();
        bg.setLineWidth(1.0);
        bg.stroke();
        let mut y = h - 5.0;
        for r in &rows {
            let rh = h_of(r);
            y -= rh;
            match r {
                Row::Sep(d) => {
                    rgb(0.0, 0.0, 0.0, 0.12).setFill();
                    NSBezierPath::fillRect(rect(1.0 + pad + *d as f64 * indent, y + 5.0, w - 2.0 * pad - *d as f64 * indent, 1.0));
                }
                Row::Header(d, t) => text(t, 1.0 + pad + *d as f64 * indent + check_w - 6.0, y + 3.0, &a_head),
                Row::Item { depth, title, enabled, checked, sub } => {
                    let x = 1.0 + pad + *depth as f64 * indent;
                    if *depth > 0 && expand {
                        rgb(0.0, 0.0, 0.0, 0.08).setFill();
                        NSBezierPath::fillRect(rect(x - indent + 6.0, y, 1.0, rh));
                    }
                    let a = if *enabled { &a_en } else { &a_dis };
                    if *checked {
                        text("✓", x + 2.0, y + 3.0, a);
                    }
                    text(title, x + check_w, y + 3.0, a);
                    if *sub {
                        text(if expand && *depth < 2 { "▾" } else { "›" }, w - pad - 10.0, y + 3.0, a);
                    }
                }
            }
        }
    });
    cv.png()
}

/// A view (the panel) drawn offscreen at `scale`, in the light appearance:
/// put in a borderless window that is never ordered on screen, then drawn
/// into a bitmap.
pub fn view_png(mtm: MainThreadMarker, view: &NSView, scale: f64) -> Vec<u8> {
    let f = view.frame();
    // SAFETY: NSWindow's designated initializer; the window is never shown
    // and is released (setReleasedWhenClosed false, dropped here).
    let win = unsafe { NSWindow::initWithContentRect_styleMask_backing_defer(NSWindow::alloc(mtm), f, NSWindowStyleMask::Borderless, NSBackingStoreType::Buffered, true) };
    // SAFETY: we hold the only reference; AppKit doesn't release it.
    unsafe { win.setReleasedWhenClosed(false) };
    // SAFETY: AppKit's appearance name constant.
    if let Some(ap) = NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua }) {
        win.setAppearance(Some(&ap));
    }
    win.setOpaque(false);
    win.setBackgroundColor(Some(&NSColor::clearColor()));
    win.setContentView(Some(view));
    view.layoutSubtreeIfNeeded();
    let cv = Canvas::new(f.size.width, f.size.height, scale);
    let b = view.bounds();
    view.cacheDisplayInRect_toBitmapImageRep(b, &cv.rep);
    win.setContentView(None);
    cv.png()
}

/// An app icon drawn once into a small bitmap: NSWorkspace's icon loads
/// its pixels lazily, and an icon drawn before they are in shows a blank
/// placeholder (seen in offscreen snapshots).
pub fn loaded_icon(img: &NSImage) -> Retained<NSImage> {
    let cv = Canvas::new(20.0, 20.0, 2.0);
    cv.draw(|| img.drawInRect(rect(0.0, 0.0, 20.0, 20.0)));
    cv.image()
}
