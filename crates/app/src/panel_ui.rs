//! The panel's views (SPEC "Menu bar app"), built from `model::panel::Panel`:
//! a non-activating NSPanel under the status item, one flipped canvas view
//! that draws the shapes (background, the hero card, the graph, the bars,
//! the tiles, letter tiles), and NSTextField / NSButton / NSImageView
//! subviews for the text, the buttons and the app icons. The same root view
//! is drawn offscreen to a PNG by `render::view_png` (`--snapshot`).
//!
//! The panel opens only on the owner's click. It is non-activating, so the
//! app in front stays active; it closes when it loses key (a click
//! elsewhere), on Escape, or on a second click on the status item.

use crate::model::panel::{Button as PButton, Panel, Press, ShareRow, Tone};
use crate::ui::Target;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSBackingStoreType, NSBezelStyle, NSBezierPath, NSColor, NSControlSize, NSFont, NSFontWeightBold, NSFontWeightSemibold, NSImage, NSImageScaling, NSImageView, NSLineBreakMode, NSPanel, NSResponder, NSTextAlignment, NSTextField,
    NSView, NSWindow, NSWindowStyleMask,
};
use objc2_foundation::{NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};
use std::cell::RefCell;

pub const W: f64 = 360.0;
const M: f64 = 12.0;
const P: f64 = 12.0;

/// A colour, resolved when drawing (so light and dark both work).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Col {
    Bg,
    Card,
    Separator,
    /// The status icon's yellow (systemYellowColor).
    Yellow,
    Accent(f64),
    Tint(Tone, f64),
    Palette(usize, f64),
}

pub fn tint_color(t: Tone) -> Retained<NSColor> {
    match t {
        Tone::Error => NSColor::systemRedColor(),
        Tone::Warning => NSColor::systemOrangeColor(),
        Tone::Calm => NSColor::systemBlueColor(),
        Tone::Paused | Tone::Off => NSColor::systemGrayColor(),
    }
}

const PALETTE: [(f64, f64, f64); 8] = [(0.20, 0.42, 0.85), (0.85, 0.35, 0.20), (0.16, 0.60, 0.40), (0.58, 0.32, 0.72), (0.80, 0.55, 0.10), (0.15, 0.58, 0.72), (0.78, 0.25, 0.45), (0.42, 0.45, 0.50)];

fn color(c: Col) -> Retained<NSColor> {
    match c {
        Col::Bg => NSColor::windowBackgroundColor(),
        Col::Card => NSColor::controlBackgroundColor(),
        Col::Separator => NSColor::separatorColor(),
        Col::Yellow => NSColor::systemYellowColor(),
        Col::Accent(a) => NSColor::controlAccentColor().colorWithAlphaComponent(a),
        Col::Tint(t, a) => tint_color(t).colorWithAlphaComponent(a),
        Col::Palette(i, a) => {
            let (r, g, b) = PALETTE[i % PALETTE.len()];
            NSColor::colorWithSRGBRed_green_blue_alpha(r, g, b, a)
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    Rect { r: NSRect, radius: f64, fill: Option<Col>, stroke: Option<(Col, f64)> },
    Line { a: (f64, f64), b: (f64, f64), w: f64, col: Col },
    /// A line graph, and the area under it down to `base`.
    Graph { pts: Vec<(f64, f64)>, base: f64, line: Col, area: Col },
    Oval { r: NSRect, fill: Col },
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

fn draw(s: &Shape) {
    match s {
        Shape::Rect { r, radius, fill, stroke } => {
            let p = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(*r, *radius, *radius);
            if let Some(f) = fill {
                color(*f).setFill();
                p.fill();
            }
            if let Some((c, w)) = stroke {
                color(*c).setStroke();
                p.setLineWidth(*w);
                p.stroke();
            }
        }
        Shape::Line { a, b, w, col } => {
            let p = NSBezierPath::bezierPath();
            p.moveToPoint(NSPoint::new(a.0, a.1));
            p.lineToPoint(NSPoint::new(b.0, b.1));
            p.setLineWidth(*w);
            color(*col).setStroke();
            p.stroke();
        }
        Shape::Graph { pts, base, line, area } => {
            if pts.len() < 2 {
                return;
            }
            let fill = NSBezierPath::bezierPath();
            fill.moveToPoint(NSPoint::new(pts[0].0, *base));
            for p in pts {
                fill.lineToPoint(NSPoint::new(p.0, p.1));
            }
            fill.lineToPoint(NSPoint::new(pts[pts.len() - 1].0, *base));
            fill.closePath();
            color(*area).setFill();
            fill.fill();
            let l = NSBezierPath::bezierPath();
            l.moveToPoint(NSPoint::new(pts[0].0, pts[0].1));
            for p in &pts[1..] {
                l.lineToPoint(NSPoint::new(p.0, p.1));
            }
            l.setLineWidth(1.5);
            color(*line).setStroke();
            l.stroke();
        }
        Shape::Oval { r, fill } => {
            color(*fill).setFill();
            NSBezierPath::bezierPathWithOvalInRect(*r).fill();
        }
    }
}

define_class!(
    // SAFETY: NSView has no subclassing requirements; Canvas has no Drop
    // beyond its ivars, which are plain Rust data.
    #[unsafe(super(NSView, NSResponder, objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "CeladorPanelCanvas"]
    #[ivars = RefCell<Vec<Shape>>]
    pub struct Canvas;

    impl Canvas {
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            for s in self.ivars().borrow().iter() {
                draw(s);
            }
        }
    }

    unsafe impl NSObjectProtocol for Canvas {}
);

impl Canvas {
    pub fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Canvas> {
        let this = Canvas::alloc(mtm).set_ivars(RefCell::new(Vec::new()));
        // SAFETY: NSView's designated initializer on a freshly allocated view.
        unsafe { msg_send![super(this), initWithFrame: frame] }
    }
}

define_class!(
    // SAFETY: NSPanel has no subclassing requirements; it only answers
    // canBecomeKeyWindow (a borderless panel can't otherwise) and tells the
    // app when it loses key or the owner presses Escape.
    #[unsafe(super(NSPanel, NSWindow, NSResponder, objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "CeladorPanelWindow"]
    pub struct PanelWindow;

    impl PanelWindow {
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key(&self) -> bool {
            true
        }

        #[unsafe(method(resignKeyWindow))]
        fn resign_key(&self) {
            // SAFETY: calling the superclass's implementation, no arguments.
            let _: () = unsafe { msg_send![super(self), resignKeyWindow] };
            crate::app::on_panel_resign();
        }

        #[unsafe(method(cancelOperation:))]
        fn cancel(&self, _sender: Option<&AnyObject>) {
            crate::app::on_panel_resign();
        }
    }

    unsafe impl NSObjectProtocol for PanelWindow {}
);

impl PanelWindow {
    pub fn new(mtm: MainThreadMarker) -> Retained<PanelWindow> {
        let this = PanelWindow::alloc(mtm).set_ivars(());
        let style = NSWindowStyleMask::Borderless | NSWindowStyleMask::NonactivatingPanel;
        // SAFETY: NSWindow's designated initializer with a valid style,
        // buffered backing and deferred creation.
        let w: Retained<PanelWindow> = unsafe { msg_send![super(this), initWithContentRect: rect(0.0, 0.0, W, 400.0), styleMask: style, backing: NSBackingStoreType::Buffered, defer: true] };
        // SAFETY: the app keeps the panel alive (App holds it); never
        // released by AppKit on close.
        unsafe { w.setReleasedWhenClosed(false) };
        w.setOpaque(false);
        w.setBackgroundColor(Some(&NSColor::clearColor()));
        w.setHasShadow(true);
        w.setFloatingPanel(true);
        w.setHidesOnDeactivate(false);
        w.setBecomesKeyOnlyIfNeeded(false);
        // The status bar's level, so it sits with the menu bar items.
        w.setLevel(25);
        w
    }
}

pub struct Font;
impl Font {
    pub fn regular(sz: f64) -> Retained<NSFont> {
        NSFont::systemFontOfSize(sz)
    }
    pub fn semibold(sz: f64) -> Retained<NSFont> {
        // SAFETY: AppKit's font weight constant.
        NSFont::systemFontOfSize_weight(sz, unsafe { NSFontWeightSemibold })
    }
    pub fn bold(sz: f64) -> Retained<NSFont> {
        // SAFETY: as above.
        NSFont::systemFontOfSize_weight(sz, unsafe { NSFontWeightBold })
    }
    pub fn digits(sz: f64) -> Retained<NSFont> {
        // SAFETY: as above.
        NSFont::monospacedDigitSystemFontOfSize_weight(sz, unsafe { NSFontWeightSemibold })
    }
}

/// Builds the root view: shapes go to the canvas, subviews on top of it.
pub struct Builder<'a> {
    mtm: MainThreadMarker,
    pub shapes: Vec<Shape>,
    pub views: Vec<Retained<NSView>>,
    target: &'a Target,
    presses: &'a mut Vec<Press>,
}

pub struct Text<'s> {
    pub s: &'s str,
    pub font: Retained<NSFont>,
    pub col: Retained<NSColor>,
    pub lines: isize,
    pub align: NSTextAlignment,
}

fn text<'s>(s: &'s str, font: Retained<NSFont>, col: Retained<NSColor>) -> Text<'s> {
    Text { s, font, col, lines: 1, align: NSTextAlignment::Left }
}

impl<'a> Builder<'a> {
    /// A label at (x, y), at most `w` wide; returns its size.
    pub fn label(&mut self, t: Text, x: f64, y: f64, w: f64) -> NSSize {
        let ns = NSString::from_str(t.s);
        let f = if t.lines == 1 { NSTextField::labelWithString(&ns, self.mtm) } else { NSTextField::wrappingLabelWithString(&ns, self.mtm) };
        f.setFont(Some(&t.font));
        f.setTextColor(Some(&t.col));
        f.setAlignment(t.align);
        f.setSelectable(false);
        if t.lines == 1 {
            f.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        } else {
            f.setPreferredMaxLayoutWidth(w);
            f.setMaximumNumberOfLines(t.lines);
            if let Some(c) = f.cell() {
                c.setTruncatesLastVisibleLine(true);
            }
        }
        let fit = f.sizeThatFits(NSSize::new(w, 10_000.0));
        let (fw, fh) = (fit.width.ceil().min(w), fit.height.ceil());
        let fx = match t.align {
            NSTextAlignment::Right => x + w - fw,
            NSTextAlignment::Center => x + (w - fw) / 2.0,
            _ => x,
        };
        f.setFrame(rect(fx, y, if t.lines == 1 { fw } else { w }, fh));
        if fit.width > w + 0.5 || t.lines > 1 {
            f.setToolTip(Some(&ns));
        }
        self.views.push(Retained::into_super(Retained::into_super(f)));
        NSSize::new(fw, fh)
    }

    fn tag(&mut self, p: Press) -> isize {
        self.presses.push(p);
        (self.presses.len() - 1) as isize
    }

    /// A push button at (x, y); returns its frame.
    pub fn button(&mut self, b: &PButton, x: f64, y: f64, small: bool) -> NSRect {
        let ns = NSString::from_str(&b.title);
        // SAFETY: the target outlives the panel (App holds both); the
        // selector is one Target implements.
        let btn = unsafe { objc2_app_kit::NSButton::buttonWithTitle_target_action(&ns, Some(self.target.as_ref()), Some(sel!(panelAction:)), self.mtm) };
        btn.setBezelStyle(NSBezelStyle::Push);
        btn.setControlSize(if small { NSControlSize::Small } else { NSControlSize::Regular });
        btn.setFont(Some(&Font::regular(if small { 11.0 } else { 13.0 })));
        if b.primary {
            btn.setBezelColor(Some(&NSColor::controlAccentColor()));
        }
        match &b.press {
            Some(p) => {
                let t = self.tag(p.clone());
                btn.setTag(t);
            }
            None => btn.setEnabled(false),
        }
        if let Some(t) = &b.tip {
            btn.setToolTip(Some(&NSString::from_str(t)));
        }
        btn.sizeToFit();
        let sz = btn.frame().size;
        let r = rect(x, y, sz.width.max(if small { 0.0 } else { 64.0 }), sz.height);
        btn.setFrame(r);
        self.views.push(Retained::into_super(Retained::into_super(btn)));
        r
    }

    /// An invisible button over a region (a tile, a row).
    pub fn hit(&mut self, r: NSRect, p: Press, tip: Option<&str>) {
        let ns = NSString::from_str("");
        // SAFETY: as in `button`.
        let btn = unsafe { objc2_app_kit::NSButton::buttonWithTitle_target_action(&ns, Some(self.target.as_ref()), Some(sel!(panelAction:)), self.mtm) };
        btn.setBordered(false);
        btn.setTransparent(true);
        let t = self.tag(p);
        btn.setTag(t);
        if let Some(t) = tip {
            btn.setToolTip(Some(&NSString::from_str(t)));
        }
        btn.setFrame(r);
        self.views.push(Retained::into_super(Retained::into_super(btn)));
    }

    pub fn image(&mut self, img: &NSImage, r: NSRect) {
        let v = NSImageView::imageViewWithImage(img, self.mtm);
        v.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        v.setFrame(r);
        self.views.push(Retained::into_super(Retained::into_super(v)));
    }
}

/// The app's icon, or a letter tile in its colour.
fn icon(b: &mut Builder, row: &ShareRow, x: f64, y: f64, sz: f64, icons: &mut dyn FnMut(&str) -> Option<Retained<NSImage>>) {
    if let Some(img) = row.app.as_deref().and_then(&mut *icons) {
        b.image(&img, rect(x - 1.0, y - 1.0, sz + 2.0, sz + 2.0));
        return;
    }
    b.shapes.push(Shape::Rect { r: rect(x, y, sz, sz), radius: 4.0, fill: Some(Col::Palette(row.color, 1.0)), stroke: None });
    let mut t = text(&row.letter, Font::bold(sz * 0.6), NSColor::whiteColor());
    t.align = NSTextAlignment::Center;
    let h = Font::bold(sz * 0.6).pointSize() * 1.25;
    b.label(t, x, y + (sz - h) / 2.0, sz);
}

/// The headline's badge: the status icon's red or yellow, grey while
/// paused or unreachable, none when calm.
fn badge(b: &mut Builder, tone: Tone, x: f64, y: f64) -> bool {
    let (fill, mark, dark) = match tone {
        Tone::Error => (Col::Tint(Tone::Error, 1.0), "!", false),
        Tone::Warning => (Col::Yellow, "!", true),
        Tone::Paused => (Col::Tint(Tone::Paused, 1.0), "‖", false),
        Tone::Off => (Col::Tint(Tone::Off, 1.0), "–", false),
        Tone::Calm => return false,
    };
    b.shapes.push(Shape::Oval { r: rect(x, y, 20.0, 20.0), fill });
    let mut t = text(mark, Font::bold(13.0), if dark { NSColor::blackColor().colorWithAlphaComponent(0.8) } else { NSColor::whiteColor() });
    t.align = NSTextAlignment::Center;
    b.label(t, x, y + 2.0, 20.0);
    true
}

/// Build the panel's root view. `presses` gets one entry per clickable
/// thing (the buttons' and hit regions' tags index it).
pub fn build(mtm: MainThreadMarker, p: &Panel, target: &Target, presses: &mut Vec<Press>, icons: &mut dyn FnMut(&str) -> Option<Retained<NSImage>>) -> Retained<Canvas> {
    let mut b = Builder { mtm, shapes: Vec::new(), views: Vec::new(), target, presses };
    let inner = W - 2.0 * M;
    // ---- header
    let mut y = M + 2.0;
    let has_badge = badge(&mut b, p.tone, M, y + 1.0);
    let hx = if has_badge { M + 28.0 } else { M + 2.0 };
    // The settings (sliders) button and "All readings", right-aligned.
    let gx = W - M - 24.0;
    {
        let ns = NSString::from_str("");
        // SAFETY: as in Builder::button.
        let btn = unsafe { objc2_app_kit::NSButton::buttonWithTitle_target_action(&ns, Some(b.target.as_ref()), Some(sel!(panelAction:)), mtm) };
        btn.setBordered(false);
        if let Some(img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(&NSString::from_str("slider.horizontal.3"), Some(&NSString::from_str("Settings"))) {
            btn.setImage(Some(&img));
        } else {
            btn.setTitle(&NSString::from_str("⚙︎"));
        }
        btn.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
        btn.setTag(-2);
        btn.setToolTip(Some(&NSString::from_str("Settings: emergency response, level filter, pause, quit")));
        btn.setFrame(rect(gx, y, 24.0, 22.0));
        b.views.push(Retained::into_super(Retained::into_super(btn)));
    }
    let ns = NSString::from_str("All readings");
    // SAFETY: as in Builder::button.
    let all = unsafe { objc2_app_kit::NSButton::buttonWithTitle_target_action(&ns, Some(b.target.as_ref()), Some(sel!(panelAction:)), mtm) };
    all.setBordered(false);
    all.setFont(Some(&Font::regular(12.0)));
    all.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
    all.setTag(-1);
    all.setToolTip(Some(&NSString::from_str("Everything Celador reads and reports: findings, suggestions, events, record, profile, inventory")));
    all.sizeToFit();
    let aw = all.frame().size.width;
    let ax = gx - 4.0 - aw;
    all.setFrame(rect(ax, y + 2.0, aw, 18.0));
    b.views.push(Retained::into_super(Retained::into_super(all)));
    // The headline beside the header's buttons; a long one (it names the
    // top groups) gets the full width under them instead of being cut.
    let narrow = ax - 8.0 - hx;
    let fits = {
        let probe = NSTextField::wrappingLabelWithString(&NSString::from_str(&p.headline), mtm);
        probe.setFont(Some(&Font::bold(15.0)));
        probe.sizeThatFits(NSSize::new(narrow, 10_000.0)).height <= Font::bold(15.0).pointSize() * 2.0 * 1.3 + 1.0
    };
    let mut ht = text(&p.headline, Font::bold(15.0), NSColor::labelColor());
    ht.lines = if fits { 2 } else { 3 };
    let hs = if fits {
        b.label(ht, hx, y + 1.0, narrow)
    } else {
        b.label(text("Celador", Font::semibold(12.0), NSColor::secondaryLabelColor()), hx, y + 3.0, narrow);
        y += 26.0;
        let s = b.label(ht, M + 2.0, y, inner - 4.0);
        NSSize::new(s.width, s.height - 2.0)
    };
    if let Some(tip) = &p.headline_tip {
        if let Some(v) = b.views.last() {
            v.setToolTip(Some(&NSString::from_str(tip)));
        }
    }
    y += hs.height.max(22.0) + 8.0;
    for l in &p.lines {
        let mut t = text(l, Font::regular(11.0), NSColor::secondaryLabelColor());
        t.lines = 3;
        y += b.label(t, M + 2.0, y, inner - 4.0).height + 2.0;
    }
    if !p.lines.is_empty() {
        y += 6.0;
    }
    // ---- the card: hero, buttons, other findings, share
    let card_y = y;
    let cx = M + P;
    let cw = inner - 2.0 * P;
    let h = &p.hero;
    let mut cy = card_y + P;
    let tcol = if h.tone == Tone::Calm { NSColor::secondaryLabelColor() } else { tint_color(h.tone) };
    let ls = b.label(text(&h.label, Font::semibold(12.0), tcol.clone()), cx, cy, cw * 0.6);
    let mut bigw = 0.0;
    if !h.big.is_empty() {
        let small = h.big == "not readable";
        let mut t = text(&h.big, if small { Font::semibold(13.0) } else { Font::digits(26.0) }, if h.tone == Tone::Calm { NSColor::labelColor() } else { tint_color(h.tone) });
        t.align = NSTextAlignment::Right;
        bigw = b.label(t, cx + cw - 130.0, cy - 2.0, 130.0).width;
    }
    cy += ls.height + 1.0;
    let sw = cw - if bigw > 0.0 { bigw + 10.0 } else { 0.0 };
    for s in &h.sentence {
        let mut t = text(s, Font::regular(13.0), NSColor::labelColor());
        t.lines = 3;
        cy += b.label(t, cx, cy, sw).height;
    }
    cy += 6.0;
    if let Some(g) = &h.graph {
        let gh = 86.0;
        let gy = cy + 14.0;
        let y_of = |v: f64| gy + gh - (v / g.top).clamp(0.0, 1.0) * gh;
        if let Some((gv, gl)) = &g.guide {
            let yy = y_of(*gv);
            b.shapes.push(Shape::Line { a: (cx, yy), b: (cx + cw, yy), w: 0.5, col: Col::Separator });
            let mut t = text(gl, Font::regular(10.0), NSColor::secondaryLabelColor());
            t.align = NSTextAlignment::Right;
            b.label(t, cx + cw - 60.0, yy - 14.0, 60.0);
        }
        b.shapes.push(Shape::Line { a: (cx, gy + gh), b: (cx + cw, gy + gh), w: 0.5, col: Col::Separator });
        let pts: Vec<(f64, f64)> = g.points.iter().map(|(x, v)| (cx + x * cw, y_of(*v))).collect();
        let tone = if h.tone == Tone::Calm { Tone::Calm } else { h.tone };
        b.shapes.push(Shape::Graph { pts, base: gy + gh, line: Col::Tint(tone, 0.9), area: Col::Tint(tone, 0.12) });
        let ly = gy + gh + 3.0;
        b.label(text(&g.left, Font::regular(10.5), NSColor::secondaryLabelColor()), cx, ly, cw / 3.0);
        let mut t = text(&g.middle, Font::regular(10.5), NSColor::secondaryLabelColor());
        t.align = NSTextAlignment::Center;
        b.label(t, cx + cw / 4.0, ly, cw / 2.0);
        let mut t = text(&g.right, Font::regular(10.5), NSColor::secondaryLabelColor());
        t.align = NSTextAlignment::Right;
        b.label(t, cx + cw * 2.0 / 3.0, ly, cw / 3.0);
        cy = ly + 18.0;
    }
    for l in &h.body {
        let mut t = text(l, Font::regular(12.0), NSColor::secondaryLabelColor());
        t.lines = 3;
        cy += b.label(t, cx, cy, cw).height + 2.0;
    }
    if !p.buttons.is_empty() {
        cy += if h.body.is_empty() { 4.0 } else { 8.0 };
        // Made at their natural size first, then laid out: in one row when
        // they fit; otherwise a primary first button (the fix, or Force quit
        // <top group>…) gets a row of its own across the card, as a
        // system monitor's big button, and the rest follow, wrapping.
        let first = b.views.len();
        let frames: Vec<NSRect> = p.buttons.iter().map(|btn| b.button(btn, cx - 1.0, cy, false)).collect();
        let total: f64 = frames.iter().map(|r| r.size.width + 2.0).sum::<f64>() - 2.0;
        let own_row = total > cw + 4.0 && p.buttons.len() > 1 && p.buttons[0].primary;
        let mut bx = cx - 1.0;
        let mut row_h: f64 = 0.0;
        for (i, r) in frames.iter().enumerate() {
            let mut w = r.size.width;
            if own_row && i == 0 {
                w = cw + 2.0;
            } else if (own_row && i == 1) || (bx > cx && bx + w > cx + cw + 6.0) {
                cy += row_h + 4.0;
                bx = cx - 1.0;
                row_h = 0.0;
            }
            b.views[first + i].setFrame(rect(bx, cy, w, r.size.height));
            bx += w + 2.0;
            row_h = row_h.max(r.size.height);
        }
        cy += row_h + 4.0;
    }
    if let Some(n) = &p.claude_note {
        let mut t = text(n, Font::regular(11.0), NSColor::secondaryLabelColor());
        t.lines = 3;
        cy += b.label(t, cx, cy, cw).height + 2.0;
    }
    if !p.others.is_empty() || p.others_note.is_some() {
        cy += 6.0;
        b.shapes.push(Shape::Line { a: (cx, cy), b: (cx + cw, cy), w: 0.5, col: Col::Separator });
        cy += 8.0;
        for o in &p.others {
            let rh = 24.0;
            b.shapes.push(Shape::Oval { r: rect(cx, cy + 8.0, 8.0, 8.0), fill: Col::Tint(o.tone, 1.0) });
            let mut fx = cx + cw;
            if let Some(f) = &o.fix {
                let r = b.button(f, 0.0, cy + 1.0, true);
                fx = cx + cw - r.size.width + 6.0;
                if let Some(v) = b.views.last() {
                    v.setFrame(rect(fx, cy + 1.0, r.size.width, r.size.height));
                }
            }
            let tw = fx - (cx + 16.0) - 6.0;
            b.label(text(&o.title, Font::regular(12.5), NSColor::labelColor()), cx + 16.0, cy + 4.0, tw);
            b.hit(rect(cx, cy, tw + 16.0, rh), Press::Menu(o.details.clone()), Some(&format!("{} (click for details and actions)", o.title)));
            cy += rh;
        }
        if let Some(n) = &p.others_note {
            cy += 2.0;
            cy += b.label(text(n, Font::regular(11.0), NSColor::secondaryLabelColor()), cx, cy, cw).height;
        }
    }
    // Share list.
    cy += 8.0;
    b.shapes.push(Shape::Line { a: (cx, cy), b: (cx + cw, cy), w: 0.5, col: Col::Separator });
    cy += 8.0;
    cy += b.label(text(&p.share.title, Font::semibold(11.0), NSColor::secondaryLabelColor()), cx, cy, cw).height + 4.0;
    let maxp = p.share.rows.iter().filter_map(|r| r.pct).fold(1.0_f64, f64::max);
    let text_w = if p.share.rows.iter().any(|r| r.text.ends_with('B')) { 62.0 } else { 40.0 };
    // Names first, each as wide as it needs (leaving the bars at least 48
    // pt), so "WindowServer (system)" isn't clipped; the bars start after
    // the widest name, and never before 56% of the card.
    let name_x = cx + 26.0;
    let name_max = (cx + cw - text_w - 6.0 - 48.0) - name_x - 6.0;
    let mut ys = Vec::with_capacity(p.share.rows.len());
    let mut widest: f64 = 0.0;
    for (i, r) in p.share.rows.iter().enumerate() {
        icon(&mut b, r, cx, cy + 3.0, 18.0, icons);
        let name = match &r.account {
            Some(a) => format!("{} ({a})", r.name),
            None => r.name.clone(),
        };
        let sz = b.label(text(&name, if i == 0 { Font::semibold(13.0) } else { Font::regular(13.0) }, NSColor::labelColor()), name_x, cy + 3.0, name_max);
        widest = widest.max(sz.width);
        ys.push(cy);
        cy += 24.0;
    }
    let bar_x = (name_x + widest + 8.0).max(cx + cw * 0.56);
    let bar_w = cw - (bar_x - cx) - text_w - 6.0;
    for (r, &ry) in p.share.rows.iter().zip(&ys) {
        if let Some(pc) = r.pct {
            let w = (pc / maxp * bar_w).max(3.0);
            b.shapes.push(Shape::Rect { r: rect(bar_x, ry + 10.0, w, 5.0), radius: 2.5, fill: Some(Col::Palette(r.color, 1.0)), stroke: None });
        }
        let mut t = text(&r.text, Font::digits(12.5), NSColor::labelColor());
        t.align = NSTextAlignment::Right;
        b.label(t, cx + cw - text_w, ry + 3.0, text_w);
    }
    if !p.share.small.is_empty() {
        cy += 4.0;
        cy += b.label(text("Under 1% each", Font::regular(11.0), NSColor::secondaryLabelColor()), cx, cy, cw).height + 4.0;
        let colw = cw / 2.0;
        for (i, r) in p.share.small.iter().enumerate() {
            let x = cx + (i % 2) as f64 * colw;
            icon(&mut b, r, x, cy + 2.0, 16.0, icons);
            let name = match &r.account {
                Some(a) => format!("{} ({a})", r.name),
                None => r.name.clone(),
            };
            b.label(text(&name, Font::regular(12.5), NSColor::labelColor()), x + 23.0, cy + 1.0, colw - 28.0);
            if i % 2 == 1 || i == p.share.small.len() - 1 {
                cy += 22.0;
            }
        }
    }
    for n in &p.share.notes {
        let mut t = text(n, Font::regular(11.0), NSColor::secondaryLabelColor());
        t.lines = 2;
        cy += b.label(t, cx, cy + 2.0, cw).height + 2.0;
    }
    cy += P - 2.0;
    let (fill, stroke) = match h.tone {
        Tone::Error | Tone::Warning => (Col::Tint(h.tone, 0.07), Col::Tint(h.tone, 0.35)),
        _ => (Col::Card, Col::Separator),
    };
    b.shapes.insert(0, Shape::Rect { r: rect(M, card_y, inner, cy - card_y), radius: 10.0, fill: Some(fill), stroke: Some((stroke, 1.0)) });
    // ---- tiles
    let ty = cy + 8.0;
    let gap = 6.0;
    let tw = (inner - gap * (p.tiles.len() as f64 - 1.0)) / p.tiles.len() as f64;
    let th = 46.0;
    for (i, t) in p.tiles.iter().enumerate() {
        let x = M + i as f64 * (tw + gap);
        let (fill, stroke) = if t.selected { (Col::Accent(0.10), (Col::Accent(0.8), 1.5)) } else { (Col::Card, (Col::Separator, 1.0)) };
        b.shapes.push(Shape::Rect { r: rect(x + 0.5, ty + 0.5, tw - 1.0, th - 1.0), radius: 8.0, fill: Some(fill), stroke: Some(stroke) });
        let mut l = text(&t.label, Font::regular(10.5), NSColor::secondaryLabelColor());
        l.align = NSTextAlignment::Center;
        b.label(l, x + 2.0, ty + 6.0, tw - 4.0);
        let nr = t.value == "not readable";
        let vcol = match t.tone {
            Tone::Error | Tone::Warning => tint_color(t.tone),
            _ if nr => NSColor::secondaryLabelColor(),
            _ => NSColor::labelColor(),
        };
        let mut v = text(&t.value, if nr { Font::regular(10.0) } else { Font::semibold(12.5) }, vcol);
        v.align = NSTextAlignment::Center;
        if nr {
            // "not / readable" on two lines: the tile is narrow.
            v.lines = 2;
        }
        b.label(v, x + 2.0, ty + if nr { 19.0 } else { 22.0 }, tw - 4.0);
        let tip = format!("{}: {}{}", t.label, t.value, t.sub.as_ref().map(|s| format!(", {s}")).unwrap_or_default());
        b.hit(rect(x, ty, tw, th), Press::Select(t.metric), Some(&tip));
    }
    let total_h = ty + th + M;
    b.shapes.insert(0, Shape::Rect { r: rect(0.5, 0.5, W - 1.0, total_h - 1.0), radius: 12.0, fill: Some(Col::Bg), stroke: Some((Col::Separator, 1.0)) });
    let root = Canvas::new(mtm, rect(0.0, 0.0, W, total_h));
    *root.ivars().borrow_mut() = b.shapes;
    for v in &b.views {
        root.addSubview(v);
    }
    root
}
