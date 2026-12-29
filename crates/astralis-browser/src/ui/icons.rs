//! Crisp, pixel-aligned vector icons rendered directly via [`egui::Painter`].
//!
//! Eliminates all Unicode font-glyph dependency (preventing `□` tofu squares across
//! Linux, macOS, and Windows where `egui`'s bundled `Ubuntu-Light.ttf` lacks arrows,
//! symbols, triangles, checkmarks, and emojis).

use std::f32::consts::{FRAC_PI_2, PI, TAU};

use egui::{
    Align2, Color32, CornerRadius, FontId, Painter, Pos2, Rect, Response, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2, pos2,
};

/// Semantic vector icon identifiers used across Astralis browser chrome, menus,
/// modals, security popovers, first-run wizard, and DevTools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    // Nav / Tabs
    Back,
    Forward,
    Reload,
    Stop,
    Close,
    Plus,
    Minus,
    MoreVert,
    SpinnerArc,
    NewTab,
    NewWindow,
    FullscreenEnter,
    FullscreenExit,

    // Security / Certificates
    Lock,
    LockOpen,
    Warning,
    Danger,
    Sparkle,
    Shield,
    Certificate,
    ExternalLink,
    Copy,

    // Context Menu / Page Actions
    QrCode,
    Translate,
    Share,
    Save,
    Print,
    ReadingMode,

    // Bookmarks / Menu / Drawers / DevTools / First Run
    StarFilled,
    StarOutline,
    Key,
    Extensions,
    History,
    CheckboxChecked,
    CheckboxUnchecked,
    Import,
    Update,
    Search,
    PageSource,
    DevTools,
    Palette,
    Settings,
    Exit,
    Folder,
    Globe,
    Check,
    Info,
    Dot,
    ChevronUp,
    ChevronDown,
    ChevronRight,
    DockRight,
    DockBottom,
}

/// Complete list of all [`Icon`] variants, useful for exhaustive rendering tests.
pub const ALL_ICONS: &[Icon] = &[
    Icon::Back,
    Icon::Forward,
    Icon::Reload,
    Icon::Stop,
    Icon::Close,
    Icon::Plus,
    Icon::Minus,
    Icon::MoreVert,
    Icon::SpinnerArc,
    Icon::NewTab,
    Icon::NewWindow,
    Icon::FullscreenEnter,
    Icon::FullscreenExit,
    Icon::Lock,
    Icon::LockOpen,
    Icon::Warning,
    Icon::Danger,
    Icon::Sparkle,
    Icon::Shield,
    Icon::Certificate,
    Icon::ExternalLink,
    Icon::Copy,
    Icon::QrCode,
    Icon::Translate,
    Icon::Share,
    Icon::Save,
    Icon::Print,
    Icon::ReadingMode,
    Icon::StarFilled,
    Icon::StarOutline,
    Icon::Key,
    Icon::Extensions,
    Icon::History,
    Icon::CheckboxChecked,
    Icon::CheckboxUnchecked,
    Icon::Import,
    Icon::Update,
    Icon::Search,
    Icon::PageSource,
    Icon::DevTools,
    Icon::Palette,
    Icon::Settings,
    Icon::Exit,
    Icon::Folder,
    Icon::Globe,
    Icon::Check,
    Icon::Info,
    Icon::Dot,
    Icon::ChevronUp,
    Icon::ChevronDown,
    Icon::ChevronRight,
    Icon::DockRight,
    Icon::DockBottom,
];

/// Paints a crisp vector [`Icon`] centered at `center` with nominal bounding size `size`.
pub fn paint_icon(painter: &Painter, center: Pos2, size: f32, icon: Icon, color: Color32) {
    let s = size.max(6.0);
    let r = s * 0.5;
    let sw = (s * 0.11).clamp(1.25, 2.2);
    let thin = (s * 0.09).clamp(1.1, 1.8);
    let stroke = Stroke::new(sw, color);
    let thin_stroke = Stroke::new(thin, color);

    // Helper mapping normalized [-1, 1] coordinates into pixel-snapped icon space.
    let pt = |nx: f32, ny: f32| -> Pos2 { pos2(center.x + nx * r, center.y + ny * r) };

    match icon {
        Icon::Back => {
            painter.line_segment([pt(-0.68, 0.0), pt(0.68, 0.0)], stroke);
            painter.add(Shape::line(
                vec![pt(-0.10, -0.58), pt(-0.68, 0.0), pt(-0.10, 0.58)],
                stroke,
            ));
        }
        Icon::Forward => {
            painter.line_segment([pt(-0.68, 0.0), pt(0.68, 0.0)], stroke);
            painter.add(Shape::line(
                vec![pt(0.10, -0.58), pt(0.68, 0.0), pt(0.10, 0.58)],
                stroke,
            ));
        }
        Icon::Reload => {
            let arc_r = r * 0.66;
            paint_arc(painter, center, arc_r, -FRAC_PI_2 + 0.35, TAU - 0.85, 20, stroke);
            // Arrowhead at the top-right end of the arc.
            let tip = pos2(
                center.x + (-FRAC_PI_2 + 0.35).cos() * arc_r,
                center.y + (-FRAC_PI_2 + 0.35).sin() * arc_r,
            );
            painter.add(Shape::line(
                vec![
                    pos2(tip.x - r * 0.38, tip.y + r * 0.02),
                    tip,
                    pos2(tip.x - r * 0.04, tip.y - r * 0.38),
                ],
                stroke,
            ));
        }
        Icon::Stop => {
            let d = 0.56;
            painter.line_segment([pt(-d, -d), pt(d, d)], stroke);
            painter.line_segment([pt(d, -d), pt(-d, d)], stroke);
        }
        Icon::Close => {
            let d = 0.52;
            painter.line_segment([pt(-d, -d), pt(d, d)], stroke);
            painter.line_segment([pt(d, -d), pt(-d, d)], stroke);
        }
        Icon::Plus => {
            let d = 0.60;
            painter.line_segment([pt(-d, 0.0), pt(d, 0.0)], stroke);
            painter.line_segment([pt(0.0, -d), pt(0.0, d)], stroke);
        }
        Icon::Minus => {
            painter.line_segment([pt(-0.60, 0.0), pt(0.60, 0.0)], stroke);
        }
        Icon::MoreVert => {
            let dot_r = (s * 0.105).clamp(1.2, 2.2);
            for ny in [-0.56_f32, 0.0, 0.56] {
                painter.circle_filled(pt(0.0, ny), dot_r, color);
            }
        }
        Icon::SpinnerArc => {
            paint_spinner_icon(painter, center, s, -FRAC_PI_2, color);
        }
        Icon::NewTab => {
            let box_rect = Rect::from_min_max(pt(-0.78, -0.58), pt(0.78, 0.62));
            painter.rect_stroke(
                box_rect,
                CornerRadius::same(2),
                thin_stroke,
                StrokeKind::Inside,
            );
            painter.line_segment([pt(-0.68, -0.18), pt(0.68, -0.18)], thin_stroke);
            // Small plus centered in body
            painter.line_segment([pt(-0.24, 0.22), pt(0.24, 0.22)], thin_stroke);
            painter.line_segment([pt(0.0, -0.02), pt(0.0, 0.46)], thin_stroke);
        }
        Icon::NewWindow => {
            let box_rect = Rect::from_min_max(pt(-0.78, -0.56), pt(0.66, 0.64));
            painter.rect_stroke(
                box_rect,
                CornerRadius::same(2),
                thin_stroke,
                StrokeKind::Inside,
            );
            painter.line_segment([pt(-0.70, -0.20), pt(0.24, -0.20)], thin_stroke);
            // Plus badge at top-right
            painter.line_segment([pt(0.36, -0.54), pt(0.86, -0.54)], stroke);
            painter.line_segment([pt(0.61, -0.79), pt(0.61, -0.29)], stroke);
        }
        Icon::FullscreenEnter => {
            let edge = 0.66;
            let arm = 0.38;
            for (sx, sy) in [(-1.0_f32, -1.0_f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let c = pt(sx * edge, sy * edge);
                painter.line_segment([c, pt(sx * (edge - arm), sy * edge)], stroke);
                painter.line_segment([c, pt(sx * edge, sy * (edge - arm))], stroke);
            }
        }
        Icon::FullscreenExit => {
            let inner = 0.26;
            let arm = 0.40;
            for (sx, sy) in [(-1.0_f32, -1.0_f32), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let c = pt(sx * inner, sy * inner);
                painter.line_segment([c, pt(sx * (inner + arm), sy * inner)], stroke);
                painter.line_segment([c, pt(sx * inner, sy * (inner + arm))], stroke);
            }
        }
        Icon::Lock => {
            // Padlock body
            let body = Rect::from_min_max(pt(-0.56, -0.06), pt(0.56, 0.74));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
            // U-shaped shackle
            let shackle_r = r * 0.34;
            let shackle_center = pt(0.0, -0.34);
            paint_arc(painter, shackle_center, shackle_r, PI, PI, 12, stroke);
            painter.line_segment([pt(-0.34, -0.34), pt(-0.34, -0.04)], stroke);
            painter.line_segment([pt(0.34, -0.34), pt(0.34, -0.04)], stroke);
            // Keyhole dot
            painter.circle_filled(pt(0.0, 0.34), (s * 0.08).clamp(1.0, 1.8), color);
        }
        Icon::LockOpen => {
            let body = Rect::from_min_max(pt(-0.56, -0.04), pt(0.56, 0.74));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
            // Shackle shifted open to the right
            let shackle_r = r * 0.34;
            let shackle_center = pt(0.24, -0.38);
            paint_arc(painter, shackle_center, shackle_r, PI, PI, 12, stroke);
            painter.line_segment([pt(-0.10, -0.38), pt(-0.10, -0.04)], stroke);
            painter.circle_filled(pt(0.0, 0.34), (s * 0.08).clamp(1.0, 1.8), color);
        }
        Icon::Warning => {
            let tri = vec![pt(0.0, -0.74), pt(0.76, 0.68), pt(-0.76, 0.68)];
            painter.add(Shape::closed_line(tri, stroke));
            painter.line_segment([pt(0.0, -0.26), pt(0.0, 0.22)], stroke);
            painter.circle_filled(pt(0.0, 0.46), (s * 0.08).clamp(1.0, 1.7), color);
        }
        Icon::Danger => {
            // Octagon outline + exclamation mark
            let a = 0.74;
            let b = 0.31;
            let oct = vec![
                pt(-b, -a),
                pt(b, -a),
                pt(a, -b),
                pt(a, b),
                pt(b, a),
                pt(-b, a),
                pt(-a, b),
                pt(-a, -b),
            ];
            painter.add(Shape::closed_line(oct, stroke));
            painter.line_segment([pt(0.0, -0.36), pt(0.0, 0.14)], stroke);
            painter.circle_filled(pt(0.0, 0.42), (s * 0.085).clamp(1.0, 1.8), color);
        }
        Icon::Sparkle => {
            // 4-point star built from 4 convex triangles meeting at center.
            let outer = 0.80;
            let waist = 0.24;
            let pts = [
                pt(0.0, -outer),
                pt(waist, -waist),
                pt(outer, 0.0),
                pt(waist, waist),
                pt(0.0, outer),
                pt(-waist, waist),
                pt(-outer, 0.0),
                pt(-waist, -waist),
            ];
            for i in 0..8 {
                let tri = vec![center, pts[i], pts[(i + 1) % 8]];
                painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
            }
        }
        Icon::Shield => {
            let poly = vec![
                pt(0.0, -0.78),
                pt(0.66, -0.50),
                pt(0.62, 0.14),
                pt(0.0, 0.80),
                pt(-0.62, 0.14),
                pt(-0.66, -0.50),
            ];
            painter.add(Shape::closed_line(poly, stroke));
        }
        Icon::Certificate => {
            // Document frame
            let doc = Rect::from_min_max(pt(-0.74, -0.66), pt(0.74, 0.44));
            painter.rect_stroke(doc, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            // Header lines inside certificate
            painter.line_segment([pt(-0.46, -0.34), pt(0.46, -0.34)], thin_stroke);
            painter.line_segment([pt(-0.46, -0.06), pt(0.16, -0.06)], thin_stroke);
            // Circular ribbon seal at bottom-right
            let seal_c = pt(0.36, 0.24);
            painter.circle_filled(seal_c, r * 0.22, color);
            painter.line_segment([pt(0.28, 0.40), pt(0.20, 0.78)], thin_stroke);
            painter.line_segment([pt(0.44, 0.40), pt(0.52, 0.78)], thin_stroke);
        }
        Icon::ExternalLink => {
            // Open square (left, bottom, partial top & right)
            painter.add(Shape::line(
                vec![
                    pt(0.02, -0.62),
                    pt(-0.64, -0.62),
                    pt(-0.64, 0.64),
                    pt(0.62, 0.64),
                    pt(0.62, -0.02),
                ],
                thin_stroke,
            ));
            // Diagonal arrow to top-right
            painter.line_segment([pt(-0.12, 0.12), pt(0.68, -0.68)], stroke);
            painter.add(Shape::line(
                vec![pt(0.20, -0.68), pt(0.68, -0.68), pt(0.68, -0.20)],
                stroke,
            ));
        }
        Icon::Copy => {
            // Back rectangle offset top-left
            painter.add(Shape::line(
                vec![
                    pt(-0.26, -0.44),
                    pt(-0.26, -0.74),
                    pt(0.68, -0.74),
                    pt(0.68, 0.34),
                    pt(0.36, 0.34),
                ],
                thin_stroke,
            ));
            // Front rectangle
            let front = Rect::from_min_max(pt(-0.66, -0.36), pt(0.32, 0.74));
            painter.rect_stroke(front, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
        }
        Icon::QrCode => {
            // Three finder squares (TL, TR, BL) + data modules in BR (matches Chrome's QR icon).
            let finder = |ox: f32, oy: f32| {
                let outer = Rect::from_min_max(pt(ox, oy), pt(ox + 0.62, oy + 0.62));
                painter.rect_stroke(outer, CornerRadius::ZERO, thin_stroke, StrokeKind::Inside);
                let inner = Rect::from_min_max(
                    pt(ox + 0.22, oy + 0.22),
                    pt(ox + 0.40, oy + 0.40),
                );
                painter.rect_filled(inner, CornerRadius::ZERO, color);
            };
            finder(-0.76, -0.76);
            finder(0.14, -0.76);
            finder(-0.76, 0.14);
            // Bottom-right data dots
            for (x0, y0, x1, y1) in [
                (0.16, 0.16, 0.40, 0.40),
                (0.52, 0.16, 0.76, 0.40),
                (0.16, 0.52, 0.40, 0.76),
                (0.52, 0.52, 0.76, 0.76),
            ] {
                painter.rect_filled(
                    Rect::from_min_max(pt(x0, y0), pt(x1, y1)),
                    CornerRadius::ZERO,
                    color,
                );
            }
        }
        Icon::Translate => {
            // Two overlapping rounded translation tiles (matching Chrome's Translate icon).
            let back = Rect::from_min_max(pt(-0.78, -0.76), pt(0.16, 0.20));
            painter.rect_stroke(back, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            // Small stylized "A" in back tile
            painter.add(Shape::line(
                vec![pt(-0.56, 0.02), pt(-0.31, -0.52), pt(-0.06, 0.02)],
                thin_stroke,
            ));
            painter.line_segment([pt(-0.46, -0.18), pt(-0.16, -0.18)], thin_stroke);

            // Front tile bottom-right
            let front = Rect::from_min_max(pt(-0.12, -0.16), pt(0.78, 0.76));
            painter.rect_stroke(front, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            // Stylized glyph bars inside front tile
            painter.line_segment([pt(0.08, 0.10), pt(0.58, 0.10)], thin_stroke);
            painter.line_segment([pt(0.33, -0.04), pt(0.33, 0.10)], thin_stroke);
            painter.line_segment([pt(0.14, 0.54), pt(0.50, 0.14)], thin_stroke);
            painter.line_segment([pt(0.20, 0.24), pt(0.54, 0.56)], thin_stroke);
        }
        Icon::Share => {
            // Classic 3-node share graph
            let left = pt(-0.54, 0.0);
            let top_r = pt(0.48, -0.54);
            let bot_r = pt(0.48, 0.54);
            painter.line_segment([left, top_r], thin_stroke);
            painter.line_segment([left, bot_r], thin_stroke);
            let node_r = (s * 0.15).clamp(1.6, 3.0);
            painter.circle_filled(left, node_r, color);
            painter.circle_filled(top_r, node_r, color);
            painter.circle_filled(bot_r, node_r, color);
        }
        Icon::Save => {
            // Downward arrow into tray
            painter.line_segment([pt(0.0, -0.68), pt(0.0, 0.28)], stroke);
            painter.add(Shape::line(
                vec![pt(-0.36, -0.06), pt(0.0, 0.30), pt(0.36, -0.06)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![
                    pt(-0.68, 0.28),
                    pt(-0.68, 0.68),
                    pt(0.68, 0.68),
                    pt(0.68, 0.28),
                ],
                stroke,
            ));
        }
        Icon::Print => {
            // Top paper tray
            painter.add(Shape::line(
                vec![
                    pt(-0.42, -0.24),
                    pt(-0.42, -0.70),
                    pt(0.42, -0.70),
                    pt(0.42, -0.24),
                ],
                thin_stroke,
            ));
            // Printer body
            let body = Rect::from_min_max(pt(-0.74, -0.24), pt(0.74, 0.36));
            painter.rect_stroke(body, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            // Output paper at bottom
            let sheet = Rect::from_min_max(pt(-0.42, 0.16), pt(0.42, 0.72));
            painter.rect_stroke(sheet, CornerRadius::same(1), thin_stroke, StrokeKind::Inside);
        }
        Icon::ReadingMode => {
            // Clean open-article / book page with text lines
            let page = Rect::from_min_max(pt(-0.66, -0.74), pt(0.66, 0.74));
            painter.rect_stroke(page, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            painter.line_segment([pt(-0.38, -0.36), pt(0.38, -0.36)], thin_stroke);
            painter.line_segment([pt(-0.38, -0.04), pt(0.38, -0.04)], thin_stroke);
            painter.line_segment([pt(-0.38, 0.28), pt(0.18, 0.28)], thin_stroke);
        }
        Icon::StarFilled => {
            let pts = star_points(center, r * 0.84, r * 0.38);
            for i in 0..10 {
                let tri = vec![center, pts[i], pts[(i + 1) % 10]];
                painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
            }
        }
        Icon::StarOutline => {
            let pts = star_points(center, r * 0.82, r * 0.38);
            painter.add(Shape::closed_line(pts, thin_stroke));
        }
        Icon::Key => {
            // Circular bow on left + shaft + 2 teeth on right
            painter.circle_stroke(pt(-0.38, 0.0), r * 0.34, thin_stroke);
            painter.line_segment([pt(-0.04, 0.0), pt(0.76, 0.0)], stroke);
            painter.line_segment([pt(0.44, 0.0), pt(0.44, 0.32)], stroke);
            painter.line_segment([pt(0.72, 0.0), pt(0.72, 0.38)], stroke);
        }
        Icon::Extensions => {
            // Crisp geometric puzzle piece
            let body = Rect::from_min_max(pt(-0.62, -0.32), pt(0.44, 0.72));
            painter.rect_stroke(body, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            // Top knob
            painter.circle_stroke(pt(-0.09, -0.52), r * 0.22, thin_stroke);
            // Right knob
            painter.circle_stroke(pt(0.62, 0.20), r * 0.22, thin_stroke);
        }
        Icon::History => {
            let arc_r = r * 0.68;
            // Counter-clockwise arc from top-left around bottom-right back to top
            paint_arc(painter, center, arc_r, -PI + 0.55, TAU - 0.95, 20, thin_stroke);
            // Arrowhead on top-left
            let tip = pos2(
                center.x + (-PI + 0.55).cos() * arc_r,
                center.y + (-PI + 0.55).sin() * arc_r,
            );
            painter.add(Shape::line(
                vec![
                    pos2(tip.x + r * 0.02, tip.y - r * 0.34),
                    tip,
                    pos2(tip.x + r * 0.34, tip.y + r * 0.06),
                ],
                thin_stroke,
            ));
            // Clock hands
            painter.line_segment([center, pt(0.0, -0.34)], thin_stroke);
            painter.line_segment([center, pt(0.28, 0.16)], thin_stroke);
        }
        Icon::CheckboxChecked => {
            let box_rect = Rect::from_min_max(pt(-0.70, -0.70), pt(0.70, 0.70));
            painter.rect_stroke(box_rect, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            painter.add(Shape::line(
                vec![pt(-0.38, 0.02), pt(-0.08, 0.34), pt(0.42, -0.32)],
                stroke,
            ));
        }
        Icon::CheckboxUnchecked => {
            let box_rect = Rect::from_min_max(pt(-0.70, -0.70), pt(0.70, 0.70));
            painter.rect_stroke(box_rect, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
        }
        Icon::Import => {
            // Downward arrow into open tray
            painter.line_segment([pt(0.0, -0.72), pt(0.0, 0.24)], stroke);
            painter.add(Shape::line(
                vec![pt(-0.36, -0.10), pt(0.0, 0.26), pt(0.36, -0.10)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![
                    pt(-0.70, 0.26),
                    pt(-0.70, 0.68),
                    pt(0.70, 0.68),
                    pt(0.70, 0.26),
                ],
                thin_stroke,
            ));
        }
        Icon::Update => {
            // Upward arrow inside circle
            painter.circle_stroke(center, r * 0.74, thin_stroke);
            painter.line_segment([pt(0.0, 0.38), pt(0.0, -0.36)], stroke);
            painter.add(Shape::line(
                vec![pt(-0.30, -0.06), pt(0.0, -0.38), pt(0.30, -0.06)],
                stroke,
            ));
        }
        Icon::Search => {
            painter.circle_stroke(pt(-0.14, -0.14), r * 0.50, stroke);
            painter.line_segment([pt(0.24, 0.24), pt(0.74, 0.74)], stroke);
        }
        Icon::PageSource => {
            // `</>` brackets
            painter.add(Shape::line(
                vec![pt(-0.34, -0.44), pt(-0.78, 0.0), pt(-0.34, 0.44)],
                thin_stroke,
            ));
            painter.line_segment([pt(-0.12, 0.50), pt(0.12, -0.50)], thin_stroke);
            painter.add(Shape::line(
                vec![pt(0.34, -0.44), pt(0.78, 0.0), pt(0.34, 0.44)],
                thin_stroke,
            ));
        }
        Icon::DevTools => {
            // Code-terminal frame `>_`
            let frame = Rect::from_min_max(pt(-0.78, -0.62), pt(0.78, 0.62));
            painter.rect_stroke(frame, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            painter.add(Shape::line(
                vec![pt(-0.46, -0.26), pt(-0.14, 0.02), pt(-0.46, 0.30)],
                thin_stroke,
            ));
            painter.line_segment([pt(0.04, 0.30), pt(0.48, 0.30)], thin_stroke);
        }
        Icon::Palette => {
            painter.circle_stroke(center, r * 0.74, thin_stroke);
            let dot_r = (s * 0.095).clamp(1.1, 2.0);
            painter.circle_filled(pt(-0.32, -0.24), dot_r, color);
            painter.circle_filled(pt(0.04, -0.40), dot_r, color);
            painter.circle_filled(pt(0.36, -0.14), dot_r, color);
            painter.circle_filled(pt(-0.26, 0.24), dot_r, color);
        }
        Icon::Settings => {
            // Gear: inner ring + 8 radial teeth
            painter.circle_stroke(center, r * 0.34, thin_stroke);
            painter.circle_stroke(center, r * 0.56, thin_stroke);
            for i in 0..8 {
                let angle = (i as f32) * (TAU / 8.0);
                let p0 = pos2(
                    center.x + angle.cos() * (r * 0.56),
                    center.y + angle.sin() * (r * 0.56),
                );
                let p1 = pos2(
                    center.x + angle.cos() * (r * 0.80),
                    center.y + angle.sin() * (r * 0.80),
                );
                painter.line_segment([p0, p1], stroke);
            }
        }
        Icon::Exit => {
            // Door frame on left + right-pointing arrow
            painter.add(Shape::line(
                vec![
                    pt(0.06, -0.68),
                    pt(-0.66, -0.68),
                    pt(-0.66, 0.68),
                    pt(0.06, 0.68),
                ],
                thin_stroke,
            ));
            painter.line_segment([pt(-0.14, 0.0), pt(0.72, 0.0)], stroke);
            painter.add(Shape::line(
                vec![pt(0.34, -0.36), pt(0.72, 0.0), pt(0.34, 0.36)],
                stroke,
            ));
        }
        Icon::Folder => {
            let outline = vec![
                pt(-0.76, -0.56),
                pt(-0.18, -0.56),
                pt(0.02, -0.34),
                pt(0.76, -0.34),
                pt(0.76, 0.60),
                pt(-0.76, 0.60),
            ];
            painter.add(Shape::closed_line(outline, thin_stroke));
        }
        Icon::Globe => {
            let gr = r * 0.74;
            painter.circle_stroke(center, gr, thin_stroke);
            painter.line_segment([pt(-0.72, 0.0), pt(0.72, 0.0)], thin_stroke);
            // Meridian ellipse approximated with 16 points
            let mut meridian = Vec::with_capacity(17);
            for i in 0..=16 {
                let a = (i as f32 / 16.0) * TAU;
                meridian.push(pos2(
                    center.x + a.cos() * (gr * 0.45),
                    center.y + a.sin() * gr,
                ));
            }
            painter.add(Shape::line(meridian, thin_stroke));
        }
        Icon::Check => {
            painter.add(Shape::line(
                vec![pt(-0.56, 0.04), pt(-0.14, 0.48), pt(0.62, -0.44)],
                stroke,
            ));
        }
        Icon::Info => {
            painter.circle_stroke(center, r * 0.74, thin_stroke);
            painter.circle_filled(pt(0.0, -0.34), (s * 0.085).clamp(1.0, 1.8), color);
            painter.line_segment([pt(0.0, -0.06), pt(0.0, 0.42)], stroke);
        }
        Icon::Dot => {
            painter.circle_filled(center, r * 0.45, color);
        }
        Icon::ChevronUp => {
            painter.add(Shape::line(
                vec![pt(-0.50, 0.24), pt(0.0, -0.28), pt(0.50, 0.24)],
                stroke,
            ));
        }
        Icon::ChevronDown => {
            painter.add(Shape::line(
                vec![pt(-0.50, -0.24), pt(0.0, 0.28), pt(0.50, -0.24)],
                stroke,
            ));
        }
        Icon::ChevronRight => {
            painter.add(Shape::line(
                vec![pt(-0.24, -0.50), pt(0.28, 0.0), pt(-0.24, 0.50)],
                stroke,
            ));
        }
        Icon::DockRight => {
            let outer = Rect::from_min_max(pt(-0.76, -0.62), pt(0.76, 0.62));
            painter.rect_stroke(outer, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            let panel = Rect::from_min_max(pt(0.18, -0.54), pt(0.68, 0.54));
            painter.rect_filled(panel, CornerRadius::same(1), color);
        }
        Icon::DockBottom => {
            let outer = Rect::from_min_max(pt(-0.76, -0.62), pt(0.76, 0.62));
            painter.rect_stroke(outer, CornerRadius::same(2), thin_stroke, StrokeKind::Inside);
            let panel = Rect::from_min_max(pt(-0.68, 0.12), pt(0.68, 0.54));
            painter.rect_filled(panel, CornerRadius::same(1), color);
        }
    }
}

/// Paints an animated loading spinner arc starting at `angle_rad` (radians).
pub fn paint_spinner_icon(
    painter: &Painter,
    center: Pos2,
    size: f32,
    angle_rad: f32,
    color: Color32,
) {
    let s = size.max(6.0);
    let r = s * 0.36;
    let sw = (s * 0.12).clamp(1.25, 2.2);
    paint_arc(
        painter,
        center,
        r,
        angle_rad,
        TAU * 0.72,
        18,
        Stroke::new(sw, color),
    );
}

/// Renders an icon-only interactive button with rounded hover feedback and clean
/// disabled dimming.
pub fn icon_button(
    ui: &mut Ui,
    icon: Icon,
    icon_size: f32,
    btn_size: Vec2,
    color: Color32,
    hover_fill: Color32,
    enabled: bool,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(btn_size, sense);
    let radius = ((btn_size.x.min(btn_size.y) * 0.35).round() as u8).max(4);

    if enabled && (response.hovered() || response.is_pointer_button_down_on()) {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(radius), hover_fill);
    }

    let draw_color = if enabled {
        color
    } else {
        color.gamma_multiply(0.42)
    };
    paint_icon(ui.painter(), rect.center(), icon_size, icon, draw_color);
    response
}

/// Renders an icon-only button via [`icon_button`] with a hover tooltip.
#[allow(clippy::too_many_arguments)]
pub fn icon_button_with_tooltip(
    ui: &mut Ui,
    icon: Icon,
    icon_size: f32,
    btn_size: Vec2,
    color: Color32,
    hover_fill: Color32,
    enabled: bool,
    tooltip: &str,
) -> Response {
    icon_button(ui, icon, icon_size, btn_size, color, hover_fill, enabled).on_hover_text(tooltip)
}

/// Renders a non-clickable inline vector icon aligned within a horizontal layout.
pub fn inline_icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size.max(6.0)), Sense::hover());
    paint_icon(ui.painter(), rect.center(), size, icon, color);
    response
}

/// Renders a toggleable/selectable icon button (e.g., DevTools element picker).
#[allow(clippy::too_many_arguments)]
pub fn icon_selectable_button(
    ui: &mut Ui,
    selected: bool,
    icon: Icon,
    icon_size: f32,
    btn_size: Vec2,
    color: Color32,
    active_fill: Color32,
    hover_fill: Color32,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(btn_size, Sense::click());
    let radius = ((btn_size.x.min(btn_size.y) * 0.25).round() as u8).max(4);
    let fill = if selected {
        active_fill
    } else if response.hovered() {
        hover_fill
    } else {
        Color32::TRANSPARENT
    };
    if fill != Color32::TRANSPARENT {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(radius), fill);
    }
    paint_icon(ui.painter(), rect.center(), icon_size, icon, color);
    response
}

/// Renders a compact button with a leading vector [`Icon`] and text label.
#[allow(clippy::too_many_arguments)]
pub fn icon_text_button(
    ui: &mut Ui,
    icon: Icon,
    icon_size: f32,
    label: &str,
    text_color: Color32,
    icon_color: Color32,
    fill: Color32,
    hover_fill: Color32,
    corner_radius: u8,
) -> Response {
    let font_id = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id.clone(), text_color);
    let pad_x = 8.0;
    let gap = 5.0;
    let width = pad_x + icon_size + gap + galley.size().x + pad_x;
    let height = (icon_size.max(galley.size().y) + 8.0).max(22.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());

    let bg = if response.hovered() || response.is_pointer_button_down_on() {
        hover_fill
    } else {
        fill
    };
    if bg != Color32::TRANSPARENT {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(corner_radius), bg);
    }

    let icon_center = pos2(rect.min.x + pad_x + icon_size * 0.5, rect.center().y);
    paint_icon(ui.painter(), icon_center, icon_size, icon, icon_color);

    let text_pos = pos2(rect.min.x + pad_x + icon_size + gap, rect.center().y);
    ui.painter()
        .text(text_pos, Align2::LEFT_CENTER, label, font_id, text_color);

    response
}

fn paint_arc(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    sweep: f32,
    segments: usize,
    stroke: Stroke,
) {
    let segs = segments.max(4);
    let mut pts = Vec::with_capacity(segs + 1);
    for i in 0..=segs {
        let t = i as f32 / segs as f32;
        let a = start_angle + sweep * t;
        pts.push(pos2(center.x + a.cos() * radius, center.y + a.sin() * radius));
    }
    painter.add(Shape::line(pts, stroke));
}

fn star_points(center: Pos2, outer_r: f32, inner_r: f32) -> Vec<Pos2> {
    let mut pts = Vec::with_capacity(10);
    for i in 0usize..10 {
        let angle = -FRAC_PI_2 + (i as f32) * (PI / 5.0);
        let rad = if i.is_multiple_of(2) { outer_r } else { inner_r };
        pts.push(pos2(center.x + angle.cos() * rad, center.y + angle.sin() * rad));
    }
    pts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paints_every_icon_variant_cleanly_without_panicking() {
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let painter = ui.painter();
            for (idx, &icon) in ALL_ICONS.iter().enumerate() {
                let x = (idx % 10) as f32 * 28.0 + 16.0;
                let y = (idx / 10) as f32 * 28.0 + 16.0;
                paint_icon(painter, pos2(x, y), 16.0, icon, Color32::WHITE);
            }
            paint_spinner_icon(painter, pos2(40.0, 220.0), 14.0, 1.25, Color32::LIGHT_BLUE);
        });
        assert!(
            !out.shapes.is_empty(),
            "expected vector shapes emitted for all {} icons",
            ALL_ICONS.len()
        );
    }

    #[test]
    fn widget_helpers_allocate_expected_sizes() {
        let ctx = egui::Context::default();
        let mut enabled_rect = Rect::NOTHING;
        let mut disabled_rect = Rect::NOTHING;
        let mut inline_rect = Rect::NOTHING;
        let mut text_btn_rect = Rect::NOTHING;

        let _ = ctx.run_ui(egui::RawInput::default(), |ui| {
            enabled_rect = icon_button_with_tooltip(
                ui,
                Icon::Back,
                16.0,
                Vec2::new(28.0, 28.0),
                Color32::WHITE,
                Color32::DARK_GRAY,
                true,
                "Back",
            )
            .rect;
            disabled_rect = icon_button(
                ui,
                Icon::Forward,
                16.0,
                Vec2::new(28.0, 28.0),
                Color32::WHITE,
                Color32::DARK_GRAY,
                false,
            )
            .rect;
            inline_rect = inline_icon(ui, Icon::Lock, 14.0, Color32::GREEN).rect;
            text_btn_rect = icon_text_button(
                ui,
                Icon::DockRight,
                14.0,
                "Right",
                Color32::WHITE,
                Color32::WHITE,
                Color32::TRANSPARENT,
                Color32::DARK_GRAY,
                6,
            )
            .rect;
        });

        assert_eq!(enabled_rect.size(), Vec2::new(28.0, 28.0));
        assert_eq!(disabled_rect.size(), Vec2::new(28.0, 28.0));
        assert_eq!(inline_rect.size(), Vec2::new(14.0, 14.0));
        assert!(text_btn_rect.width() > 30.0);
        assert!(text_btn_rect.height() >= 22.0);
    }
}
