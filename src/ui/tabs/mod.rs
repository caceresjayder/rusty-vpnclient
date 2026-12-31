mod apps;
mod connection;
mod status_logs;

use eframe::egui;

pub(crate) fn paint_status_dot(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

pub(crate) fn paint_brand_logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
    let p = ui.painter();
    let cx = rect.center().x;
    let cy = rect.center().y;
    let r = rect.width() * 0.44;

    let shield = vec![
        egui::pos2(cx, cy - r),
        egui::pos2(cx + r * 0.86, cy - r * 0.56),
        egui::pos2(cx + r * 0.86, cy + r * 0.08),
        egui::pos2(cx + r * 0.50, cy + r * 0.68),
        egui::pos2(cx, cy + r),
        egui::pos2(cx - r * 0.50, cy + r * 0.68),
        egui::pos2(cx - r * 0.86, cy + r * 0.08),
        egui::pos2(cx - r * 0.86, cy - r * 0.56),
    ];
    p.add(egui::Shape::convex_polygon(
        shield,
        egui::Color32::from_rgb(30, 41, 59),
        egui::Stroke::new(2.0, egui::Color32::from_rgb(234, 88, 12)),
    ));

    let cyan = egui::Color32::from_rgb(56, 189, 248);
    let emerald = egui::Color32::from_rgb(16, 185, 129);
    let center = egui::pos2(cx, cy + 0.5);
    let left = egui::pos2(cx - r * 0.36, cy - r * 0.22);
    let right = egui::pos2(cx + r * 0.36, cy - r * 0.22);
    let bottom = egui::pos2(cx, cy + r * 0.46);

    p.line_segment([left, center], egui::Stroke::new(1.8, cyan));
    p.line_segment([right, center], egui::Stroke::new(1.8, cyan));
    p.line_segment([center, bottom], egui::Stroke::new(1.8, emerald));
    p.circle_filled(left, 2.1, cyan);
    p.circle_filled(right, 2.1, cyan);
    p.circle_filled(center, 2.3, egui::Color32::from_rgb(248, 250, 252));
    p.circle_filled(bottom, 2.1, emerald);
}
