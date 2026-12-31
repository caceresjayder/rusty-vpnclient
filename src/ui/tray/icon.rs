use ksni::Icon;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Disconnected,
    Connecting,
    Connected,
    Attention,
}

/// Renders a crisp anti-aliased ARGB32 shield icon (`24x24` or `48x48`) for GNOME's AppIndicator bar.
pub fn render_tray_icon(size: i32, state: TrayIconState) -> Icon {
    let s = size.max(16) as usize;
    let mut data = vec![0u8; s * s * 4];

    let (fill_rgb, stroke_rgb, draw_check, filled) = match state {
        TrayIconState::Disconnected => ([226u8, 232, 240], [226u8, 232, 240], false, false),
        TrayIconState::Connected => ([52u8, 211, 153], [16, 185, 129], true, true),
        TrayIconState::Connecting => ([251u8, 191, 36], [245, 158, 11], false, true),
        TrayIconState::Attention => ([248u8, 113, 113], [239, 68, 68], false, true),
    };

    const OUTER: [(f32, f32); 6] = [
        (0.50, 0.09),
        (0.86, 0.21),
        (0.86, 0.49),
        (0.73, 0.74),
        (0.50, 0.91),
        (0.27, 0.74),
    ];
    const POLY_OUTER: [(f32, f32); 8] = [
        OUTER[0],
        OUTER[1],
        OUTER[2],
        OUTER[3],
        OUTER[4],
        OUTER[5],
        (0.14, 0.49),
        (0.14, 0.21),
    ];
    const POLY_INNER: [(f32, f32); 8] = [
        (0.50, 0.21),
        (0.74, 0.29),
        (0.74, 0.48),
        (0.64, 0.67),
        (0.50, 0.78),
        (0.36, 0.67),
        (0.26, 0.48),
        (0.26, 0.29),
    ];

    for y in 0..s {
        for x in 0..s {
            let mut sum_a = 0.0f32;
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;

            for sy in 0..2 {
                for sx in 0..2 {
                    let px = (x as f32 + (sx as f32 + 0.5) * 0.5) / s as f32;
                    let py = (y as f32 + (sy as f32 + 0.5) * 0.5) / s as f32;

                    let in_outer = point_in_poly(px, py, &POLY_OUTER);
                    let in_inner = point_in_poly(px, py, &POLY_INNER);

                    let pixel_rgba = if state == TrayIconState::Disconnected {
                        let dot_dist = ((px - 0.79).powi(2) + (py - 0.79).powi(2)).sqrt();
                        if dot_dist <= 0.13 {
                            Some([52u8, 211, 153, 255])
                        } else if dot_dist <= 0.175 {
                            Some([15u8, 23, 42, 255])
                        } else if in_outer && !in_inner {
                            Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                        } else {
                            None
                        }
                    } else if filled {
                        if !in_outer {
                            None
                        } else if (draw_check && on_checkmark(px, py))
                            || (state == TrayIconState::Attention && on_exclamation(px, py))
                        {
                            Some([15u8, 23, 42, 255])
                        } else if in_inner {
                            Some([fill_rgb[0], fill_rgb[1], fill_rgb[2], 255])
                        } else {
                            Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                        }
                    } else if in_outer && !in_inner {
                        Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                    } else {
                        None
                    };

                    if let Some([r, g, b, a]) = pixel_rgba {
                        let af = a as f32 / 255.0;
                        sum_a += af;
                        sum_r += r as f32 * af;
                        sum_g += g as f32 * af;
                        sum_b += b as f32 * af;
                    }
                }
            }

            let cov = sum_a / 4.0;
            let idx = (y * s + x) * 4;
            if cov > 0.0 {
                let a_byte = (cov * 255.0).round().clamp(0.0, 255.0) as u8;
                let r_byte = (sum_r / sum_a).round().clamp(0.0, 255.0) as u8;
                let g_byte = (sum_g / sum_a).round().clamp(0.0, 255.0) as u8;
                let b_byte = (sum_b / sum_a).round().clamp(0.0, 255.0) as u8;
                data[idx] = a_byte;
                data[idx + 1] = r_byte;
                data[idx + 2] = g_byte;
                data[idx + 3] = b_byte;
            }
        }
    }

    Icon {
        width: s as i32,
        height: s as i32,
        data,
    }
}

fn point_in_poly(px: f32, py: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersect = ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq == 0.0 {
        0.0
    } else {
        (((px - ax) * dx + (py - ay) * dy) / len_sq).clamp(0.0, 1.0)
    };
    let cx = ax + t * dx;
    let cy = ay + t * dy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

fn on_checkmark(px: f32, py: f32) -> bool {
    let d1 = dist_to_segment(px, py, 0.34, 0.50, 0.46, 0.62);
    let d2 = dist_to_segment(px, py, 0.46, 0.62, 0.67, 0.37);
    d1.min(d2) <= 0.055
}

fn on_exclamation(px: f32, py: f32) -> bool {
    let bar = dist_to_segment(px, py, 0.50, 0.30, 0.50, 0.56);
    let dot = ((px - 0.50).powi(2) + (py - 0.69).powi(2)).sqrt();
    bar.min(dot) <= 0.055
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_tray_icon_dimensions_and_colors() {
        for state in [
            TrayIconState::Disconnected,
            TrayIconState::Connecting,
            TrayIconState::Connected,
            TrayIconState::Attention,
        ] {
            let icon24 = render_tray_icon(24, state);
            assert_eq!(icon24.width, 24);
            assert_eq!(icon24.height, 24);
            assert_eq!(icon24.data.len(), 24 * 24 * 4);
            assert!(icon24.data.as_chunks::<4>().0.iter().any(|px| px[0] > 0));
            assert!(icon24.data.as_chunks::<4>().0.iter().any(|px| px[0] == 0));

            let icon48 = render_tray_icon(48, state);
            assert_eq!(icon48.width, 48);
            assert_eq!(icon48.height, 48);
            assert_eq!(icon48.data.len(), 48 * 48 * 4);
        }

        let connected = render_tray_icon(24, TrayIconState::Connected);
        assert!(connected
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[2] > px[1] && px[2] > px[3]));

        let ready = render_tray_icon(24, TrayIconState::Disconnected);
        assert!(ready
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[2] > px[1] && px[2] > px[3]));

        let attention = render_tray_icon(24, TrayIconState::Attention);
        assert!(attention
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[1] > px[2] && px[1] > px[3]));
        assert!(attention
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] == 255 && px[1] < 30 && px[2] < 40 && px[3] < 60));
    }
}
