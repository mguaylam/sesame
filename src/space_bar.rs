// SPDX-License-Identifier: GPL-3.0-or-later

//! A bar that shows how a card's memory is shared, from what is known:
//! the free space the card reports, and estimates for the applets.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, glib};

/// One part of the bar.
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub bytes: u32,
    /// Whether this part is the free space, drawn as an empty track.
    pub free: bool,
}

/// The colours of the parts that are not free, from the GNOME palette.
const COLOURS: [&str; 4] = ["#3584e4", "#9141ac", "#e66100", "#26a269"];

/// The bar. Its parts are drawn in proportion to each other: the card
/// does not give its total capacity, so the whole bar is the sum of what
/// is known, not the card.
pub struct SpaceBar {
    area: gtk::DrawingArea,
    segments: Rc<RefCell<Vec<Segment>>>,
}

impl SpaceBar {
    pub fn new() -> Self {
        let segments: Rc<RefCell<Vec<Segment>>> = Rc::default();
        let area = gtk::DrawingArea::builder()
            .content_height(12)
            .hexpand(true)
            .accessible_role(gtk::AccessibleRole::Img)
            .build();
        area.set_draw_func(glib::clone!(
            #[strong]
            segments,
            move |area, cr, width, height| {
                let segments = segments.borrow();
                let total: f64 = segments.iter().map(|s| f64::from(s.bytes)).sum();
                if total <= 0.0 {
                    return;
                }
                let (width, height) = (f64::from(width), f64::from(height));
                let radius = height / 2.0;
                // Clip to a rounded track.
                cr.new_sub_path();
                cr.arc(width - radius, radius, radius, -std::f64::consts::FRAC_PI_2, std::f64::consts::FRAC_PI_2);
                cr.arc(radius, radius, radius, std::f64::consts::FRAC_PI_2, 3.0 * std::f64::consts::FRAC_PI_2);
                cr.close_path();
                cr.clip();

                let foreground = area.color();
                let mut x = 0.0;
                let mut used = 0;
                for segment in segments.iter() {
                    let w = width * f64::from(segment.bytes) / total;
                    let colour = if segment.free {
                        gdk::RGBA::new(foreground.red(), foreground.green(), foreground.blue(), 0.15)
                    } else {
                        let colour = gdk::RGBA::parse(COLOURS[used % COLOURS.len()]).expect("valid colour");
                        used += 1;
                        colour
                    };
                    cr.set_source_rgba(
                        colour.red().into(),
                        colour.green().into(),
                        colour.blue().into(),
                        colour.alpha().into(),
                    );
                    cr.rectangle(x, 0.0, w, height);
                    let _ = cr.fill();
                    x += w;
                }
            }
        ));
        Self { area, segments }
    }

    pub fn widget(&self) -> &gtk::DrawingArea {
        &self.area
    }

    /// Shows `segments`, and describes them as `description` to screen
    /// readers.
    pub fn set(&self, segments: Vec<Segment>, description: &str) {
        self.segments.replace(segments);
        self.area.update_property(&[gtk::accessible::Property::Label(description)]);
        self.area.queue_draw();
    }

    /// The colour of the `index`th part that is not free, for a legend.
    pub fn colour(index: usize) -> &'static str {
        COLOURS[index % COLOURS.len()]
    }
}
