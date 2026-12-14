use crate::cleaner::{execute_clean, CleanRequest, CleanResponse, CleanStrategy, CleanTarget};
use crate::icons::{
    paint_svg_centered, SVG_CHECK, SVG_CHEVRON_DOWN, SVG_CHEVRON_UP, SVG_CLOSE, SVG_COPY,
    SVG_FILE, SVG_FOLDER, SVG_HARD_DRIVE, SVG_MINUS, SVG_MOON, SVG_REFRESH, SVG_SHIELD,
    SVG_SPARKLES, SVG_SUN,
};
use crate::mft::{is_elevated, relaunch_as_admin, scan_ntfs_mft, MftIndex};
use crate::radar::{
    scan_large_files, scan_user_duplicates, DuplicatesReport, LargeFilesReport,
};
use crate::rules::{
    add_user_protected_path, load_user_protected_paths, remove_user_protected_path, CleanMode,
    RiskCategory, RulesConfig,
};
use crate::scanner::{
    format_bytes, get_disk_stats, get_memory_stats, scan_rules, scan_rules_fast_pass,
    scan_top_dirs, DiskStats, MemoryStats, ScanReport, TopDirsReport,
};
use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, Frame,
    Layout, Margin, Pos2, Rect, ResizeDirection, RichText, ScrollArea, Sense, Stroke, StrokeKind,
    Vec2, ViewportCommand,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const WIN_RADIUS: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavPage {
    Clean,
    TopDirs,
    LargeFiles,
    Duplicates,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanFilter {
    All,
    Safe,
    DevCache,
    Review,
}

enum BgMessage {
    MftFinished(Result<Arc<MftIndex>, String>),
    ScanPartial(ScanReport),
    ScanFinished(ScanReport),
    TopFinished(TopDirsReport),
    LargeFinished(LargeFilesReport),
    DupFinished(DuplicatesReport),
    CleanFinished(CleanResponse),
    FolderPicked(Option<String>),
}

struct PendingConfirm {
    strategy: CleanStrategy,
    targets: Vec<CleanTarget>,
    count: usize,
    total_bytes: u64,
    has_review: bool,
    from_page: NavPage,
}

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    sidebar: Color32,
    surface: Color32,
    hover: Color32,
    sep: Color32,
    border: Color32,
    divider: Color32,
    text: Color32,
    muted: Color32,
    primary: Color32,
    nav_active_bg: Color32,
    primary_soft: Color32,
    safe: Color32,
    dev: Color32,
    review: Color32,
    danger: Color32,
    tag_bg: Color32,
    checkbox_bg: Color32,
    checkbox_border: Color32,
    pill_active_bg: Color32,
    pill_active_text: Color32,
}

impl Palette {
    fn of(dark: bool) -> Self {
        if dark {
            Self {
                bg: Color32::from_rgb(15, 18, 24),
                sidebar: Color32::from_rgb(20, 23, 30),
                surface: Color32::from_rgb(24, 28, 37),
                hover: Color32::from_rgb(31, 36, 48),
                // Soft opaque sRGB dark-slate dividers (no harsh bright white alpha lines!)
                sep: Color32::from_rgb(32, 37, 48),
                border: Color32::from_rgb(35, 41, 53),
                divider: Color32::from_rgb(30, 35, 46),
                text: Color32::from_rgb(241, 244, 249),
                muted: Color32::from_rgb(136, 145, 165),
                primary: Color32::from_rgb(59, 130, 246),
                nav_active_bg: Color32::from_rgb(27, 40, 64),
                primary_soft: Color32::from_rgb(27, 40, 64),
                safe: Color32::from_rgb(34, 197, 94),
                dev: Color32::from_rgb(59, 130, 246),
                review: Color32::from_rgb(245, 158, 11),
                danger: Color32::from_rgb(248, 113, 113),
                tag_bg: Color32::from_rgb(33, 39, 51),
                checkbox_bg: Color32::from_rgb(28, 33, 44),
                checkbox_border: Color32::from_rgb(66, 75, 94),
                pill_active_bg: Color32::from_rgb(241, 244, 249),
                pill_active_text: Color32::from_rgb(15, 18, 24),
            }
        } else {
            Self {
                bg: Color32::from_rgb(246, 247, 249),
                sidebar: Color32::from_rgb(238, 240, 244),
                surface: Color32::WHITE,
                hover: Color32::from_rgb(241, 245, 249),
                sep: Color32::from_rgb(229, 233, 240),
                border: Color32::from_rgb(230, 235, 242),
                divider: Color32::from_rgb(238, 242, 246),
                text: Color32::from_rgb(15, 23, 42),
                muted: Color32::from_rgb(100, 116, 139),
                primary: Color32::from_rgb(37, 99, 235),
                // Matches preview v2 rgba(37,99,235,0.10) blended over #EEF0F4 sidebar
                nav_active_bg: Color32::from_rgb(218, 226, 243),
                primary_soft: Color32::from_rgb(233, 240, 254),
                safe: Color32::from_rgb(22, 163, 74),
                dev: Color32::from_rgb(37, 99, 235),
                review: Color32::from_rgb(217, 119, 6),
                danger: Color32::from_rgb(220, 38, 38),
                tag_bg: Color32::from_rgb(241, 245, 249),
                checkbox_bg: Color32::WHITE,
                checkbox_border: Color32::from_rgb(203, 213, 225),
                pill_active_bg: Color32::from_rgb(15, 23, 42),
                pill_active_text: Color32::WHITE,
            }
        }
    }
}

pub struct CleanerApp {
    dark_mode: bool,
    page: NavPage,
    filter: CleanFilter,
    elevated: bool,

    live_disk: DiskStats,
    live_mem: MemoryStats,
    last_stat_poll: Instant,

    mft_index: Option<Arc<MftIndex>>,
    mft_loading: bool,
    scan_report: Option<ScanReport>,
    top_report: Option<TopDirsReport>,
    large_report: Option<LargeFilesReport>,
    dup_report: Option<DuplicatesReport>,
    clean_result: Option<CleanResponse>,

    selected_ids: HashSet<String>,
    expanded_ids: HashSet<String>,
    selected_dup_paths: HashSet<String>,
    user_protected: Vec<String>,
    new_protected_input: String,
    notice: Option<(String, bool)>,

    scanning: bool,
    loading_top: bool,
    loading_large: bool,
    loading_dup: bool,
    cleaning: bool,
    picking_folder: bool,
    pending_confirm: Option<PendingConfirm>,
    last_clean_page: NavPage,

    tx: Sender<BgMessage>,
    rx: Receiver<BgMessage>,
}

pub fn launch_desktop_app() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("C-Cleaner")
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(true)
            .with_inner_size([1060.0, 700.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "C-Cleaner",
        options,
        Box::new(|cc| {
            egui_extras::install_image_loaders(&cc.egui_ctx);
            setup_chinese_fonts(&cc.egui_ctx);
            apply_theme(&cc.egui_ctx, false);
            Ok(Box::new(CleanerApp::new(&cc.egui_ctx)))
        }),
    )
}

fn setup_chinese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyhl.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("cjk_zh".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                fam.insert(0, "cjk_zh".to_owned());
            }
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
                fam.push("cjk_zh".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let p = Palette::of(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    // Keep egui's default panel_fill transparent so all 4 window corners render true 16px rounded arcs
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = p.surface;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.override_text_color = Some(p.text);
    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.sep);
    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.weak_bg_fill = p.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = p.hover;
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    visuals.selection.bg_fill = p.primary_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.primary);
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(15, 17, 22)
    } else {
        Color32::WHITE
    };
    ctx.set_visuals(visuals);
}

impl CleanerApp {
    fn new(ctx: &egui::Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let elevated = is_elevated();
        let mut app = Self {
            dark_mode: false,
            page: NavPage::Clean,
            filter: CleanFilter::All,
            elevated,
            live_disk: get_disk_stats("C:\\"),
            live_mem: get_memory_stats(),
            last_stat_poll: Instant::now(),
            mft_index: None,
            mft_loading: false,
            scan_report: None,
            top_report: None,
            large_report: None,
            dup_report: None,
            clean_result: None,
            selected_ids: HashSet::new(),
            expanded_ids: HashSet::new(),
            selected_dup_paths: HashSet::new(),
            user_protected: load_user_protected_paths(),
            new_protected_input: String::new(),
            notice: None,
            scanning: false,
            loading_top: false,
            loading_large: false,
            loading_dup: false,
            cleaning: false,
            picking_folder: false,
            pending_confirm: None,
            last_clean_page: NavPage::Clean,
            tx,
            rx,
        };

        app.trigger_scan(ctx);
        app
    }

    fn refresh_live_stats(&mut self, ctx: &egui::Context) {
        if self.last_stat_poll.elapsed() >= Duration::from_secs(2) {
            self.live_mem = get_memory_stats();
            self.live_disk = get_disk_stats("C:\\");
            self.last_stat_poll = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    fn trigger_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let elevated = self.elevated;
        let existing_mft = self.mft_index.clone();
        if elevated && existing_mft.is_none() {
            self.mft_loading = true;
        }
        let need_fast_first_paint = self.scan_report.is_none();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let (mut cfg, src) = RulesConfig::load();
            // Stage 1: Instant first-paint pass (~0.5-1s) so Clean UI shows immediately without waiting for MFT!
            if need_fast_first_paint {
                let fast_report = scan_rules_fast_pass(&cfg, &src);
                let _ = tx.send(BgMessage::ScanPartial(fast_report));
                ctx_clone.request_repaint();
            }

            // Stage 2: Build or reuse NTFS $MFT index (zero-alloc UTF-16 stack decoder)
            let index = if let Some(cached) = existing_mft {
                Some(cached)
            } else if elevated {
                let result = scan_ntfs_mft(cfg.volume.unwrap_or('C')).map(Arc::new);
                let index = result.as_ref().ok().cloned();
                let _ = tx.send(BgMessage::MftFinished(result));
                ctx_clone.request_repaint();
                index
            } else {
                None
            };

            // Stage 3: Full scan (built-in rules + universal MFT/heuristic discovery + full safety verification)
            cfg.inventory = crate::inventory::Inventory::read(cfg.volume.unwrap_or('C'));
            let report = scan_rules(&cfg, &src, index.as_deref());
            let _ = tx.send(BgMessage::ScanFinished(report));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_top_scan(&mut self, ctx: &egui::Context) {
        if self.loading_top {
            return;
        }
        self.loading_top = true;
        let mft_clone = self.mft_index.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let report = scan_top_dirs(mft_clone.as_deref(), 40, 100 * 1024 * 1024);
            let _ = tx.send(BgMessage::TopFinished(report));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_large_scan(&mut self, ctx: &egui::Context) {
        if self.loading_large {
            return;
        }
        self.loading_large = true;
        let mft_clone = self.mft_index.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let report = scan_large_files(mft_clone.as_deref(), 80, 100 * 1024 * 1024);
            let _ = tx.send(BgMessage::LargeFinished(report));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_dup_scan(&mut self, ctx: &egui::Context) {
        if self.loading_dup {
            return;
        }
        self.loading_dup = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let report = scan_user_duplicates(1024 * 1024);
            let _ = tx.send(BgMessage::DupFinished(report));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_clean_targets(
        &mut self,
        ctx: &egui::Context,
        targets: Vec<CleanTarget>,
        strategy: CleanStrategy,
        dry_run: bool,
        from_page: NavPage,
    ) {
        if self.cleaning || targets.is_empty() {
            return;
        }
        self.cleaning = true;
        self.last_clean_page = from_page;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let (cfg, _) = RulesConfig::load();
            let req = CleanRequest {
                targets,
                strategy,
                dry_run,
            };
            let resp = execute_clean(&cfg, &req);
            let _ = tx.send(BgMessage::CleanFinished(resp));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_folder_picker(&mut self, ctx: &egui::Context) {
        if self.picking_folder {
            return;
        }
        self.picking_folder = true;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let picked = pick_folder_windows();
            let _ = tx.send(BgMessage::FolderPicked(picked));
            ctx_clone.request_repaint();
        });
    }

    fn add_protected_and_refresh(&mut self, ctx: &egui::Context, path: &str) {
        match add_user_protected_path(path) {
            Ok(list) => {
                self.user_protected = list;
                self.new_protected_input.clear();
                self.notice = Some((format!("已加入保护名单：{}", path), false));
                self.trigger_scan(ctx);
            }
            Err(err) => self.notice = Some((err, true)),
        }
    }

    fn remove_protected_and_refresh(&mut self, ctx: &egui::Context, path: &str) {
        match remove_user_protected_path(path) {
            Ok(list) => {
                self.user_protected = list;
                self.notice = Some((format!("已移出保护名单：{}", path), false));
                self.trigger_scan(ctx);
            }
            Err(err) => self.notice = Some((err, true)),
        }
    }

    fn poll_messages(&mut self, ctx: &egui::Context) {
        let mut received_any = false;
        while let Ok(msg) = self.rx.try_recv() {
            received_any = true;
            match msg {
                BgMessage::MftFinished(res) => {
                    self.mft_loading = false;
                    if let Ok(idx) = res {
                        self.mft_index = Some(idx);
                        if self.page == NavPage::TopDirs {
                            self.trigger_top_scan(ctx);
                        } else if self.page == NavPage::LargeFiles {
                            self.trigger_large_scan(ctx);
                        }
                    }
                }
                BgMessage::ScanPartial(report) => {
                    self.selected_ids.clear();
                    for item in &report.items {
                        if item.default_checked {
                            self.selected_ids.insert(item.id.clone());
                        }
                    }
                    self.live_disk = report.disk.clone();
                    self.live_mem = report.memory.clone();
                    self.user_protected = report.user_protected_paths.clone();
                    self.scan_report = Some(report);
                }
                BgMessage::ScanFinished(report) => {
                    let previous = self.scan_report.as_ref().map(|r| r.items.as_slice()).unwrap_or(&[]);
                    self.selected_ids = crate::scanner::reconcile_selection(
                        previous, &report.items, &self.selected_ids,
                    );
                    self.live_disk = report.disk.clone();
                    self.live_mem = report.memory.clone();
                    self.user_protected = report.user_protected_paths.clone();
                    self.scan_report = Some(report);
                    self.scanning = false;
                }
                BgMessage::TopFinished(report) => {
                    self.top_report = Some(report);
                    self.loading_top = false;
                }
                BgMessage::LargeFinished(report) => {
                    self.large_report = Some(report);
                    self.loading_large = false;
                }
                BgMessage::DupFinished(report) => {
                    self.selected_dup_paths.clear();
                    for g in &report.groups {
                        for p in g.paths.iter().skip(1) {
                            self.selected_dup_paths.insert(p.clone());
                        }
                    }
                    self.dup_report = Some(report);
                    self.loading_dup = false;
                }
                BgMessage::CleanFinished(resp) => {
                    let was_real = !resp.dry_run;
                    self.live_disk = resp.disk_after.clone();
                    self.clean_result = Some(resp);
                    self.cleaning = false;
                    if was_real {
                        self.mft_index = None;

                        self.trigger_scan(ctx);
                        match self.last_clean_page {
                            NavPage::LargeFiles => self.trigger_large_scan(ctx),
                            NavPage::Duplicates => self.trigger_dup_scan(ctx),
                            NavPage::TopDirs => self.trigger_top_scan(ctx),
                            _ => {}
                        }
                    }
                }
                BgMessage::FolderPicked(opt) => {
                    self.picking_folder = false;
                    if let Some(folder) = opt {
                        self.add_protected_and_refresh(ctx, &folder);
                    }
                }
            }
        }
        if received_any {
            ctx.request_repaint();
        }
    }

    fn collect_selected_clean_targets(&self) -> (Vec<CleanTarget>, usize, u64, bool) {
        let Some(report) = &self.scan_report else {
            return (Vec::new(), 0, 0, false);
        };
        let mut targets = Vec::new();
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut has_review = false;
        for it in &report.items {
            if it.clean_mode != CleanMode::InspectOnly && self.selected_ids.contains(&it.id) {
                count += 1;
                bytes = bytes.saturating_add(it.size_bytes);
                if it.category == RiskCategory::Review {
                    has_review = true;
                }
                for mp in &it.matched_paths {
                    targets.push(CleanTarget {
                        stamp: mp.stamp,
                        directory: !crate::scanner::is_single_file_rule(&it.id),
                        duplicate: None,
                        rule_id: it.id.clone(),
                        path: mp.path.clone(),
                        clean_mode: it.clean_mode.clone(),
                    });
                }
            }
        }
        (targets, count, bytes, has_review)
    }

    fn render_sidebar_contents(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        // 1. Top Brand row (clean: [C] C-Cleaner + Sun/Moon SVG, no MFT badge)
        let brand_resp = ui
            .horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(7), p.primary);
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "C",
                            egui::FontId::proportional(14.0),
                            Color32::WHITE,
                        );
                        ui.add_space(4.0);
                        ui.label(RichText::new("C-Cleaner").size(15.5).strong().color(p.text));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if draw_icon_theme(ui, self.dark_mode, p) {
                                self.dark_mode = !self.dark_mode;
                                apply_theme(ctx, self.dark_mode);
                            }
                        });
                    })
                    .response;

                let drag_rect = Rect::from_min_max(
                    brand_resp.rect.min,
                    Pos2::new(brand_resp.rect.right() - 32.0, brand_resp.rect.bottom()),
                );
                if ui
                    .interact(drag_rect, ui.id().with("sidebar_drag"), Sense::drag())
                    .drag_started()
                {
                    ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                }

                ui.add_space(22.0);

                // 2. Navigation menu with crisp 16px Lucide SVG icons & preview-matched active color
                let navs: [(NavPage, &str, &'static str, &'static [u8]); 5] = [
                    (NavPage::Clean, "智能清理", "bytes://nav_sparkles.svg", SVG_SPARKLES),
                    (NavPage::TopDirs, "存储空间排名", "bytes://nav_folder.svg", SVG_FOLDER),
                    (NavPage::LargeFiles, "大文件", "bytes://nav_file.svg", SVG_FILE),
                    (NavPage::Duplicates, "重复文件", "bytes://nav_copy.svg", SVG_COPY),
                    (NavPage::Protected, "保护名单", "bytes://nav_shield.svg", SVG_SHIELD),
                ];

                for (nav, label, uri, bytes) in navs {
                    if draw_nav_item(ui, label, uri, bytes, self.page == nav, p) {
                        self.page = nav;
                        match nav {
                            NavPage::TopDirs if self.top_report.is_none() => {
                                self.trigger_top_scan(ctx);
                            }
                            NavPage::LargeFiles if self.large_report.is_none() => {
                                self.trigger_large_scan(ctx);
                            }
                            NavPage::Duplicates if self.dup_report.is_none() => {
                                self.trigger_dup_scan(ctx);
                            }
                            _ => {}
                        }
                    }
                    ui.add_space(4.0);
                }

                // 3. Bottom-anchored compact status block (exact bottom alignment across all DPIs, never clips!)
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    // Bottom-most row: MFT status
                    ui.horizontal(|ui| {
                        ui.add_space(2.0);
                        if let Some(mft) = &self.mft_index {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.2, p.safe);
                            ui.label(
                                RichText::new(format!(
                                    "MFT · {:.1}s",
                                    (mft.scan_duration_ms as f64) / 1000.0
                                ))
                                .size(11.0)
                                .color(p.muted),
                            )
                            .on_hover_text(format!("已索引 {} 条 NTFS 记录", mft.total_records));
                        } else if self.mft_loading {
                            ui.add(egui::Spinner::new().size(11.0));
                            ui.label(RichText::new("MFT 索引中...").size(11.0).color(p.primary));
                        } else {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.2, p.review);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("启用 MFT 极速扫描")
                                            .size(11.0)
                                            .color(p.primary),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                match relaunch_as_admin() {
                                    Ok(_) => std::process::exit(0),
                                    Err(e) => self.notice = Some((e, true)),
                                }
                            }
                        }
                    });

                    ui.add_space(4.0);

                    // Second from bottom: RAM live status
                    let mem_pct = self.live_mem.used_percent;
                    let mem_col = if mem_pct >= 85 {
                        p.danger
                    } else if mem_pct >= 70 {
                        p.review
                    } else {
                        p.safe
                    };
                    ui.horizontal(|ui| {
                        ui.add_space(2.0);
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 3.2, mem_col);
                        ui.label(
                            RichText::new(format!(
                                "RAM {}% ({} / {})",
                                mem_pct,
                                format_bytes(self.live_mem.used_bytes),
                                format_bytes(self.live_mem.total_bytes)
                            ))
                            .size(11.0)
                            .color(p.muted),
                        );
                    });

                    ui.add_space(8.0);

                    // Above RAM: compact fixed-height C: drive card (top-down layout inside fixed rect)
                    let card_w = ui.available_width();
                    ui.allocate_ui_with_layout(
                        Vec2::new(card_w, 76.0),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            Frame::default()
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("本地磁盘 (C:)")
                                                .size(12.0)
                                                .strong()
                                                .color(p.text),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{:.0}%",
                                                    self.live_disk.used_percent
                                                ))
                                                .size(12.0)
                                                .color(p.muted),
                                            );
                                        });
                                    });
                                    ui.add_space(7.0);
                                    draw_bar(
                                        ui,
                                        (self.live_disk.used_percent as f32 / 100.0).clamp(0.0, 1.0),
                                        6.0,
                                        p.primary,
                                        p.border,
                                    );
                                    ui.add_space(7.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} 可用 · 共 {}",
                                            format_bytes(self.live_disk.free_bytes),
                                            format_bytes(self.live_disk.total_bytes)
                                        ))
                                        .size(11.5)
                                        .color(p.muted),
                                    );
                                });
                        },
                    );
                });
    }

    fn render_frameless_top_strip(&self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        let strip_h = 30.0;
        let full_w = ui.available_width();
        let (strip_rect, _) = ui.allocate_exact_size(Vec2::new(full_w, strip_h), Sense::hover());

        let controls_w = 72.0;
        let drag_rect = Rect::from_min_max(
            strip_rect.min,
            Pos2::new(
                (strip_rect.right() - controls_w).max(strip_rect.left()),
                strip_rect.bottom(),
            ),
        );
        let drag_resp = ui.interact(
            drag_rect,
            ui.id().with("top_drag_strip"),
            Sense::click_and_drag(),
        );
        if drag_resp.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if drag_resp.double_clicked() {
            let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
        }

        // Minimize button (SVG)
        let min_rect = Rect::from_min_size(
            Pos2::new(strip_rect.right() - 68.0, strip_rect.top() + 1.0),
            Vec2::new(32.0, 26.0),
        );
        let min_resp = ui.interact(min_rect, ui.id().with("win_min_btn"), Sense::click());
        if min_resp.hovered() {
            ui.painter()
                .rect_filled(min_rect, CornerRadius::same(7), p.hover);
        }
        let min_tint = if min_resp.hovered() { p.text } else { p.muted };
        paint_svg_centered(ui, min_rect, "bytes://win_minus.svg", SVG_MINUS, 14.0, min_tint);
        if min_resp.on_hover_text("最小化").clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }

        // Close button (SVG)
        let close_rect = Rect::from_min_size(
            Pos2::new(strip_rect.right() - 32.0, strip_rect.top() + 1.0),
            Vec2::new(32.0, 26.0),
        );
        let close_resp = ui.interact(close_rect, ui.id().with("win_close_btn"), Sense::click());
        let close_tint = if close_resp.hovered() {
            ui.painter().rect_filled(
                close_rect,
                CornerRadius::same(7),
                Color32::from_rgb(232, 17, 35),
            );
            Color32::WHITE
        } else {
            p.muted
        };
        paint_svg_centered(ui, close_rect, "bytes://win_close.svg", SVG_CLOSE, 14.0, close_tint);
        if close_resp.on_hover_text("关闭").clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn render_clean_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("智能清理").size(20.0).strong().color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if draw_svg_icon_button(
                    ui,
                    "bytes://btn_sys_clean.svg",
                    SVG_HARD_DRIVE,
                    "Windows 系统磁盘清理 (cleanmgr)",
                    false,
                    true,
                    p,
                ) {
                    let _ = Command::new("cleanmgr.exe").args(["/d", "C"]).spawn();
                }
                ui.add_space(6.0);
                if draw_svg_icon_button(
                    ui,
                    "bytes://btn_refresh.svg",
                    SVG_REFRESH,
                    "重新扫描",
                    self.scanning,
                    !self.scanning,
                    p,
                ) {
                    self.mft_index = None;
                    self.trigger_scan(ctx);
                }
            });
        });

        ui.add_space(12.0);

        // Full-canvas centered borderless loading state on initial scan
        let Some(report) = self.scan_report.clone() else {
            draw_centered_loading(ui, "正在扫描 C 盘...", p);
            return;
        };

        Frame::default()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(18, 14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format_bytes(report.total_reclaimable_bytes))
                            .size(24.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(6.0);
                    ui.label(RichText::new("可释放空间").size(12.5).color(p.muted));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        draw_legend_dot(
                            ui,
                            p.review,
                            &format!("确认 {}", format_bytes(report.review_reclaimable_bytes)),
                            p.muted,
                        );
                        ui.add_space(12.0);
                        draw_legend_dot(
                            ui,
                            p.dev,
                            &format!("开发 {}", format_bytes(report.dev_reclaimable_bytes)),
                            p.muted,
                        );
                        ui.add_space(12.0);
                        draw_legend_dot(
                            ui,
                            p.safe,
                            &format!("安全 {}", format_bytes(report.safe_reclaimable_bytes)),
                            p.muted,
                        );
                    });
                });

                ui.add_space(10.0);
                draw_segmented_bar(
                    ui,
                    report.safe_reclaimable_bytes,
                    report.dev_reclaimable_bytes,
                    report.review_reclaimable_bytes,
                    10.0,
                    p,
                );
            });

        self.render_clean_result_banner(ui, p);
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            let filters = [
                (CleanFilter::All, "全部"),
                (CleanFilter::Safe, "安全"),
                (CleanFilter::DevCache, "开发缓存"),
                (CleanFilter::Review, "需确认"),
            ];
            for (f, label) in filters {
                if draw_filter_pill(ui, label, self.filter == f, p) {
                    self.filter = f;
                }
                ui.add_space(4.0);
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("取消全部").size(12.5).color(p.muted))
                            .frame(false),
                    )
                    .clicked()
                {
                    self.selected_ids.clear();
                }
                ui.add_space(10.0);
                if ui
                    .add(
                        egui::Button::new(RichText::new("仅选安全项").size(12.5).color(p.primary))
                            .frame(false),
                    )
                    .clicked()
                {
                    self.selected_ids = crate::scanner::all_safe_ids(&report.items);
                }
            });
        });

        ui.add_space(10.0);

        let items: Vec<_> = report
            .items
            .iter()
            .filter(|it| match self.filter {
                CleanFilter::All => true,
                CleanFilter::Safe => it.category == RiskCategory::Safe,
                CleanFilter::DevCache => it.category == RiskCategory::DevCache,
                CleanFilter::Review => it.category == RiskCategory::Review,
            })
            .collect();

        if items.is_empty() {
            Frame::default()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(32))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("当前分类非常干净").size(14.0).color(p.muted));
                    });
                });
            return;
        }

        let mut protect_to_add: Option<String> = None;

        ScrollArea::vertical()
            .id_salt("clean_list_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::default()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(0, 4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for (idx, item) in items.iter().enumerate() {
                            if idx > 0 {
                                draw_hairline(ui, p.divider);
                            }

                            let locked = item.clean_mode == CleanMode::InspectOnly;
                            let is_checked = !locked && self.selected_ids.contains(&item.id);
                            let is_expanded = self.expanded_ids.contains(&item.id);
                            let (dot_col, tag_text) = if locked { (p.muted, "仅查看") } else { match item.category {
                                RiskCategory::Safe => (p.safe, "安全"),
                                RiskCategory::DevCache => (p.dev, "开发"),
                                RiskCategory::Review => (p.review, "确认"),
                            }};

                            let row_resp = Frame::default()
                                .inner_margin(Margin::symmetric(16, 11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let mut chk = is_checked;
                                        if locked {
                                            ui.allocate_space(Vec2::splat(18.0));
                                        } else if draw_modern_checkbox(ui, &mut chk, p) {
                                            if chk {
                                                self.selected_ids.insert(item.id.clone());
                                            } else {
                                                self.selected_ids.remove(&item.id);
                                            }
                                        }
                                        ui.add_space(6.0);

                                        let (drect, _) = ui
                                            .allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                        ui.painter()
                                            .circle_filled(drect.center(), 3.5, dot_col);
                                        ui.add_space(4.0);

                                        ui.label(RichText::new(&item.name).size(13.5).color(p.text));
                                        ui.add_space(4.0);

                                        Frame::default()
                                            .fill(p.tag_bg)
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(7, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(tag_text)
                                                        .size(11.0)
                                                        .color(p.muted),
                                                );
                                            });

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let (chev_rect, chev_resp) = ui
                                                    .allocate_exact_size(
                                                        Vec2::splat(20.0),
                                                        Sense::click(),
                                                    );
                                                let (uri, svg) = if is_expanded {
                                                    ("bytes://chev_up.svg", SVG_CHEVRON_UP)
                                                } else {
                                                    ("bytes://chev_down.svg", SVG_CHEVRON_DOWN)
                                                };
                                                paint_svg_centered(
                                                    ui,
                                                    chev_rect,
                                                    uri,
                                                    svg,
                                                    15.0,
                                                    if chev_resp.hovered() {
                                                        p.text
                                                    } else {
                                                        p.muted
                                                    },
                                                );
                                                if chev_resp.clicked() {
                                                    if is_expanded {
                                                        self.expanded_ids.remove(&item.id);
                                                    } else {
                                                        self.expanded_ids.insert(item.id.clone());
                                                    }
                                                }

                                                ui.add_space(8.0);
                                                ui.label(
                                                    RichText::new(format_bytes(item.size_bytes))
                                                        .size(13.5)
                                                        .strong()
                                                        .color(p.text),
                                                );
                                            },
                                        );
                                    });
                                })
                                .response;

                            let click_sense = ui.interact(
                                row_resp.rect.shrink2(Vec2::new(42.0, 0.0)),
                                ui.id().with(("row_exp", &item.id)),
                                Sense::click(),
                            );
                            if click_sense.clicked() {
                                if is_expanded {
                                    self.expanded_ids.remove(&item.id);
                                } else {
                                    self.expanded_ids.insert(item.id.clone());
                                }
                            }

                            if is_expanded {
                                Frame::default()
                                    .inner_margin(Margin {
                                        left: 48,
                                        right: 18,
                                        top: 0,
                                        bottom: 12,
                                    })
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        if locked {
                                            ui.label(RichText::new(&item.impact).size(12.0).color(p.muted));
                                        } else if item.matched_paths.iter().all(|mp| mp.cache_kind.is_none()) {
                                            ui.label(RichText::new(&item.description).size(12.0).color(p.muted));
                                            if !item.impact.contains("请手动核对") && !item.impact.contains("请核对整个目录") {
                                                ui.label(RichText::new(&item.impact).size(12.0).color(p.muted));
                                            }
                                        }
                                        for group in item.matched_paths.chunk_by(|a, b| a.cache_kind == b.cache_kind) {
                                            if let Some(kind) = group[0].cache_kind.filter(|kind| *kind != crate::fingerprints::CacheKind::Unknown) {
                                                ui.add_space(6.0);
                                                ui.label(RichText::new(kind.label()).size(12.0).color(p.muted));
                                            }
                                            for mp in group {
                                                ui.horizontal(|ui| {
                                                    let path_w =
                                                        (ui.available_width() - 185.0).max(120.0);
                                                    draw_truncated_path(ui, &mp.path, path_w, p);
                                                    ui.with_layout(
                                                        Layout::right_to_left(Align::Center),
                                                        |ui| {
                                                            if ui
                                                                .add(
                                                                    egui::Button::new(
                                                                        RichText::new("保护")
                                                                            .size(12.0)
                                                                            .color(p.muted),
                                                                    )
                                                                    .frame(false),
                                                                )
                                                                .clicked()
                                                            {
                                                                protect_to_add = Some(mp.path.clone());
                                                            }
                                                            ui.add_space(8.0);
                                                            if ui
                                                                .add(
                                                                    egui::Button::new(
                                                                        RichText::new("定位")
                                                                            .size(12.0)
                                                                            .color(p.primary),
                                                                    )
                                                                    .frame(false),
                                                                )
                                                                .clicked()
                                                            {
                                                                let _ = Command::new("explorer.exe")
                                                                    .arg(&mp.path)
                                                                    .spawn();
                                                            }
                                                            ui.add_space(10.0);
                                                            ui.label(
                                                                RichText::new(format_bytes(
                                                                    mp.size_bytes,
                                                                ))
                                                                .size(12.0)
                                                                .color(p.muted),
                                                            );
                                                        },
                                                    );
                                                });
                                                ui.add_space(2.0);
                                            }
                                        }
                                    });
                            }
                        }
                    });
            });

        if let Some(path) = protect_to_add {
            self.add_protected_and_refresh(ctx, &path);
        }
    }

    fn render_clean_result_banner(&mut self, ui: &mut egui::Ui, p: Palette) {
        let mut close = false;
        if let Some(res) = &self.clean_result {
            ui.add_space(10.0);
            Frame::default()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.primary))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let title = if res.dry_run {
                            format!("预演完成 · 预计释放 {}", format_bytes(res.total_freed_bytes))
                        } else {
                            format!(
                                "清理完成 · 释放 {}（当前可用 {}）",
                                format_bytes(res.total_freed_bytes),
                                format_bytes(res.disk_after.free_bytes)
                            )
                        };
                        ui.label(RichText::new(title).size(13.5).strong().color(p.primary));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("关闭").size(12.0).color(p.muted))
                                        .frame(false),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    ScrollArea::vertical()
                        .id_salt("clean_res_scroll")
                        .max_height(96.0)
                        .show(ui, |ui| {
                            for r in &res.results {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.add_space(6.0);
                                    let msg_color = match r.status.as_str() {
                                        "cleaned" => p.safe,
                                        "blocked" | "skipped" | "partial" => p.review,
                                        _ => p.text,
                                    };
                                    let max_msg_w = (ui.available_width() * 0.45).clamp(120.0, 300.0);
                                    let natural_w = ui.fonts(|f| {
                                        f.layout_no_wrap(
                                            r.message.clone(),
                                            egui::FontId::proportional(11.5),
                                            msg_color,
                                        )
                                        .size()
                                        .x
                                    });
                                    let msg_w = (natural_w + 4.0).min(max_msg_w);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(msg_w, 18.0),
                                        Layout::right_to_left(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&r.message)
                                                        .size(11.5)
                                                        .color(msg_color),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&r.message);
                                        },
                                    );
                                    ui.add_space(12.0);
                                    let pw = ui.available_width().max(80.0);
                                    draw_truncated_path(ui, &r.path, pw, p);
                                });
                            }
                        });
                });
        }
        if close {
            self.clean_result = None;
        }
    }

    fn render_top_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("存储空间排名").size(20.0).strong().color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if draw_svg_icon_button(
                    ui,
                    "bytes://btn_refresh.svg",
                    SVG_REFRESH,
                    "重新扫描",
                    self.loading_top,
                    !self.loading_top,
                    p,
                ) {
                    self.trigger_top_scan(ctx);
                }
            });
        });

        ui.add_space(12.0);

        if self.loading_top || self.mft_loading {
            draw_centered_loading(ui, "正在统计 C 盘存储空间...", p);
            return;
        }

        let Some(report) = self.top_report.clone() else {
            return;
        };
        let max_bytes = report.entries.first().map(|e| e.size_bytes.max(1)).unwrap_or(1);
        let mut protect_to_add: Option<String> = None;

        ScrollArea::vertical()
            .id_salt("top_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::default()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(0, 4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for (idx, e) in report.entries.iter().enumerate() {
                            if idx > 0 {
                                draw_hairline(ui, p.divider);
                            }
                            let short_name = Path::new(&e.path)
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_else(|| e.path.clone());
                            let ratio = (e.size_bytes as f32 / max_bytes as f32).clamp(0.03, 1.0);

                            Frame::default()
                                .inner_margin(Margin::symmetric(18, 12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&short_name).size(14.0).strong().color(p.text),
                                        );
                                        ui.add_space(6.0);
                                        let pw = (ui.available_width() - 90.0).max(100.0);
                                        draw_truncated_path(ui, &e.path, pw, p);
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new(format_bytes(e.size_bytes))
                                                    .size(14.0)
                                                    .strong()
                                                    .color(p.text),
                                            );
                                        });
                                    });
                                    ui.add_space(6.0);
                                    ui.horizontal(|ui| {
                                        let bar_w = (ui.available_width() - 96.0).max(80.0);
                                        ui.allocate_ui(Vec2::new(bar_w, 8.0), |ui| {
                                            draw_bar(ui, ratio, 6.0, p.primary, p.border);
                                        });
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("保护").size(12.0).color(p.muted),
                                                    )
                                                    .frame(false),
                                                )
                                                .clicked()
                                            {
                                                protect_to_add = Some(e.path.clone());
                                            }
                                            ui.add_space(8.0);
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("打开").size(12.0).color(p.primary),
                                                    )
                                                    .frame(false),
                                                )
                                                .clicked()
                                            {
                                                let _ = Command::new("explorer.exe").arg(&e.path).spawn();
                                            }
                                        });
                                    });
                                });
                        }
                    });
            });

        if let Some(path) = protect_to_add {
            self.add_protected_and_refresh(ctx, &path);
        }
    }

    fn render_large_files_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("大文件").size(20.0).strong().color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if draw_svg_icon_button(
                    ui,
                    "bytes://btn_refresh.svg",
                    SVG_REFRESH,
                    "重新扫描",
                    self.loading_large,
                    !self.loading_large,
                    p,
                ) {
                    self.trigger_large_scan(ctx);
                }
            });
        });

        ui.add_space(12.0);

        if self.loading_large {
            draw_centered_loading(ui, "正在扫描大文件...", p);
            return;
        }

        let Some(report) = self.large_report.clone() else {
            return;
        };

        if report.entries.is_empty() {
            Frame::default()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(32))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("未发现大于 100 MB 的用户大文件").color(p.muted));
                    });
                });
            return;
        }

        let mut single_trash: Option<(String, u64, crate::guard::Stamp)> = None;

        ScrollArea::vertical()
            .id_salt("large_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::default()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(0, 4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for (idx, f) in report.entries.iter().enumerate() {
                            if idx > 0 {
                                draw_hairline(ui, p.divider);
                            }
                            Frame::default()
                                .inner_margin(Margin::symmetric(18, 12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let name_w = (ui.available_width() - 265.0).max(120.0);
                                        draw_truncated_title(ui, &f.name, name_w, p);

                                        Frame::default()
                                            .fill(p.tag_bg)
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(7, 2))
                                            .show(ui, |ui| {
                                                ui.label(RichText::new(&f.kind).size(11.0).color(p.muted));
                                            });
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("移入回收站")
                                                            .size(12.0)
                                                            .color(p.danger),
                                                    )
                                                    .frame(false),
                                                )
                                                .clicked()
                                            {
                                                single_trash = Some((f.path.clone(), f.size_bytes, f.stamp));
                                            }
                                            ui.add_space(10.0);
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("定位")
                                                            .size(12.0)
                                                            .color(p.primary),
                                                    )
                                                    .frame(false),
                                                )
                                                .clicked()
                                            {
                                                let _ = Command::new("explorer.exe")
                                                    .args(["/select,", &f.path])
                                                    .spawn();
                                            }
                                            ui.add_space(12.0);
                                            ui.label(
                                                RichText::new(format_bytes(f.size_bytes))
                                                    .size(14.0)
                                                    .strong()
                                                    .color(p.text),
                                            );
                                        });
                                    });
                                    ui.add_space(3.0);
                                    let pw = ui.available_width().max(120.0);
                                    draw_truncated_path(ui, &f.path, pw, p);
                                });
                        }
                    });
            });

        if let Some((path, bytes, stamp)) = single_trash {
            self.pending_confirm = Some(PendingConfirm {
                strategy: CleanStrategy::RecycleBin,
                targets: vec![CleanTarget {
                    stamp: Some(stamp),
                    directory: false,
                    duplicate: None,
                    rule_id: "large-file".to_string(),
                    path,
                    clean_mode: CleanMode::RemoveDir,
                }],
                count: 1,
                total_bytes: bytes,
                has_review: true,
                from_page: NavPage::LargeFiles,
            });
        }
    }

    fn render_duplicates_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("重复文件").size(20.0).strong().color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if draw_svg_icon_button(
                    ui,
                    "bytes://btn_refresh.svg",
                    SVG_REFRESH,
                    "重新扫描",
                    self.loading_dup,
                    !self.loading_dup,
                    p,
                ) {
                    self.trigger_dup_scan(ctx);
                }
            });
        });

        ui.add_space(12.0);

        if self.loading_dup {
            draw_centered_loading(ui, "正在执行 BLAKE3 查重...", p);
            return;
        }

        let Some(report) = self.dup_report.clone() else {
            return;
        };

        Frame::default()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(18, 14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format_bytes(report.total_wasted_bytes))
                            .size(22.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("{} 组重复副本可省空间", report.groups.len()))
                            .size(12.5)
                            .color(p.muted),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (targets, sel_bytes) = self.collect_selected_dup_targets(&report);
                        let enabled = !targets.is_empty() && !self.cleaning;
                        if ui
                            .add_enabled_ui(enabled, |ui| {
                                draw_primary_button(
                                    ui,
                                    &format!("清理选中 ({})", format_bytes(sel_bytes)),
                                    150.0,
                                    p,
                                )
                            })
                            .inner
                        {
                            self.pending_confirm = Some(PendingConfirm {
                                strategy: CleanStrategy::RecycleBin,
                                count: targets.len(),
                                targets,
                                total_bytes: sel_bytes,
                                has_review: false,
                                from_page: NavPage::Duplicates,
                            });
                        }
                    });
                });
            });

        ui.add_space(12.0);

        if report.groups.is_empty() {
            Frame::default()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(32))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("用户目录下未发现重复文件").color(p.muted));
                    });
                });
            return;
        }

        ScrollArea::vertical()
            .id_salt("dup_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for g in &report.groups {
                    Frame::default()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::symmetric(16, 12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let name = g
                                    .paths
                                    .first()
                                    .and_then(|s| Path::new(s).file_name())
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_else(|| g.hash_short.clone());
                                ui.label(RichText::new(name).size(14.0).strong().color(p.text));
                                ui.add_space(6.0);
                                Frame::default()
                                    .fill(p.tag_bg)
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(7, 2))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!("{} 份相同", g.paths.len()))
                                                .size(11.0)
                                                .color(p.muted),
                                        );
                                    });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("单份 {}", format_bytes(g.file_size)))
                                            .size(13.0)
                                            .strong()
                                            .color(p.primary),
                                    );
                                });
                            });
                            ui.add_space(8.0);

                            let sel_in_group = g
                                .paths
                                .iter()
                                .filter(|p_str| self.selected_dup_paths.contains(*p_str))
                                .count();

                            for path in &g.paths {
                                ui.horizontal(|ui| {
                                    let mut chk = self.selected_dup_paths.contains(path);
                                    if draw_modern_checkbox(ui, &mut chk, p) {
                                        if chk {
                                            if sel_in_group + 1 < g.paths.len() {
                                                self.selected_dup_paths.insert(path.clone());
                                            } else {
                                                self.notice = Some((
                                                    "安全保护：每组重复文件至少保留 1 份副本"
                                                        .to_string(),
                                                    true,
                                                ));
                                            }
                                        } else {
                                            self.selected_dup_paths.remove(path);
                                        }
                                    }
                                    ui.add_space(6.0);
                                    let path_w = (ui.available_width() - 48.0).max(120.0);
                                    draw_truncated_path(ui, path, path_w, p);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("定位")
                                                        .size(12.0)
                                                        .color(p.primary),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            let _ = Command::new("explorer.exe")
                                                .args(["/select,", path])
                                                .spawn();
                                        }
                                    });
                                });
                                ui.add_space(3.0);
                            }
                        });
                    ui.add_space(8.0);
                }
            });
    }

    fn collect_selected_dup_targets(&self, report: &DuplicatesReport) -> (Vec<CleanTarget>, u64) {
        let mut targets = Vec::new();
        let mut bytes = 0u64;
        for g in &report.groups {
            let mut chosen = Vec::new();
            for p in &g.paths {
                if self.selected_dup_paths.contains(p) {
                    chosen.push(p.clone());
                }
            }
            if chosen.len() >= g.paths.len() {
                chosen.pop();
            }
            let Some(survivor) = g.paths.iter().find(|p| !chosen.contains(p)) else { continue };
            for p in chosen {
                bytes = bytes.saturating_add(g.file_size);
                targets.push(CleanTarget {
                    stamp: g.stamps.get(&p).copied(),
                    directory: false,
                    duplicate: Some(crate::cleaner::CopyProof {
                        survivor: survivor.clone(),
                        digest: g.digest,
                    }),
                    rule_id: format!("dup-{}", g.hash_short),
                    path: p,
                    clean_mode: CleanMode::RemoveDir,
                });
            }
        }
        (targets, bytes)
    }

    fn render_protected_page(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        ui.label(RichText::new("保护名单").size(20.0).strong().color(p.text));
        ui.add_space(12.0);

        Frame::default()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let input_w = (ui.available_width() - 208.0).max(180.0);
                    let resp = ui.add_sized(
                        [input_w, 34.0],
                        egui::TextEdit::singleline(&mut self.new_protected_input)
                            .hint_text("输入或粘贴要保护的文件夹路径...")
                            .margin(Margin::symmetric(10, 8)),
                    );
                    let enter_pressed =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    ui.add_space(4.0);
                    let browse_lbl = if self.picking_folder { "打开中..." } else { "浏览..." };
                    if ui
                        .add_enabled_ui(!self.picking_folder, |ui| {
                            draw_secondary_button(ui, browse_lbl, 82.0, p)
                        })
                        .inner
                    {
                        self.trigger_folder_picker(ctx);
                    }

                    ui.add_space(4.0);
                    if draw_primary_button(ui, "添加保护", 96.0, p) || enter_pressed {
                        let path = self.new_protected_input.clone();
                        self.add_protected_and_refresh(ctx, &path);
                    }
                });
            });

        ui.add_space(16.0);

        ScrollArea::vertical()
            .id_salt("prot_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(RichText::new("自定义保护目录").size(13.0).strong().color(p.muted));
                ui.add_space(8.0);

                let mut to_remove: Option<String> = None;
                Frame::default()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(0, 4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if self.user_protected.is_empty() {
                            Frame::default().inner_margin(Margin::same(18)).show(ui, |ui| {
                                ui.label(
                                    RichText::new("暂无自定义目录，可在上方添加或点「浏览...」选择")
                                        .size(12.5)
                                        .color(p.muted),
                                );
                            });
                        } else {
                            for (idx, path) in self.user_protected.iter().enumerate() {
                                if idx > 0 {
                                    draw_hairline(ui, p.divider);
                                }
                                Frame::default()
                                    .inner_margin(Margin::symmetric(16, 11))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let pw = (ui.available_width() - 52.0).max(120.0);
                                            draw_truncated_path(ui, path, pw, p);
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new("移除")
                                                                .size(12.0)
                                                                .color(p.danger),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .clicked()
                                                {
                                                    to_remove = Some(path.clone());
                                                }
                                            });
                                        });
                                    });
                            }
                        }
                    });

                if let Some(rem) = to_remove {
                    self.remove_protected_and_refresh(ctx, &rem);
                }

                ui.add_space(18.0);

                ui.label(RichText::new("内置系统红线").size(13.0).strong().color(p.muted));
                ui.add_space(8.0);
                Frame::default()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(16))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if let Some(report) = &self.scan_report {
                            egui::Grid::new("builtin_prot_grid")
                                .num_columns(2)
                                .spacing([24.0, 8.0])
                                .show(ui, |ui| {
                                    for (i, path) in report.protected_paths.iter().enumerate() {
                                        ui.label(
                                            RichText::new(path).monospace().size(12.0).color(p.muted),
                                        );
                                        if i % 2 == 1 {
                                            ui.end_row();
                                        }
                                    }
                                });
                        }
                    });
            });
    }

    /// Clean action bar contents (rendered inside exact bottom-right footer rect).
    fn render_clean_footer_contents(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: Palette) {
        let (targets, sel_count, sel_bytes, has_review) =
            self.collect_selected_clean_targets();
        ui.horizontal_centered(|ui| {
            if self.cleaning {
                ui.spinner();
                ui.add_space(4.0);
            }
            ui.label(
                RichText::new(format!("已选 {} 项", sel_count))
                    .size(13.5)
                    .color(p.muted),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format_bytes(sel_bytes))
                    .size(16.0)
                    .strong()
                    .color(p.primary),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let enabled = sel_count > 0 && !self.cleaning && !self.scanning;

                if ui
                    .add_enabled_ui(enabled, |ui| {
                        draw_primary_button(ui, "移入回收站", 114.0, p)
                    })
                    .inner
                {
                    self.pending_confirm = Some(PendingConfirm {
                        strategy: CleanStrategy::RecycleBin,
                        targets: targets.clone(),
                        count: sel_count,
                        total_bytes: sel_bytes,
                        has_review,
                        from_page: NavPage::Clean,
                    });
                }

                ui.add_space(8.0);

                if ui
                    .add_enabled_ui(enabled, |ui| draw_danger_button(ui, "彻底删除", 92.0, p))
                    .inner
                {
                    self.pending_confirm = Some(PendingConfirm {
                        strategy: CleanStrategy::Permanent,
                        targets: targets.clone(),
                        count: sel_count,
                        total_bytes: sel_bytes,
                        has_review,
                        from_page: NavPage::Clean,
                    });
                }

                ui.add_space(8.0);

                if ui
                    .add_enabled_ui(enabled, |ui| draw_ghost_button(ui, "预演", 52.0, p))
                    .inner
                {
                    self.trigger_clean_targets(
                        ctx,
                        targets,
                        CleanStrategy::RecycleBin,
                        true,
                        NavPage::Clean,
                    );
                }
            });
        });
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context, p: Palette) {
        let mut execute_now: Option<(Vec<CleanTarget>, CleanStrategy, NavPage)> = None;
        let mut cancel = false;

        if let Some(pending) = &self.pending_confirm {
            egui::Window::new("确认清理")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .fixed_size([400.0, 175.0])
                .frame(
                    Frame::default()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::same(20)),
                )
                .show(ctx, |ui| {
                    let mode_title = match pending.strategy {
                        CleanStrategy::RecycleBin => "移入回收站（可恢复）",
                        CleanStrategy::Permanent => "彻底删除（不可恢复）",
                    };
                    ui.label(RichText::new(mode_title).size(16.0).strong().color(p.text));
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "共 {} 项，预计释放 {}",
                            pending.count,
                            format_bytes(pending.total_bytes)
                        ))
                        .size(13.5)
                        .color(p.muted),
                    );
                    if pending.has_review {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("包含【需确认】项目，请确认不含未备份数据")
                                .size(12.5)
                                .color(p.review),
                        );
                    }
                    ui.add_space(18.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let ok_clicked = match pending.strategy {
                                CleanStrategy::RecycleBin => {
                                    draw_primary_button(ui, "确认移入回收站", 128.0, p)
                                }
                                CleanStrategy::Permanent => {
                                    draw_solid_danger_button(ui, "确认彻底删除", 118.0, p)
                                }
                            };
                            if ok_clicked {
                                execute_now = Some((
                                    pending.targets.clone(),
                                    pending.strategy.clone(),
                                    pending.from_page,
                                ));
                            }
                            ui.add_space(8.0);
                            if draw_secondary_button(ui, "取消", 76.0, p) {
                                cancel = true;
                            }
                        });
                    });
                });
        }

        if let Some((targets, s, page)) = execute_now {
            self.pending_confirm = None;
            self.trigger_clean_targets(ctx, targets, s, false, page);
        } else if cancel {
            self.pending_confirm = None;
        }
    }
}

impl eframe::App for CleanerApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_messages(ctx);
        self.refresh_live_stats(ctx);
        if self.scanning
            || self.mft_loading
            || self.loading_top
            || self.loading_large
            || self.loading_dup
            || self.cleaning
        {
            ctx.request_repaint_after(Duration::from_millis(40));
        }
        let p = Palette::of(self.dark_mode);

        handle_frameless_resize(ctx);

        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        let win_r = if is_max { 0 } else { WIN_RADIUS };
        let has_footer = self.page == NavPage::Clean && self.scan_report.is_some();

        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show(ctx, |ui| {
                let screen = ui.max_rect();
                let sidebar_w = 214.0_f32;
                let footer_h = 58.0_f32;

                let left_rect = Rect::from_min_max(
                    screen.min,
                    Pos2::new((screen.left() + sidebar_w).min(screen.right()), screen.bottom()),
                );
                let right_top_bottom = if has_footer {
                    (screen.bottom() - footer_h).max(screen.top())
                } else {
                    screen.bottom()
                };
                let right_main_rect = Rect::from_min_max(
                    Pos2::new(left_rect.right(), screen.top()),
                    Pos2::new(screen.right(), right_top_bottom),
                );
                let footer_rect = Rect::from_min_max(
                    Pos2::new(left_rect.right(), right_top_bottom),
                    screen.max,
                );

                // 1. Paint exact, mathematically identical 4-corner rounded shell FIRST on the same UI layer
                let painter = ui.painter();
                painter.rect_filled(
                    left_rect,
                    CornerRadius {
                        nw: win_r,
                        sw: win_r,
                        ne: 0,
                        se: 0,
                    },
                    p.sidebar,
                );
                painter.rect_filled(
                    right_main_rect,
                    CornerRadius {
                        nw: 0,
                        sw: 0,
                        ne: win_r,
                        se: if has_footer { 0 } else { win_r },
                    },
                    p.bg,
                );
                if has_footer {
                    painter.rect_filled(
                        footer_rect,
                        CornerRadius {
                            nw: 0,
                            sw: 0,
                            ne: 0,
                            se: win_r,
                        },
                        p.surface,
                    );
                    painter.line_segment(
                        [footer_rect.left_top(), footer_rect.right_top()],
                        Stroke::new(1.0_f32, p.sep),
                    );
                }
                painter.line_segment(
                    [left_rect.right_top(), left_rect.right_bottom()],
                    Stroke::new(1.0_f32, p.sep),
                );

                // 2. Sidebar UI strictly clipped inside left_rect
                let left_inner = Rect::from_min_max(
                    Pos2::new(left_rect.left() + 16.0, left_rect.top() + 16.0),
                    Pos2::new(left_rect.right() - 16.0, left_rect.bottom() - 12.0),
                );
                ui.allocate_new_ui(
                    egui::UiBuilder::new()
                        .max_rect(left_inner)
                        .layout(Layout::top_down(Align::LEFT)),
                    |ui| {
                        ui.set_clip_rect(left_rect);
                        self.render_sidebar_contents(ctx, ui, p);
                    },
                );

                // 3. Right main content strictly clipped inside right_main_rect
                let right_inner = Rect::from_min_max(
                    Pos2::new(right_main_rect.left() + 24.0, right_main_rect.top() + 8.0),
                    Pos2::new(right_main_rect.right() - 16.0, right_main_rect.bottom() - 12.0),
                );
                ui.allocate_new_ui(
                    egui::UiBuilder::new()
                        .max_rect(right_inner)
                        .layout(Layout::top_down(Align::LEFT)),
                    |ui| {
                        ui.set_clip_rect(right_main_rect);
                        self.render_frameless_top_strip(ctx, ui, p);
                        ui.add_space(4.0);

                        let mut clear_notice = false;
                        if let Some((msg, is_err)) = &self.notice {
                            let accent = if *is_err { p.danger } else { p.primary };
                            Frame::default()
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0_f32, accent))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(14, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(msg).size(12.5).color(accent));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            let (cr, resp) = ui.allocate_exact_size(
                                                Vec2::splat(16.0),
                                                Sense::click(),
                                            );
                                            paint_svg_centered(
                                                ui,
                                                cr,
                                                "bytes://notice_close.svg",
                                                SVG_CLOSE,
                                                12.0,
                                                p.muted,
                                            );
                                            if resp.clicked() {
                                                clear_notice = true;
                                            }
                                        });
                                    });
                                });
                            ui.add_space(10.0);
                        }
                        if clear_notice {
                            self.notice = None;
                        }

                        match self.page {
                            NavPage::Clean => self.render_clean_page(ctx, ui, p),
                            NavPage::TopDirs => self.render_top_page(ctx, ui, p),
                            NavPage::LargeFiles => self.render_large_files_page(ctx, ui, p),
                            NavPage::Duplicates => self.render_duplicates_page(ctx, ui, p),
                            NavPage::Protected => self.render_protected_page(ctx, ui, p),
                        }
                    },
                );

                // 4. Clean footer bar strictly inside footer_rect
                if has_footer {
                    let footer_inner = Rect::from_min_max(
                        Pos2::new(footer_rect.left() + 24.0, footer_rect.top()),
                        Pos2::new(footer_rect.right() - 24.0, footer_rect.bottom()),
                    );
                    ui.allocate_new_ui(
                        egui::UiBuilder::new()
                            .max_rect(footer_inner)
                            .layout(Layout::left_to_right(Align::Center)),
                        |ui| {
                            ui.set_clip_rect(footer_rect);
                            self.render_clean_footer_contents(ctx, ui, p);
                        },
                    );
                }
            });

        self.render_confirm_modal(ctx, p);

        // Crisp 1px rounded outer border around the transparent frameless window
        if win_r > 0 {
            let screen = ctx.screen_rect();
            ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("window_rounded_border"),
            ))
            .rect_stroke(
                screen,
                CornerRadius::same(win_r),
                Stroke::new(1.0_f32, p.sep),
                StrokeKind::Inside,
            );
        }
    }
}

fn handle_frameless_resize(ctx: &egui::Context) {
    let screen = ctx.screen_rect();
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let edge = 5.0;
    let left = pos.x <= screen.left() + edge;
    let right = pos.x >= screen.right() - edge;
    let top = pos.y <= screen.top() + edge;
    let bottom = pos.y >= screen.bottom() - edge;

    let dir = match (left, right, top, bottom) {
        (true, _, true, _) => Some((ResizeDirection::NorthWest, CursorIcon::ResizeNwSe)),
        (_, true, true, _) => Some((ResizeDirection::NorthEast, CursorIcon::ResizeNeSw)),
        (true, _, _, true) => Some((ResizeDirection::SouthWest, CursorIcon::ResizeNeSw)),
        (_, true, _, true) => Some((ResizeDirection::SouthEast, CursorIcon::ResizeNwSe)),
        (true, _, _, _) => Some((ResizeDirection::West, CursorIcon::ResizeHorizontal)),
        (_, true, _, _) => Some((ResizeDirection::East, CursorIcon::ResizeHorizontal)),
        (_, _, true, _) => Some((ResizeDirection::North, CursorIcon::ResizeVertical)),
        (_, _, _, true) => Some((ResizeDirection::South, CursorIcon::ResizeVertical)),
        _ => None,
    };

    if let Some((resize_dir, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(resize_dir));
        }
    }
}

/// Strictly left-aligned truncated monospace path label with automatic ellipsis and hover tooltip.
fn draw_truncated_path(ui: &mut egui::Ui, path: &str, max_width: f32, p: Palette) {
    ui.allocate_ui_with_layout(
        Vec2::new(max_width, 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add(
                egui::Label::new(RichText::new(path).monospace().size(12.0).color(p.muted))
                    .truncate(),
            )
            .on_hover_text(path);
        },
    );
}

/// Strictly left-aligned truncated title label with hover tooltip.
fn draw_truncated_title(ui: &mut egui::Ui, title: &str, max_width: f32, p: Palette) {
    ui.allocate_ui_with_layout(
        Vec2::new(max_width, 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add(
                egui::Label::new(RichText::new(title).size(13.5).strong().color(p.text))
                    .truncate(),
            )
            .on_hover_text(title);
        },
    );
}

/// Borderless, transparent-background centered loading state directly on the main canvas.
fn draw_centered_loading(ui: &mut egui::Ui, text: &str, p: Palette) {
    let avail = ui.available_size();
    let top_pad = ((avail.y - 72.0) * 0.45).max(32.0);
    ui.add_space(top_pad);
    ui.vertical_centered(|ui| {
        ui.add(egui::Spinner::new().size(30.0).color(p.primary));
        ui.add_space(12.0);
        ui.label(RichText::new(text).size(13.5).color(p.muted));
    });
}

fn draw_ghost_button(ui: &mut egui::Ui, label: &str, width: f32, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    if resp.hovered() && ui.is_enabled() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), p.hover);
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(13.0),
        if ui.is_enabled() { p.muted } else { p.border },
    );
    resp.clicked()
}

fn draw_icon_theme(ui: &mut egui::Ui, dark_mode: bool, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), p.hover);
    }
    let tint = if resp.hovered() { p.text } else { p.muted };
    let (uri, bytes, tip) = if dark_mode {
        ("bytes://theme_sun.svg", SVG_SUN, "切换浅色模式")
    } else {
        ("bytes://theme_moon.svg", SVG_MOON, "切换深色模式")
    };
    paint_svg_centered(ui, rect, uri, bytes, 16.0, tint);
    resp.on_hover_text(tip).clicked()
}

fn draw_svg_icon_button(
    ui: &mut egui::Ui,
    uri: &'static str,
    bytes: &'static [u8],
    tooltip: &str,
    loading: bool,
    enabled: bool,
    p: Palette,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::splat(32.0),
        if enabled { Sense::click() } else { Sense::hover() },
    );
    let fill = if resp.hovered() && enabled {
        p.hover
    } else {
        p.surface
    };
    let border_col = if resp.hovered() && enabled {
        p.primary
    } else {
        p.border
    };
    let radius = CornerRadius::same(9);
    ui.painter().rect_filled(rect, radius, fill);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, border_col),
        StrokeKind::Inside,
    );

    if loading {
        ui.put(rect.shrink(7.0), egui::Spinner::new().size(15.0));
        return false;
    }

    let tint = if resp.hovered() && enabled {
        p.primary
    } else {
        p.text
    };
    paint_svg_centered(ui, rect, uri, bytes, 16.0, tint);
    resp.on_hover_text(tooltip).clicked()
}

fn draw_modern_checkbox(ui: &mut egui::Ui, checked: &mut bool, p: Palette) -> bool {
    let size = Vec2::splat(18.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let mut changed = false;
    if resp.clicked() {
        *checked = !*checked;
        changed = true;
    }

    let painter = ui.painter();
    let radius = CornerRadius::same(5);
    if *checked {
        painter.rect_filled(rect, radius, p.primary);
        paint_svg_centered(ui, rect, "bytes://chk_tick.svg", SVG_CHECK, 12.5, Color32::WHITE);
    } else {
        painter.rect_filled(rect, radius, p.checkbox_bg);
        let border_col = if resp.hovered() {
            p.primary
        } else {
            p.checkbox_border
        };
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.5_f32, border_col),
            StrokeKind::Inside,
        );
    }
    changed
}

fn draw_nav_item(
    ui: &mut egui::Ui,
    label: &str,
    icon_uri: &'static str,
    icon_bytes: &'static [u8],
    active: bool,
    p: Palette,
) -> bool {
    let desired = Vec2::new(ui.available_width(), 38.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if active {
        p.nav_active_bg
    } else if resp.hovered() {
        p.hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, CornerRadius::same(10), bg);

    let fg = if active { p.primary } else { p.text };
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.left() + 21.0, rect.center().y),
        Vec2::splat(16.0),
    );
    paint_svg_centered(ui, icon_rect, icon_uri, icon_bytes, 16.0, fg);

    ui.painter().text(
        Pos2::new(rect.left() + 38.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(13.5),
        fg,
    );
    resp.clicked()
}

fn draw_filter_pill(ui: &mut egui::Ui, label: &str, active: bool, p: Palette) -> bool {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), egui::FontId::proportional(12.5), p.text);
    let size = Vec2::new(galley.size().x + 26.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let radius = CornerRadius::same(14);
    if active {
        ui.painter().rect_filled(rect, radius, p.pill_active_bg);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            egui::FontId::proportional(12.5),
            p.pill_active_text,
        );
    } else {
        let fill = if resp.hovered() { p.hover } else { p.surface };
        ui.painter().rect_filled(rect, radius, fill);
        ui.painter().rect_stroke(
            rect,
            radius,
            Stroke::new(1.0_f32, p.border),
            StrokeKind::Inside,
        );
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            egui::FontId::proportional(12.5),
            p.text,
        );
    }
    resp.clicked()
}

fn draw_primary_button(ui: &mut egui::Ui, label: &str, width: f32, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    let fill = if !ui.is_enabled() {
        p.border
    } else if resp.hovered() {
        Color32::from_rgb(
            p.primary.r().saturating_sub(15),
            p.primary.g().saturating_sub(15),
            p.primary.b().saturating_sub(10),
        )
    } else {
        p.primary
    };
    ui.painter().rect_filled(rect, CornerRadius::same(10), fill);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(13.0),
        if ui.is_enabled() { Color32::WHITE } else { p.muted },
    );
    resp.clicked()
}

fn draw_secondary_button(ui: &mut egui::Ui, label: &str, width: f32, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    let fill = if resp.hovered() && ui.is_enabled() {
        p.hover
    } else {
        p.surface
    };
    let radius = CornerRadius::same(10);
    ui.painter().rect_filled(rect, radius, fill);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, p.border),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(12.5),
        if ui.is_enabled() { p.text } else { p.muted },
    );
    resp.clicked()
}

fn draw_danger_button(ui: &mut egui::Ui, label: &str, width: f32, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    let fill = if resp.hovered() && ui.is_enabled() {
        p.hover
    } else {
        p.surface
    };
    let radius = CornerRadius::same(10);
    ui.painter().rect_filled(rect, radius, fill);
    ui.painter().rect_stroke(
        rect,
        radius,
        Stroke::new(1.0_f32, p.border),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(12.5),
        if ui.is_enabled() { p.danger } else { p.muted },
    );
    resp.clicked()
}

fn draw_solid_danger_button(ui: &mut egui::Ui, label: &str, width: f32, p: Palette) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), p.danger);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(13.0),
        Color32::WHITE,
    );
    resp.clicked()
}

fn draw_bar(ui: &mut egui::Ui, ratio: f32, height: f32, fill: Color32, track: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let radius = CornerRadius::same((height / 2.0) as u8);
    ui.painter().rect_filled(rect, radius, track);
    let w = (rect.width() * ratio.clamp(0.0, 1.0)).max(if ratio > 0.0 { height } else { 0.0 });
    if w > 0.0 {
        let fg = Rect::from_min_size(rect.min, Vec2::new(w, height));
        ui.painter().rect_filled(fg, radius, fill);
    }
}

fn draw_segmented_bar(
    ui: &mut egui::Ui,
    safe_b: u64,
    dev_b: u64,
    review_b: u64,
    height: f32,
    p: Palette,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let radius = CornerRadius::same((height / 2.0) as u8);
    ui.painter().rect_filled(rect, radius, p.border);
    let total = (safe_b + dev_b + review_b) as f32;
    if total <= 0.0 {
        return;
    }
    let gap = 2.0;
    let mut x = rect.left();
    let segments = [(safe_b, p.safe), (dev_b, p.dev), (review_b, p.review)];
    for (bytes, col) in segments {
        if bytes == 0 {
            continue;
        }
        let mut w = (bytes as f32 / total) * rect.width();
        if w < 6.0 {
            w = 6.0;
        }
        let end_x = (x + w).min(rect.right());
        if end_x > x {
            let seg = Rect::from_min_max(Pos2::new(x, rect.top()), Pos2::new(end_x, rect.bottom()));
            ui.painter().rect_filled(seg, CornerRadius::same(4), col);
        }
        x = end_x + gap;
    }
}

fn draw_legend_dot(ui: &mut egui::Ui, col: Color32, text: &str, text_col: Color32) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(text).size(12.0).color(text_col));
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.5, col);
    });
}

fn draw_hairline(ui: &mut egui::Ui, col: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, col);
}

#[repr(C)]
#[allow(non_snake_case)]
struct BROWSEINFOW {
    hwndOwner: *mut std::ffi::c_void,
    pidlRoot: *mut std::ffi::c_void,
    pszDisplayName: *mut u16,
    lpszTitle: *const u16,
    ulFlags: u32,
    lpfn: *mut std::ffi::c_void,
    lParam: isize,
    iImage: i32,
}

#[link(name = "shell32")]
extern "system" {
    fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut std::ffi::c_void;
    fn SHGetPathFromIDListW(pidl: *const std::ffi::c_void, pszPath: *mut u16) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut std::ffi::c_void, dwCoInit: u32) -> i32;
    fn CoTaskMemFree(pv: *mut std::ffi::c_void);
}

fn pick_folder_windows() -> Option<String> {
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0040;

    unsafe {
        let _ = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
        let title: Vec<u16> = "选择要加入保护名单的文件夹\0".encode_utf16().collect();
        let mut display = [0u16; 260];
        let mut bi = BROWSEINFOW {
            hwndOwner: std::ptr::null_mut(),
            pidlRoot: std::ptr::null_mut(),
            pszDisplayName: display.as_mut_ptr(),
            lpszTitle: title.as_ptr(),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
            lpfn: std::ptr::null_mut(),
            lParam: 0,
            iImage: 0,
        };
        let pidl = SHBrowseForFolderW(&mut bi as *mut BROWSEINFOW);
        if pidl.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 1024];
        let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok == 0 {
            return None;
        }
        let len = path_buf.iter().position(|&c| c == 0).unwrap_or(path_buf.len());
        Some(String::from_utf16_lossy(&path_buf[..len]))
    }
}
