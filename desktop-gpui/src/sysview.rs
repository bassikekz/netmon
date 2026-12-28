//! Вкладка «Система» — как диспетчер задач Windows.
use netmon_i18n::t as tl;

use crate::sysmon::{self, Proc, Snapshot};
use crate::NetmonApp;
use gpui::prelude::*;
use gpui::*;
use gpui_component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::Input,
    v_flex, ActiveTheme, Disableable, Sizable,
};

pub fn bytes(b: f64) -> String {
    let u = [tl("Б"), tl("КБ"), tl("МБ"), tl("ГБ"), tl("ТБ")];
    let mut x = b;
    let mut i = 0;
    while x >= 1024.0 && i < u.len() - 1 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{x:.0} {}", u[i]) } else { format!("{x:.1} {}", u[i]) }
}

fn rate(b: f64) -> String {
    netmon_i18n::tr!("{}/с", bytes(b))
}

fn uptime(s: f64) -> String {
    let s = s as u64;
    let (d, h, m) = (s / 86400, s / 3600 % 24, s / 60 % 60);
    if d > 0 { netmon_i18n::tr!("{} д {} ч {} мин", d, h, m) } else { netmon_i18n::tr!("{} ч {} мин", h, m) }
}

fn muted(t: impl Into<SharedString>, cx: &App) -> Div {
    div().text_xs().text_color(cx.theme().muted_foreground).child(t.into())
}

/// Мини-график из столбиков; max — верх шкалы (None — по максимуму данных).
fn spark(data: &[f64], max: Option<f64>, color: Hsla, h: f32, cx: &App) -> Div {
    let top = max.unwrap_or_else(|| data.iter().cloned().fold(1.0, f64::max));
    let pad = sysmon::HIST.saturating_sub(data.len());
    h_flex()
        .h(px(h))
        .w_full()
        .items_end()
        .gap(px(1.))
        .border_b_1()
        .border_color(cx.theme().border)
        .children((0..pad).map(|_| div().flex_1()))
        .children(data.iter().map(|v| {
            div()
                .flex_1()
                .h(px(((v / top) as f32 * h).clamp(if *v > 0.0 { 1.0 } else { 0.0 }, h)))
                .bg(color.opacity(0.85))
        }))
}

fn tile(title: &str, big: String, sub: String, data: &[f64], max: Option<f64>, color: Hsla, cx: &App) -> Div {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(div().size(px(8.)).rounded_full().bg(color))
                .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(title.to_string())),
        )
        .child(div().text_xl().font_weight(FontWeight::BOLD).child(big))
        .child(muted(sub, cx).truncate())
        .child(spark(data, max, color, 46., cx))
}

fn bar(pct: f64, color: Hsla, cx: &App) -> Div {
    div()
        .h(px(6.))
        .w_full()
        .rounded_full()
        .bg(cx.theme().border)
        .child(div().h_full().rounded_full().w(relative((pct / 100.0).clamp(0.0, 1.0) as f32)).bg(color))
}

/// Подсветка ячейки по нагрузке, как в диспетчере Windows.
fn heat(pct: f64, cx: &App) -> Hsla {
    let a = (pct / 100.0).clamp(0.0, 1.0) as f32;
    cx.theme().yellow.opacity(if pct < 0.5 { 0.0 } else { 0.06 + a * 0.5 })
}

const COLS: [(&str, f32); 8] = [("Имя", 0.0), ("PID", 74.), ("Пользователь", 110.), ("ЦП", 70.), ("Память", 96.), ("ГП", 64.), ("Потоки", 64.), ("", 92.)];

fn sort_procs(v: &mut Vec<&Proc>, col: u8, desc: bool) {
    v.sort_by(|a, b| {
        let o = match col {
            0 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            1 => a.pid.cmp(&b.pid),
            2 => a.user.cmp(&b.user),
            3 => a.cpu.total_cmp(&b.cpu),
            4 => a.rss.cmp(&b.rss),
            5 => a.gpu.total_cmp(&b.gpu),
            _ => a.threads.cmp(&b.threads),
        };
        if desc { o.reverse() } else { o }
    });
}

pub fn system(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let Some(s) = app.sys.clone() else {
        return v_flex().child(muted(tl("Сбор данных…"), cx));
    };
    let s: &Snapshot = &s;
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3();

    // плитки
    let mem_pct = if s.mem_total > 0 { s.mem_used as f64 / s.mem_total as f64 * 100.0 } else { 0.0 };
    let gpu = s.gpus.iter().max_by(|a, b| a.busy.total_cmp(&b.busy)).cloned().unwrap_or_default();
    let cpu_sub = format!(
        "{}{}",
        if s.freq_mhz > 0.0 { netmon_i18n::tr!("{} ГГц", format!("{:.2}", s.freq_mhz / 1000.0)) } else { String::new() },
        s.temp.map(|t| format!(" · {t:.0} °C")).unwrap_or_default()
    );
    let gpu_sub = format!(
        "{}{}",
        gpu.freq.map(|(a, m)| netmon_i18n::tr!("{} / {} МГц", a, m)).unwrap_or_default(),
        if gpu.mem > 0 { netmon_i18n::tr!(" · {} у процессов", bytes(gpu.mem as f64)) } else { String::new() }
    );
    root = root.child(
        h_flex()
            .gap_3()
            .child(tile(tl("Процессор"), format!("{:.0} %", s.cpu), cpu_sub, &s.h_cpu, Some(100.0), th.blue, cx))
            .child(tile(
                tl("Память"),
                netmon_i18n::tr!("{} / {} ГБ", format!("{:.1}", s.mem_used as f64 / 1073741824.0), format!("{:.1}", s.mem_total as f64 / 1073741824.0)),
                netmon_i18n::tr!("{} % · кэш {}{}", format!("{:.0}", mem_pct), bytes(s.mem_cache as f64), if s.swap_total > 0 { netmon_i18n::tr!(" · подкачка {}", bytes(s.swap_used as f64)) } else { String::new() }),
                &s.h_mem,
                Some(100.0),
                th.magenta,
                cx,
            ))
            .child(tile(tl("Видеокарта"), format!("{:.0} %", gpu.busy), gpu_sub, &s.h_gpu, Some(100.0), th.green, cx))
            .child(tile(tl("Диск"), format!("{:.0} %", s.disk_busy), netmon_i18n::tr!("чтение {} · запись {}", rate(s.disk_r), rate(s.disk_w)), &s.h_disk, Some(100.0), th.cyan, cx))
            .child(tile(tl("Сеть"), rate(s.net_rx + s.net_tx), format!("↓ {} · ↑ {}", rate(s.net_rx), rate(s.net_tx)), &s.h_net, None, th.yellow, cx)),
    );

    // детали: процессор по ядрам и видеокарта
    let mut cores = h_flex().gap_1().items_end().h(px(52.));
    for (i, c) in s.cores.iter().enumerate() {
        cores = cores.child(
            v_flex()
                .flex_1()
                .items_center()
                .gap(px(2.))
                .child(
                    div()
                        .w_full()
                        .h(px(36.))
                        .rounded_sm()
                        .bg(th.border)
                        .flex()
                        .flex_col()
                        .justify_end()
                        .child(div().w_full().rounded_sm().h(px((*c as f32 / 100.0 * 36.0).max(1.0))).bg(th.blue)),
                )
                .child(muted(format!("{i}"), cx)),
        );
    }
    let mut gpu_box = v_flex().gap_1().flex_1().min_w_0();
    for g in &s.gpus {
        gpu_box = gpu_box.child(div().text_sm().font_weight(FontWeight::SEMIBOLD).truncate().child(g.name.clone()));
        if g.engines.is_empty() {
            gpu_box = gpu_box.child(muted(g.note.clone().unwrap_or_else(|| tl("нет данных о загрузке").into()), cx));
        }
        for (e, v) in &g.engines {
            let label = match e.as_str() {
                "render" => tl("3D / отрисовка"),
                "video" => tl("видео (декодер)"),
                "video-enhance" => tl("видео (обработка)"),
                "copy" => tl("копирование"),
                "compute" => tl("вычисления"),
                x => x,
            };
            gpu_box = gpu_box.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().w(px(130.)).text_xs().child(label.to_string()))
                    .child(div().flex_1().child(bar(*v, th.green, cx)))
                    .child(div().w(px(44.)).text_xs().text_right().child(format!("{v:.0} %"))),
            );
        }
    }
    root = root.child(
        h_flex()
            .gap_3()
            .items_start()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_2()
                    .p_3()
                    .rounded_lg()
                    .border_1()
                    .border_color(th.border)
                    .bg(th.group_box)
                    .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).truncate().child(if s.cpu_name.is_empty() { tl("Процессор").to_string() } else { s.cpu_name.clone() }))
                    .child(cores)
                    .child(muted(
                        netmon_i18n::tr!("нагрузка {} {} {} · процессов {} · потоков {} · работает {}{}", format!("{:.2}", s.load[0]), format!("{:.2}", s.load[1]), format!("{:.2}", s.load[2]), s.procs_n, s.threads_n, uptime(s.uptime), s.battery.as_ref().map(|(c, st)| netmon_i18n::tr!(" · батарея {} % {}", format!("{:.0}", c), st)).unwrap_or_default()),
                        cx,
                    )),
            )
            .child(gpu_box.p_3().rounded_lg().border_1().border_color(th.border).bg(th.group_box)),
    );

    // процессы
    let q = app.sys_filter.read(cx).value().to_lowercase();
    let mut list: Vec<&Proc> = s
        .procs
        .iter()
        .filter(|p| app.sys_all || p.mine)
        .filter(|p| q.is_empty() || p.name.to_lowercase().contains(&q) || p.pid.to_string() == q || p.cmd.to_lowercase().contains(&q))
        .collect();
    let (col, desc) = app.sys_sort;
    sort_procs(&mut list, col, desc);
    let total_rows = list.len();
    let sel = app.sys_sel.and_then(|pid| s.procs.iter().find(|p| p.pid == pid)).cloned();

    root = root.child(
        h_flex()
            .gap_3()
            .items_center()
            .child(div().text_base().font_weight(FontWeight::SEMIBOLD).child(tl("Процессы")))
            .child(div().w(px(320.)).child(Input::new(&app.sys_filter).cleanable(true)))
            .child({
                let b = Button::new("sys_mine").label(tl("Мои")).small();
                (if app.sys_all { b.ghost() } else { b.primary() }).on_click(cx.listener(|this, _, _, cx| {
                    this.sys_all = false;
                    cx.notify();
                }))
            })
            .child({
                let b = Button::new("sys_all").label(tl("Все")).small();
                (if app.sys_all { b.primary() } else { b.ghost() }).on_click(cx.listener(|this, _, _, cx| {
                    this.sys_all = true;
                    cx.notify();
                }))
            })
            .child(muted(netmon_i18n::tr!("показано {}", total_rows.min(200)), cx))
            .child(div().flex_1())
            .child(
                Button::new("sys_term")
                    .label(tl("Снять задачу"))
                    .small()
                    .outline()
                    .disabled(sel.is_none())
                    .tooltip(tl("Попросить процесс завершиться (SIGTERM)"))
                    .on_click(cx.listener(|this, _, _, cx| this.sys_kill(false, cx))),
            )
            .child(
                Button::new("sys_kill")
                    .label(tl("Убить"))
                    .small()
                    .danger()
                    .disabled(sel.is_none())
                    .tooltip(tl("Завершить немедленно (SIGKILL), несохранённое пропадёт"))
                    .on_click(cx.listener(|this, _, _, cx| this.sys_kill(true, cx))),
            ),
    );
    if let Some(p) = &sel {
        root = root.child(
            v_flex()
                .gap_1()
                .p_2()
                .rounded_md()
                .border_1()
                .border_color(th.border)
                .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(format!("{} · PID {} · {}", p.name, p.pid, p.user)))
                .child(muted(if p.exe.is_empty() { tl("путь скрыт (чужой процесс)").to_string() } else { p.exe.clone() }, cx))
                .child(muted(p.cmd.chars().take(400).collect::<String>(), cx)),
        );
    }

    // шапка таблицы
    let mut head = h_flex().px_2().py_1().gap_2().border_b_1().border_color(th.border);
    for (i, (name, w)) in COLS.iter().enumerate() {
        if name.is_empty() {
            head = head.child(div().w(px(*w)).flex_none());
            continue;
        }
        let arrow = if col as usize == i { if desc { " ▾" } else { " ▴" } } else { "" };
        let cell = div()
            .id(("col", i))
            .cursor_pointer()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(if col as usize == i { th.foreground } else { th.muted_foreground })
            .child(format!("{}{arrow}", tl(name)))
            .on_click(cx.listener(move |this, _, _, cx| {
                let (c, d) = this.sys_sort;
                // числа по умолчанию — по убыванию, текст — по возрастанию
                this.sys_sort = if c as usize == i { (c, !d) } else { (i as u8, !matches!(i, 0 | 2)) };
                cx.notify();
            }));
        head = head.child(if *w == 0.0 { cell.flex_1().min_w_0() } else { cell.w(px(*w)).flex_none().text_right() });
    }
    let mut table = v_flex().rounded_lg().border_1().border_color(th.border).bg(th.group_box).child(head);
    for p in list.into_iter().take(200) {
        let pid = p.pid;
        let is_sel = app.sys_sel == Some(pid);
        let mem_pct = if s.mem_total > 0 { p.rss as f64 / s.mem_total as f64 * 100.0 * 5.0 } else { 0.0 };
        let num = |w: f32, text: String, bg: Hsla| div().w(px(w)).flex_none().text_right().px_1().bg(bg).child(text);
        table = table.child(
            h_flex()
                .id(("proc", pid as usize))
                .px_2()
                .py(px(3.))
                .gap_2()
                .text_sm()
                .cursor_pointer()
                .when(is_sel, |d| d.bg(th.accent))
                .hover(|d| d.bg(th.accent.opacity(0.6)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.sys_sel = if this.sys_sel == Some(pid) { None } else { Some(pid) };
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_2()
                        .child(div().truncate().child(p.name.clone()))
                        .when(p.state == 'Z', |d| d.child(muted(tl("зомби"), cx))),
                )
                .child(num(74., pid.to_string(), transparent_black()))
                .child(div().w(px(110.)).flex_none().text_right().truncate().text_color(if p.mine { th.foreground } else { th.muted_foreground }).child(p.user.clone()))
                .child(num(70., format!("{:.1} %", p.cpu), heat(p.cpu * 2.0, cx)))
                .child(num(96., bytes(p.rss as f64), heat(mem_pct, cx)))
                .child(num(64., if p.gpu > 0.05 { format!("{:.0} %", p.gpu) } else { "".into() }, heat(p.gpu, cx)))
                .child(num(64., p.threads.to_string(), transparent_black()))
                .child(
                    div().w(px(92.)).flex_none().flex().justify_end().child(
                        Button::new(("end", pid as usize))
                            .label(tl("Завершить"))
                            .xsmall()
                            .danger()
                            .tooltip(tl("SIGTERM — программа закроется сама; если зависла, выберите строку и «Убить»"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.sys_sel = Some(pid);
                                this.sys_kill(false, cx);
                            })),
                    ),
                ),
        );
    }
    root = root.child(table);
    if !app.sys_all {
        root = root.child(muted(tl("Видеокарту и пути чужих процессов (root, службы) обычный пользователь не видит — их ЦП и память показаны во «Все»."), cx));
    }
    root
}

impl NetmonApp {
    pub fn sys_kill(&mut self, kill: bool, cx: &mut Context<Self>) {
        let Some(pid) = self.sys_sel else { return };
        match sysmon::signal(pid, kill) {
            Ok(()) => {
                self.sys_sel = None;
                self.toast(format!("PID {pid}: {}", if kill { tl("убит") } else { tl("попросили завершиться") }), true, cx);
            }
            Err(e) => self.toast(format!("PID {pid}: {e}"), false, cx),
        }
    }
}
