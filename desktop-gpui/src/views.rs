//! Содержимое вкладок.
use netmon_i18n::t as tl;

use crate::{NetmonApp, T_AI, T_ALERTS};
use gpui::prelude::*;
use gpui::*;
use gpui_component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::{Input, Textarea},
    switch::Switch,
    text::TextView,
    v_flex, ActiveTheme, Disableable, Sizable,
};
use serde_json::{json, Value};

// ---------------------------------------------------------------- helpers

pub fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    }
}

pub fn n(v: &Value, k: &str) -> f64 {
    v[k].as_f64().unwrap_or(0.0)
}

fn zoned(ts: f64) -> Option<jiff::Zoned> {
    let t = jiff::Timestamp::from_second(ts as i64).ok()?;
    Some(t.to_zoned(jiff::tz::TimeZone::system()))
}

pub fn fmt_ts(ts: f64) -> String {
    if ts <= 0.0 {
        return String::new();
    }
    let Some(z) = zoned(ts) else { return String::new() };
    let today = jiff::Zoned::now().date();
    if z.date() == today {
        z.strftime("%H:%M:%S").to_string()
    } else {
        z.strftime("%d.%m %H:%M").to_string()
    }
}

pub fn fmt_ts_file(ts: f64) -> String {
    zoned(ts).map(|z| z.strftime("%Y%m%d-%H%M%S").to_string()).unwrap_or_default()
}

pub fn ago(ts: f64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    let d = (now - ts).max(0.0);
    if ts <= 0.0 {
        String::new()
    } else if d < 60.0 {
        tl("только что").into()
    } else if d < 3600.0 {
        netmon_i18n::tr!("{} мин назад", (d / 60.0) as i64)
    } else if d < 86400.0 {
        netmon_i18n::tr!("{} ч назад", (d / 3600.0) as i64)
    } else {
        netmon_i18n::tr!("{} дн назад", (d / 86400.0) as i64)
    }
}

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

pub fn muted(text: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().muted_foreground).child(text.into())
}

pub fn card(cx: &App) -> Div {
    v_flex()
        .gap_2()
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
}

pub fn section(title: impl Into<SharedString>, cx: &App) -> Div {
    div().mt_4().mb_2().text_base().font_weight(FontWeight::SEMIBOLD).text_color(cx.theme().foreground).child(title.into())
}

pub fn sev_color(sev: &str, cx: &App) -> Hsla {
    match sev {
        "critical" => cx.theme().danger,
        "serious" => cx.theme().red_light,
        "warning" => cx.theme().warning,
        "ok" | "good" => cx.theme().success,
        _ => cx.theme().info,
    }
}

pub fn tag(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .px_2()
        .py(px(1.))
        .rounded_md()
        .text_xs()
        .bg(color.opacity(0.18))
        .text_color(color)
        .child(text.into())
}

pub fn stat(label: &str, value: String, color: Option<Hsla>, cx: &App) -> Div {
    card(cx)
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(muted(label.to_string(), cx))
        .child(
            div()
                .text_2xl()
                .font_weight(FontWeight::BOLD)
                .text_color(color.unwrap_or(cx.theme().foreground))
                .child(value),
        )
}

pub fn empty(text: &str, cx: &App) -> Div {
    card(cx).items_center().py_6().child(muted(text.to_string(), cx))
}

pub fn seg<T: Copy + PartialEq + 'static>(
    id: &'static str,
    cur: impl PartialEq<T>,
    opts: &[(T, &'static str)],
    cx: &mut Context<NetmonApp>,
    on: impl Fn(&mut NetmonApp, T, &mut Context<NetmonApp>) + Clone + 'static,
) -> Div {
    let mut row = h_flex().gap_1();
    for (i, (val, label)) in opts.iter().enumerate() {
        let val = *val;
        let on = on.clone();
        let b = Button::new((id, i)).label(*label).small();
        let b = if cur == val { b.primary() } else { b.ghost() };
        row = row.child(b.on_click(cx.listener(move |this, _, _, cx| on(this, val, cx))));
    }
    row
}

// ---------------------------------------------------------------- Обзор

pub fn overview(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let Some(sm) = app.summary.clone() else {
        return v_flex().child(empty(if app.error.is_some() { tl("Служба netmon не отвечает. Проверьте: systemctl status netmon") } else { tl("Загрузка…") }, cx));
    };
    let th = cx.theme().clone();
    let mode = s(&sm, "mode");
    let crit = sm["alerts_by_severity"]["critical"].as_i64().unwrap_or(0);
    let warn = sm["alerts_by_severity"]["warning"].as_i64().unwrap_or(0);
    let mut root = v_flex().gap_3();

    // проблемы со сбором данных
    let mut problems: Vec<String> = vec![];
    if !sm["bpf_error"].is_null() {
        problems.push(if s(&sm, "source").starts_with("rust") { s(&sm, "bpf_error") } else { format!("bpftrace: {}", s(&sm, "bpf_error")) });
    }
    if let Some(g) = sm["bpf_groups"].as_object() {
        for (k, v) in g {
            if v["ok"] == false {
                problems.push(if s(&sm, "source").starts_with("rust") { s(v, "error") } else { netmon_i18n::tr!("группа проб «{}»: {}", k, s(v, "error")) });
            }
        }
    }
    if sm["root"] == false {
        problems.push(tl("служба запущена без root — часть проверок не работает").into());
    }
    for p in &problems {
        root = root.child(card(cx).border_color(th.danger).child(div().text_sm().text_color(th.danger).child(p.clone())));
    }
    if sm["root"] == false && app.host.is_none() && crate::elevate::find_service().is_some() {
        root = root.child(
            card(cx).child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .child(div().flex_1().min_w_0().text_sm().child(tl("С правами администратора служба видит все запуски, имена адресов (DNS) и процессы других пользователей.")))
                    .child(
                        Button::new("elevate").label(tl("🛡 Запустить с правами")).small().primary().disabled(app.busy)
                            .on_click(cx.listener(|this, _, _, cx| this.elevate_service(cx))),
                    ),
            ),
        );
    }

    // режим
    let until = n(&sm, "until");
    let mode_text = if mode == "learn" {
        netmon_i18n::tr!("Обучение: запоминаю обычное поведение программ{}", if until > 0.0 { netmon_i18n::tr!(" до {}", fmt_ts(until)) } else { String::new() })
    } else {
        tl("Наблюдение: всё новое, чего нет в профиле, — тревога").to_string()
    };
    root = root.child(
        card(cx).child(
            h_flex()
                .gap_3()
                .items_center()
                .child(tag(if mode == "learn" { tl("обучение") } else { tl("наблюдение") }, if mode == "learn" { th.info } else { th.success }))
                .child(div().flex_1().text_sm().child(mode_text))
                .when(app.host.is_none(), |d| d.child(
                    Button::new("learn24").label(tl("Обучение на 24 ч")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                        this.post("/api/mode", json!({"mode": "learn", "hours": 24}), |v, _, cx| v.toast(tl("Режим обучения на сутки"), true, cx), cx)
                    })),
                )
                .child(
                    Button::new("monitor").label(tl("Наблюдение")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                        this.post("/api/mode", json!({"mode": "monitor"}), |v, _, cx| v.toast(tl("Режим наблюдения"), true, cx), cx)
                    })),
                )),
        ),
    );

    // цифры
    let total = crit + warn + sm["alerts_by_severity"]["info"].as_i64().unwrap_or(0);
    let beacons = n(&sm, "beacons_unknown");
    let stats = [
        (tl("Новые тревоги"), format!("{total}"), Some(if crit > 0 { th.danger } else if warn > 0 { th.warning } else { th.success })),
        (tl("Программ в сети за сутки"), format!("{}", n(&sm, "programs_24h")), None),
        (tl("Соединений за час"), format!("{}", n(&sm, "connections_1h")), None),
        (tl("Адресов за час"), format!("{}", n(&sm, "destinations_1h")), None),
        (tl("Отправлено / принято за час"), format!("{} / {}", bytes(n(&sm, "tx_1h")), bytes(n(&sm, "rx_1h"))), None),
        (tl("Запусков программ за час"), format!("{}", n(&sm, "execs_1h")), None),
        (tl("Блокировок"), format!("{}", n(&sm, "blocks")), None),
        (tl("Неизвестные «маяки»"), format!("{beacons}"), if beacons > 0.0 { Some(th.warning) } else { None }),
    ];
    for chunk in stats.chunks(4) {
        root = root.child(h_flex().gap_3().children(chunk.iter().map(|(l, v, c)| stat(l, v.clone(), *c, cx))));
    }

    // активность за час
    let act: Vec<f64> = sm["activity"].as_array().map(|a| a.iter().map(|x| n(x, "n")).collect()).unwrap_or_default();
    let max = act.iter().cloned().fold(1.0, f64::max);
    let bars = h_flex().h(px(64.)).items_end().gap(px(2.)).children(act.iter().map(|v| {
        div()
            .flex_1()
            .h(px((v / max * 60.0).max(if *v > 0.0 { 3.0 } else { 1.0 }) as f32))
            .rounded_t(px(2.))
            .bg(if *v > 0.0 { th.blue } else { th.border })
    }));
    root = root.child(
        card(cx)
            .child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Соединения за последний час"))).child(muted(netmon_i18n::tr!("максимум {} в минуту", format!("{:.0}", max)), cx)))
            .child(bars)
            .child(h_flex().child(muted(tl("60 мин назад"), cx)).child(div().flex_1()).child(muted(tl("сейчас"), cx))),
    );

    // датчики
    let list = [
        (tl("сеть"), s(&sm, "source") == "bpftrace" || (s(&sm, "source").starts_with("rust") && sm["bpf_groups"]["conn"]["ok"] == true)),
        (tl("запуски программ"), sm["exec_active"] == true),
        (tl("доступ к секретам"), sm["files_active"] == true),
        (tl("трафик"), sm["traffic_active"] == true),
        (tl("имена сайтов (SNI)"), sm["sni"]["active"] == true),
        (tl("DNS по программам"), sm["dns_per_program"] == true),
        (tl("содержимое запросов"), sm["capture_payload"] == true || sm["payload_tcp"] == true),
        (tl("уведомления на телефон"), sm["remote_configured"] == true),
        (tl("блокировка «спрашивать»"), sm["ask_kernel"]["on"] == true),
    ];
    let sensors = h_flex().gap_2().flex_wrap().children(list.into_iter().map(|(name, ok)| {
        tag(format!("{} {name}", if ok { "●" } else { "○" }), if ok { th.success } else { th.muted_foreground })
    }));
    root = root.child(card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Датчики"))).child(sensors));

    // последние тревоги
    root = root.child(section(tl("Последние новые тревоги"), cx));
    if app.alerts.is_empty() {
        root = root.child(empty(tl("Новых тревог нет"), cx));
    } else {
        for a in app.alerts.iter().take(5).cloned().collect::<Vec<_>>().iter() {
            root = root.child(alert_card(a, true, app.limited(), cx));
        }
        if app.alerts.len() > 5 {
            root = root.child(
                Button::new("more_alerts")
                    .label(netmon_i18n::tr!("Все тревоги ({})", app.alerts.len()))
                    .small()
                    .ghost()
                    .on_click(cx.listener(|this, _, _, cx| this.set_tab(T_ALERTS, cx))),
            );
        }
    }
    root
}

// ---------------------------------------------------------------- Тревоги

/// limited — компьютер-клиент не разрешил серверу решать тревоги: только «просмотрено».
pub fn alert_card(a: &Value, compact: bool, limited: bool, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let id = a["id"].as_i64().unwrap_or(0);
    let sev = s(a, "severity");
    let status = s(a, "status");
    let color = sev_color(&sev, cx);
    let sev_label = match sev.as_str() {
        "critical" => tl("критично"),
        "warning" => tl("внимание"),
        _ => tl("к сведению"),
    };
    let mut c = card(cx).border_l_4().border_color(color).child(
        h_flex()
            .gap_2()
            .items_center()
            .child(tag(sev_label, color))
            .child(div().font_weight(FontWeight::SEMIBOLD).child(tl(&s(a, "title")).to_string()))
            .child(div().flex_1())
            .when(status != "new", |d| d.child(tag(status_label(&status), th.muted_foreground)))
            .child(muted(fmt_ts(n(a, "ts")), cx)),
    );
    c = c.child(
        h_flex()
            .gap_2()
            .min_w_0()
            .overflow_hidden()
            .child({
                let exe = s(a, "exe");
                div()
                    .id(("aprog", id as usize))
                    .flex_none()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(th.link)
                    .cursor_pointer()
                    .child(s(a, "name"))
                    .on_click(cx.listener(move |this, _, _, cx| this.open_program(&exe, cx)))
            })
            .child(muted(s(a, "exe"), cx).min_w_0().truncate()),
    );
    let detail = s(a, "detail");
    if !detail.is_empty() {
        c = c.child(div().min_w_0().text_sm().child(detail));
    }
    let std = s(a, "std");
    if !std.is_empty() {
        c = c.child(h_flex().child(tag(netmon_i18n::tr!("стандартное поведение: {}", std), th.muted_foreground)));
    }
    if !compact {
        if let Some(rs) = a["reasons"].as_array() {
            for r in rs {
                let lvl = s(r, "level");
                c = c.child(
                    h_flex()
                        .gap_2()
                        .items_start()
                        .child(div().mt(px(6.)).size(px(6.)).flex_none().rounded_full().bg(sev_color(&lvl, cx)))
                        .child(div().flex_1().min_w_0().text_sm().text_color(th.foreground.opacity(0.85)).child(tl(&s(r, "text")).to_string())),
                );
            }
        }
    }
    if status == "new" {
        let mut row = h_flex().gap_2().flex_wrap().mt_1();
        if let Some(acts) = a["allow"].as_array() {
            for (i, act) in acts.iter().enumerate() {
                let label = tl(&s(act, "label")).to_string();
                let typ = s(act, "type");
                if limited && typ != "ack" {
                    continue;
                }
                let b = Button::new(("act", id as usize * 64 + i)).label(label.clone()).small();
                let b = if typ.starts_with("block") || typ == "kill" || typ == "usb_block" {
                    b.danger()
                } else if typ == "ack" || typ == "mute" || typ == "ask_keep" {
                    b.ghost()
                } else {
                    b.primary()
                };
                row = row.child(b.on_click(cx.listener(move |this, _, _, cx| this.resolve(id, i, label.clone(), cx))));
            }
        }
        if limited {
            row = row.child(muted(tl("остальные решения — на самом компьютере"), cx));
        }
        row = row.child(
            Button::new(("tl", id as usize))
                .label(tl("🕘 Хронология"))
                .small()
                .ghost()
                .on_click(cx.listener(move |this, _, _, cx| this.open_detail(Some(crate::Detail::Timeline(id)), cx))),
        );
        row = row.child(
            Button::new(("ai", id as usize))
                .label(tl("🤖 Разобрать с ИИ"))
                .small()
                .ghost()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ai_alert = Some(id);
                    this.ai_report = None;
                    this.set_tab(T_AI, cx);
                    this.build_report(cx);
                })),
        );
        c = c.child(row);
    }
    c
}

/// «Скрыто как стандартное: N · показать» — флаг show_standard в службе.
pub fn std_toggle(app: &mut NetmonApp, hidden: i64, cx: &mut Context<NetmonApp>) -> Div {
    let show = app.summary.as_ref().map(|s| s["show_standard"] == true).unwrap_or(false);
    let th = cx.theme().clone();
    let text = if show {
        tl("Стандартное поведение системы показано").to_string()
    } else if hidden > 0 {
        netmon_i18n::tr!("Скрыто как стандартное поведение: {}", hidden)
    } else {
        tl("Стандартное поведение системы скрыто").to_string()
    };
    h_flex()
        .gap_2()
        .items_center()
        .child(div().text_sm().text_color(th.muted_foreground).child(text))
        .child(
            Button::new("stdtog")
                .label(if show { tl("Скрыть") } else { tl("Показать") })
                .xsmall()
                .ghost()
                .tooltip(tl("Службы systemd и snap, обновления, тесты сборки, проверка самого netmon. Они всегда сохраняются в истории."))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_setting("show_standard", json!(!show), cx);
                    this.alerts.clear();
                    this.pages.remove("execs");
                    this.pages.remove("report");
                })),
        )
}

pub fn status_label(st: &str) -> String {
    match st {
        "allowed" => tl("разрешено").into(),
        "blocked" => tl("заблокировано").into(),
        "ack" | "acked" => tl("просмотрено").into(),
        "muted" => tl("без уведомлений").into(),
        x => x.to_string(),
    }
}

pub fn alerts(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let mut root = v_flex().gap_3();
    let hidden = app.summary.as_ref().map(|s| n(s, "alerts_std_new") as i64).unwrap_or(0);
    let limited = app.limited();
    root = root.child(
        h_flex()
            .gap_3()
            .items_center()
            .child(seg("af", app.alerts_all, &[(false, tl("Новые")), (true, tl("Все"))], cx, |this, v, cx| {
                this.alerts_all = v;
                this.alerts.clear();
                this.refresh(cx);
            }))
            .child(std_toggle(app, hidden, cx))
            .child(div().flex_1())
            .when(!app.alerts_all && !app.alerts.is_empty(), |d| {
                d.child(Button::new("ackall").label(tl("Отметить все просмотренными")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/ack_all", json!({}), |v, r, cx| v.toast(netmon_i18n::tr!("Отмечено: {}", r["acked"]), true, cx), cx)
                })))
            }),
    );
    if app.alerts.is_empty() {
        root = root.child(empty(if app.alerts_all { tl("Тревог ещё не было") } else { tl("Новых тревог нет 👍") }, cx));
    }
    for a in app.alerts.iter().take(150).cloned().collect::<Vec<_>>().iter() {
        root = root.child(alert_card(a, false, limited, cx));
    }
    root
}

// ---------------------------------------------------------------- Программы

pub fn programs(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let q = app.prog_filter.read(cx).value().to_lowercase();
    let rows: Vec<&Value> = app
        .programs
        .iter()
        .filter(|p| {
            q.is_empty()
                || s(p, "exe").to_lowercase().contains(&q)
                || s(p, "package").to_lowercase().contains(&q)
                || p["top"].as_array().map(|t| t.iter().any(|d| d.as_str().unwrap_or("").to_lowercase().contains(&q))).unwrap_or(false)
        })
        .collect();
    let total = app.programs.len();
    let counter = if q.is_empty() { netmon_i18n::tr!("всего {}", total) } else { netmon_i18n::tr!("показано {} из {}", rows.len(), total) };
    let rows: Vec<&Value> = rows.into_iter().take(200).collect();
    let mut root = v_flex().gap_2().child(
        h_flex()
            .gap_3()
            .items_center()
            .child(div().w(px(360.)).child(Input::new(&app.prog_filter).cleanable(true)))
            .child(muted(counter, cx)),
    );
    if rows.is_empty() {
        root = root.child(empty(if app.programs.is_empty() { tl("Загрузка…") } else { tl("Ничего не найдено") }, cx));
    }
    for p in rows {
        let pkg = s(p, "package");
        let in_profile = p["in_profile"] == true;
        let alerts = n(p, "alerts");
        let top: Vec<String> = p["top"].as_array().map(|t| t.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let listen: Vec<String> = p["listen"].as_array().map(|t| t.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let exe = s(p, "exe");
        let mut c = card(cx).gap_1().child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .id(SharedString::from(format!("prog-{exe}")))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(th.link)
                        .cursor_pointer()
                        .child(s(p, "name"))
                        .on_click(cx.listener(move |this, _, _, cx| this.open_program(&exe, cx))),
                )
                .child(if in_profile { tag(tl("в профиле"), th.success) } else { tag(tl("новая"), th.warning) })
                .child(if pkg.is_empty() { tag(tl("не из пакета"), th.warning) } else { tag(netmon_i18n::tr!("пакет {}", pkg), th.muted_foreground) })
                .when(alerts > 0.0, |d| d.child(tag(netmon_i18n::tr!("тревог: {}", alerts), th.danger)))
                .child(div().flex_1())
                .child(muted(netmon_i18n::tr!("{} соед. · {} адр. · {}", n(p, "total"), n(p, "dests"), ago(n(p, "last"))), cx)),
        );
        c = c.child(muted(netmon_i18n::tr!("{}  ·  пользователь {}", s(p, "exe"), s(p, "user")), cx));
        if !top.is_empty() {
            c = c.child(div().text_sm().child(format!("→ {}", top.join(", "))));
        }
        if !listen.is_empty() {
            c = c.child(div().text_sm().text_color(th.warning).child(netmon_i18n::tr!("слушает: {}", listen.join(", "))));
        }
        root = root.child(c);
    }
    root
}

// ---------------------------------------------------------------- Куда ходят

pub fn dests(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_2().child(
        h_flex()
            .gap_3()
            .items_center()
            .child(seg("dh", app.dest_hours, &[(1, tl("Час")), (24, tl("Сутки")), (168, tl("Неделя"))], cx, |this, v, cx| {
                this.dest_hours = v;
                this.dests = None;
                this.refresh(cx);
            }))
            .when(app.dest_cat.is_some(), |d| {
                d.child(Button::new("allcat").label(tl("× все категории")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                    this.dest_cat = None;
                    cx.notify();
                })))
            }),
    );
    let Some(d) = app.dests.clone() else { return root.child(empty(tl("Загрузка…"), cx)) };

    // категории
    let mut cats = h_flex().gap_2().flex_wrap();
    for (i, c) in d["cats"].as_array().cloned().unwrap_or_default().iter().enumerate() {
        let cat = s(c, "cat");
        let sel = app.dest_cat.as_deref() == Some(cat.as_str());
        let label = format!("{} · {} · {}", s(c, "label"), n(c, "n"), bytes(n(c, "tx") + n(c, "rx")));
        let b = Button::new(("cat", i)).label(label).small();
        let b = if sel { b.primary() } else { b.outline() };
        cats = cats.child(b.on_click(cx.listener(move |this, _, _, cx| {
            this.dest_cat = if sel { None } else { Some(cat.clone()) };
            cx.notify();
        })));
    }
    root = root.child(card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Зачем программы выходят в сеть"))).child(cats));

    let rows: Vec<Value> = d["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| app.dest_cat.as_ref().map(|c| s(&r["purpose"], "cat") == *c).unwrap_or(true))
        .take(250)
        .collect();
    if rows.is_empty() {
        root = root.child(empty(tl("За этот период соединений нет"), cx));
    }
    for r in &rows {
        let dest = &r["dest"];
        let host = if s(r, "domain").is_empty() { s(r, "raddr") } else { s(r, "domain") };
        let pur = &r["purpose"];
        let cat = s(pur, "cat");
        let pcolor = match cat.as_str() {
            "unknown" | "tunnel" | "paste" => th.warning,
            "telemetry" | "ads" => th.info,
            _ => th.muted_foreground,
        };
        let geo = &dest["geo"];
        let where_ = [format!("{} {}", s(geo, "flag"), s(geo, "country")).trim().to_string(), s(dest, "org")]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        root = root.child(
            card(cx)
                .gap_1()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(s(r, "name")))
                        .child(div().text_color(th.muted_foreground).child("→"))
                        .child(div().child(format!("{host}:{}", s(r, "rport"))))
                        .child(tag(s(pur, "label"), pcolor))
                        .child(div().flex_1())
                        .child(muted(format!("↑{} ↓{} · {}", bytes(n(r, "tx")), bytes(n(r, "rx")), ago(n(r, "last"))), cx)),
                )
                .child(muted(
                    [s(pur, "why"), where_, if host != s(r, "raddr") { s(r, "raddr") } else { String::new() }]
                        .into_iter()
                        .filter(|x| !x.is_empty())
                        .collect::<Vec<_>>()
                        .join("  ·  "),
                    cx,
                )),
        );
    }
    root.child(crate::pages::dests_extra(app, cx))
}

// ---------------------------------------------------------------- Устройства

pub fn auth_label(k: &str) -> &str {
    match k {
        "ssh_ok" => tl("вход по SSH"),
        "ssh_fail" => tl("неудачный вход SSH"),
        "sudo" => "sudo",
        "sudo_fail" | "sudo_auth_fail" => tl("неверный пароль sudo"),
        "sudo_denied" => tl("sudo без прав"),
        "su" => "su",
        "su_fail" => tl("неверный пароль su"),
        "pkexec" => "pkexec",
        "user_new" => tl("новый пользователь"),
        "user_del" => tl("удалён пользователь"),
        "group_add" => tl("добавлен в группу"),
        "group_new" => tl("новая группа"),
        "passwd" => tl("смена пароля"),
        "polkit-1_fail" => tl("неверный пароль (polkit)"),
        x => x,
    }
}

pub fn devices(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let Some(d) = app.devices.clone() else { return v_flex().child(empty(tl("Загрузка…"), cx)) };
    let mut root = v_flex().gap_2();
    if d["root"] == false {
        root = root.child(card(cx).child(muted(tl("Часть проверок требует root (журнал входов, сканирование, отключение USB)."), cx)));
    }

    // USB
    let usb = &d["usb"];
    let guard = usb["guard"] == true;
    root = root.child(
        h_flex()
            .items_center()
            .child(section(tl("USB-устройства"), cx))
            .child(div().flex_1())
            .child(Switch::new("usbguard").checked(guard).label(tl("Не подключать новые без разрешения")).on_click(cx.listener(|this, v: &bool, _, cx| {
                this.set_setting("usb_guard", json!(*v), cx)
            }))),
    );
    if let Some(e) = usb["error"].as_str() {
        root = root.child(div().text_sm().text_color(th.danger).child(e.to_string()));
    }
    for u in usb["devices"].as_array().cloned().unwrap_or_default() {
        root = root.child(
            card(cx).child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(s(&u, "name")))
                    .child(muted(s(&u, "what"), cx))
                    .when(u["keyboard"] == true, |d| d.child(tag(tl("клавиатура"), th.warning)))
                    .when(u["known"] == false, |d| d.child(tag(tl("новое"), th.warning)))
                    .when(u["authorized"] == false, |d| d.child(tag(tl("отключено"), th.danger)))
                    .child(div().flex_1())
                    .child(muted(netmon_i18n::tr!("{}:{} · порт {}", s(&u, "vid"), s(&u, "pid"), s(&u, "port")), cx)),
            ),
        );
    }
    let log = d["usb_log"].as_array().cloned().unwrap_or_default();
    if !log.is_empty() {
        let mut c = card(cx).gap_1().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Журнал USB")));
        for e in log.iter().take(12) {
            let ev = match s(e, "event").as_str() {
                "added" => tl("подключено"),
                "removed" => tl("отключено"),
                x => if x.is_empty() { "?" } else { tl("событие") },
            };
            c = c.child(muted(format!("{}  {ev}  {} — {}", fmt_ts(n(e, "ts")), s(e, "name"), s(e, "classes")), cx));
        }
        root = root.child(c);
    }

    // сеть
    let lan = &d["lan"];
    root = root.child(section(tl("Локальная сеть"), cx));
    match lan["current"].as_object() {
        None => root = root.child(empty(tl("Сеть не определена (нет шлюза или нет root)"), cx)),
        Some(_) => {
            let cur = &lan["current"];
            root = root.child(
                card(cx)
                    .child(h_flex().gap_2().child(div().font_weight(FontWeight::SEMIBOLD).child(s(cur, "name"))).child(muted(netmon_i18n::tr!("шлюз {} ({})  ·  DHCP {}", s(cur, "gw"), s(cur, "gw_mac"), s(cur, "dhcp")), cx)))
                    .child(muted(
                        netmon_i18n::tr!("известных сетей: {}  ·  обнаружение сканирования: {}", n(lan, "networks"), if lan["scan_active"] == true { tl("включено") } else { tl("выключено") }),
                        cx,
                    )),
            );
            let mut c = card(cx).gap_1().child(div().font_weight(FontWeight::SEMIBOLD).child(netmon_i18n::tr!("Устройства в сети ({})", lan["devices"].as_array().map(|a| a.len()).unwrap_or(0))));
            for dv in lan["devices"].as_array().cloned().unwrap_or_default().iter().take(40) {
                let ips = dv["ips"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                c = c.child(
                    h_flex()
                        .gap_2()
                        .text_sm()
                        .child(div().w(px(150.)).child(ips))
                        .child(div().w(px(150.)).text_color(th.muted_foreground).child(s(dv, "mac")))
                        .when(dv["gateway"] == true, |d| d.child(tag(tl("роутер"), th.info)))
                        .when(dv["new"] == true, |d| d.child(tag(tl("новое"), th.warning)))
                        .child(div().flex_1())
                        .child(muted(ago(n(dv, "last")), cx)),
                );
            }
            root = root.child(c);
        }
    }
    for sc in lan["scans"].as_array().cloned().unwrap_or_default().iter().rev().take(5) {
        root = root.child(card(cx).border_color(th.warning).child(div().text_sm().child(netmon_i18n::tr!("Сканирование портов: {}", sc))));
    }

    // защита сети: VPN, удалённый доступ (подмена роутера — в «Локальной сети»)
    let ng = &d["netguard"];
    if ng.is_object() {
        root = root.child(section(tl("Защита сети"), cx));
        let mut c = card(cx).gap_1();
        let vpn = &ng["vpn"];
        let leaks = vpn["leaks"].as_array().cloned().unwrap_or_default();
        let vpn_line = if vpn["on"] != true {
            tl("VPN: выключен").to_string()
        } else {
            let ifs = vpn["ifaces"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            if vpn["full"] == true {
                netmon_i18n::tr!("VPN: {} — весь интернет через туннель", ifs)
            } else {
                netmon_i18n::tr!("VPN: {} — через туннель идёт только часть сетей", ifs)
            }
        };
        c = c.child(
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().child(vpn_line))
                .when(vpn["ipv6_bypass"] == true, |d| d.child(tag(tl("IPv6 мимо VPN"), th.danger)))
                .when(vpn["full"] == true && leaks.is_empty(), |d| d.child(tag(tl("утечек нет"), th.success)))
                .when(!leaks.is_empty(), |d| d.child(tag(netmon_i18n::tr!("мимо VPN: {}", leaks.len()), th.danger))),
        );
        for l in leaks.iter().take(10) {
            let exe = s(l, "exe");
            let short = exe.rsplit('/').next().unwrap_or(&exe).to_string();
            c = c.child(muted(netmon_i18n::tr!("    {} → {} через {}{}", short, s(l, "dst"), s(l, "dev"), if l["dns"] == true { tl(" (DNS)") } else { "" }), cx));
        }
        let rem = ng["remote"].as_array().cloned().unwrap_or_default();
        if rem.is_empty() {
            c = c.child(h_flex().gap_2().text_sm().child(tl("Удалённый доступ к экрану: программ не запущено")));
        }
        for r in &rem {
            let ports: Vec<String> = r["ports"].as_array().cloned().unwrap_or_default().iter()
                .map(|p| format!("{}:{}", s(p, "addr"), n(p, "port"))).collect();
            c = c.child(
                h_flex()
                    .gap_2()
                    .text_sm()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Удалённый доступ")))
                    .child(div().child(tl(&s(r, "name")).to_string()))
                    .child(muted(s(r, "exe"), cx))
                    .when(!ports.is_empty(), |d| d.child(tag(netmon_i18n::tr!("открыт в сеть: {}", ports.join(", ")), th.danger))),
            );
        }
        root = root.child(c);
    }

    // входы
    root = root.child(section(tl("Входы и права"), cx));
    if d["auth_status"]["active"] != true {
        root = root.child(muted(netmon_i18n::tr!("Журнал входов не читается{}", d["auth_status"]["error"].as_str().map(|e| format!(": {e}")).unwrap_or_default()), cx));
    }
    let auth = d["auth"].as_array().cloned().unwrap_or_default();
    if auth.is_empty() {
        root = root.child(empty(tl("Событий нет"), cx));
    } else {
        let mut c = card(cx).gap_1();
        for e in auth.iter().take(40) {
            let k = s(e, "kind");
            let bad = k.contains("fail") || k.contains("denied") || k == "user_new" || k == "group_add";
            c = c.child(
                h_flex()
                    .gap_2()
                    .text_sm()
                    .child(div().w(px(110.)).text_color(th.muted_foreground).child(fmt_ts(n(e, "ts"))))
                    .child(div().w(px(190.)).text_color(if bad { th.warning } else { th.foreground }).child(auth_label(&k).to_string()))
                    .child(div().w(px(110.)).child(s(e, "user")))
                    .child(div().flex_1().text_color(th.muted_foreground).child(format!("{} {}", s(e, "src"), s(e, "detail")))),
            );
        }
        root = root.child(c);
    }

    // расширения
    root = root.child(section(tl("Расширения браузеров"), cx));
    let exts = d["ext"]["extensions"].as_array().cloned().unwrap_or_default();
    if exts.is_empty() {
        root = root.child(empty(tl("Расширений не найдено"), cx));
    }
    for x in exts.iter().take(80) {
        let risk: Vec<String> = x["risk"].as_array().map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default();
        root = root.child(
            card(cx)
                .gap_1()
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(s(x, "name")))
                        .child(muted(format!("{} · {} · {}", s(x, "browser"), s(x, "user"), s(x, "version")), cx)),
                )
                .when(!risk.is_empty(), |c| c.child(div().text_sm().text_color(th.warning).child(risk.join("; ")))),
        );
    }
    root
}

// ---------------------------------------------------------------- ИИ-разбор

pub fn ai(app: &mut NetmonApp, _window: &mut Window, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let status = app.ai.as_ref().map(|a| a["status"].clone()).unwrap_or(Value::Null);
    let ready = status["ready"] == true;
    let mut root = v_flex().gap_3();

    root = root.child(
        card(cx)
            .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("1. Отчёт")))
            .child(muted(tl("netmon соберёт отчёт о происходящем на компьютере. Вы увидите его целиком до отправки. Содержимое ваших запросов в отчёт не попадает."), cx))
            .child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .flex_wrap()
                    .when_some(app.ai_alert, |d, aid| {
                        d.child(tag(netmon_i18n::tr!("тревога #{} и всё вокруг неё", aid), th.info)).child(
                            Button::new("ai_noalert").label(tl("× период вместо тревоги")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                                this.ai_alert = None;
                                this.ai_report = None;
                                cx.notify();
                            })),
                        )
                    })
                    .when(app.ai_alert.is_none(), |d| {
                        d.child(seg("aih", app.ai_hours, &[(1, tl("Час")), (24, tl("Сутки")), (168, tl("Неделя"))], cx, |this, v, cx| {
                            this.ai_hours = v;
                            this.ai_report = None;
                            cx.notify();
                        }))
                    })
                    .child(Switch::new("redact").checked(app.ai_redact).label(tl("Скрыть личное")).on_click(cx.listener(|this, v: &bool, _, cx| {
                        this.ai_redact = *v;
                        this.ai_report = None;
                        cx.notify();
                    })))
                    .child(
                        Button::new("ai_build")
                            .label(if app.ai_report.is_some() { tl("Собрать заново") } else { tl("Сформировать отчёт") })
                            .small()
                            .primary()
                            .loading(app.ai_building)
                            .on_click(cx.listener(|this, _, _, cx| this.build_report(cx))),
                    ),
            ),
    );

    if let Some(r) = app.ai_report.clone() {
        let text = s(&r, "text");
        let mut c = card(cx).child(
            h_flex()
                .gap_3()
                .items_center()
                .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("2. Проверьте и отправьте")))
                .child(muted(netmon_i18n::tr!("{} символов · ~{} токенов{}", n(&r, "chars"), n(&r, "tokens"), if r["redacted"] == true { tl(" · личное скрыто") } else { "" }), cx))
                .child(div().flex_1())
                .child(
                    Button::new("ai_toggle")
                        .label(if app.ai_show_report { tl("Свернуть отчёт") } else { tl("Показать отчёт") })
                        .small()
                        .ghost()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ai_show_report = !this.ai_show_report;
                            cx.notify();
                        })),
                ),
        );
        if app.ai_show_report {
            c = c.child(
                div()
                    .id("report")
                    .max_h(px(360.))
                    .overflow_y_scroll()
                    .p_2()
                    .rounded_md()
                    .bg(th.background)
                    .border_1()
                    .border_color(th.border)
                    .font_family("monospace")
                    .text_xs()
                    .child(text),
            );
        }
        c = c.child(Textarea::new(&app.ai_question)).child(
            h_flex()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("ai_send")
                        .label(tl("Отправить в Claude"))
                        .small()
                        .primary()
                        .disabled(!ready || app.busy)
                        .tooltip(if ready { tl("Отчёт уйдёт в Anthropic по вашему API-ключу") } else { tl("Нужен API-ключ — см. ниже") })
                        .on_click(cx.listener(|this, _, _, cx| this.ai_send(cx))),
                )
                .child(Button::new("ai_copy").label(tl("Скопировать отчёт с инструкцией")).small().outline().on_click(cx.listener(|this, _, _, cx| this.ai_copy(cx))))
                .child(Button::new("ai_save").label(tl("Сохранить .md в Загрузки")).small().ghost().on_click(cx.listener(|this, _, _, cx| this.ai_save(cx)))),
        );
        if !ready {
            let err = s(&status, "error");
            c = c.child(muted(
                if err.is_empty() { tl("Отправка недоступна. Скопируйте отчёт и вставьте в любой чат с ИИ.").to_string() } else { format!("{err}") },
                cx,
            ));
        }
        root = root.child(c);
    }

    // история
    let jobs = app.ai.as_ref().and_then(|a| a["jobs"].as_array().cloned()).unwrap_or_default();
    root = root.child(section(netmon_i18n::tr!("Разборы ({})", jobs.len()), cx));
    if jobs.is_empty() {
        root = root.child(empty(tl("Пока не было"), cx));
    }
    let open = app.ai_open.or_else(|| jobs.first().and_then(|j| j["id"].as_i64()));
    for j in jobs.iter().take(30) {
        let id = j["id"].as_i64().unwrap_or(0);
        let st = s(j, "status");
        let (stl, stc) = match st.as_str() {
            "done" => (tl("готово"), th.success),
            "error" => (tl("ошибка"), th.danger),
            _ => (tl("думает…"), th.info),
        };
        let is_open = open == Some(id);
        let mut c = card(cx).gap_2().child(
            h_flex()
                .id(("job", id as usize))
                .gap_2()
                .items_center()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ai_open = if is_open { Some(-1) } else { Some(id) };
                    cx.notify();
                }))
                .child(tag(stl, stc))
                .child(div().font_weight(FontWeight::SEMIBOLD).child(s(j, "scope")))
                .child(muted(fmt_ts(n(j, "ts")), cx))
                .when(!s(j, "question").is_empty(), |d| d.child(muted(netmon_i18n::tr!("вопрос: {}", s(j, "question")), cx)))
                .child(div().flex_1())
                .when(n(j, "tokens_in") > 0.0, |d| d.child(muted(netmon_i18n::tr!("{} → {} токенов", n(j, "tokens_in"), n(j, "tokens_out")), cx)))
                .child(muted(if is_open { "▾" } else { "▸" }, cx)),
        );
        if is_open {
            match st.as_str() {
                "done" => {
                    let md = s(j, "result");
                    c = c
                        .child(TextView::markdown(("md", id as usize), md.clone()).selectable(true))
                        .child(h_flex().child(Button::new(("copyres", id as usize)).label(tl("Скопировать ответ")).small().ghost().on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(md.clone()));
                            this.toast(tl("Ответ скопирован"), true, cx);
                        }))));
                }
                "error" => c = c.child(div().text_sm().text_color(th.danger).child(s(j, "error"))),
                _ => c = c.child(muted(tl("Claude разбирает отчёт, обычно это 1–3 минуты. Можно закрыть окно — придёт уведомление."), cx)),
            }
        }
        root = root.child(c);
    }

    root = root.child(section(tl("Ключ API"), cx)).child(
        card(cx)
            .child(muted(
                netmon_i18n::tr!("Модель {}. Ключ создаётся на platform.claude.com → API Keys. Anthropic хранит запросы к этой модели до 30 дней. Разбор за сутки обычно стоит $0.10–0.50.", s(&status, "model")),
                cx,
            ))
            .child(key_row(app, "ai_key", "ai_key_set", cx)),
    );
    root
}

fn key_row(app: &mut NetmonApp, which: &'static str, set_flag: &str, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let set = app.summary.as_ref().map(|s| s["settings"][set_flag] == true).unwrap_or(false);
    let input = if which == "ai_key" { app.key_input.clone() } else { app.vt_input.clone() };
    h_flex()
        .gap_2()
        .items_center()
        .child(div().w(px(340.)).child(Input::new(&input).mask_toggle()))
        .child(Button::new((which, 1usize)).label(tl("Сохранить")).small().primary().on_click(cx.listener(move |this, _, window, cx| this.save_key(which, window, cx))))
        .when(set, |d| {
            d.child(tag(tl("ключ задан"), th.success)).child(Button::new((which, 2usize)).label(tl("Удалить")).small().ghost().on_click(cx.listener(move |this, _, _, cx| {
                let mut body = serde_json::Map::new();
                body.insert(which.into(), Value::String(String::new()));
                this.post("/api/settings", Value::Object(body), |v, _, cx| v.toast(tl("Ключ удалён"), true, cx), cx);
            })))
        })
}

// ---------------------------------------------------------------- Настройки

pub fn settings(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let Some(st) = app.summary.as_ref().map(|s| s["settings"].clone()) else {
        return v_flex().child(empty(tl("Загрузка…"), cx));
    };
    let th = cx.theme().clone();
    let row = |title: &str, hint: &str, ctl: AnyElement, cx: &App| {
        h_flex()
            .gap_4()
            .items_center()
            .py_2()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(v_flex().flex_1().min_w_0().child(div().font_weight(FontWeight::MEDIUM).child(title.to_string())).when(!hint.is_empty(), |d| d.child(muted(hint.to_string(), cx))))
            .child(ctl)
    };
    let sw = |key: &'static str, cx: &mut Context<NetmonApp>| -> AnyElement {
        Switch::new(key)
            .checked(st[key] == true)
            .on_click(cx.listener(move |this, v: &bool, _, cx| this.set_setting(key, json!(*v), cx)))
            .into_any_element()
    };
    let notify = s(&st, "notify");
    let ask = s(&st, "ask_new");
    let remote = s(&st, "remote");

    let mut c = card(cx).gap_0();
    // язык: названия — на самих языках, чтобы найти свой, даже если сейчас выбран чужой
    let cur_lang = { let l = s(&st, "lang"); if l.is_empty() { "auto".to_string() } else { l } };
    let mut langs = h_flex().gap_1().flex_wrap().justify_end().max_w(px(560.));
    let auto_label = format!("{} ({})", tl("Как в системе"), netmon_i18n::LANGS.iter().find(|x| x.0 == netmon_i18n::lang()).map(|x| x.1).unwrap_or(""));
    for (i, (code, name)) in std::iter::once(("auto", auto_label.as_str())).chain(netmon_i18n::LANGS.iter().copied()).enumerate() {
        let sel = cur_lang == code;
        let code = code.to_string();
        langs = langs.child(
            Button::new(("lang", i))
                .label(name.to_string())
                .xsmall()
                .when(sel, |b| b.primary())
                .when(!sel, |b| b.ghost())
                .on_click(cx.listener(move |this, _, _, cx| {
                    netmon_i18n::set_lang(&code);
                    this.set_setting("lang", json!(code.clone()), cx);
                    cx.notify();
                })),
        );
    }
    c = c.child(row("Язык · Language", "", langs.into_any_element(), cx));
    c = c.child(row(
        tl("Уведомления на рабочий стол"),
        "",
        seg("notify", notify.as_str(), &[("all", tl("Все")), ("critical", tl("Только критичные")), ("off", tl("Выключены"))], cx, |this, v, cx| {
            this.set_setting("notify", json!(v), cx)
        })
        .into_any_element(),
        cx,
    ));
    c = c.child(row(
        tl("Спрашивать перед выходом в сеть новых программ"),
        tl("Ядро задерживает соединение, пока вы не ответите в уведомлении"),
        seg("ask", ask.as_str(), &[("off", tl("Нет")), ("unpackaged", tl("Не из пакетов")), ("all", tl("Все новые"))], cx, |this, v, cx| {
            this.set_setting("ask_new", json!(v), cx)
        })
        .into_any_element(),
        cx,
    ));
    c = c.child(row(
        tl("Уведомления на телефон (Telegram / ntfy)"),
        tl("Работает, если Telegram или ntfy уже настроены"),
        seg("remote", remote.as_str(), &[("all", tl("Все")), ("critical", tl("Критичные")), ("off", tl("Выключены"))], cx, |this, v, cx| {
            this.set_setting("remote", json!(v), cx)
        })
        .into_any_element(),
        cx,
    ));
    let s0 = sw("show_standard", cx);
    c = c.child(row(
        tl("Показывать стандартное поведение системы"),
        tl("Службы systemd и snap, обновления, тесты сборки, проверка самого netmon. Выключено — такие срабатывания сохраняются в истории, но не показываются, не попадают в отчёт и не присылают уведомлений"),
        s0,
        cx,
    ));
    let s1 = sw("usb_guard", cx);
    c = c.child(row(tl("Не подключать новые USB без разрешения"), tl("Защита от «BadUSB»: новая клавиатура не заработает, пока не разрешите"), s1, cx));
    let s2 = sw("redact", cx);
    c = c.child(row(tl("Скрывать пароли и токены в сохранённых запросах"), "", s2, cx));
    let s3 = sw("store_payloads", cx);
    c = c.child(row(tl("Сохранять содержимое исходящих запросов"), tl("Тела запросов хранятся локально, пароли скрываются"), s3, cx));
    let s4 = sw("intel", cx);
    c = c.child(row(tl("Сверять адреса со списками угроз"), tl("Обновляются раз в сутки"), s4, cx));
    let s5 = sw("geo", cx);
    c = c.child(row(tl("Определять страну и владельца адреса"), "", s5, cx));
    let s6 = sw("honey", cx);
    c = c.child(row(tl("Файлы-ловушки"), tl("Поддельные ключи и пароли: их чтение — явный признак кражи"), s6, cx));
    let s7 = sw("daily_report", cx);
    c = c.child(row(tl("Ежедневная сводка"), "", s7, cx));
    let s8 = sw("quiet_tty", cx);
    c = c.child(row(tl("Не шуметь о командах из терминала"), tl("Запуски из вашего терминала реже вызывают тревогу"), s8, cx));

    let muted_list: Vec<String> = st["muted"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let mut mutes = v_flex().gap_1();
    for (i, m) in muted_list.iter().enumerate() {
        let m2 = m.clone();
        mutes = mutes.child(
            h_flex()
                .gap_2()
                .items_center()
                .child(div().text_sm().flex_1().child(m.clone()))
                .child(Button::new(("unmute", i)).label(tl("Вернуть уведомления")).small().ghost().on_click(cx.listener(move |this, _, _, cx| {
                    this.post("/api/settings", json!({"unmute": m2.clone()}), |v, _, cx| v.toast(tl("Уведомления включены"), true, cx), cx)
                }))),
        );
    }

    v_flex()
        .gap_3()
        .child(c)
        .child(section(tl("Без уведомлений"), cx))
        .child(if muted_list.is_empty() { empty(tl("Все программы присылают уведомления"), cx) } else { card(cx).child(mutes) })
        .child(section(tl("Обновления"), cx))
        .child(update_card(app, cx))
        .child(section(tl("Хранение истории"), cx))
        .child(history_card(app, cx))
        .child(section(tl("Уведомления на телефон"), cx))
        .child(remote_card(app, cx))
        .child(section("VirusTotal", cx))
        .child(card(cx).child(muted(tl("Проверка хешей новых программ без загрузки самих файлов. Бесплатный ключ: virustotal.com → профиль → API Key."), cx)).child(key_row(app, "vt_key", "vt_key_set", cx)))
        .child(section(tl("Ещё"), cx))
        .child(
            card(cx)
                .child(muted(tl("Обслуживание"), cx))
                .child(
                    h_flex()
                        .gap_2()
                        .child(Button::new("audit").label(tl("Проверить систему")).small().outline().on_click(cx.listener(|this, _, _, cx| {
                            this.post("/api/audit_run", json!({}), |v, _, cx| v.toast(tl("Проверка запущена — результат придёт тревогами"), true, cx), cx)
                        })))
                        .child(Button::new("intelupd").label(tl("Обновить списки угроз")).small().outline().on_click(cx.listener(|this, _, _, cx| {
                            this.post("/api/intel_update", json!({}), |v, _, cx| v.toast(tl("Обновление запущено"), true, cx), cx)
                        })))
                ),
        )
        .child(div().h_4().text_color(th.muted_foreground))
}

fn update_card(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let Some(u) = app.pages.get("update").cloned() else { return card(cx).child(muted(tl("Загрузка…"), cx)) };
    let cur = s(&u, "current");
    let latest = s(&u, "latest");
    let mut c = card(cx);
    if u["enabled"] != true {
        return c
            .child(div().font_weight(FontWeight::MEDIUM).child(netmon_i18n::tr!("Версия {}", cur)))
            .child(muted(tl("Эта сборка сделана из исходников и сама не обновляется: после изменений запустите sudo ./install.sh. Сборки из релизов GitHub обновляются сами."), cx));
    }
    let status = if u["newer"] == true {
        netmon_i18n::tr!("доступна версия {}", latest)
    } else if !latest.is_empty() {
        tl("установлена последняя версия").to_string()
    } else {
        tl("ещё не проверялось").to_string()
    };
    c = c.child(
        h_flex()
            .gap_3()
            .items_center()
            .child(v_flex().flex_1().child(div().font_weight(FontWeight::MEDIUM).child(netmon_i18n::tr!("Версия {}", cur))).child(muted(status, cx)))
            .child(Button::new("upd_check").label(tl("Проверить")).small().outline().on_click(cx.listener(|this, _, _, cx| {
                this.post("/api/update_check", json!({"install": false}), |v, r, cx| {
                    let ok = r["ok"] == true;
                    v.toast(if ok { s(&r, "message") } else { s(&r, "error") }, ok, cx);
                    v.refresh(cx);
                }, cx)
            })))
            .when(u["newer"] == true, |d| {
                d.child(Button::new("upd_install").label(tl("Обновить сейчас")).small().primary().on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/update_check", json!({"install": true}), |v, r, cx| {
                        let ok = r["ok"] == true;
                        v.toast(if ok { s(&r, "message") } else { s(&r, "error") }, ok, cx);
                    }, cx)
                })))
            }),
    );
    let auto = u["auto"] != false;
    c = c.child(
        h_flex()
            .gap_4()
            .items_center()
            .pt_2()
            .child(v_flex().flex_1().min_w_0().child(div().font_weight(FontWeight::MEDIUM).child(tl("Обновляться автоматически"))).child(muted(tl("Раз в сутки; ставятся только сборки, подписанные ключом проекта. Если новая версия не запустится — вернётся прежняя"), cx)))
            .child(Switch::new("auto_update").checked(auto).on_click(cx.listener(|this, v: &bool, _, cx| this.set_setting("auto_update", json!(*v), cx)))),
    );
    if !s(&u, "error").is_empty() {
        c = c.child(div().text_sm().text_color(th.danger).child(s(&u, "error")));
    }
    if u["rolled_back"].is_object() {
        c = c.child(div().text_sm().text_color(th.warning).child(netmon_i18n::tr!("Версия {} не запустилась на этом компьютере — возвращена прежняя", s(&u["rolled_back"], "version"))));
    }
    if !s(&u, "updated_from").is_empty() {
        c = c.child(muted(netmon_i18n::tr!("Обновлено с версии {}", s(&u, "updated_from")), cx));
    }
    c
}

fn history_card(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> Div {
    let sm = app.summary.clone().unwrap_or(Value::Null);
    let days = sm["settings"]["retention_days"].as_u64().unwrap_or(30) as u32;
    let from = n(&sm, "history_from");
    card(cx)
        .child(
            h_flex()
                .gap_3()
                .items_center()
                .child(div().flex_1().font_weight(FontWeight::MEDIUM).child(tl("Сколько хранить события, запуски, отправки и трафик")))
                .child(seg("ret", days, &[(7, tl("7 дн")), (14, tl("14 дн")), (30, tl("Месяц")), (90, tl("3 мес")), (180, tl("Полгода")), (365, tl("Год"))], cx, |this, v, cx| {
                    this.set_setting("retention_days", json!(v), cx)
                })),
        )
        .child(muted(
            netmon_i18n::tr!("База сейчас: {}{}. Старое удаляется раз в час; непросмотренные тревоги не удаляются. Профиль программ и разрешения хранятся всегда.", bytes(n(&sm, "db_size")), if from > 0.0 { netmon_i18n::tr!(", самая старая запись — {}", fmt_ts(from)) } else { String::new() }),
            cx,
        ))
}

fn remote_card(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let sm = app.summary.clone().unwrap_or(Value::Null);
    let st = sm["settings"].clone();
    let configured = sm["remote_configured"] == true;
    let guard = &sm["guard"];
    let hb = if s(&st, "heartbeat_url").is_empty() {
        String::new()
    } else if !s(guard, "ping_error").is_empty() {
        netmon_i18n::tr!("ошибка: {}", s(guard, "ping_error"))
    } else if n(guard, "last_ping") > 0.0 {
        netmon_i18n::tr!("последний пульс {}", ago(n(guard, "last_ping")))
    } else {
        tl("ещё не отправлялся").into()
    };
    let lbl = |t: &str| div().w(px(110.)).flex_none().text_sm().child(t.to_string());
    card(cx)
        .gap_2()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(lbl("Telegram"))
                .child(div().w(px(300.)).child(Input::new(&app.tg_token).mask_toggle()))
                .child(div().w(px(170.)).child(Input::new(&app.tg_chat)))
                .child(Button::new("tg_save").label(tl("Сохранить")).small().primary().on_click(cx.listener(|this, _, window, cx| {
                    let tok = this.tg_token.read(cx).value().trim().to_string();
                    let chat = this.tg_chat.read(cx).value().trim().to_string();
                    let mut body = json!({"tg_chat": chat});
                    if !tok.is_empty() {
                        body["tg_token"] = json!(tok);
                    }
                    this.tg_token.update(cx, |s, cx| s.set_value("", window, cx));
                    this.post("/api/settings", body, |v, _, cx| v.toast(tl("Telegram сохранён"), true, cx), cx);
                })))
                .child(Button::new("tg_find").label(tl("Найти chat id")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                    this.tg_msg = Some(tl("ищу…").into());
                    cx.notify();
                    this.post("/api/tg_chats", json!({}), |v, res, cx| {
                        let chats = res.as_array().cloned().unwrap_or_default();
                        if chats.is_empty() {
                            v.tg_msg = Some(tl("сообщений боту не найдено — напишите ему /start и повторите").into());
                        } else {
                            let id = s(&chats[0], "id");
                            v.pending_chat = Some(id);
                            v.tg_msg = Some(netmon_i18n::tr!("найдено: {} — нажмите «Сохранить»", chats.iter().map(|c| if s(c, "name").is_empty() { s(c, "id") } else { format!("{} ({})", s(c, "id"), s(c, "name")) }).collect::<Vec<_>>().join(", ")));
                        }
                        cx.notify();
                    }, cx);
                }))),
        )
        .child(muted(
            netmon_i18n::tr!("{}Создайте бота у @BotFather, вставьте токен, напишите боту /start и нажмите «Найти chat id».{}", if st["tg_token_set"] == true { tl("Токен сохранён (введите новый, чтобы заменить). ") } else { "" }, app.tg_msg.as_ref().map(|m| format!("  — {m}")).unwrap_or_default()),
            cx,
        ))
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(lbl("ntfy"))
                .child(div().w(px(300.)).child(Input::new(&app.ntfy_url)))
                .child(div().w(px(170.)).child(Input::new(&app.ntfy_token).mask_toggle()))
                .child(Button::new("ntfy_save").label(tl("Сохранить")).small().primary().on_click(cx.listener(|this, _, window, cx| {
                    let url = this.ntfy_url.read(cx).value().trim().to_string();
                    let tok = this.ntfy_token.read(cx).value().trim().to_string();
                    let mut body = json!({"ntfy_url": url});
                    if !tok.is_empty() {
                        body["ntfy_token"] = json!(tok);
                    }
                    this.ntfy_token.update(cx, |s, cx| s.set_value("", window, cx));
                    this.post("/api/settings", body, |v, _, cx| v.toast(tl("ntfy сохранён"), true, cx), cx);
                }))),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(Button::new("rtest").label(tl("Отправить проверочное")).small().outline().disabled(!configured).on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/notify_test", json!({}), |v, _, cx| v.toast(tl("Отправлено — проверьте телефон"), true, cx), cx)
                })))
                .when(!s(&sm, "remote_error").is_empty(), |d| d.child(div().text_sm().text_color(th.danger).child(s(&sm, "remote_error")))),
        )
        .child(muted(tl("В уведомление уходит заголовок тревоги и строка с программой и адресом — через серверы Telegram/ntfy. Тема ntfy.sh публичная для того, кто знает имя: делайте её длинной и случайной."), cx))
        .child(div().h(px(1.)).bg(th.border))
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(lbl(tl("Пульс")))
                .child(div().w(px(400.)).child(Input::new(&app.hb_url)))
                .child(Button::new("hb_save").label(tl("Сохранить")).small().primary().on_click(cx.listener(|this, _, _, cx| {
                    let url = this.hb_url.read(cx).value().trim().to_string();
                    this.post("/api/settings", json!({"heartbeat_url": url}), |v, _, cx| v.toast(tl("Пульс сохранён"), true, cx), cx);
                })))
                .child(muted(hb, cx)),
        )
        .child(muted(tl("Раз в 5 минут netmon отмечается на внешнем сервисе (бесплатно: healthchecks.io → New check → период 5 мин). Если отметки пропали — netmon убит, компьютер выключен или без сети, и сервис сообщит вам сам."), cx))
}

// ---------------------------------------------------------------- Компьютеры

/// Сервер netmon (приём данных с других компьютеров) и отправка своих данных на сервер.
pub fn hosts(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child(tl("Компьютеры")));
    let Some(d) = app.pages.get("hosts").cloned() else {
        return root.child(muted(tl("загрузка…"), cx));
    };
    let srv = d["server"].clone();
    let on = srv["on"] == true;

    // --- сервер
    let mut c = card(cx)
        .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Собирать данные с других компьютеров")))
        .child(muted(
            tl("Этот компьютер становится сервером: другие компьютеры с netmon присылают сюда соединения, запуски, тревоги и отчёты. Их видно слева в списке «Компьютер», уведомления о их тревогах приходят сюда."),
            cx,
        ))
        .child(seg("srv_on", on, &[(false, tl("Выключено")), (true, tl("Включено"))], cx, |this, v, cx| {
            this.post("/api/server", json!({"on": v}), move |a, r, cx| {
                a.pages.insert("hosts", r);
                a.toast(if v { tl("Приём данных включён") } else { tl("Приём данных выключен") }, true, cx);
            }, cx);
        }));
    if on {
        if !s(&srv, "error").is_empty() {
            c = c.child(div().text_sm().text_color(th.danger).child(netmon_i18n::tr!("Ошибка: {}", s(&srv, "error"))));
        }
        let addrs: Vec<String> = srv["addrs"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
        c = c.child(muted(
            netmon_i18n::tr!("{} · порт {} (TLS) · адреса: {}", if srv["running"] == true { tl("принимаю") } else { tl("не запущен") }, n(&srv, "port"), if addrs.is_empty() { "—".into() } else { addrs.join(", ") }),
            cx,
        ));
        if srv["ufw"] == true {
            c = c.child(div().text_sm().text_color(th.warning).child(netmon_i18n::tr!("Файрвол ufw включён — откройте порт: sudo ufw allow {}/tcp", n(&srv, "port"))));
        }
        let code = s(&srv, "code");
        if !code.is_empty() {
            let shown = format!("{}…{}", code.chars().take(18).collect::<String>(), code.chars().rev().take(6).collect::<String>().chars().rev().collect::<String>());
            c = c
                .child(div().mt_1().font_weight(FontWeight::MEDIUM).child(tl("Код подключения")))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().px_2().py_1().rounded_md().bg(th.muted).font_family("monospace").text_sm().child(shown))
                        .child(Button::new("code_copy").label(tl("Скопировать код")).small().primary().on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(code.clone()));
                            this.toast(tl("Код скопирован"), true, cx);
                        })))
                        .child(Button::new("code_new").label(tl("Новый код")).small().ghost().tooltip(tl("Старый код перестанет подходить новым компьютерам; уже подключённые продолжат работать")).on_click(cx.listener(|this, _, _, cx| {
                            this.post("/api/server", json!({"regen": true}), |a, r, cx| {
                                a.pages.insert("hosts", r);
                                a.toast(tl("Новый код готов — старый больше не подходит"), true, cx);
                            }, cx);
                        }))),
                )
                .child(muted(
                    tl("На другом компьютере установите netmon (sudo ./install.sh) и выполните: sudo netmon-svc join КОД — или вставьте код в его окне, раздел «Компьютеры». Код содержит ключ: передавайте его как пароль."),
                    cx,
                ));
        }
    }
    root = root.child(c);

    // --- список компьютеров
    let hosts = d["hosts"].as_array().cloned().unwrap_or_default();
    if !hosts.is_empty() {
        let mut c = card(cx).gap_0().child(div().pb_2().font_weight(FontWeight::SEMIBOLD).child(netmon_i18n::tr!("Подключённые компьютеры: {}", hosts.len())));
        for (i, h) in hosts.iter().enumerate() {
            let hid = s(h, "hid");
            let hid2 = hid.clone();
            let name = s(h, "name");
            let online = h["online"] == true;
            let alerts = n(h, "alerts_new") as i64;
            let crit = n(h, "critical") as i64;
            c = c.child(
                h_flex()
                    .py_2()
                    .gap_3()
                    .items_center()
                    .border_t_1()
                    .border_color(th.border)
                    .child(div().size(px(9.)).flex_none().rounded_full().bg(if online { th.success } else { th.muted_foreground }))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(h_flex().gap_2().child(div().font_weight(FontWeight::SEMIBOLD).child(name.clone())).child(muted(s(h, "addr"), cx)))
                            .child(muted(
                                format!(
                                    "{} · {} · {}{}",
                                    if online { tl("на связи").to_string() } else { netmon_i18n::tr!("нет связи, последний раз {}", ago(n(h, "last_seen"))) },
                                    s(h, "os"),
                                    if s(h, "mode") == "learn" { tl("обучение") } else { tl("наблюдение") },
                                    if h["control"] == true { tl(" · разрешил серверу решать тревоги") } else { "" }
                                ),
                                cx,
                            ))
                            .child(muted(netmon_i18n::tr!("история: {}", bytes(n(h, "db_size"))), cx)),
                    )
                    .when(alerts > 0, |d| d.child(tag(netmon_i18n::tr!("новых тревог: {}", alerts), if crit > 0 { th.danger } else { th.warning })))
                    .child(Button::new(("h_open", i)).label(tl("Открыть")).small().primary().on_click(cx.listener(move |this, _, _, cx| this.set_host(Some(hid.clone()), cx))))
                    .child(Button::new(("h_forget", i)).label(tl("Забыть")).small().ghost().tooltip(tl("Удалить историю компьютера с сервера. Если не сменить код, компьютер подключится снова и пришлёт историю заново.")).on_click(cx.listener(move |this, _, _, cx| {
                        let name = name.clone();
                        this.post("/api/host_forget", json!({"hid": hid2}), move |a, r, cx| {
                            a.pages.insert("hosts", r);
                            a.toast(netmon_i18n::tr!("«{}» удалён с сервера", name), true, cx);
                        }, cx);
                    }))),
            );
        }
        root = root.child(c);
    } else if on {
        root = root.child(empty(tl("Пока ни один компьютер не подключился"), cx));
    }

    // --- клиент
    let up = d["uplink"].clone();
    let configured = up["configured"] == true;
    let mut c = card(cx)
        .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Отправлять данные этого компьютера на сервер")))
        .child(muted(tl("Свои тревоги и уведомления у этого компьютера остаются; окно на нём не обязательно — достаточно службы."), cx));
    if configured {
        let state = if !s(&up, "error").is_empty() {
            (th.danger, netmon_i18n::tr!("ошибка: {}", s(&up, "error")))
        } else if up["last_ok"].is_number() {
            (
                th.success,
                netmon_i18n::tr!("отправляю на {}{} · последняя отправка {}{}", s(&up, "server"), if s(&up, "server_name").is_empty() { String::new() } else { format!(" ({})", s(&up, "server_name")) }, ago(n(&up, "last_ok")), if up["backlog"] == true { tl(" · догоняю историю…") } else { "" }),
            )
        } else {
            (th.muted_foreground, netmon_i18n::tr!("подключаюсь к {}…", s(&up, "server")))
        };
        c = c
            .child(div().text_sm().text_color(state.0).child(state.1))
            .child(muted(netmon_i18n::tr!("отправлено записей с запуска службы: {}", n(&up, "sent") as i64), cx))
            .child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .child(div().text_sm().child(tl("Разрешить серверу решать тревоги (разрешать, блокировать):")))
                    .child(seg("up_ctl", up["control"] == true, &[(false, tl("Нет")), (true, tl("Да"))], cx, |this, v, cx| {
                        this.set_setting("upstream_control", json!(v), cx);
                        this.pages.remove("hosts");
                    })),
            )
            .child(muted(tl("Отметки «просмотрено» с сервера применяются всегда."), cx))
            .child(h_flex().child(Button::new("join_off").label(tl("Перестать отправлять")).small().ghost().on_click(cx.listener(|this, _, _, cx| {
                this.post("/api/join", json!({"code": ""}), |a, r, cx| {
                    a.pages.insert("hosts", r);
                    a.toast(tl("Отправка на сервер выключена"), true, cx);
                }, cx);
            }))));
    }
    c = c.child(
        h_flex()
            .gap_2()
            .child(div().w(px(420.)).child(Input::new(&app.join_input)))
            .child(Button::new("join_go").label(if configured { tl("Сменить сервер") } else { tl("Подключить") }).small().primary().on_click(cx.listener(|this, _, window, cx| {
                let code = this.join_input.read(cx).value().trim().to_string();
                if code.is_empty() {
                    return;
                }
                this.join_input.update(cx, |s, cx| s.set_value("", window, cx));
                this.post("/api/join", json!({"code": code}), |a, r, cx| {
                    a.pages.insert("hosts", r);
                    a.toast(tl("Код принят — подключаюсь к серверу"), true, cx);
                }, cx);
            }))),
    );
    root.child(c)
}
