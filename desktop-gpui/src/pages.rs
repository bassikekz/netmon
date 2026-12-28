//! Разделы, перенесённые из бывшей веб-версии: сводка, трафик, лента, запуски, данные,
//! секреты, автозапуск, блокировки, проверка системы, карточка программы, хронология, справка.
use netmon_i18n::t as tl;

use crate::views::{ago, alert_card, bytes, card, empty, fmt_ts, muted, n, s, section, seg, sev_color, stat, tag};
use crate::{Detail, NetmonApp};
use gpui::prelude::*;
use gpui::*;
use gpui_component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::Input,
    v_flex, ActiveTheme, Disableable, Sizable,
};
use serde_json::{json, Value};

// ---------------------------------------------------------------- общее

fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn dur(sec: f64) -> String {
    if sec <= 0.0 {
        "—".into()
    } else if sec < 60.0 {
        netmon_i18n::tr!("{} с", format!("{:.0}", sec))
    } else if sec < 3600.0 {
        netmon_i18n::tr!("{} мин", format!("{:.0}", sec / 60.0))
    } else if sec < 86400.0 {
        netmon_i18n::tr!("{} ч", format!("{:.1}", sec / 3600.0)).replace(".0 ", " ")
    } else {
        netmon_i18n::tr!("{} дн", format!("{:.1}", sec / 86400.0)).replace(".0 ", " ")
    }
}

fn hm(ts: f64) -> String {
    jiff::Timestamp::from_second(ts as i64)
        .map(|t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%H:%M").to_string())
        .unwrap_or_default()
}

fn loading(app: &NetmonApp, cx: &App) -> Div {
    empty(if app.error.is_some() { tl("Нет связи со службой") } else { tl("Загрузка…") }, cx)
}

fn page<'a>(app: &'a NetmonApp, key: &str) -> Option<&'a Value> {
    app.pages.get(key)
}

fn title_row(title: &str, cx: &App) -> Div {
    h_flex().gap_3().items_center().child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child(title.to_string())).child(div().w(px(1.))).text_color(cx.theme().foreground)
}

fn banner(text: impl Into<SharedString>, color: Hsla, cx: &App) -> Div {
    card(cx).border_color(color).child(div().text_sm().text_color(color).child(text.into()))
}

/// Ссылка на карточку программы.
fn prog_link(id: impl Into<ElementId>, name: String, exe: String, cx: &mut Context<NetmonApp>) -> Stateful<Div> {
    let th = cx.theme().clone();
    div()
        .id(id)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(th.link)
        .cursor_pointer()
        .child(name)
        .on_click(cx.listener(move |this, _, _, cx| this.open_program(&exe, cx)))
}

/// Столбики по времени; подписи слева/справа и пик.
fn chart(values: &[f64], left: String, right: String, cx: &App) -> Div {
    let th = cx.theme();
    let max = values.iter().cloned().fold(1.0, f64::max);
    v_flex()
        .gap_1()
        .child(
            h_flex()
                .h(px(120.))
                .items_end()
                .gap(px(2.))
                .border_b_1()
                .border_color(th.border)
                .children(values.iter().map(|v| {
                    div()
                        .flex_1()
                        .h(px(((v / max) * 116.0).max(if *v > 0.0 { 2.0 } else { 0.0 }) as f32))
                        .rounded_t(px(2.))
                        .bg(th.blue)
                })),
        )
        .child(h_flex().child(muted(left, cx)).child(div().flex_1()).child(muted(netmon_i18n::tr!("пик: {}", bytes(max)), cx)).child(div().flex_1()).child(muted(right, cx)))
}

/// Ячейка «куда»: домен или IP, назначение, владелец, страна.
fn dest_cell(d: &Value, cx: &App) -> Div {
    let th = cx.theme();
    let domain = s(d, "domain");
    let ip = s(d, "ip");
    let mut chips = h_flex().gap_1().flex_wrap();
    let scope = s(d, "scope");
    if scope == "internet" && d["purpose"].is_object() {
        chips = chips.child(tag(s(&d["purpose"], "label"), purpose_color(&s(&d["purpose"], "cat"), cx)));
    } else if !scope.is_empty() {
        chips = chips.child(tag(scope_label(&scope), th.muted_foreground));
    }
    if !s(d, "org").is_empty() {
        chips = chips.child(tag(s(d, "org"), th.muted_foreground));
    }
    let g = &d["geo"];
    if g.is_object() {
        chips = chips.child(tag(format!("{} {}", s(g, "flag"), s(g, "country")), th.muted_foreground));
    }
    v_flex()
        .gap(px(2.))
        .min_w_0()
        .child(if domain.is_empty() {
            div().font_family("monospace").child(ip.clone())
        } else {
            h_flex()
                .gap_2()
                .child(div().font_weight(FontWeight::SEMIBOLD).child(domain))
                .when(s(d, "domain_src") == "ptr", |x| x.child(muted(tl("(обр. DNS)"), cx)))
                .child(muted(ip.clone(), cx))
        })
        .child(chips)
}

fn scope_label(s: &str) -> String {
    match s {
        "internet" => tl("интернет"),
        "lan" => tl("локальная сеть"),
        "local" => tl("этот компьютер"),
        "multicast" => tl("рассылка в сети"),
        "any" => tl("доступен из сети"),
        x => x,
    }
    .to_string()
}

fn purpose_color(cat: &str, cx: &App) -> Hsla {
    match cat {
        "unknown" | "tunnel" | "paste" => cx.theme().warning,
        "telemetry" | "ads" => cx.theme().info,
        "pentest" => cx.theme().magenta,
        _ => cx.theme().muted_foreground,
    }
}

fn verdict(v: &str, cx: &App) -> Div {
    let th = cx.theme();
    match v {
        "ok" => tag(tl("✓ в профиле"), th.success),
        "new" => tag(tl("⚠ вне профиля"), th.warning),
        "local" => tag(tl("локально"), th.muted_foreground),
        _ => div(),
    }
}

fn flag_line(f: &Value, cx: &App) -> Div {
    let lvl = s(f, "level");
    let allowed = f["allowed"] == true;
    let color = if allowed { cx.theme().muted_foreground } else { sev_color(&lvl, cx) };
    div()
        .text_sm()
        .text_color(color)
        .child(format!("{} {}{}", if allowed { "✓" } else { "⚠" }, s(f, "text"), if allowed { tl(" (разрешено)") } else { "" }))
}

/// Раскрывающийся блок: заголовок-кнопка и содержимое по клику.
fn details(app: &NetmonApp, key: String, summary: String, body: impl FnOnce(&App) -> AnyElement, cx: &mut Context<NetmonApp>) -> Div {
    let open = app.open.contains(&key);
    let k2 = key.clone();
    let mut d = v_flex().gap_1().child(
        div()
            .id(SharedString::from(format!("det-{key}")))
            .text_sm()
            .text_color(cx.theme().link)
            .cursor_pointer()
            .child(format!("{} {summary}", if open { "▾" } else { "▸" }))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle(k2.clone(), cx))),
    );
    if open {
        d = d.child(body(cx));
    }
    d
}

fn pre(text: String, cx: &App) -> Div {
    div()
        .p_2()
        .rounded_md()
        .bg(cx.theme().background)
        .border_1()
        .border_color(cx.theme().border)
        .font_family("monospace")
        .text_xs()
        .child(text)
}

/// diff: строки «+» зелёные, «-» красные.
fn diff_block(text: &str, cx: &App) -> Div {
    let th = cx.theme();
    let mut b = v_flex().p_2().rounded_md().bg(th.background).border_1().border_color(th.border).font_family("monospace").text_xs();
    for l in text.lines().take(400) {
        let c = if l.starts_with("+++") || l.starts_with("---") || l.starts_with("@@") {
            th.muted_foreground
        } else if l.starts_with('+') {
            th.success
        } else if l.starts_with('-') {
            th.danger
        } else {
            th.foreground
        };
        b = b.child(div().text_color(c).child(if l.is_empty() { " ".to_string() } else { l.to_string() }));
    }
    b
}

fn row_line(cx: &App) -> Div {
    h_flex().gap_3().py_1p5().items_start().border_b_1().border_color(cx.theme().border.opacity(0.6))
}

// ---------------------------------------------------------------- Сводка за день

fn kind_ru(k: &str) -> &str {
    match k {
        "new_program" => tl("Новая программа"),
        "new_port" => tl("Необычный порт"),
        "new_host" => tl("Новый адрес"),
        "new_listen" => tl("Новый порт"),
        "inbound" => tl("Входящее"),
        "spike" => tl("Всплеск"),
        "rate" => tl("Частота"),
        "hash" => tl("Файл изменён"),
        "exec" => tl("Запуск"),
        "persist" => tl("Автозапуск"),
        "secret" => tl("Утечка данных"),
        "file" => tl("Чтение секретов"),
        "kernel" => tl("Ядро и права"),
        "traffic" => tl("Объём"),
        "beacon" => tl("Маяк"),
        "intel" => tl("Вредоносный адрес"),
        "dns" => "DNS",
        "guard" => tl("Самозащита"),
        "lan" => tl("Локальная сеть"),
        "usb" => "USB",
        "auth" => tl("Входы"),
        "revshell" => tl("Обратная оболочка"),
        x => x,
    }
}

pub fn report(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let day_label = jiff::Timestamp::from_second(app.report_day)
        .map(|t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%d.%m.%Y").to_string())
        .unwrap_or_default();
    let is_today = app.report_day >= crate_today();
    let mut root = v_flex().gap_3().child(
        title_row(tl("Сводка за день"), cx)
            .child(Button::new("rd_prev").label("◀").small().ghost().on_click(cx.listener(|this, _, _, cx| {
                this.report_day -= 86400;
                this.pages.remove("report");
                this.refresh(cx);
            })))
            .child(div().font_weight(FontWeight::SEMIBOLD).child(day_label))
            .child(Button::new("rd_next").label("▶").small().ghost().disabled(is_today).on_click(cx.listener(|this, _, _, cx| {
                this.report_day += 86400;
                this.pages.remove("report");
                this.refresh(cx);
            })))
            .child(muted(tl("Каждый день в 21:00 краткая сводка приходит уведомлением (отключается в настройках)."), cx)),
    );
    let Some(d) = page(app, "report").cloned() else { return root.child(loading(app, cx)) };
    let std_hidden = n(&d, "std_hidden") as i64;
    root = root.child(crate::views::std_toggle(app, std_hidden, cx));
    let alerts = arr(&d["alerts"]);
    let total: f64 = alerts.iter().map(|a| n(a, "n")).sum();
    let crit: f64 = alerts.iter().filter(|a| s(a, "severity") == "critical").map(|a| n(a, "n")).sum();
    let hourly = arr(&d["hourly"]);
    let tx: f64 = hourly.iter().map(|h| n(h, "tx")).sum();
    let rx: f64 = hourly.iter().map(|h| n(h, "rx")).sum();
    let newp = arr(&d["new_programs"]);
    root = root
        .child(
            h_flex()
                .gap_3()
                .child(stat(tl("Тревоги"), format!("{total}"), Some(if crit > 0.0 { th.danger } else { th.foreground }), cx).child(muted(if crit > 0.0 { netmon_i18n::tr!("▲ {} критичных", crit) } else { tl("без критичных").into() }, cx)))
                .child(stat(tl("Новые программы в сети"), newp.len().to_string(), None, cx))
                .child(stat(tl("Отправлено / получено"), format!("{} / {}", bytes(tx), bytes(rx)), None, cx))
                .child(stat(tl("Соединений"), format!("{}", n(&d["connections"], "n")), None, cx).child(muted(netmon_i18n::tr!("{} разных адресов", n(&d["connections"], "d")), cx))),
        )
        .child(
            h_flex()
                .gap_3()
                .child(stat(tl("Запусков программ"), format!("{}", n(&d["execs"], "n")), None, cx).child(muted(netmon_i18n::tr!("подозрительных: {}", n(&d["execs"], "flagged")), cx)))
                .child(stat(tl("Чтения секретов чужими"), format!("{}", n(&d, "files_bad")), if n(&d, "files_bad") > 0.0 { Some(th.danger) } else { None }, cx))
                .child(stat(tl("Изменений автозапуска"), format!("{}", n(&d, "persist")), None, cx))
                .child(stat(tl("Отправок с содержимым"), format!("{}", n(&d["payloads"], "n")), None, cx).child(muted(netmon_i18n::tr!("с пометками: {}", n(&d["payloads"], "flagged")), cx))),
        )
        .child(card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Отправлено по часам"))).child(chart(&hourly.iter().map(|h| n(h, "tx")).collect::<Vec<_>>(), "00:00".into(), "24:00".into(), cx)));

    // по видам
    let mut kinds: Vec<(String, f64, f64)> = vec![];
    for a in &alerts {
        let k = s(a, "kind");
        let i = kinds.iter().position(|x| x.0 == k).unwrap_or_else(|| {
            kinds.push((k.clone(), 0.0, 0.0));
            kinds.len() - 1
        });
        kinds[i].1 += n(a, "n");
        if s(a, "severity") == "critical" {
            kinds[i].2 += n(a, "n");
        }
    }
    kinds.sort_by(|a, b| b.1.total_cmp(&a.1));
    let kmap: std::collections::HashMap<String, f64> = arr(&d["kernel"]).iter().map(|r| (s(r, "type"), n(r, "n"))).collect();
    let mut kc = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Тревоги по видам")));
    if kinds.is_empty() {
        kc = kc.child(muted(tl("Тревог не было"), cx));
    }
    for (k, total, c) in &kinds {
        kc = kc.child(h_flex().gap_2().text_sm().child(div().flex_1().child(kind_ru(k).to_string())).child(div().child(format!("{total}"))).when(*c > 0.0, |d| d.child(tag(format!("▲ {c}"), th.danger))));
    }
    kc = kc.child(muted(
        netmon_i18n::tr!("Ядро: модулей загружено {}, получений root {}, отладок чужих процессов {}.", kmap.get("module").unwrap_or(&0.0), kmap.get("root").unwrap_or(&0.0), kmap.get("ptrace").unwrap_or(&0.0)),
        cx,
    ));
    let mut tc = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Больше всех отправили")));
    for (i, r) in arr(&d["top_tx"]).iter().enumerate() {
        tc = tc.child(h_flex().gap_2().text_sm().child(prog_link(("rtop", i), s(r, "name"), s(r, "exe"), cx)).child(div().flex_1()).child(div().child(bytes(n(r, "tx")))).child(muted(netmon_i18n::tr!("получено {}", bytes(n(r, "rx"))), cx)));
    }
    root = root.child(h_flex().gap_3().items_start().child(kc).child(tc));
    if !newp.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Впервые вышли в сеть")));
        for (i, p) in newp.iter().enumerate() {
            c = c.child(
                row_line(cx)
                    .child(v_flex().flex_1().min_w_0().child(prog_link(("rnew", i), s(p, "name"), s(p, "exe"), cx)).child(muted(if s(p, "real").is_empty() { s(p, "exe") } else { s(p, "real") }, cx).truncate()))
                    .child(muted(if s(p, "package").is_empty() { tl("не из пакета").into() } else { s(p, "package") }, cx))
                    .child(muted(hm(n(p, "first_seen")), cx)),
            );
        }
        root = root.child(c);
    }
    let list = arr(&d["alert_list"]);
    if !list.is_empty() {
        root = root.child(section(tl("Тревоги за день"), cx));
        for a in list.iter().take(100) {
            root = root.child(alert_card(a, true, app.limited(), cx));
        }
    }
    root
}

fn crate_today() -> i64 {
    jiff::Zoned::now().start_of_day().map(|z| z.timestamp().as_second()).unwrap_or(0)
}

// ---------------------------------------------------------------- Трафик

pub fn traffic(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(
        title_row(tl("Трафик"), cx)
            .child(seg("th", app.traffic_hours, &[(1, tl("Час")), (24, tl("Сутки")), (168, tl("Неделя"))], cx, |this, v, cx| {
                this.traffic_hours = v;
                this.pages.remove("traffic");
                this.refresh(cx);
            }))
            .child(muted(tl("без локального (127.0.0.1)"), cx)),
    );
    let Some(d) = page(app, "traffic").cloned() else { return root.child(loading(app, cx)) };
    if d["active"] != true {
        root = root.child(banner(tl("Объём трафика не считается (служба без прав администратора?). Маяки и страны работают."), th.warning, cx));
    }
    let since = n(&d, "since");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs_f64()).unwrap_or(0.0);
    if since > 0.0 && now - since < 86400.0 {
        root = root.child(banner(netmon_i18n::tr!("Первые сутки — запоминаю норму объёма для каждой программы; тревоги «Большая отправка» начнутся после {}.", fmt_ts(since + 86400.0)), th.info, cx));
    }
    let series = arr(&d["series"]);
    let tx: f64 = series.iter().map(|x| n(x, "tx")).sum();
    let rx: f64 = series.iter().map(|x| n(x, "rx")).sum();
    let beacons = arr(&d["beacons"]);
    let unk = beacons.iter().filter(|b| b["known"] != true).count();
    root = root
        .child(
            h_flex()
                .gap_3()
                .child(stat(tl("Отправлено"), bytes(tx), None, cx))
                .child(stat(tl("Получено"), bytes(rx), None, cx))
                .child(stat(tl("Маяки к неизвестным адресам"), unk.to_string(), if unk > 0 { Some(th.danger) } else { None }, cx).child(muted(netmon_i18n::tr!("всего регулярных подключений: {}", beacons.len()), cx))),
        )
        .child(
            card(cx)
                .child(div().font_weight(FontWeight::SEMIBOLD).child(netmon_i18n::tr!("Отправлено по {}", if n(&d, "step") == 3600.0 { tl("часам") } else { tl("5 минутам") })))
                .child(chart(&series.iter().map(|x| n(x, "tx")).collect::<Vec<_>>(), series.first().map(|x| hm(n(x, "t"))).unwrap_or_default(), tl("сейчас").into(), cx)),
        );
    let mut top = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Кто сколько отправил")));
    let tops = arr(&d["top"]);
    if tops.is_empty() {
        top = top.child(muted(tl("Данных пока нет"), cx));
    } else {
        top = top.child(h_flex().gap_2().text_xs().text_color(th.muted_foreground).child(div().flex_1().child(tl("Программа"))).child(div().w(px(80.)).text_right().child(tl("Отправлено"))).child(div().w(px(80.)).text_right().child(tl("Получено"))).child(div().w(px(90.)).text_right().child(tl("Норма в час"))));
    }
    for (i, r) in tops.iter().enumerate() {
        top = top.child(
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().flex_1().min_w_0().child(prog_link(("ttop", i), s(r, "name"), s(r, "exe"), cx)))
                .child(div().w(px(80.)).text_right().child(bytes(n(r, "tx"))))
                .child(div().w(px(80.)).text_right().text_color(th.muted_foreground).child(bytes(n(r, "rx"))))
                .child(div().w(px(90.)).text_right().text_color(th.muted_foreground).child(if r["max_tx_hour"].is_null() { "—".into() } else { bytes(n(r, "max_tx_hour")) })),
        );
    }
    let mut ctr = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Страны — куда ходили программы")));
    let countries = arr(&d["countries"]);
    if countries.is_empty() {
        let g = &d["geo"];
        ctr = ctr.child(muted(if g["ready"] == true { tl("Данных пока нет").to_string() } else { netmon_i18n::tr!("База стран ещё загружается (раз в неделю, ~10 МБ){}", g["error"].as_str().map(|e| format!(": {e}")).unwrap_or_default()) }, cx));
    }
    for c in countries.iter().take(30) {
        ctr = ctr.child(
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().flex_1().child(format!("{} {}", s(c, "flag"), if s(c, "country").is_empty() { s(c, "cc") } else { s(c, "country") })))
                .child(div().child(format!("{}", n(c, "count"))))
                .child(muted(netmon_i18n::tr!("{} адр.", n(c, "ips")), cx)),
        );
    }
    root = root.child(h_flex().gap_3().items_start().child(top).child(ctr));
    let mut bc = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Регулярные подключения (маяки)"))).child(muted(tl("Одна программа к одному адресу через почти равные промежутки. Проверка обновлений и синхронизация тоже так выглядят — это нормально, если адрес известен программе."), cx));
    if beacons.is_empty() {
        bc = bc.child(muted(tl("Регулярных подключений не найдено. Нужно минимум 7 подключений с равным шагом от 15 с до часа."), cx));
    }
    for (i, b) in beacons.iter().enumerate() {
        let iv = n(b, "interval");
        bc = bc.child(
            row_line(cx)
                .text_sm()
                .child(div().w(px(160.)).child(prog_link(("tb", i), s(b, "name"), s(b, "exe"), cx)))
                .child(div().flex_1().min_w_0().font_family("monospace").truncate().child(s(b, "dest")))
                .child(div().w(px(90.)).child(netmon_i18n::tr!("каждые {}", if iv < 120.0 { netmon_i18n::tr!("{} с", format!("{:.0}", iv)) } else { netmon_i18n::tr!("{} мин", format!("{:.0}", iv / 60.0)) })))
                .child(muted(format!("±{:.0}%", n(b, "jitter") * 100.0), cx))
                .child(div().w(px(60.)).text_right().child(netmon_i18n::tr!("{} раз", n(b, "count"))))
                .child(muted(ago(n(b, "last")), cx))
                .child(if b["known"] == true { tag(tl("✓ известен"), th.success) } else { tag(tl("⚠ новый"), th.danger) }),
        );
    }
    root.child(bc)
}

// ---------------------------------------------------------------- Лента

fn kind_label(k: &str) -> &str {
    match k {
        "out" => tl("исходящее"),
        "in" => tl("входящее"),
        "listen" => tl("слушает"),
        x => x,
    }
}

pub fn feed(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let root = v_flex().gap_3().child(
        title_row(tl("Лента событий"), cx)
            .child(seg("fl", app.feed_local, &[(false, tl("Без локальных")), (true, tl("С локальными"))], cx, |this, v, cx| {
                this.feed_local = v;
                this.refresh(cx);
            }))
            .child(Button::new("fp").label(if app.feed_paused { tl("▶ Продолжить") } else { tl("⏸ Пауза") }).small().outline().on_click(cx.listener(|this, _, _, cx| {
                this.feed_paused = !this.feed_paused;
                this.refresh(cx);
                cx.notify();
            })))
            .child(muted(tl("последние 300, обновляется каждые 3 с"), cx)),
    );
    let Some(d) = page(app, "feed").cloned() else { return root.child(loading(app, cx)) };
    let ev = arr(&d);
    if ev.is_empty() {
        return root.child(empty(tl("Событий пока нет"), cx));
    }
    let mut c = card(cx).gap_0();
    for (i, e) in ev.iter().enumerate() {
        let kind = s(e, "kind");
        let port = &e["port"];
        let where_: AnyElement = if kind == "listen" {
            muted(if s(e, "raddr") == "any" { tl("из сети") } else { tl("локально") }, cx).into_any_element()
        } else {
            h_flex()
                .gap_2()
                .min_w_0()
                .overflow_hidden()
                .child(if s(e, "domain").is_empty() { div().font_family("monospace").truncate().child(s(e, "raddr")) } else { div().flex_none().max_w(px(240.)).font_weight(FontWeight::SEMIBOLD).truncate().child(s(e, "domain")) })
                .when(!s(e, "domain").is_empty(), |d| d.child(muted(s(e, "raddr"), cx).min_w(px(40.)).truncate()))
                .when(!s(e, "org").is_empty(), |d| d.child(tag(s(e, "org"), th.muted_foreground)))
                .when(e["geo"].is_object(), |d| d.child(tag(format!("{} {}", s(&e["geo"], "flag"), s(&e["geo"], "country")), th.muted_foreground)))
                .into_any_element()
        };
        let port_txt = format!(
            "{} {}",
            if kind == "out" { s(e, "rport") } else { s(e, "lport") },
            if s(port, "name") != "?" { s(port, "name") } else { String::new() }
        );
        let susp = s(port, "suspicious");
        c = c.child(
            row_line(cx)
                .text_sm()
                .items_center()
                .child(div().w(px(70.)).flex_none().text_color(th.muted_foreground).child(hm_s(n(e, "ts"))))
                .child(
                    h_flex()
                        .w(px(200.))
                        .flex_none()
                        .overflow_hidden()
                        .gap_1()
                        .child(prog_link(("fe", i), s(e, "name"), s(e, "exe"), cx).truncate())
                        .child(muted(format!("pid {}", s(e, "pid")), cx).flex_none()),
                )
                .child(div().w(px(90.)).flex_none().child(kind_label(&kind).to_string()))
                .child(div().flex_1().min_w_0().overflow_hidden().child(where_))
                .child(
                    v_flex()
                        .w(px(230.))
                        .flex_none()
                        .overflow_hidden()
                        .gap(px(2.))
                        .child(div().truncate().child(port_txt))
                        .when(!susp.is_empty(), |d| d.child(tag(format!("⚠ {susp}"), th.danger).truncate())),
                )
                .child(div().flex_none().child(verdict(&s(e, "verdict"), cx))),
        );
    }
    root.child(c)
}

fn hm_s(ts: f64) -> String {
    jiff::Timestamp::from_second(ts as i64)
        .map(|t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%H:%M:%S").to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- Запуски (+ ядро)

pub fn execs(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let sm = app.summary.clone().unwrap_or(Value::Null);
    let mut root = v_flex().gap_3().child(
        title_row(tl("Запуски программ"), cx)
            .child(seg("ef", app.exec_flagged, &[(true, tl("С пометками")), (false, tl("Все"))], cx, |this, v, cx| {
                this.exec_flagged = v;
                this.pages.remove("execs");
                this.refresh(cx);
            }))
            .child(div().w(px(320.)).child(Input::new(&app.exec_q).cleanable(true))),
    );
    if app.exec_flagged && app.exec_around.is_none() {
        let hidden = n(&sm, "execs_std_24h") as i64;
        root = root.child(crate::views::std_toggle(app, hidden, cx).child(muted(tl("(число — за сутки)"), cx)));
    }
    if let Some(ts) = app.exec_around {
        root = root.child(
            card(cx).border_color(th.info).child(
                h_flex()
                    .gap_3()
                    .child(div().flex_1().text_sm().text_color(th.info).child(netmon_i18n::tr!("Запуски за 2 минуты до {} и полминуты после — кто мог внести изменение", fmt_ts(ts))))
                    .child(Button::new("around_x").label(tl("× показать все")).xsmall().ghost().on_click(cx.listener(|this, _, _, cx| {
                        this.exec_around = None;
                        this.pages.remove("execs");
                        this.refresh(cx);
                    }))),
            ),
        );
    }
    root = root.child(muted(
        format!(
            "{}{}",
            if sm["exec_active"] == true { tl("Каждый запуск: откуда, кем и с какой командной строкой.") } else { tl("Нужны права администратора — запуски не видны.") },
            if n(&sm, "exec_dropped") > 0.0 { netmon_i18n::tr!(" Пропущено при перегрузке: {}.", n(&sm, "exec_dropped")) } else { String::new() }
        ),
        cx,
    ));

    // ядро и права
    if let Some(k) = page(app, "kernel").cloned() {
        let rows = arr(&k);
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Ядро и права"))).child(muted(tl("загрузка модулей, получение root, отладка чужих процессов"), cx));
        if rows.is_empty() {
            c = c.child(muted(tl("Событий пока не было."), cx));
        }
        for (i, r) in rows.iter().take(40).enumerate() {
            let ty = match s(r, "type").as_str() {
                "module" => tl("модуль ядра").to_string(),
                "root" => tl("получил root").to_string(),
                "ptrace" => tl("доступ к чужому процессу").to_string(),
                x => x.to_string(),
            };
            let flags = s(r, "flags");
            let aid = r["alert_id"].as_i64();
            c = c.child(
                row_line(cx)
                    .text_sm()
                    .child(div().w(px(100.)).text_color(th.muted_foreground).child(ago(n(r, "ts"))))
                    .child(div().w(px(180.)).child(tag(ty, if flags.is_empty() { th.muted_foreground } else { th.danger })))
                    .child(
                        h_flex()
                            .w(px(200.))
                            .gap_1()
                            .child(if s(r, "exe").is_empty() { div().child(s(r, "comm")).into_any_element() } else { prog_link(("kr", i), s(r, "name"), s(r, "exe"), cx).into_any_element() })
                            .child(muted(format!("pid {}", s(r, "pid")), cx)),
                    )
                    .child(div().flex_1().min_w_0().child(s(r, "detail")))
                    .when(!flags.is_empty(), |d| d.child(tag(format!("⚠ {flags}"), th.danger)))
                    .when_some(aid, |d, aid| d.child(timeline_btn(("kra", i), aid, cx))),
            );
        }
        root = root.child(c);
    }

    let Some(d) = page(app, "execs").cloned() else { return root.child(loading(app, cx)) };
    let rows = arr(&d);
    if rows.is_empty() {
        return root.child(empty(if app.exec_flagged { tl("Подозрительных запусков нет") } else { tl("Запусков нет") }, cx));
    }
    let mut c = card(cx).gap_0();
    for (i, r) in rows.iter().take(300).enumerate() {
        let chain: Vec<String> = arr(&r["chain"]).iter().map(|x| s(x, "name")).collect();
        let cmd = s(r, "cmdline");
        let aid = r["alert_id"].as_i64();
        let flags = arr(&r["flags"]);
        c = c.child(
            row_line(cx)
                .child(div().w(px(70.)).text_sm().text_color(th.muted_foreground).child(hm_s(n(r, "ts"))))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(h_flex().gap_2().child(prog_link(("ex", i), s(r, "name"), s(r, "exe"), cx)).child(muted(format!("pid {} · {}", s(r, "pid"), s(r, "user")), cx)))
                        .child(div().text_sm().font_family("monospace").child(if cmd.chars().count() > 300 { format!("{}…", cmd.chars().take(300).collect::<String>()) } else { cmd }))
                        .child(muted(
                            if s(r, "path") != s(r, "real") { netmon_i18n::tr!("файл: {} → {}", s(r, "path"), s(r, "real")) } else { s(r, "real") },
                            cx,
                        ))
                        .child(muted(format!("{} › {}", if chain.is_empty() { "?".into() } else { chain.join(" › ") }, s(r, "name")), cx)),
                )
                .child(div().w(px(130.)).text_sm().child(if s(r, "package").is_empty() { tl("не из пакета").into() } else { s(r, "package") }))
                .child(
                    v_flex()
                        .w(px(300.))
                        .gap(px(2.))
                        .children(flags.iter().map(|f| flag_line(f, cx)))
                        .when(!s(r, "std").is_empty(), |d| d.child(tag(netmon_i18n::tr!("стандартное: {}", s(r, "std")), th.muted_foreground)))
                        .when_some(aid, |d, aid| d.child(timeline_btn(("exa", i), aid, cx))),
                ),
        );
    }
    root.child(c)
}

fn timeline_btn(id: impl Into<ElementId>, aid: i64, cx: &mut Context<NetmonApp>) -> Button {
    Button::new(id).label(tl("тревога →")).xsmall().ghost().on_click(cx.listener(move |this, _, _, cx| {
        this.set_tab(crate::T_ALERTS, cx);
        this.open_detail(Some(Detail::Timeline(aid)), cx);
    }))
}

// ---------------------------------------------------------------- Что уходит в сеть

fn lib_name(l: &str) -> String {
    match l {
        "ssl" => "OpenSSL",
        "gnutls" => "GnuTLS",
        "node" => "Node.js",
        "go" => "Go",
        x => x,
    }
    .to_string()
}

fn payload_rows(app: &NetmonApp, rows: &[Value], show_prog: bool, prefix: &str, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let mut c = card(cx).gap_0();
    for (i, r) in rows.iter().enumerate() {
        let lib = s(r, "lib");
        let what = if !s(r, "method").is_empty() {
            format!("{} {}", s(r, "method"), s(r, "target"))
        } else if !s(r, "proto").is_empty() {
            s(r, "proto")
        } else if r["binary"] == true {
            tl("двоичные данные").into()
        } else {
            tl("данные").into()
        };
        let key = format!("{prefix}-pl-{}", s(r, "id").if_empty(i.to_string()));
        let text = s(r, "text");
        let size = n(r, "size");
        c = c.child(
            row_line(cx)
                .child(div().w(px(70.)).text_sm().text_color(th.muted_foreground).child(hm_s(n(r, "ts"))))
                .when(show_prog, |d| d.child(v_flex().w(px(150.)).child(prog_link(SharedString::from(format!("{prefix}-p{i}")), s(r, "name"), s(r, "exe"), cx)).child(muted(format!("pid {}", s(r, "pid")), cx))))
                .child(
                    v_flex()
                        .w(px(240.))
                        .gap(px(2.))
                        .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).truncate().child(format!(
                            "{}{}",
                            if s(r, "domain").is_empty() { s(r, "raddr") } else { s(r, "domain") },
                            if n(r, "rport") > 0.0 { format!(":{}", s(r, "rport")) } else { String::new() }
                        )))
                        .child(if lib == "tcp" { tag(tl("⚠ без шифрования"), th.warning) } else { tag(format!("🔒 TLS · {}", lib_name(&lib)), th.success) })
                        .when(!s(r, "org").is_empty(), |d| d.child(muted(s(r, "org"), cx))),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(div().text_sm().font_family("monospace").truncate().child(what))
                        .children(arr(&r["flags"]).iter().map(|f| flag_line(f, cx)))
                        .child(details(
                            app,
                            key,
                            netmon_i18n::tr!("содержимое ({} из {} байт{})", n(r, "captured"), size, if r["redacted"] == true { tl(", пароли скрыты") } else { "" }),
                            |cx| pre(text, cx).into_any_element(),
                            cx,
                        )),
                )
                .child(div().w(px(70.)).text_sm().text_right().child(bytes(size))),
        );
    }
    c
}

trait IfEmpty {
    fn if_empty(self, other: String) -> String;
}
impl IfEmpty for String {
    fn if_empty(self, other: String) -> String {
        if self.is_empty() { other } else { self }
    }
}

pub fn data(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let sm = app.summary.clone().unwrap_or(Value::Null);
    let libs: Vec<String> = arr(&sm["payload_libs"]).iter().filter_map(|x| x.as_str().map(lib_name)).collect();
    let mut root = v_flex().gap_3().child(
        title_row(tl("Что уходит в сеть"), cx)
            .child(seg("df", app.data_flagged, &[(false, tl("Все")), (true, tl("Без шифрования и с пометками"))], cx, |this, v, cx| {
                this.data_flagged = v;
                this.pages.remove("data");
                this.refresh(cx);
            }))
            .child(div().w(px(320.)).child(Input::new(&app.data_q).cleanable(true))),
    );
    root = root.child(banner(
        if sm["capture_payload"] == true {
            netmon_i18n::tr!("Видно содержимое: всё, что идёт по TCP без шифрования, и HTTPS программ на {} (curl, wget, Python, git, apt и др.) — до шифрования. Не видно содержимое браузеров, Java, Go, Node, Telegram, snap-приложений: они шифруют своими библиотеками. Сохраняются первые ~512 байт каждой из первых 3 отправок соединения. {}", if libs.is_empty() { tl("OpenSSL и GnuTLS").into() } else { libs.join(", ") }, if sm["settings"]["redact"] == true { tl("Пароли, токены и cookies скрываются.") } else { tl("Скрытие паролей выключено.") })
        } else if let Some(note) = sm["payload_note"].as_str().filter(|_| sm["payload_tcp"] == true) {
            // служба на Rust: видно только то, что идёт без шифрования
            format!("{note} {}",
                if sm["settings"]["redact"] == true { tl("Пароли, токены и cookies скрываются.") } else { tl("Скрытие паролей выключено.") })
        } else if let Some(note) = sm["payload_note"].as_str() {
            netmon_i18n::tr!("Сбор содержимого сейчас не работает (нужны права администратора). {}", note)
        } else {
            tl("Перехват содержимого выключен.").into()
        },
        th.info,
        cx,
    ));
    let Some(d) = page(app, "data").cloned() else { return root.child(loading(app, cx)) };
    let rows = arr(&d);
    if rows.is_empty() {
        return root.child(empty(tl("Пока ничего не перехвачено"), cx));
    }
    let app_ref: &NetmonApp = app;
    let t = payload_rows(app_ref, &rows[..rows.len().min(300)], true, "data", cx);
    root.child(t)
}

// ---------------------------------------------------------------- Секреты

pub fn files(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(
        title_row(tl("Кто открывал секреты"), cx).child(seg("fb", app.files_bad, &[(true, tl("Только чужие")), (false, tl("Все"))], cx, |this, v, cx| {
            this.files_bad = v;
            this.pages.remove("files");
            this.refresh(cx);
        })),
    );
    root = root.child(muted(tl("Ядро (fanotify) сообщает, какой процесс открыл файл — ещё до того, как данные куда-то уйдут. «Чужие» — программы, которым это не положено; своим (браузер — к своим паролям, ssh — к ключам) можно."), cx));
    let Some(d) = page(app, "files").cloned() else { return root.child(loading(app, cx)) };
    let st = &d["status"];
    if st["active"] != true {
        root = root.child(banner(netmon_i18n::tr!("Контроль секретов не работает: {}", if s(st, "error").is_empty() { tl("нужен root").into() } else { s(st, "error") }), th.danger, cx));
    }
    let rows = arr(&d["rows"]);
    if rows.is_empty() {
        root = root.child(empty(if app.files_bad { tl("Чужие программы секреты не открывали.") } else { tl("Пока никто не открывал.") }, cx));
    } else {
        let mut c = card(cx).gap_0();
        for (i, r) in rows.iter().take(300).enumerate() {
            let ok = r["allowed"] == true;
            let aid = r["alert_id"].as_i64();
            c = c.child(
                row_line(cx)
                    .text_sm()
                    .child(div().w(px(100.)).text_color(th.muted_foreground).child(ago(n(r, "ts"))))
                    .child(v_flex().w(px(180.)).child(prog_link(("fl", i), s(r, "name"), s(r, "exe"), cx)).child(muted(format!("pid {}{}", s(r, "pid"), if r["tty"] == true || n(r, "tty") > 0.0 { tl(" · из терминала") } else { "" }), cx)))
                    .child(v_flex().flex_1().min_w_0().gap(px(2.)).child(tag(s(r, "cat_name"), if ok { th.muted_foreground } else { th.danger })).child(div().font_family("monospace").text_xs().child(s(r, "path"))))
                    .child(div().w(px(140.)).text_color(th.muted_foreground).child(s(r, "parent")))
                    .child(v_flex().w(px(110.)).child(if ok { tag(tl("✓ можно"), th.success) } else { tag(tl("⚠ чужая"), th.danger) }).when_some(aid, |d, aid| d.child(timeline_btn(("fla", i), aid, cx)))),
            );
        }
        root = root.child(c);
    }
    // приманки и запись
    let mut honey = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Приманки"))).child(muted(tl("Фальшивые секреты: любое чтение — тревога. Создаются только там, где файла не было."), cx));
    if d["honey_on"] != true {
        honey = honey.child(muted(tl("Выключены в настройках"), cx));
    } else if arr(&d["honey"]).is_empty() {
        honey = honey.child(muted(tl("Ещё не созданы (нужен root)"), cx));
    }
    for h in arr(&d["honey"]) {
        honey = honey.child(h_flex().gap_2().text_sm().child(div().flex_1().font_family("monospace").text_xs().child(s(&h, "path"))).child(if h["exists"] == true { tag(tl("на месте"), th.success) } else { tag(tl("удалена"), th.danger) }));
    }
    let pw = &d["pipewire"];
    let mut rec = card(cx).flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Сейчас записывают"))).child(muted(tl("микрофон и видео через PipeWire, раз в 5 с"), cx));
    if !s(pw, "error").is_empty() {
        rec = rec.child(div().text_sm().text_color(th.danger).child(s(pw, "error")));
    }
    let active = arr(&pw["active"]);
    if active.is_empty() {
        rec = rec.child(muted(if pw["running"] == true { tl("Никто не записывает") } else { tl("Не запущено") }, cx));
    }
    for a in active {
        rec = rec.child(
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().child(if s(&a, "cat") == "mic" { tl("🎙 микрофон") } else { tl("🎥 видео") }))
                .child(div().font_weight(FontWeight::SEMIBOLD).child(if s(&a, "binary").is_empty() { s(&a, "app") } else { s(&a, "binary") }))
                .child(muted(netmon_i18n::tr!("pid {} · с {}", s(&a, "pid"), hm(n(&a, "since"))), cx)),
        );
    }
    root = root.child(h_flex().gap_3().items_start().child(honey).child(rec));
    // что охраняется
    let mut g = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Что охраняется")));
    for (i, c) in arr(&st["categories"]).iter().enumerate() {
        let id = s(c, "id");
        let watched: Vec<String> = arr(&c["watched"]).iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let allowed: Vec<String> = arr(&c["allowed"]).iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let learned: Vec<String> = arr(&c["learned"]).iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let pipewire = id == "mic" || id == "screen";
        let wl = watched.join("\n");
        let al = format!("{}{}", allowed.join(", "), if learned.is_empty() { String::new() } else { netmon_i18n::tr!("\nдобавлено вами/обучением: {}", learned.join(", ")) });
        g = g.child(
            row_line(cx)
                .child(v_flex().w(px(240.)).child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(c, "name"))).child(muted(s(c, "desc"), cx)))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(if pipewire {
                            muted(tl("потоки PipeWire"), cx)
                        } else {
                            details(app, format!("fw{i}"), netmon_i18n::tr!("{} путей", watched.len()), |cx| pre(if wl.is_empty() { tl("на этом компьютере нет").into() } else { wl }, cx).into_any_element(), cx)
                        })
                        .child(details(app, format!("fa{i}"), tl("кому можно").into(), |_| div().text_sm().child(al).into_any_element(), cx)),
                ),
        );
    }
    root.child(g)
}

// ---------------------------------------------------------------- Автозапуск

pub fn persist(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3();
    let Some(d) = page(app, "persist").cloned() else { return root.child(title_row(tl("Автозапуск"), cx)).child(loading(app, cx)) };
    root = root.child(title_row(tl("Изменения в автозапуске и правах"), cx).child(muted(netmon_i18n::tr!("проверка раз в 30 с{}", if n(&d, "last_scan") > 0.0 { netmon_i18n::tr!(", последняя {}", ago(n(&d, "last_scan"))) } else { String::new() }), cx)));
    let ch = arr(&d["changes"]);
    if ch.is_empty() {
        root = root.child(empty(tl("Изменений пока не было. Первый проход запоминает исходное состояние."), cx));
    } else {
        let mut c = card(cx).gap_0();
        for (i, x) in ch.iter().take(200).enumerate() {
            let lvl = s(x, "level");
            let change = match s(x, "change").as_str() {
                "added" => tl("новый файл"),
                "modified" => tl("изменён"),
                "removed" => tl("удалён"),
                _ => "?",
            };
            let diff = s(x, "diff");
            let ts = n(x, "ts");
            let aid = x["alert_id"].as_i64();
            c = c.child(
                row_line(cx)
                    .child(div().w(px(100.)).text_sm().text_color(th.muted_foreground).child(ago(ts)))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(x, "category")))
                            .child(div().text_xs().font_family("monospace").child(s(x, "path")))
                            .when(!s(x, "notes").is_empty(), |d| d.child(muted(s(x, "notes"), cx)))
                            .when(!diff.is_empty(), |d| d.child(details(app, format!("pd{i}"), tl("что изменилось").into(), |cx| diff_block(&diff, cx).into_any_element(), cx))),
                    )
                    .child(tag(change, if lvl == "info" || lvl.is_empty() { th.muted_foreground } else { sev_color(&lvl, cx) }))
                    .child(
                        v_flex()
                            .w(px(200.))
                            .child(Button::new(("pex", i)).label(tl("кто запускался в это время")).xsmall().ghost().on_click(cx.listener(move |this, _, _, cx| {
                                this.set_tab(crate::T_EXECS, cx);
                                this.exec_around = Some(ts);
                                this.pages.remove("execs");
                                this.refresh(cx);
                            })))
                            .when_some(aid, |d, aid| d.child(timeline_btn(("pa", i), aid, cx))),
                    ),
            );
        }
        root = root.child(c);
    }
    let mut g = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Что охраняется")));
    for (i, c) in arr(&d["categories"]).iter().enumerate() {
        let list: Vec<String> = arr(&c["files"]).iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let text = list.join("\n");
        g = g.child(
            row_line(cx)
                .child(v_flex().w(px(260.)).child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(c, "name"))).child(muted(s(c, "desc"), cx)))
                .child(div().flex_1().min_w_0().child(details(app, format!("pc{i}"), netmon_i18n::tr!("{} файлов", n(c, "count")), |cx| pre(text, cx).into_any_element(), cx))),
        );
    }
    root.child(g)
}

// ---------------------------------------------------------------- Блокировки

pub fn blocks(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(title_row(tl("Блокировки"), cx));
    let Some(d) = page(app, "blocks").cloned() else { return root.child(loading(app, cx)) };
    if let Some(name) = app.host_name() {
        root = root.child(banner(netmon_i18n::tr!("Блокировки компьютера «{}» — только просмотр: добавить или снять можно на нём самом.", name), th.info, cx));
        for (key, label) in [("ips", tl("Адреса")), ("domains", tl("Домены")), ("exes", tl("Программы без сети"))] {
            let items: Vec<String> = match &d[key] {
                Value::Object(m) => m.keys().cloned().collect(),
                Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| s(x, "key"))).collect(),
                _ => vec![],
            };
            let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(format!("{label}: {}", items.len())));
            for it in items.iter().take(200) {
                c = c.child(div().text_sm().font_family("monospace").child(it.clone()));
            }
            root = root.child(c);
        }
        return root;
    }
    if d["available"] != true {
        root = root.child(banner(tl("Блокировка недоступна: нужны root и nftables."), th.danger, cx));
    } else if !s(&d, "error").is_empty() {
        root = root.child(banner(netmon_i18n::tr!("Ошибка блокировки: {}", s(&d, "error")), th.danger, cx));
    }
    root = root.child(
        card(cx)
            .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Заблокировать вручную")))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(360.)).child(Input::new(&app.block_input)))
                    .child(Button::new("bl_add").label(tl("⛔ Заблокировать")).small().danger().on_click(cx.listener(|this, _, _, cx| {
                        let v = this.block_input.read(cx).value().trim().to_string();
                        if v.is_empty() {
                            return;
                        }
                        let kind = if is_ip_or_net(&v) { "ip" } else { "domain" };
                        this.post("/api/block", json!({"kind": kind, "value": v}), move |v2, _, cx| {
                            v2.clear_block_input = true;
                            v2.toast(netmon_i18n::tr!("Заблокировано: {}", v), true, cx)
                        }, cx);
                    }))),
            )
            .child(muted(tl("Блокируется в обе стороны для всех программ. Домен — все его известные и будущие адреса."), cx)),
    );
    let dr = &d["dropped"];
    let mut list = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Адреса и домены"))).child(muted(netmon_i18n::tr!("отброшено пакетов: {}", n(dr, "ip4") + n(dr, "ip6")), cx)));
    let mut any = false;
    for (kind, key) in [("ip", "ips"), ("domain", "domains")] {
        if let Some(m) = d[key].as_object() {
            for (k, v) in m {
                any = true;
                list = list.child(block_row(kind, k.clone(), v, cx));
            }
        }
    }
    if !any {
        list = list.child(muted(tl("Ничего не заблокировано"), cx));
    }
    root = root.child(list);
    let mut ex = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Программы без сети"))).child(muted(netmon_i18n::tr!("отброшено пакетов: {}", n(dr, "exe")), cx)));
    match d["exes"].as_object() {
        Some(m) if !m.is_empty() => {
            for (k, v) in m {
                ex = ex.child(block_row("exe", k.clone(), v, cx));
            }
        }
        _ => ex = ex.child(muted(tl("Нет"), cx)),
    }
    ex = ex.child(muted(
        netmon_i18n::tr!("Программа и её дочерние процессы не могут открывать новые соединения, в том числе после перезапуска. Открытые соединения продолжают работать — чтобы оборвать их, завершите процесс.{}", if d["cgroup"] == true { "" } else { tl(" Сейчас недоступно: не удалось создать cgroup.") }),
        cx,
    ));
    root = root.child(ex);
    let intel = &d["intel"];
    let mut ic = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Списки вредоносных адресов"))).child(muted(if intel["enabled"] == true { tl("обновляются раз в сутки") } else { tl("выключено в настройках") }, cx)));
    for src in arr(&intel["sources"]) {
        ic = ic.child(
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().flex_1().child(s(&src, "name")))
                .child(div().w(px(90.)).text_right().child(format!("{}", n(&src, "count"))))
                .child(div().w(px(200.)).child(muted(if n(&src, "updated") > 0.0 { netmon_i18n::tr!("обновлён {}", ago(n(&src, "updated"))) } else { tl("ещё не загружен").into() }, cx)))
                .when(!s(&src, "error").is_empty(), |d| d.child(tag(netmon_i18n::tr!("ошибка: {}", s(&src, "error")), th.danger))),
        );
    }
    let geo = &d["geo"];
    ic = ic
        .child(h_flex().gap_2().text_sm().child(div().flex_1().child(tl("База стран и владельцев адресов (iptoasn.com)"))).child(muted(if n(geo, "updated") > 0.0 { netmon_i18n::tr!("обновлена {}", ago(n(geo, "updated"))) } else { tl("ещё не загружена").into() }, cx)))
        .child(
            h_flex()
                .gap_2()
                .child(Button::new("intel_upd").label(tl("Обновить сейчас")).small().outline().on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/intel_update", json!({}), |v, _, cx| v.toast(tl("Обновляется в фоне…"), true, cx), cx)
                })))
                .child(muted(tl("Скачиваются только сами списки; ваши адреса никуда не отправляются."), cx)),
        );
    root.child(ic)
}

/// IP-адрес или подсеть (1.2.3.4, 10.0.0.0/8, 2001:db8::/32); иначе — домен.
pub fn is_ip_or_net(v: &str) -> bool {
    let (addr, mask) = match v.split_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (v, None),
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else { return false };
    match mask {
        None => true,
        Some(m) => m.parse::<u8>().map(|m| m <= if ip.is_ipv4() { 32 } else { 128 }).unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use super::is_ip_or_net;
    #[test]
    fn ip_or_domain() {
        for ip in ["1.2.3.4", "10.0.0.0/8", "2001:db8::1", "2001:db8::/32", "::1"] {
            assert!(is_ip_or_net(ip), "{ip}");
        }
        for d in ["cafe.de", "example.com", "dead.beef", "a.b", "1.2.3.4/33", "1.2.3", "fe80::1/129", ""] {
            assert!(!is_ip_or_net(d), "{d}");
        }
    }
}

fn block_row(kind: &'static str, key: String, v: &Value, cx: &mut Context<NetmonApp>) -> Div {
    let k2 = key.clone();
    row_line(cx)
        .items_center()
        .text_sm()
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .child(div().font_family("monospace").font_weight(FontWeight::SEMIBOLD).child(key.clone()))
                .when(kind == "domain", |d| d.child(muted(netmon_i18n::tr!("адресов: {}", arr(&v["ips"]).len()), cx))),
        )
        .child(div().w(px(220.)).child(muted(s(v, "note"), cx)))
        .child(div().w(px(110.)).child(muted(ago(n(v, "ts")), cx)))
        .child(Button::new(SharedString::from(format!("unb-{kind}-{key}"))).label(tl("Снять")).xsmall().outline().on_click(cx.listener(move |this, _, _, cx| {
            let k3 = k2.clone();
            this.post("/api/unblock", json!({"kind": kind, "key": k2}), move |v, _, cx| v.toast(netmon_i18n::tr!("Снято: {}", k3), true, cx), cx)
        })))
}

// ---------------------------------------------------------------- Проверка системы

pub fn audit(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let d = page(app, "audit").cloned();
    let running = d.as_ref().map(|d| d["running"] == true).unwrap_or(false);
    let mut root = v_flex().gap_3().child(
        title_row(tl("Проверка системы"), cx)
            .when(app.host.is_none(), |d| d.child(Button::new("audit_run").label(if running { tl("Проверяю…") } else { tl("Проверить снова") }).small().primary().disabled(running).on_click(cx.listener(|this, _, _, cx| {
                this.post("/api/audit_run", json!({}), |v, _, cx| v.toast(tl("Проверка запущена"), true, cx), cx)
            }))))
            .child(muted(
                d.as_ref()
                    .map(|d| if n(d, "ts") > 0.0 { netmon_i18n::tr!("проверено {}; повторяется раз в сутки. netmon ничего не меняет сам.", ago(n(d, "ts"))) } else { tl("ещё не проверялось — первая проверка через минуту после запуска").into() })
                    .unwrap_or_default(),
                cx,
            )),
    );
    let Some(d) = d else { return root.child(loading(app, cx)) };
    let c = &d["counts"];
    root = root.child(
        h_flex()
            .gap_3()
            .child(stat(tl("Нужно исправить"), format!("{}", n(c, "bad")), if n(c, "bad") > 0.0 { Some(th.danger) } else { None }, cx))
            .child(stat(tl("Желательно"), format!("{}", n(c, "warn")), None, cx))
            .child(stat(tl("В порядке"), format!("{}", n(c, "ok")), Some(th.success), cx)),
    );
    let order = |st: &str| match st {
        "bad" => 0,
        "warn" => 1,
        "info" => 2,
        _ => 3,
    };
    let mut groups: Vec<(String, Vec<Value>)> = vec![];
    for r in arr(&d["results"]) {
        let g = s(&r, "group");
        match groups.iter_mut().find(|x| x.0 == g) {
            Some(x) => x.1.push(r),
            None => groups.push((g, vec![r])),
        }
    }
    for g in groups.iter_mut() {
        g.1.sort_by_key(|r| order(&s(r, "status")));
    }
    groups.sort_by_key(|g| g.1.iter().map(|r| order(&s(r, "status"))).min().unwrap_or(3));
    if groups.is_empty() {
        root = root.child(empty(tl("Результатов пока нет"), cx));
    }
    let mut k = 0usize;
    for (g, rows) in groups {
        let mut cardv = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(g));
        for r in rows {
            k += 1;
            let st = s(&r, "status");
            let (icon, color) = match st.as_str() {
                "ok" => ("✓", th.success),
                "warn" => ("!", th.warning),
                "bad" => ("✕", th.danger),
                _ => ("i", th.info),
            };
            let fix = s(&r, "fix");
            cardv = cardv.child(
                row_line(cx)
                    .child(div().size(px(22.)).flex_none().rounded_full().bg(color.opacity(0.2)).text_color(color).flex().items_center().justify_center().text_sm().font_weight(FontWeight::BOLD).child(icon))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(&r, "title")))
                            .child(div().text_sm().child(s(&r, "detail")))
                            .when(!s(&r, "why").is_empty(), |d| d.child(muted(s(&r, "why"), cx)))
                            .when(!fix.is_empty() && st != "ok", |d| {
                                let f2 = fix.clone();
                                d.child(
                                    h_flex()
                                        .gap_2()
                                        .child(div().flex_1().min_w_0().px_2().py_1().rounded_md().bg(th.background).font_family("monospace").text_xs().child(fix))
                                        .child(Button::new(("fix", k)).label(tl("Копировать")).xsmall().ghost().on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(f2.clone()));
                                            this.toast(tl("Команда скопирована"), true, cx);
                                        }))),
                                )
                            }),
                    ),
            );
        }
        root = root.child(cardv);
    }
    root
}

// ---------------------------------------------------------------- Карточка программы

pub fn program(app: &mut NetmonApp, exe: &str, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let back = Button::new("back").label(tl("← Назад")).small().ghost().on_click(cx.listener(|this, _, _, cx| this.open_detail(None, cx)));
    let mut root = v_flex().gap_3().child(h_flex().gap_2().child(back));
    let Some(p) = page(app, "program").cloned() else { return root.child(loading(app, cx)) };
    let pr = &p["proc"];
    let prof = &p["profile"];
    let known = prof.is_object();
    let kv = |k: &str, v: AnyElement, cx: &App| h_flex().gap_3().items_start().py(px(3.)).child(div().w(px(170.)).flex_none().text_sm().text_color(cx.theme().muted_foreground).child(k.to_string())).child(div().flex_1().min_w_0().text_sm().child(v));
    let sha = s(pr, "sha256");
    let vt = &p["vt"];
    let vt_text = if vt.is_object() {
        if vt["found"] == true {
            let total = n(vt, "malicious") + n(vt, "suspicious") + n(vt, "harmless") + n(vt, "undetected");
            netmon_i18n::tr!("VirusTotal: {} из {}{}", n(vt, "malicious"), total, if s(vt, "label").is_empty() { String::new() } else { format!(" — {}", s(vt, "label")) })
        } else {
            tl("VirusTotal: файл неизвестен").into()
        }
    } else if p["vt_on"] == true && s(pr, "package").is_empty() {
        tl("VirusTotal: в очереди").into()
    } else {
        String::new()
    };
    let exe_s = exe.to_string();
    let blocked = p["blocked"] == true;
    let net: AnyElement = if app.host.is_some() {
        tag(if blocked { tl("⛔ отключена netmon") } else { tl("разрешена") }, if blocked { th.danger } else { th.success }).into_any_element()
    } else if blocked {
        let e2 = exe_s.clone();
        h_flex()
            .gap_2()
            .child(tag(tl("⛔ отключена netmon"), th.danger))
            .child(Button::new("unblock_exe").label(tl("Вернуть сеть")).xsmall().outline().on_click(cx.listener(move |this, _, _, cx| {
                this.post("/api/unblock", json!({"kind": "exe", "key": e2}), |v, _, cx| v.toast(tl("Сеть возвращена"), true, cx), cx)
            })))
            .into_any_element()
    } else if exe.starts_with('/') {
        let e2 = exe_s.clone();
        h_flex()
            .gap_2()
            .child(tag(tl("разрешена"), th.success))
            .child(Button::new("block_exe").label(tl("⛔ Отключить сеть")).xsmall().danger().on_click(cx.listener(move |this, _, _, cx| {
                this.post("/api/block", json!({"kind": "exe", "value": e2}), |v, _, cx| v.toast(tl("Программе отключена сеть"), true, cx), cx)
            })))
            .into_any_element()
    } else {
        div().child("—").into_any_element()
    };
    let t24 = &p["traffic_24h"];
    let mut head = card(cx)
        .child(h_flex().gap_3().items_center().child(div().text_xl().font_weight(FontWeight::BOLD).child(s(&p, "name"))).child(if known { tag(tl("✓ известна"), th.success) } else { tag(tl("⚠ новая программа"), th.warning) }))
        .child(kv(tl("Файл"), div().font_family("monospace").child(if s(pr, "real").is_empty() { exe_s.clone() } else { s(pr, "real") }).into_any_element(), cx))
        .child(kv(tl("Откуда установлена"), div().child(if s(pr, "package").is_empty() { tl("не из пакета").into() } else { s(pr, "package") }).into_any_element(), cx))
        .child(kv(tl("Пользователь"), div().child(s(pr, "user")).into_any_element(), cx))
        .child(kv(tl("Запущена из"), div().child(netmon_i18n::tr!("{} (родительский процесс)", if s(pr, "parent").is_empty() { "?".into() } else { s(pr, "parent") })).into_any_element(), cx))
        .child(kv(tl("Командная строка"), div().font_family("monospace").child(if s(pr, "cmdline").is_empty() { "—".into() } else { s(pr, "cmdline") }).into_any_element(), cx))
        .child(kv("SHA-256", v_flex().child(div().font_family("monospace").text_color(th.muted_foreground).child(if sha.is_empty() { "—".into() } else { sha.clone() })).when(!vt_text.is_empty(), |d| d.child(div().text_color(if n(vt, "malicious") > 0.0 { th.danger } else { th.foreground }).child(vt_text))).into_any_element(), cx))
        .child(kv(
            tl("Трафик за сутки"),
            div()
                .child(netmon_i18n::tr!("отправлено {}, получено {}{}", bytes(n(t24, "tx")), bytes(n(t24, "rx")), if known && !prof["max_tx_hour"].is_null() { netmon_i18n::tr!(" (норма отправки: до {} в час)", bytes(n(prof, "max_tx_hour"))) } else { String::new() }))
                .into_any_element(),
            cx,
        ))
        .child(kv(tl("Сеть"), net, cx));
    if known {
        let ports: Vec<String> = arr(&prof["remote_ports"]).iter().map(|x| x.to_string()).collect();
        let hosts = if prof["hosts"] == "any" { tl("любые").to_string() } else { netmon_i18n::tr!("{} шт.", arr(&prof["hosts"]).len()) };
        head = head.child(kv(
            tl("Профиль"),
            div().child(netmon_i18n::tr!("порты: {} · адреса: {} · обычно до {} соединений одновременно, {} новых в минуту", if ports.is_empty() { "—".into() } else { ports.join(", ") }, hosts, n(prof, "max_conns"), n(prof, "max_per_min"))).into_any_element(),
            cx,
        ));
    }
    for f in arr(&p["flags"]) {
        head = head.child(flag_line(&f, cx));
    }
    root = root.child(head);

    // права и риски: что получит атакующий через уязвимость в этой программе
    let risks = arr(&p["risks"]);
    if !risks.is_empty() {
        let mut c = card(cx).child(
            v_flex()
                .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Права и риски")))
                .child(div().text_xs().text_color(th.muted_foreground).child(tl("что получит атакующий, если в программе найдут уязвимость"))),
        );
        let rank = |l: &str| match l { "bad" => 0, "warn" => 1, "info" => 2, _ => 3 };
        let mut risks = risks.clone();
        risks.sort_by_key(|x| rank(&s(x, "level")));
        for x in &risks {
            let lvl = s(x, "level");
            let (icon, col) = match lvl.as_str() {
                "bad" => ("●", th.danger),
                "warn" => ("●", th.warning),
                "ok" => ("✓", th.success),
                _ => ("○", th.muted_foreground),
            };
            let fix = s(x, "fix");
            c = c.child(
                h_flex()
                    .gap_2()
                    .items_start()
                    .py(px(3.))
                    .child(div().w(px(14.)).flex_none().text_color(col).child(icon))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_sm().child(s(x, "text")))
                            .when(!fix.is_empty(), |d| d.child(div().text_xs().font_family("monospace").text_color(th.muted_foreground).child(fix))),
                    ),
            );
        }
        root = root.child(c);
    }

    // назначение
    let purposes = arr(&p["purposes"]);
    if !purposes.is_empty() {
        let max = purposes.iter().map(|c| (n(c, "tx") + n(c, "rx")).max(n(c, "n"))).fold(1.0, f64::max);
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Для чего ходит в сеть")));
        for x in &purposes {
            let v = if n(x, "tx") + n(x, "rx") > 0.0 { n(x, "tx") + n(x, "rx") } else { n(x, "n") };
            let hosts: Vec<String> = arr(&x["hosts"]).iter().filter_map(|h| h.as_str().map(String::from)).take(3).collect();
            c = c.child(
                h_flex()
                    .gap_3()
                    .items_center()
                    .child(v_flex().w(px(260.)).child(tag(s(x, "label"), purpose_color(&s(x, "cat"), cx))).child(muted(hosts.join(", "), cx).truncate()))
                    .child(div().flex_1().h(px(8.)).rounded_full().bg(th.border).child(div().h_full().rounded_full().w(relative((v / max) as f32)).bg(th.blue)))
                    .child(div().w(px(80.)).text_sm().text_right().child(if n(x, "tx") + n(x, "rx") > 0.0 { bytes(n(x, "tx") + n(x, "rx")) } else { String::new() }))
                    .child(div().w(px(80.)).child(muted(netmon_i18n::tr!("{} адр.", n(x, "n")), cx))),
            );
        }
        root = root.child(c);
    }

    // соединения
    let flows = arr(&p["flows"]);
    let local_n = flows.iter().filter(|f| s(f, "verdict") == "local").count();
    let out: Vec<&Value> = flows.iter().filter(|f| s(f, "kind") != "listen" && (app.prog_local || s(f, "verdict") != "local")).collect();
    let mut fc = card(cx).child(
        h_flex()
            .gap_3()
            .child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(netmon_i18n::tr!("Куда подключается ({})", out.len())))
            .when(local_n > 0, |d| {
                d.child(Button::new("plocal").label(if app.prog_local { netmon_i18n::tr!("скрыть локальные ({})", local_n) } else { netmon_i18n::tr!("показать локальные ({})", local_n) }).xsmall().ghost().on_click(cx.listener(|this, _, _, cx| {
                    this.prog_local = !this.prog_local;
                    cx.notify();
                })))
            }),
    );
    if out.is_empty() {
        fc = fc.child(muted(tl("Внешних подключений не было"), cx));
    }
    for f in out.iter().take(300) {
        let port = &f["port"];
        let kind = s(f, "kind");
        fc = fc.child(
            row_line(cx)
                .child(div().flex_1().min_w_0().child(dest_cell(&f["dest"], cx)))
                .child(
                    v_flex()
                        .w(px(260.))
                        .gap(px(2.))
                        .child(h_flex().gap_1().text_sm().child(div().font_weight(FontWeight::SEMIBOLD).child(if kind == "in" { s(f, "lport") } else { s(f, "rport") })).child(tag(format!("{}{}", s(f, "proto").to_uppercase(), if s(port, "name") != "?" { format!(" · {}", s(port, "name")) } else { String::new() }), th.muted_foreground)))
                        .child(muted(s(port, "text"), cx))
                        .children(arr(&f["flags"]).iter().map(|x| flag_line(x, cx))),
                )
                .child(div().w(px(90.)).text_sm().child(kind_label(&kind).to_string()))
                .child(div().w(px(60.)).text_sm().text_right().child(format!("{}", n(f, "count"))))
                .child(div().w(px(100.)).child(muted(ago(n(f, "last_seen")), cx)))
                .child(verdict(&s(f, "verdict"), cx)),
        );
    }
    root = root.child(fc);
    let listen: Vec<&Value> = flows.iter().filter(|f| s(f, "kind") == "listen").collect();
    if !listen.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Принимает подключения (слушает порты)")));
        for f in listen {
            let d = &f["dest"];
            c = c.child(
                row_line(cx)
                    .text_sm()
                    .child(div().w(px(140.)).font_weight(FontWeight::SEMIBOLD).child(format!("{} {}", s(f, "proto").to_uppercase(), if s(f, "lport") == "eph" { tl("случайный").into() } else { s(f, "lport") })))
                    .child(div().w(px(220.)).child(if s(d, "scope") == "any" { tl("все интерфейсы") } else { tl("только этот компьютер") }))
                    .child(div().flex_1().child(format!("{} — {}", s(&f["port"], "name"), s(&f["port"], "text"))))
                    .child(verdict(&s(f, "verdict"), cx)),
            );
        }
        root = root.child(c);
    }
    // открытые соединения
    let open = arr(&p["open_conns"]);
    if !open.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Открытые сейчас соединения")));
        for o in &open {
            c = c.child(row_line(cx).text_sm().child(div().flex_1().child(dest_cell(&o["dest"], cx))).child(div().w(px(70.)).child(s(o, "rport"))).child(div().w(px(90.)).text_color(if o["long"] == true && o["known"] != true { th.danger } else { th.foreground }).child(dur(n(o, "age")))).child(if o["known"] == true { tag(tl("✓ известен"), th.success) } else { tag(tl("⚠ новый"), th.warning) }));
        }
        root = root.child(c);
    }
    // DNS
    let dnsq = arr(&p["dnsq"]);
    if !dnsq.is_empty() {
        root = root.child(card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Какие имена спрашивала (DNS)"))).child(muted(tl("за 30 дней; «без соединения» — спросила, но не подключилась"), cx)).child(dns_rows(&dnsq, false, "pd", cx)));
    }
    let beacons = arr(&p["beacons"]);
    if !beacons.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Регулярные подключения")));
        for b in beacons {
            let iv = n(&b, "interval");
            c = c.child(h_flex().gap_3().text_sm().child(div().flex_1().font_family("monospace").child(s(&b, "dest"))).child(div().child(netmon_i18n::tr!("каждые {}", if iv < 120.0 { netmon_i18n::tr!("{} с", format!("{:.0}", iv)) } else { netmon_i18n::tr!("{} мин", format!("{:.0}", iv / 60.0)) }))).child(div().child(netmon_i18n::tr!("{} раз", n(&b, "count")))).child(if b["known"] == true { tag(tl("✓ адрес известен"), th.success) } else { tag(tl("⚠ новый адрес"), th.danger) }));
        }
        root = root.child(c);
    }
    let files = arr(&p["files"]);
    if !files.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Открывала секреты")));
        for f in files {
            c = c.child(h_flex().gap_3().text_sm().child(div().w(px(100.)).child(muted(ago(n(&f, "ts")), cx))).child(div().flex_1().font_family("monospace").text_xs().child(s(&f, "path"))).child(if f["allowed"] == true { tag(tl("✓ можно"), th.success) } else { tag(tl("⚠ чужая"), th.danger) }));
        }
        root = root.child(c);
    }
    let kernel = arr(&p["kernel"]);
    if !kernel.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Ядро и права")));
        for r in kernel {
            c = c.child(h_flex().gap_3().text_sm().child(div().w(px(100.)).child(muted(ago(n(&r, "ts")), cx))).child(div().w(px(120.)).child(s(&r, "type"))).child(div().flex_1().child(s(&r, "detail"))));
        }
        root = root.child(c);
    }
    let payloads = arr(&p["payloads"]);
    if !payloads.is_empty() {
        root = root.child(section(netmon_i18n::tr!("Что отправляет (последние {}, первые ~512 байт)", payloads.len()), cx));
        let app_ref: &NetmonApp = app;
        let t = payload_rows(app_ref, &payloads, false, "prog", cx);
        root = root.child(t);
    }
    let alerts = arr(&p["alerts"]);
    if !alerts.is_empty() {
        root = root.child(section(tl("Тревоги по программе"), cx));
        for a in alerts.iter().take(50) {
            root = root.child(alert_card(a, true, app.limited(), cx));
        }
    }
    root
}

pub fn dns_rows(rows: &[Value], show_prog: bool, prefix: &str, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let qt = |t: f64| match t as i64 {
        1 => "A".to_string(),
        28 => "AAAA".into(),
        5 => "CNAME".into(),
        16 => "TXT".into(),
        15 => "MX".into(),
        33 => "SRV".into(),
        12 => "PTR".into(),
        65 => "HTTPS".into(),
        64 => "SVCB".into(),
        2 => "NS".into(),
        6 => "SOA".into(),
        10 => "NULL".into(),
        x => x.to_string(),
    };
    let mut c = v_flex();
    for (i, r) in rows.iter().enumerate() {
        c = c.child(
            row_line(cx)
                .text_sm()
                .items_center()
                .when(show_prog, |d| d.child(div().w(px(160.)).child(prog_link(SharedString::from(format!("{prefix}{i}")), s(r, "name"), s(r, "exe"), cx))))
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_2()
                        .child(div().font_family("monospace").truncate().child(s(r, "qname")))
                        .when(r["purpose"].is_object(), |d| d.child(tag(s(&r["purpose"], "label"), purpose_color(&s(&r["purpose"], "cat"), cx))))
                        .when(n(r, "dga") >= 0.6, |d| d.child(tag(tl("случайное имя"), th.danger))),
                )
                .child(div().w(px(60.)).child(muted(qt(n(r, "qtype")), cx)))
                .child(div().w(px(60.)).text_right().child(format!("{}", n(r, "count"))))
                .child(div().w(px(110.)).child(muted(ago(n(r, "last_seen")), cx)))
                .child(div().w(px(60.)).child(if r["connected"] == true { tag(tl("да"), th.success) } else { tag(tl("нет"), th.muted_foreground) })),
        );
    }
    c
}

/// Дополнительные блоки «Куда и зачем»: открытые соединения и DNS-запросы.
pub fn dests_extra(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> Div {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3();
    if let Some(d) = app.dests.clone() {
        let open = arr(&d["open"]);
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Открытые соединения"))).child(muted(tl("дольше минуты; долгое соединение с новым адресом — признак удалённого управления"), cx));
        if open.is_empty() {
            c = c.child(muted(tl("Нет"), cx));
        }
        for (i, o) in open.iter().take(100).enumerate() {
            c = c.child(
                row_line(cx)
                    .text_sm()
                    .items_center()
                    .child(h_flex().w(px(180.)).gap_1().child(prog_link(("oc", i), s(o, "name"), s(o, "exe"), cx)).child(muted(format!("pid {}", s(o, "pid")), cx)))
                    .child(div().flex_1().min_w_0().child(dest_cell(&o["dest"], cx)))
                    .child(div().w(px(60.)).child(s(o, "rport")))
                    .child(div().w(px(80.)).text_color(if o["long"] == true && o["known"] != true { th.danger } else { th.foreground }).child(dur(n(o, "age"))))
                    .child(if o["known"] == true { tag(tl("✓ известен"), th.success) } else { tag(tl("⚠ новый"), th.warning) }),
            );
        }
        root = root.child(c);
    }
    let q = page(app, "dnsq").cloned().map(|v| arr(&v)).unwrap_or_default();
    let dns_active = app.summary.as_ref().map(|s| s["dns_per_program"] == true).unwrap_or(false);
    let mut c = card(cx).child(
        h_flex()
            .gap_3()
            .child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("DNS-запросы программ")))
            .child(seg("dorph", app.dns_orphan, &[(true, tl("Без последующего соединения")), (false, tl("Все"))], cx, |this, v, cx| {
                this.dns_orphan = v;
                this.pages.remove("dnsq");
                this.refresh(cx);
            })),
    );
    if !dns_active {
        c = c.child(muted(tl("Запросов с именем программы ещё не было."), cx));
    }
    if q.is_empty() {
        c = c.child(muted(tl("Нет"), cx));
    } else {
        c = c.child(dns_rows(&q[..q.len().min(400)], true, "dq", cx));
    }
    c = c.child(muted(tl("Вредоносные программы часто проверяют связь, спрашивая адрес сервера управления. Браузеры заранее спрашивают адреса ссылок на странице — для них «без соединения» нормально."), cx));
    root.child(c)
}

// ---------------------------------------------------------------- Хронология

pub fn timeline(app: &mut NetmonApp, id: i64, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(
        h_flex()
            .gap_2()
            .child(Button::new("back").label(tl("← Назад")).small().ghost().on_click(cx.listener(|this, _, _, cx| this.open_detail(None, cx))))
            .child(Button::new("tl_save").label(tl("⬇ Сохранить JSON в Загрузки")).small().outline().on_click(cx.listener(move |this, _, _, cx| this.save_timeline(id, 300, 120, cx))))
            .child(Button::new("tl_save_h").label(tl("⬇ За час вокруг")).small().ghost().on_click(cx.listener(move |this, _, _, cx| this.save_timeline(id, 3600, 1800, cx)))),
    );
    let Some(t) = page(app, "timeline").cloned() else { return root.child(loading(app, cx)) };
    if t["alert"].is_object() {
        root = root.child(alert_card(&t["alert"], false, app.limited(), cx));
    }
    let mut c = card(cx)
        .child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Хронология")))
        .child(muted(netmon_i18n::tr!("{} — {}; программа {}, её дочерние процессы, входы, USB, автозапуск", fmt_ts(n(&t, "from")), fmt_ts(n(&t, "to")), s(&t, "name")), cx));
    let pr = &t["proc"];
    if pr.is_object() {
        let vt = &t["vt"];
        c = c.child(muted(
            netmon_i18n::tr!("Файл: {} · {} · SHA-256 {}…{}", if s(pr, "real").is_empty() { s(&t, "exe") } else { s(pr, "real") }, if s(pr, "package").is_empty() { tl("не из пакета").into() } else { s(pr, "package") }, s(pr, "sha256").chars().take(24).collect::<String>(), if vt.is_object() {
                    if vt["found"] == true { netmon_i18n::tr!(" · VirusTotal: {} из {}", n(vt, "malicious"), n(vt, "malicious") + n(vt, "suspicious") + n(vt, "harmless") + n(vt, "undetected")) } else { tl(" · файл неизвестен VirusTotal").into() }
                } else {
                    String::new()
                }),
            cx,
        ));
    }
    let items = arr(&t["items"]);
    if items.is_empty() {
        c = c.child(muted(tl("Ничего связанного за этот период"), cx));
    }
    let ats = n(&t["alert"], "ts");
    for it in items.iter().take(600) {
        let ty = match s(it, "type").as_str() {
            "exec" => tl("▶ запуск"),
            "net" => tl("⇄ сеть"),
            "data" => tl("⇪ данные"),
            "file" => tl("🔑 файл"),
            "kernel" => tl("⚙ ядро"),
            "alert" => tl("▲ тревога"),
            "auth" => tl("👤 вход"),
            "usb" => "🔌 USB",
            "persist" => tl("↻ автозапуск"),
            _ => "•",
        };
        let hl = s(it, "type") == "alert" && (n(it, "ts") - ats).abs() < 1.0;
        let detail = s(it, "detail");
        c = c.child(
            row_line(cx)
                .when(hl, |d| d.bg(th.danger.opacity(0.12)))
                .text_sm()
                .child(div().w(px(70.)).text_color(th.muted_foreground).child(hm_s(n(it, "ts"))))
                .child(div().w(px(110.)).child(ty))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(h_flex().gap_2().child(div().text_color(if s(it, "level") == "critical" { th.danger } else { th.foreground }).child(s(it, "text"))).when(!s(it, "who").is_empty(), |d| d.child(muted(s(it, "who"), cx))))
                        .when(!detail.is_empty(), |d| d.child(div().font_family("monospace").text_xs().text_color(th.muted_foreground).child(detail.chars().take(600).collect::<String>()))),
                ),
        );
    }
    root.child(c)
}

impl NetmonApp {
    pub fn save_timeline(&mut self, id: i64, before: u32, after: u32, cx: &mut Context<Self>) {
        let client = self.client.clone();
        cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { client.get(&format!("/api/timeline?alert={id}&before={before}&after={after}")) }).await;
            let _ = this.update(cx, |v, cx| match res {
                Ok(val) => {
                    let dir = std::env::var("HOME").map(|h| format!("{h}/Downloads")).unwrap_or_else(|_| ".".into());
                    let _ = std::fs::create_dir_all(&dir);
                    let path = format!("{dir}/netmon-{id}{}.json", if before > 300 { "-hour" } else { "" });
                    match std::fs::write(&path, serde_json::to_string_pretty(&val).unwrap_or_default()) {
                        Ok(_) => v.toast(netmon_i18n::tr!("Сохранено: {}", path), true, cx),
                        Err(e) => v.toast(netmon_i18n::tr!("Не удалось сохранить: {}", e), false, cx),
                    }
                }
                Err(e) => v.toast(netmon_i18n::tr!("Ошибка: {}", e), false, cx),
            });
        })
        .detach();
    }
}

// ---------------------------------------------------------------- Как читать

pub fn help(cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let items: [(&str, &str); 23] = [
        (tl("Новая программа в сети"), tl("Программа, которая при обучении в сеть не ходила. Если вы её только что установили или запустили впервые — разрешите.")),
        (tl("…— сеть отключена"), tl("Включён режим «спрашивать»: новая программа сразу осталась без сети. «Разрешить» возвращает сеть и начинает изучать программу.")),
        (tl("Необычный порт"), tl("Знакомая программа подключилась к порту, которого раньше не использовала. Самый важный сигнал: так выглядит заражённый процесс или плагин.")),
        (tl("Новый адрес"), tl("Порт обычный, адрес новый. Для браузеров нормально (у них «любые адреса»), для служебных программ — повод посмотреть.")),
        (tl("Новый слушающий порт"), tl("Программа открыла вход для подключений. «Доступен из сети» — опаснее, чем «только этот компьютер».")),
        (tl("Всплеск соединений"), tl("Намного больше соединений, чем обычно: выгрузка данных, сканирование, бот.")),
        (tl("Файл изменён"), tl("Хеш программы другой, и он не совпадает с тем, что установил пакет (обновления через apt распознаются сами) — возможна подмена.")),
        (tl("Подозрительный запуск"), tl("Программа запущена из /tmp или памяти, из «Загрузок»; браузер/офис/мессенджер запустил оболочку; командная строка похожа на атаку (curl | sh, reverse shell, майнер, отключение истории).")),
        (tl("Обратная оболочка"), tl("Оболочка (bash, sh, python…) со стандартным вводом/выводом в сетевом соединении — так выглядит reverse shell.")),
        (tl("Отправка чувствительных данных"), tl("В отправляемых данных приватный ключ, содержимое /etc/shadow, ключ AWS, база SQLite (пароли браузера) — или пароль уходит без шифрования.")),
        (tl("Чтение секретов"), tl("Чужая программа открыла ключи SSH, пароли/cookies браузера, облачные токены, связку ключей, сессию Telegram или /etc/shadow. Так начинают воры паролей — до отправки.")),
        (tl("Большая отправка данных"), tl("Программа отправила за час намного больше обычного. Резервная копия или git push — или кража файлов.")),
        (tl("Маяк"), tl("Программа подключается к новому адресу через равные промежутки — так заражённая программа ждёт команд.")),
        (tl("Адрес из списка вредоносных"), tl("Соединение или DNS-запрос к адресу/домену из открытых списков угроз. Проверяется даже в режиме обучения.")),
        ("DNS", tl("Случайные имена доменов (DGA), передача данных через DNS, DNS в обход системы (DoH/DoT/прямой порт 53).")),
        (tl("Ядро и права"), tl("Неподписанный модуль ядра (руткит), получение root не через sudo/su/pkexec (эксплойт), подключение к памяти чужого процесса.")),
        (tl("Кнопки ⛔"), tl("«Заблокировать адрес/домен» — для всех программ; «Отключить программе сеть» — только ей и её дочерним процессам; «Завершить процесс» — сразу. Всё снимается в разделе «Блокировки».")),
        (tl("Приманка"), tl("Кто-то открыл фальшивый секрет, созданный netmon. Почти всегда это вор паролей или человек, роющийся в файлах.")),
        (tl("Камера, микрофон, экран"), tl("Программа не из списка обычных (браузеры, мессенджеры, OBS…) включила камеру, записывает звук или видео экрана.")),
        (tl("Чтение клавиатуры"), tl("Программа напрямую читает /dev/input — так работают кейлоггеры.")),
        (tl("Локальная сеть и USB"), tl("Подмена роутера (ARP), чужой DHCP-сервер, сканирование портов вашего компьютера; новая USB-клавиатура (BadUSB).")),
        (tl("Самозащита"), tl("netmon убили, изменили его файлы, остановили пробы или удалили правила блокировки.")),
        (tl("Изменение автозапуска"), tl("Новые или изменённые файлы автозапуска, служб, cron, .bashrc/.profile, authorized_keys, sudoers, ld.so.preload, команды в PATH с именем системной (например, поддельный sudo).")),
    ];
    let th = cx.theme().clone();
    let p = |t: &str| div().text_sm().child(t.to_string());
    let mut c = card(cx)
        .max_w(px(900.))
        .child(div().text_lg().font_weight(FontWeight::SEMIBOLD).child(tl("Как это работает")))
        .child(p(tl("1. Обучение. netmon запоминает для каждой программы: к каким портам и адресам она подключается, какие порты слушает, сколько соединений держит. Это профиль (файл profile.yaml).")))
        .child(p(tl("2. Наблюдение. Всё, что не совпадает с профилем, — тревога: уведомление на рабочем столе и карточка в разделе «Тревоги» с объяснением.")))
        .child(p(tl("Откуда известно имя сайта. Три источника: ответ DNS (что программа спрашивала), имя из начала TLS-соединения — SNI (браузер в открытую называет сайт даже при DoH и QUIC) и, если ничего нет, обратный DNS (имя сервера хостинга — помечено «обр. DNS»).")))
        .child(p(tl("«Для чего». Справочник ~400 известных доменов (телеметрия, обновления, CDN, реклама, ИИ, туннели…) и слова в имени. Метка — подсказка, а не вердикт: «CDN» означает только то, что файл раздаёт сеть доставки.")))
        .child(div().mt_2().text_lg().font_weight(FontWeight::SEMIBOLD).child(tl("Виды тревог")));
    for (k, v) in items {
        c = c.child(h_flex().gap_3().items_start().py_1().child(div().w(px(240.)).flex_none().text_sm().font_weight(FontWeight::SEMIBOLD).child(k)).child(div().flex_1().text_sm().text_color(th.foreground.opacity(0.85)).child(v)));
    }
    c.child(div().mt_2().text_lg().font_weight(FontWeight::SEMIBOLD).child(tl("Статусы")))
        .child(h_flex().gap_2().child(verdict("ok", cx)).child(p(tl("совпадает с профилем"))).child(verdict("new", cx)).child(p(tl("не было при обучении"))).child(verdict("local", cx)).child(p(tl("внутри компьютера (127.0.0.1), не проверяется"))))
}

// ---------------------------------------------------------------- ИИ-агенты и локальные модели

pub fn aiwatch(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let mut root = v_flex().gap_3().child(title_row(tl("ИИ-агенты и локальные модели"), cx));
    let Some(d) = page(app, "aiwatch").cloned() else { return root.child(loading(app, cx)) };
    if d["remote"] == true {
        return root.child(empty(tl("Наблюдение за ИИ показывается только для этого компьютера."), cx));
    }
    if d["enabled"] == false {
        return root.child(
            card(cx)
                .child(muted(tl("Наблюдение за ИИ выключено."), cx))
                .when(app.host.is_none(), |c| {
                    c.child(Button::new("aiw_on").label(tl("Включить")).small().primary().w(px(140.)).on_click(cx.listener(|this, _, _, cx| {
                        this.post("/api/settings", json!({"ai_watch": true}), |v, _, cx| { v.pages.remove("aiwatch"); v.refresh(cx); v.toast(tl("Сохранено"), true, cx) }, cx);
                    })))
                }),
        );
    }
    let agents = arr(&d["agents"]);
    let servers = arr(&d["llm_servers"]);
    let cmds = arr(&d["commands"]);
    let mcp = arr(&d["mcp"]);
    let models = arr(&d["models"]);
    let open = servers.iter().filter(|x| x["open"] == true).count();
    let danger = cmds.iter().filter(|x| !arr(&x["danger"]).is_empty()).count();
    root = root.child(
        h_flex()
            .gap_3()
            .child(stat(tl("ИИ-агенты сейчас"), agents.len().to_string(), None, cx))
            .child(stat(tl("Локальные LLM-серверы"), servers.len().to_string(), (open > 0).then_some(th.danger), cx))
            .child(stat(tl("Опасные команды агентов"), danger.to_string(), (danger > 0).then_some(th.warning), cx))
            .child(stat(tl("MCP-серверы"), mcp.len().to_string(), None, cx))
            .child(stat(tl("Модели на диске"), models.len().to_string(), None, cx)),
    );
    if open > 0 {
        root = root.child(banner(tl("Сервер модели доступен из сети без пароля: любой в вашей сети может пользоваться моделью и читать то, что ей передают."), th.danger, cx));
    }

    // Локальные серверы моделей
    let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Локальные LLM-серверы")));
    if servers.is_empty() {
        c = c.child(muted(tl("Не запущены (Ollama, LM Studio, llama.cpp, vLLM, text-generation-webui, ComfyUI…)."), cx));
    }
    for x in &servers {
        let listen: Vec<String> = arr(&x["listen"]).iter().map(|l| format!("{}:{}", s(l, "addr"), n(l, "port"))).collect();
        let isopen = x["open"] == true;
        let mut res = format!("{} · {}", netmon_i18n::tr!("ЦП {}%", format!("{:.0}", n(x, "cpu"))), bytes(n(x, "rss")));
        if n(x, "gpu_mem") > 0.0 {
            res.push_str(&netmon_i18n::tr!(" · видеопамять {}", bytes(n(x, "gpu_mem"))));
        }
        c = c.child(
            row_line(cx)
                .child(v_flex().w(px(200.)).child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(x, "name"))).child(muted(format!("pid {} · {}", n(x, "pid"), s(x, "user")), cx)))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(div().text_xs().font_family("monospace").child(if listen.is_empty() { tl("порт не открыт").to_string() } else { listen.join(", ") }))
                        .child(muted(res, cx))
                        .when(isopen && !s(x, "fix").is_empty(), |d| d.child(div().text_xs().font_family("monospace").text_color(th.foreground.opacity(0.85)).child(s(x, "fix")))),
                )
                .child(if isopen { tag(tl("открыт в сеть"), th.danger) } else { tag(tl("только этот компьютер"), th.success) }),
        );
    }
    root = root.child(c);

    // Агенты
    let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("ИИ-агенты и помощники")));
    if agents.is_empty() {
        c = c.child(muted(tl("Сейчас не запущены (Claude Code, Codex, Cursor, aider, Gemini CLI, Copilot…)."), cx));
    }
    for (i, x) in agents.iter().enumerate() {
        let kind = match s(x, "kind").as_str() {
            "agent" => tl("агент"),
            "ide" => tl("редактор"),
            _ => tl("клиент"),
        };
        let svc: Vec<String> = arr(&x["services"]).iter().map(|v| { let o = s(v, "owner"); if o.is_empty() { s(v, "domain") } else { format!("{} ({})", s(v, "domain"), o) } }).collect();
        let exe = s(x, "exe");
        let cmd = s(x, "cmdline");
        let yolo = ["--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--full-auto", "--yes-always"].iter().any(|f| cmd.split_whitespace().any(|w| w == *f));
        c = c.child(
            row_line(cx)
                .child(
                    v_flex()
                        .w(px(200.))
                        .child(div().id(("aiag", i)).text_sm().font_weight(FontWeight::SEMIBOLD).text_color(th.link).cursor_pointer().child(s(x, "name")).on_click(cx.listener(move |this, _, _, cx| this.open_program(&exe, cx))))
                        .child(muted(format!("pid {} · {}", n(x, "pid"), ago(n(x, "since"))), cx))
                        .when(yolo, |d| d.child(h_flex().mt_1().child(tag(tl("без подтверждений"), th.warning)))),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(div().text_xs().font_family("monospace").truncate().child(s(x, "cmdline")))
                        .child(muted(if svc.is_empty() { tl("обращений к ИИ-сервисам за сутки не видно").to_string() } else { svc.join(", ") }, cx))
                        .child(muted(netmon_i18n::tr!("за сутки: отправлено {}, получено {} · ЦП {}% · {}", bytes(n(x, "tx_24h")), bytes(n(x, "rx_24h")), format!("{:.0}", n(x, "cpu")), bytes(n(x, "rss"))), cx)),
                )
                .child(tag(kind, th.muted_foreground)),
        );
    }
    root = root.child(c);

    // Команды агентов
    let mut c = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Что запускали агенты"))).child(muted(tl("опасные — сверху"), cx)));
    let mut list = cmds.clone();
    list.sort_by_key(|x| (arr(&x["danger"]).is_empty(), -(n(x, "ts") as i64)));
    if list.is_empty() {
        c = c.child(muted(tl("Пока нет. Запуски видны, когда служба работает с правами администратора."), cx));
    }
    for (i, x) in list.iter().take(40).enumerate() {
        let mut tags = h_flex().gap_1().flex_wrap();
        for dg in arr(&x["danger"]) {
            tags = tags.child(tag(s(&dg, "text"), sev_color(&s(&dg, "level"), cx)));
        }
        let aid = x["alert_id"].as_i64();
        c = c.child(
            row_line(cx)
                .child(h_flex().w(px(220.)).gap_2().child(div().text_sm().child(s(x, "agent_name"))).child(muted(ago(n(x, "ts")), cx)))
                .child(v_flex().flex_1().min_w_0().gap(px(2.)).child(div().text_xs().font_family("monospace").truncate().child(s(x, "cmdline"))).child(tags))
                .when_some(aid, |d, aid| d.child(timeline_btn(("aic", i), aid, cx))),
        );
    }
    root = root.child(c);

    // Чтение секретов
    let reads = arr(&d["secret_reads"]);
    if !reads.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Агенты читали секреты")));
        for x in reads.iter().take(50) {
            c = c.child(
                row_line(cx)
                    .child(v_flex().w(px(150.)).child(div().text_sm().child(s(x, "agent_name"))).child(muted(ago(n(x, "ts")), cx)))
                    .child(v_flex().flex_1().min_w_0().child(div().text_xs().font_family("monospace").child(s(x, "path"))).child(muted(s(x, "exe"), cx)))
                    .child(tag(s(x, "category"), th.warning)),
            );
        }
        root = root.child(c);
    }

    // MCP
    let mut c = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("MCP-серверы"))).child(muted(tl("программы, которым ИИ-агент может отдавать команды"), cx)));
    if mcp.is_empty() {
        c = c.child(muted(tl("Не настроены."), cx));
    }
    for x in &mcp {
        let what = if s(x, "url").is_empty() { s(x, "command") } else { s(x, "url") };
        let env: Vec<String> = arr(&x["env"]).iter().filter_map(|v| v.as_str().map(String::from)).collect();
        c = c.child(
            row_line(cx)
                .child(v_flex().w(px(200.)).child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(x, "name"))).child(muted(format!("{} · {}", s(x, "tool"), s(x, "transport")), cx)))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(div().text_xs().font_family("monospace").truncate().child(what))
                        .child(muted(s(x, "source"), cx))
                        .when(!env.is_empty(), |d| d.child(muted(netmon_i18n::tr!("переменные: {}", env.join(", ")), cx))),
                )
                .when(x["new"] == true, |d| d.child(tag(tl("новый"), th.warning))),
        );
    }
    root = root.child(c);

    // Программы у ИИ-сервисов
    let progs = arr(&d["ai_programs"]);
    if !progs.is_empty() {
        let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Какие программы обращаются к ИИ-сервисам")));
        for (i, x) in progs.iter().take(60).enumerate() {
            let doms: Vec<String> = arr(&x["domains"]).iter().filter_map(|v| v.as_str().map(String::from)).collect();
            let exe = s(x, "exe");
            c = c.child(
                row_line(cx)
                    .child(v_flex().w(px(200.)).child(div().id(("aipr", i)).text_sm().text_color(th.link).cursor_pointer().child(s(x, "name")).on_click(cx.listener(move |this, _, _, cx| this.open_program(&exe, cx)))).child(muted(netmon_i18n::tr!("впервые {}", ago(n(x, "first_seen"))), cx)))
                    .child(v_flex().flex_1().min_w_0().child(div().text_xs().font_family("monospace").child(doms.join(", "))).child(muted(netmon_i18n::tr!("за сутки: отправлено {}, получено {}", bytes(n(x, "tx_24h")), bytes(n(x, "rx_24h"))), cx)))
                    .child(if x["known"] == true { tag(tl("известный ИИ-инструмент"), th.muted_foreground) } else { tag(tl("необычно"), th.warning) }),
            );
        }
        root = root.child(c);
    }

    // Ключи
    let keys = arr(&d["keys"]);
    let mut c = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Ключи API в файлах"))).child(muted(tl("значения не показываются"), cx)));
    if keys.is_empty() {
        c = c.child(muted(tl("Не найдено в файлах настроек оболочки и ИИ-инструментов."), cx));
    }
    for x in &keys {
        let risk = s(x, "risk");
        let file = s(x, "file");
        c = c.child(
            row_line(cx)
                .child(v_flex().w(px(200.)).child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(x, "kind"))).child(div().text_xs().font_family("monospace").child(s(x, "preview"))))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_xs().font_family("monospace").child(format!("{}:{}", file, n(x, "line"))))
                        .when(!risk.is_empty(), |d| d.child(div().text_xs().font_family("monospace").text_color(th.foreground.opacity(0.85)).child(format!("chmod 600 {file}")))),
                )
                .child(match risk.as_str() {
                    "others" => tag(tl("читают все пользователи"), th.danger),
                    "group" => tag(tl("читает группа"), th.warning),
                    _ => tag(tl("доступ только у вас"), th.success),
                }),
        );
    }
    root = root.child(c);

    // Модели
    let mut c = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Модели на диске"))).child(muted(bytes(models.iter().map(|x| n(x, "size")).sum()), cx)));
    if models.is_empty() {
        c = c.child(muted(tl("Скачанных моделей не найдено (Ollama, Hugging Face, LM Studio, *.gguf)."), cx));
    }
    for x in models.iter().take(100) {
        c = c.child(
            row_line(cx)
                .child(v_flex().flex_1().min_w_0().child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(s(x, "name"))).child(div().text_xs().font_family("monospace").truncate().child(s(x, "path"))))
                .child(div().w(px(110.)).text_sm().child(s(x, "source")))
                .child(div().w(px(90.)).text_sm().child(bytes(n(x, "size"))))
                .child(div().w(px(110.)).text_sm().text_color(th.muted_foreground).child(ago(n(x, "mtime"))))
                .when(x["new"] == true, |d| d.child(tag(tl("новая"), th.info))),
        );
    }
    root = root.child(c);
    for note in arr(&d["notes"]) {
        if let Some(t) = note.as_str() {
            root = root.child(muted(t.to_string(), cx));
        }
    }
    root
}

// ---------------------------------------------------------------- Уязвимости

fn vsev_color(sev: &str, cx: &App) -> Hsla {
    match sev {
        "Critical" => cx.theme().danger,
        "High" => cx.theme().red_light,
        "Medium" => cx.theme().warning,
        "Low" | "Negligible" => cx.theme().info,
        _ => cx.theme().muted_foreground,
    }
}

fn vsev_label(sev: &str) -> &'static str {
    match sev {
        "Critical" => tl("критическая"),
        "High" => tl("высокая"),
        "Medium" => tl("средняя"),
        "Low" | "Negligible" => tl("низкая"),
        _ => tl("без оценки"),
    }
}

pub fn vulns(app: &mut NetmonApp, cx: &mut Context<NetmonApp>) -> impl IntoElement {
    let th = cx.theme().clone();
    let local = app.host.is_none();
    let mut root = v_flex().gap_3().child(
        title_row(tl("Известные уязвимости"), cx).when(local, |r| {
            r.child(div().flex_1()).child(Button::new("vu_scan").label(tl("Проверить сейчас")).small().w(px(160.)).on_click(cx.listener(|this, _, _, cx| {
                this.post("/api/vulns/scan", json!({}), |v, _, cx| { v.toast(tl("Проверка запущена — результат через минуту"), true, cx) }, cx);
            })))
        }),
    );
    let Some(d) = page(app, "vulns").cloned() else { return root.child(loading(app, cx)) };
    if d["remote"] == true {
        return root.child(empty(tl("Уязвимости показываются только для этого компьютера."), cx));
    }
    if d["enabled"] == false {
        return root.child(
            card(cx).child(muted(tl("Проверка уязвимостей выключена."), cx)).when(local, |c| {
                c.child(Button::new("vu_on").label(tl("Включить")).small().primary().w(px(140.)).on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/settings", json!({"vulns": true}), |v, _, cx| { v.pages.remove("vulns"); v.refresh(cx); v.toast(tl("Сохранено"), true, cx) }, cx);
                })))
            }),
        );
    }
    for nt in arr(&d["notes"]) {
        root = root.child(banner(nt.as_str().unwrap_or("").to_string(), th.info, cx));
    }
    let t = &d["totals"];
    let (crit, high, running) = (n(t, "critical") as i64, n(t, "high") as i64, n(t, "running") as i64);
    root = root.child(
        h_flex()
            .gap_3()
            .child(stat(tl("Уведомлений безопасности"), (n(t, "all") as i64).to_string(), None, cx))
            .child(stat(tl("Критических"), crit.to_string(), (crit > 0).then_some(th.danger), cx))
            .child(stat(tl("Высоких"), high.to_string(), (high > 0).then_some(th.red_light), cx))
            .child(stat(tl("Используются сейчас"), running.to_string(), (running > 0).then_some(th.warning), cx)),
    );
    let db = &d["db"];
    let mut info = vec![s(&d, "distro")];
    if n(&d, "packages") > 0.0 {
        info.push(netmon_i18n::tr!("пакетов: {}", n(&d, "packages") as i64));
    }
    if !s(&d, "kernel").is_empty() {
        info.push(netmon_i18n::tr!("ядро {}", s(&d, "kernel")));
    }
    if !s(db, "generated").is_empty() {
        info.push(netmon_i18n::tr!("база Canonical от {}", s(db, "generated").chars().take(10).collect::<String>()));
    }
    if n(&d, "scanned") > 0.0 {
        info.push(netmon_i18n::tr!("проверено {}", ago(n(&d, "scanned"))));
    } else if d["working"] == true || d["supported"] == true {
        info.push(tl("первая проверка идёт…").into());
    }
    root = root.child(muted(info.into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · "), cx));
    if !s(db, "error").is_empty() {
        root = root.child(banner(s(db, "error"), th.warning, cx));
    }
    let findings = arr(&d["findings"]);
    if let Some(k) = findings.iter().find(|f| !f["kernel"].is_null()) {
        root = root.child(banner(netmon_i18n::tr!("Работает ядро с известными уязвимостями ({}). Установите обновление (sudo apt full-upgrade) и перезагрузите компьютер.", s(k, "kernel")), th.danger, cx));
    }
    if n(t, "pro") > 0.0 {
        root = root.child(banner(netmon_i18n::tr!("{} уведомлений исправляются только в Ubuntu Pro — это бесплатно для личного использования (до 5 компьютеров): получите токен на ubuntu.com/pro и выполните sudo pro attach <токен>, затем sudo apt upgrade.", n(t, "pro") as i64), th.info, cx));
    }

    let important = |f: &Value| matches!(s(f, "sev").as_str(), "Critical" | "High") || !arr(&f["running"]).is_empty() || !f["kernel"].is_null();
    let (imp, rest): (Vec<Value>, Vec<Value>) = findings.into_iter().partition(|f| important(f));
    let row = |i: usize, f: &Value, cx: &mut Context<NetmonApp>| {
        let sev = s(f, "sev");
        let pk = arr(&f["pkgs"]);
        let mut what: Vec<String> = pk.iter().take(4).map(|p| format!("{} {} → {}", s(p, "name"), s(p, "installed"), s(p, "fixed"))).collect();
        if pk.len() > 4 {
            what.push(netmon_i18n::tr!("и ещё {}", pk.len() - 4));
        }
        if !f["kernel"].is_null() {
            what = vec![netmon_i18n::tr!("ядро {}", s(f, "kernel"))];
        }
        let cves: Vec<String> = arr(&f["cves"]).iter().take(4).map(|c| {
            let sc = c["cvss"].as_f64().map(|x| format!(" ({x:.1})")).unwrap_or_default();
            format!("{}{sc}", s(c, "id"))
        }).collect();
        let more = n(f, "cve_count") as usize;
        let run = arr(&f["running"]).iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>();
        let url = s(f, "url");
        let usn = s(f, "usn");
        let th = cx.theme().clone();
        row_line(cx)
            .child(
                v_flex()
                    .w(px(170.))
                    .gap(px(2.))
                    .child(if url.is_empty() {
                        div().id(("vun", i)).text_sm().font_weight(FontWeight::SEMIBOLD).child(if usn.is_empty() { "apt".to_string() } else { usn.clone() })
                    } else {
                        div().id(("vun", i)).text_sm().font_weight(FontWeight::SEMIBOLD).text_color(th.link).cursor_pointer().child(usn.clone())
                            .on_click(move |_, _, cx| cx.open_url(&url))
                    })
                    .child(h_flex().child(tag(vsev_label(&sev), vsev_color(&sev, cx))))
                    .when(!s(f, "issued").is_empty(), |d| d.child(muted(s(f, "issued"), cx))),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.))
                    .child(div().text_sm().child(s(f, "title")))
                    .child(div().text_xs().font_family("monospace").text_color(th.foreground.opacity(0.85)).child(what.join(", ")))
                    .when(!cves.is_empty(), |d| d.child(muted(if more > cves.len() { format!("{} {}", cves.join(", "), netmon_i18n::tr!("и ещё {}", more - cves.len())) } else { cves.join(", ") }, cx)))
                    .when(!run.is_empty(), |d| d.child(h_flex().gap_1().flex_wrap().child(tag(netmon_i18n::tr!("используется сейчас: {}", run.join(", ")), th.warning)))),
            )
            .when(f["pro"] == true, |d| d.child(tag(tl("Ubuntu Pro"), th.info)))
    };
    let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Важные: критические, высокие, ядро и используемые сейчас")));
    if imp.is_empty() {
        c = c.child(muted(if n(&d, "scanned") > 0.0 { tl("Нет — хорошо.") } else { tl("Пока нет данных.") }, cx));
    }
    for (i, f) in imp.iter().enumerate() {
        c = c.child(row(i, f, cx));
    }
    root = root.child(c);
    if !rest.is_empty() {
        let mut c = card(cx).child(h_flex().child(div().flex_1().font_weight(FontWeight::SEMIBOLD).child(tl("Остальные"))).child(muted(netmon_i18n::tr!("{} уведомлений", rest.len()), cx)));
        let lim = if app.vulns_all { 300 } else { 5 };
        for (i, f) in rest.iter().take(lim).enumerate() {
            c = c.child(row(1000 + i, f, cx));
        }
        if rest.len() > lim {
            let more = rest.len() - lim;
            c = c.child(Button::new("vu_all").label(netmon_i18n::tr!("Показать ещё {}", more)).small().ghost().w(px(200.))
                .on_click(cx.listener(|this, _, _, cx| { this.vulns_all = true; cx.notify(); })));
        }
        root = root.child(c);
    }
    root = root.child(muted(tl("Исправление: sudo apt update && sudo apt full-upgrade, затем перезапустите программы из списка «используется сейчас» (или перезагрузите компьютер)."), cx));

    // Python и npm
    let libs = &d["libs"];
    let mut c = card(cx).child(div().font_weight(FontWeight::SEMIBOLD).child(tl("Пакеты Python и npm (мимо apt)")));
    if d["osv_enabled"] != true {
        c = c
            .child(muted(tl("Не проверяются. Если включить, имена и версии пакетов pip/npm (без путей и имён пользователей) раз в сутки отправляются в базу уязвимостей osv.dev (Google)."), cx))
            .when(local, |c| {
                c.child(Button::new("vu_osv").label(tl("Включить проверку через osv.dev")).small().w(px(340.)).on_click(cx.listener(|this, _, _, cx| {
                    this.post("/api/settings", json!({"vulns_osv": true}), |v, _, cx| { v.pages.remove("vulns"); v.refresh(cx); v.toast(tl("Сохранено"), true, cx) }, cx);
                })))
            });
    } else {
        let places: Vec<String> = libs["places"].as_object().map(|m| m.iter().map(|(k, v)| format!("{k}: {}", v.as_i64().unwrap_or(0))).collect()).unwrap_or_default();
        c = c.child(muted(if n(libs, "scanned") > 0.0 {
            netmon_i18n::tr!("проверено {} пакетов {} · {}", n(libs, "count") as i64, ago(n(libs, "scanned")), places.join(", "))
        } else {
            tl("первая проверка идёт…").into()
        }, cx));
        if !s(libs, "error").is_empty() {
            c = c.child(div().text_sm().text_color(th.warning).child(s(libs, "error")));
        }
        let items = arr(&libs["items"]);
        if items.is_empty() && n(libs, "scanned") > 0.0 {
            c = c.child(muted(tl("Известных уязвимостей нет."), cx));
        }
        for (i, l) in items.iter().take(60).enumerate() {
            let mut col = v_flex().flex_1().min_w_0().gap(px(2.));
            for v in arr(&l["vulns"]).iter().take(6) {
                let fixed: Vec<String> = arr(&v["fixed"]).iter().filter_map(|x| x.as_str().map(String::from)).collect();
                let sev = s(v, "sev");
                col = col.child(
                    h_flex()
                        .gap_2()
                        .items_start()
                        .child(tag(vsev_label(&sev), vsev_color(&sev, cx)))
                        .child(div().flex_1().min_w_0().text_sm().child(format!("{} — {}{}", s(v, "id"), s(v, "summary"),
                            if fixed.is_empty() { String::new() } else { netmon_i18n::tr!(" — исправлено в {}", fixed.join(", ")) }))),
                );
            }
            c = c.child(
                row_line(cx)
                    .child(v_flex().w(px(220.)).child(div().id(("vul", i)).text_sm().font_weight(FontWeight::SEMIBOLD).child(format!("{} {}", s(l, "name"), s(l, "version"))))
                        .child(muted(format!("{} · {}", s(l, "eco"), s(l, "place")), cx)))
                    .child(col),
            );
        }
        c = c.when(local, |c| {
            c.child(Button::new("vu_osv_off").label(tl("Выключить проверку через osv.dev")).small().ghost().w(px(340.)).on_click(cx.listener(|this, _, _, cx| {
                this.post("/api/settings", json!({"vulns_osv": false}), |v, _, cx| { v.pages.remove("vulns"); v.refresh(cx); v.toast(tl("Сохранено"), true, cx) }, cx);
            })))
        });
    }
    root.child(c)
}
