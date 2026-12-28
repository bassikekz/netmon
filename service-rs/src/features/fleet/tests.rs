//! Проверка обмена целиком: сервер (TLS) и клиент в одном процессе, каждый со своей папкой данных.

use super::code::{encode_code, parse_code};
use super::server::Server;
use super::uplink::Uplink;
use super::*;
use crate::store::p;

fn tmp_engine(tag: &str) -> Arc<Engine> {
    let d = ::std::env::temp_dir().join(format!("netmon-fleet-test-{tag}-{}", code::token_hex(6)));
    let e = Engine::new(d.clone(), d.join("profile.yaml"), None).unwrap();
    {
        let mut st = e.lock();
        let s = st.state.get_mut("settings").and_then(|s| s.as_object_mut()).unwrap();
        s.insert("notify".into(), json!("off"));
        s.insert("remote".into(), json!("off"));
    }
    let _ = e.features.set(Vec::new());
    Arc::new(e)
}

fn free_port() -> u16 {
    ::std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn server_ingests_and_marks_standard() {
    let e = tmp_engine("ingest");
    let srv = Arc::new(Server::new(e.clone(), Arc::new(Remote::new())));
    let key = srv.server_key();
    let hid = "0123456789abcdef0123456789abcdef";
    let r = srv.hello(&json!({"key": key, "hid": hid, "name": "pc1", "os": "Test"}), "10.0.0.5").unwrap();
    let tok = r["token"].as_str().unwrap().to_string();
    assert!(srv.hello(&json!({"key": "wrong-key-wrong-key", "hid": hid}), "x").is_err());
    // чужой hid без прежнего токена не перерегистрируется, со своим токеном — да
    assert_eq!(srv.hello(&json!({"key": key, "hid": hid, "name": "evil"}), "x").unwrap_err().0, 409);
    assert!(srv.hello(&json!({"key": key, "hid": hid, "token": "bad"}), "x").is_err());
    let tok = srv.hello(&json!({"key": key, "hid": hid, "name": "pc1", "token": tok}), "10.0.0.5").unwrap()["token"]
        .as_str().unwrap().to_string();
    let h = srv.auth(hid, &tok).unwrap();
    assert!(srv.auth(hid, "bad").is_err());
    let data = json!({"tables": {
        "alerts": [
            {"id": 7, "ts": 1.0, "severity": "critical", "kind": "new_port", "exe": "/usr/bin/nc", "key": "k",
             "title": "Необычный порт", "detail": "nc → /dev/tcp/192.0.2.1/ x", "reasons": [{"level": "info", "text": "t"}],
             "allow": [{"label": "Разрешить", "type": "port"}, {"label": "ok", "type": "ack"}], "std": "клиентское", "status": "new"},
            {"id": 8, "ts": 2.0, "severity": "warning", "kind": "new_host", "exe": "/usr/bin/curl", "key": "k2",
             "title": "Новый адрес", "detail": "curl → 1.1.1.1", "reasons": "[]", "allow": "[]"}],
        "events": [{"id": 1, "ts": 1.0, "kind": "out", "proto": "tcp", "exe": "/usr/bin/curl", "raddr": "1.1.1.1", "rport": 443, "lport": "0"}],
        "flows": [{"id": 3, "exe": "/usr/bin/curl", "kind": "out", "proto": "tcp", "raddr": "1.1.1.1", "rport": 443, "lport": "0",
                   "first_seen": 1.0, "last_seen": 2.0, "count": 1}],
        "bogus": [{"x": 1}]},
        "snapshot": {"name": "pc1-renamed", "control": false, "summary": {"mode": "learn", "uptime": 5},
                     "statuses": [[8, "ack"]], "profile": {"/usr/bin/curl": {"remote_ports": ["tcp/443"], "hosts": ["1.1.1.1"]}}}});
    let out = srv.push(&h, data, "10.0.0.5").unwrap();
    assert_eq!(out["ok"], true);
    let he = h.engine(&e).unwrap();
    let rows = he.store.q("SELECT id, std, status FROM alerts ORDER BY id", &[]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["std"], "проверка самого netmon (selftest)"); // сервер разобрал сам, не поверил клиенту
    assert_eq!(rows[1]["std"], "");
    assert_eq!(rows[1]["status"], "ack");
    assert_eq!(h.name(), "pc1-renamed");
    // ответы окну про клиента
    let mut qs = Qs::new();
    qs.insert("host".into(), hid.into());
    let s = hostapi::get(&srv, hid, "/api/summary", &qs).unwrap();
    assert_eq!(s["host"]["hid"], hid);
    assert_eq!(s["mode"], "learn");
    assert_eq!(s["alerts_new"], 0); // одна ack, другая «стандартная» (скрыта)
    let progs = hostapi::get(&srv, hid, "/api/programs", &qs).unwrap();
    assert_eq!(progs[0]["exe"], "/usr/bin/curl");
    assert_eq!(progs[0]["in_profile"], true);
    // действие: без разрешения клиента — только «просмотрено»
    assert!(hostapi::post(&srv, hid, "/api/resolve", &json!({"id": 7, "action": 0})).is_err());
    assert_eq!(hostapi::post(&srv, hid, "/api/resolve", &json!({"id": 7, "action": 1})).unwrap()["status"], "ack");
    let st = srv.status(json!({}));
    assert_eq!(st["hosts"][0]["name"], "pc1-renamed");
    assert_eq!(st["hosts"][0]["mode"], "learn");
    let out = srv.push(&h, json!({}), "10.0.0.5").unwrap();
    assert_eq!(out["commands"][0]["type"], "ack");
    srv.forget(hid).unwrap();
    assert!(srv.host(hid).is_err());
    let _ = ::std::fs::remove_dir_all(&e.data_dir);
}

#[cfg(feature = "tls")]
#[test]
fn client_pushes_to_server_over_tls() {
    let se = tmp_engine("srv");
    let port = free_port();
    {
        let mut st = se.lock();
        let s = st.state.get_mut("settings").and_then(|s| s.as_object_mut()).unwrap();
        s.insert("server_on".into(), json!(true));
        s.insert("server_port".into(), json!(port));
    }
    let srv = Arc::new(Server::new(se.clone(), Arc::new(Remote::new())));
    srv.start_server();
    assert!(srv.running(), "{:?}", srv.error.lock().unwrap());
    let real = parse_code(&srv.code().unwrap()).unwrap();
    let code = encode_code(&["127.0.0.1".to_string()], port, &real.key, &real.fp);

    let ce = tmp_engine("cli");
    ce.store.x("INSERT INTO alerts(ts, severity, kind, exe, key, title, detail, reasons, allow, std) \
        VALUES(?,?,?,?,?,?,?,?,?,?)", &[p(1.0), p("critical"), p("new_program"), p("/tmp/x"), p("new:/tmp/x"),
        p("Новая программа в сети"), p("x (pid 1): подключение"), p("[]"), p("[]"), p("")]);
    let up = Uplink::new(ce.clone());
    up.set_code(&code).unwrap();
    let c = parse_code(&code).unwrap();
    up.cycle_for_test(&c).unwrap();
    let st = up.status();
    assert_eq!(st["registered"], true, "{st}");
    assert!(st["error"].is_null());
    let hosts = srv.hosts.lock().unwrap().values().cloned().collect::<Vec<_>>();
    assert_eq!(hosts.len(), 1);
    let he = hosts[0].engine(&se).unwrap();
    assert_eq!(he.store.n("SELECT COUNT(*) FROM alerts", &[]), 1.0);
    assert!(hosts[0].snap.lock().unwrap().contains_key("summary"));

    // чужой отпечаток — соединение отвергнуто
    let bad = encode_code(&["127.0.0.1".to_string()], port, &real.key, &"ab".repeat(32));
    let up2 = Uplink::new(tmp_engine("cli2"));
    up2.set_code(&bad).unwrap();
    let err = up2.cycle_for_test(&parse_code(&bad).unwrap()).unwrap_err();
    assert!(err.contains("не совпадает"), "{err}");
    srv.stop();
    for d in [&se.data_dir, &ce.data_dir] {
        let _ = ::std::fs::remove_dir_all(d);
    }
}

#[test]
fn daily_text() {
    let e = tmp_engine("daily");
    let t = now();
    e.store.x("INSERT INTO alerts(ts, severity, kind, exe, key, title, detail, reasons, allow, std) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[p(t), p("critical"), p("new_port"), p("/usr/bin/nc"), p("k"), p("x"), p("d"), p("[]"), p("[]"), p("")]);
    e.store.x("INSERT INTO traffic(ts, exe, tx, rx) VALUES(?,?,?,?)", &[p(t), p("/usr/bin/curl"), p(3 * 1048576), p(2048)]);
    let s = remote::day_text(&e);
    assert!(s.starts_with("Тревог: 1 (критичных 1). Новых программ: 0. Отправлено 3 МБ, получено 2 КБ; больше всех: curl 3 МБ"), "{s}");
    let _ = ::std::fs::remove_dir_all(&e.data_dir);
}

/// Запрос как с сети: заголовки + тело (gzip).
fn raw_req(path: &str, hid: &str, tok: &str, body: &[u8]) -> super::http::Req {
    let mut raw = format!("POST {path} HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nX-Netmon-Host: {hid}\r\n\
        X-Netmon-Token: {tok}\r\n\r\n", body.len()).into_bytes();
    raw.extend_from_slice(body);
    super::http::read_request(&mut ::std::io::Cursor::new(raw)).unwrap()
}

#[test]
fn token_checked_before_unpacking() {
    use super::http::gzip;
    let e = tmp_engine("pre");
    let srv = Arc::new(Server::new(e.clone(), Arc::new(Remote::new())));
    let hid = "00112233445566778899aabbccddeeff";
    let tok = srv.hello(&json!({"key": srv.server_key(), "hid": hid, "name": "pc"}), "10.0.0.7").unwrap()["token"]
        .as_str().unwrap().to_string();
    // gzip-бомба: 20 МБ пробелов
    let mut bomb = b"{\"tables\":".to_vec();
    bomb.extend(::std::iter::repeat_n(b' ', 20 << 20));
    bomb.extend_from_slice(b"{}}");
    let bomb = gzip(&bomb);
    // без токена и с чужим путём — отказ до распаковки (не 400/413 от разбора тела)
    assert_eq!(srv.route(&raw_req("/v1/push", hid, "bad", b"not gzip at all"), "x").0, 401);
    assert_eq!(srv.route(&raw_req("/v1/push", "", "", &bomb), "x").0, 401);
    assert_eq!(srv.route(&raw_req("/v1/other", hid, &tok, b"not gzip"), "x").0, 404);
    // с токеном — распаковка ограничена
    assert_eq!(srv.route(&raw_req("/v1/push", hid, &tok, &bomb), "x").0, 413);
    // hello — не больше 64 КБ распакованных
    let mut big = b"{\"key\":\"".to_vec();
    big.extend(::std::iter::repeat_n(b'a', 100 << 10));
    big.extend_from_slice(b"\"}");
    assert_eq!(srv.route(&raw_req("/v1/hello", "", "", &gzip(&big)), "x").0, 413);
    // нормальная отправка; время из будущего и пустое — заменено временем приёма
    let t = now();
    let body = gzip(json!({"tables": {"alerts": [
        {"id": 1, "ts": t + 1e7, "severity": "warning", "kind": "k", "exe": "/x", "key": "a", "title": "t", "detail": "d"},
        {"id": 2, "severity": "warning", "kind": "k", "exe": "/x", "key": "b", "title": "t", "detail": "d"}],
        "flows": [{"id": 1, "exe": "/x", "kind": "out", "proto": "tcp", "raddr": "1.1.1.1", "rport": 1, "lport": "0",
            "first_seen": null, "last_seen": 1e12}]}}).to_string().as_bytes());
    let (c, v) = srv.route(&raw_req("/v1/push", hid, &tok, &body), "x");
    assert_eq!(c, 200, "{v}");
    let he = srv.host(hid).unwrap().engine(&e).unwrap();
    assert_eq!(he.store.n("SELECT COUNT(*) FROM alerts WHERE ts IS NULL OR ts > ?", &[p(now())]), 0.0);
    assert_eq!(he.store.n("SELECT COUNT(*) FROM alerts", &[]), 2.0);
    assert_eq!(he.store.n("SELECT COUNT(*) FROM flows WHERE first_seen IS NULL OR last_seen > ?", &[p(now())]), 0.0);
    // старые flows/procs чистятся на сервере
    he.store.x("UPDATE flows SET last_seen=1", &[]);
    assert!(he.store.prune_all(30) >= 1);
    assert_eq!(he.store.n("SELECT COUNT(*) FROM flows", &[]), 0.0);
    // частота отправок ограничена
    let mut codes = Vec::new();
    for _ in 0..130 {
        codes.push(srv.route(&raw_req("/v1/push", hid, &tok, &gzip(b"{}")), "x").0);
    }
    assert!(codes.contains(&429));
    // число компьютеров ограничено
    for i in 0..server::MAX_HOSTS {
        let _ = srv.hello(&json!({"key": srv.server_key(), "hid": format!("{i:032x}")}), "x");
    }
    assert_eq!(srv.hosts.lock().unwrap().len(), server::MAX_HOSTS);
    let r = srv.hello(&json!({"key": srv.server_key(), "hid": "ffffffffffffffffffffffffffffffff"}), "x");
    assert_eq!(r.unwrap_err().0, 503);
    let _ = ::std::fs::remove_dir_all(&e.data_dir);
}

#[test]
fn uplink_commands_need_control() {
    let ce = tmp_engine("cmds");
    for i in 0..2 {
        ce.store.x("INSERT INTO alerts(ts, severity, kind, exe, key, title, detail, reasons, allow) VALUES(?,?,?,?,?,?,?,?,?)",
            &[p(1.0), p("warning"), p("k"), p("/x"), p(format!("k{i}")), p("t"), p("d"), p("[]"), p("[]")]);
    }
    let up = Uplink::new(ce.clone());
    up.commands_for_test(vec![json!({"type": "ack", "id": 1}), json!({"type": "ack_all"})]);
    assert_eq!(ce.store.n("SELECT COUNT(*) FROM alerts WHERE status='new'", &[]), 2.0);
    server::put_setting(&ce, "upstream_control", json!(true));
    up.commands_for_test(vec![json!({"type": "ack", "id": 1})]);
    assert_eq!(ce.store.n("SELECT COUNT(*) FROM alerts WHERE status='new'", &[]), 1.0);
    let _ = ::std::fs::remove_dir_all(&ce.data_dir);
}
