//! Маяк: программа подключается к одному адресу через почти равные промежутки времени
//! (например, каждые 60 ± 3 с) — так заражённая программа ждёт команд хозяина.

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

pub fn iv(s: f64) -> String {
    if s < 120.0 { tr!("{} с", format!("{:.0}", s)) } else { tr!("{} мин", format!("{:.0}", s / 60.0)) }
}

/// Новый маяк, о котором стоит подумать о тревоге.
pub struct NewBeacon {
    pub exe: String,
    pub dest: String,
    pub interval: f64,
    pub jitter: f64,
    pub count: usize,
    pub known: bool,
}

#[derive(Default)]
pub struct Beacons {
    /// (exe, dest) -> (ts, адрес известен профилю)
    conn: HashMap<(String, String), VecDeque<(f64, bool)>>,
    /// (exe, dest) -> описание
    found: HashMap<(String, String), Value>,
    last_eval: f64,
}

impl Beacons {
    /// Исходящее TCP-подключение; раз в минуту — оценка, возвращает впервые найденные маяки.
    pub fn on_connect(&mut self, exe: &str, dest: &str, ts: f64, known: bool) -> Vec<NewBeacon> {
        let dq = self.conn.entry((exe.to_string(), dest.to_string())).or_default();
        if dq.len() >= 60 {
            dq.pop_front();
        }
        dq.push_back((ts, known));
        if ts - self.last_eval > 60.0 {
            self.last_eval = ts;
            return self.evaluate(ts);
        }
        Vec::new()
    }

    fn evaluate(&mut self, now: f64) -> Vec<NewBeacon> {
        let mut out = Vec::new();
        let keys: Vec<_> = self.conn.keys().cloned().collect();
        for k in keys {
            let dq = self.conn.get_mut(&k).unwrap();
            while dq.front().is_some_and(|x| now - x.0 > 4.0 * 3600.0) {
                dq.pop_front();
            }
            if dq.is_empty() {
                self.conn.remove(&k);
                self.found.remove(&k);
                continue;
            }
            // пачки подключений (< 3 с) считаем одним
            let mut ts: Vec<f64> = Vec::new();
            for (t, _) in dq.iter() {
                if ts.last().is_none_or(|l| t - l > 3.0) {
                    ts.push(*t);
                }
            }
            if ts.len() < 7 {
                continue;
            }
            let gaps: Vec<f64> = ts.windows(2).map(|w| w[1] - w[0]).collect();
            let med = median(&mut gaps.clone());
            if !(15.0..=3600.0).contains(&med) {
                continue;
            }
            let mad = median(&mut gaps.iter().map(|g| (g - med).abs()).collect::<Vec<_>>());
            let jitter = mad / med;
            let last = *ts.last().unwrap();
            if jitter > 0.1 || now - last > 3.0 * med {
                if now - last > 3.0 * med {
                    self.found.remove(&k);
                }
                continue;
            }
            let known = dq.back().unwrap().1;
            let first = !self.found.contains_key(&k);
            self.found.insert(k.clone(), json!({"exe": k.0, "name": crate::explain::short(&k.0), "dest": k.1,
                "interval": med, "jitter": jitter, "count": ts.len(), "first": ts[0], "last": last, "known": known}));
            if first {
                out.push(NewBeacon { exe: k.0.clone(), dest: k.1.clone(), interval: med, jitter, count: ts.len(), known });
            }
        }
        out
    }

    /// Неизвестные адреса — первыми, затем по свежести.
    pub fn list(&self) -> Vec<Value> {
        let mut v: Vec<Value> = self.found.values().cloned().collect();
        v.sort_by(|a, b| {
            (a["known"] == true).cmp(&(b["known"] == true)).then(
                b["last"].as_f64().unwrap_or(0.0).partial_cmp(&a["last"].as_f64().unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal))
        });
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regular_connections() {
        let mut b = Beacons::default();
        let mut found = Vec::new();
        for i in 0..10 {
            let t = 1000.0 + i as f64 * 60.0 + if i % 2 == 0 { 1.0 } else { -1.0 };
            found.extend(b.on_connect("/tmp/x", "203.0.113.5", t, false));
            found.extend(b.on_connect("/usr/bin/y", "198.51.100.1", 1000.0 + (i * i) as f64 * 6.0, false));
        }
        found.extend(b.on_connect("/usr/bin/z", "192.0.2.1", 1620.0, false));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].exe, "/tmp/x");
        assert!((found[0].interval - 60.0).abs() < 3.0);
        assert_eq!(b.list().len(), 1);
        assert_eq!(iv(60.0), "60 с");
        assert_eq!(iv(600.0), "10 мин");
    }
}
