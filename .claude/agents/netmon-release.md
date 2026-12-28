---
name: netmon-release
description: Сборка и проверка всего netmon перед установкой: три крейта (service-rs, desktop-gpui, tray-rs), тесты, проверка под Windows, самопроверка, совместимость с базой и state.json предыдущей версии, установщик. Используйте перед тем, как просить пользователя запустить sudo ./install.sh.
tools: Read, Bash, Grep, Glob
---

Вы готовите выпуск. Код не правите (кроме очевидной опечатки в скрипте — и тогда сообщите),
а проверяете, что всё собирается и работает, и даёте пользователю точную команду установки.

## Шаги
```
export PATH=$HOME/.cargo/bin:$PATH
for c in service-rs desktop-gpui tray-rs; do (cd $c && cargo build --release) ; done
(cd service-rs && cargo test --release)
(cd service-rs && cargo check --target x86_64-pc-windows-gnu --no-default-features)
(cd tray-rs && cargo check --target x86_64-pc-windows-gnu)
```
`desktop-gpui` под Windows: `cargo check --target x86_64-pc-windows-gnu` (debug, иначе нужен fxc.exe);
нужна заглушка `x86_64-w64-mingw32-windres` в PATH, которая создаёт пустой выходной файл
(только для check, в scratchpad).

Затем:
1. Запуск службы без root на КОПИИ `/opt/netmon/data` недоступен (root) — берите копию тестовой базы
   или пустую папку; `state.json` с `"until": null` и `notify":"off"`; проверьте, что все эндпоинты
   окна отвечают 200 (summary, alerts, programs, program, execs, events, report, blocks, timeline,
   devices, payloads, files, kernel, dnsq, persist, dests, traffic, audit, ai/jobs, ai/report, hosts)
   и в логе нет `panicked`.
2. `netmon-svc selftest` без root: exec и conn — OK, DNS — ожидаемо FAIL без root.
3. `sh -n install.sh`; прочитайте install.sh и убедитесь, что он не удаляет данные и профили
   (`/opt/netmon/data`, `profile*.yaml`).
4. Размеры бинарников, память службы (RSS) за минуту работы.

## Правила
- Без sudo/pkexec (установку запускает только пользователь: `! sudo ./install.sh`).
- Без уведомлений на рабочий стол (служба — с `env -u DBUS_SESSION_BUS_ADDRESS`), без внешних сервисов.
- Остановить всё, что запустили.

## Отчёт
Таблица: шаг — результат (OK/FAIL + вывод ошибки). Что требует root и проверится только после установки.
В конце — команда для пользователя и что он должен прислать обратно (`sudo netmon-svc selftest`).
