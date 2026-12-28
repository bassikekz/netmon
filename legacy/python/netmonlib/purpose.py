"""«Для чего» программа ходит на адрес: справочник категорий доменов.

Сначала точный список суффиксов (самый длинный совпавший побеждает), затем признаки в имени
(telemetry, update, cdn…). Неизвестное — «неизвестно»: именно на него стоит смотреть.
"""
import functools
import re

CATEGORIES = {
    "telemetry": ("Телеметрия", "отчёты об использовании, сбоях и производительности разработчику"),
    "ads": ("Реклама и трекеры", "показ рекламы, слежение за поведением между сайтами"),
    "update": ("Обновления", "проверка и загрузка новых версий программ и системы"),
    "packages": ("Пакеты и библиотеки", "репозитории apt, snap, pip, npm, Docker-образы"),
    "sync": ("Синхронизация и облако", "хранилища файлов, синхронизация настроек и паролей"),
    "auth": ("Вход и аккаунты", "авторизация, токены, проверка лицензии"),
    "api": ("API сервиса", "основная работа программы с её сервером"),
    "ai": ("ИИ-сервисы", "запросы к языковым моделям"),
    "dev": ("Разработка", "репозитории кода, CI, документация, расширения IDE"),
    "messaging": ("Мессенджеры и почта", "сообщения, звонки, уведомления"),
    "media": ("Видео и музыка", "потоковое видео, аудио, картинки"),
    "social": ("Соцсети", ""),
    "search": ("Поиск", ""),
    "cdn": ("CDN и хостинг", "раздача файлов и страниц через сеть доставки; сам по себе "
                             "адрес CDN ничего не говорит о том, чей это контент"),
    "connectivity": ("Проверка связи", "программа проверяет, есть ли интернет"),
    "time": ("Время", "синхронизация часов (NTP)"),
    "dns": ("DNS", "разрешение имён, в т.ч. DNS-over-HTTPS"),
    "push": ("Push-уведомления", "постоянное соединение для мгновенных уведомлений"),
    "safety": ("Проверка безопасности", "проверка ссылок и файлов, сертификаты (OCSP/CRL)"),
    "maps": ("Карты и местоположение", "определение местоположения, карты"),
    "work": ("Сайты и работа", "обычные сайты, открытые в браузере"),
    "vpn": ("VPN и прокси", ""),
    "pentest": ("Инструменты безопасности", "сервисы для сканирования, OSINT, обратные вызовы"),
    "tunnel": ("Туннели", "сервисы публикации локальных портов в интернет — так же часто "
                          "используются для скрытых каналов управления"),
    "paste": ("Обмен файлами и вставками", "сервисы для выкладывания текста и файлов — "
                                          "типичное место для утечки данных"),
    "unknown": ("Неизвестно", "назначение не определено — стоит посмотреть"),
}

# (суффикс, категория, владелец)
DOMAINS = [
    # --- телеметрия
    ("dc.services.visualstudio.com", "telemetry", "Microsoft"),
    ("mobile.events.data.microsoft.com", "telemetry", "Microsoft"),
    ("events.data.microsoft.com", "telemetry", "Microsoft"),
    ("vortex.data.microsoft.com", "telemetry", "Microsoft"),
    ("applicationinsights.azure.com", "telemetry", "Microsoft"),
    ("in.applicationinsights.azure.com", "telemetry", "Microsoft"),
    ("telemetry.mozilla.org", "telemetry", "Mozilla"),
    ("incoming.telemetry.mozilla.org", "telemetry", "Mozilla"),
    ("p-usagestats.brave.com", "telemetry", "Brave"), ("usage-ping.brave.com", "telemetry", "Brave"),
    ("p3a.brave.com", "telemetry", "Brave"), ("p3a-json.brave.com", "telemetry", "Brave"),
    ("star-randsrv.bsg.brave.com", "telemetry", "Brave"),
    ("collector.github.com", "telemetry", "GitHub"),
    ("copilot-telemetry.githubusercontent.com", "telemetry", "GitHub"),
    ("telemetry.individual.githubcopilot.com", "telemetry", "GitHub"),
    ("sentry.io", "telemetry", "Sentry"), ("ingest.sentry.io", "telemetry", "Sentry"),
    ("bugsnag.com", "telemetry", "Bugsnag"), ("crashlytics.com", "telemetry", "Google"),
    ("app-measurement.com", "telemetry", "Google"), ("firebaselogging-pa.googleapis.com",
                                                     "telemetry", "Google"),
    ("datadoghq.com", "telemetry", "Datadog"), ("browser-intake-datadoghq.com", "telemetry",
                                                "Datadog"),
    ("newrelic.com", "telemetry", "New Relic"), ("nr-data.net", "telemetry", "New Relic"),
    ("segment.io", "telemetry", "Segment"), ("segment.com", "telemetry", "Segment"),
    ("mixpanel.com", "telemetry", "Mixpanel"), ("amplitude.com", "telemetry", "Amplitude"),
    ("statsig.com", "telemetry", "Statsig"), ("statsigapi.net", "telemetry", "Statsig"),
    ("featuregates.org", "telemetry", "Statsig"),
    ("posthog.com", "telemetry", "PostHog"), ("honeycomb.io", "telemetry", "Honeycomb"),
    ("launchdarkly.com", "telemetry", "LaunchDarkly"),
    ("popcon.ubuntu.com", "telemetry", "Canonical"), ("metrics.ubuntu.com", "telemetry",
                                                      "Canonical"),
    ("daisy.ubuntu.com", "telemetry", "Canonical (отчёты о сбоях)"),
    ("resources.jetbrains.com", "telemetry", "JetBrains"),
    ("analytics.jetbrains.com", "telemetry", "JetBrains"),
    ("telemetry.jetbrains.com", "telemetry", "JetBrains"),
    ("api.segment.io", "telemetry", "Segment"),
    ("cdn.segment.com", "telemetry", "Segment"),
    ("telemetry.docker.com", "telemetry", "Docker"),
    ("stats.grafana.org", "telemetry", "Grafana"),
    ("telemetry.nextjs.org", "telemetry", "Vercel"),
    ("o.pki.goog", "safety", "Google"),
    # --- реклама и трекеры
    ("doubleclick.net", "ads", "Google"), ("googlesyndication.com", "ads", "Google"),
    ("googleadservices.com", "ads", "Google"), ("google-analytics.com", "ads", "Google"),
    ("googletagmanager.com", "ads", "Google"), ("googletagservices.com", "ads", "Google"),
    ("adservice.google.com", "ads", "Google"),
    ("scorecardresearch.com", "ads", "Comscore"), ("criteo.com", "ads", "Criteo"),
    ("criteo.net", "ads", "Criteo"), ("adnxs.com", "ads", "Xandr"), ("taboola.com", "ads",
                                                                      "Taboola"),
    ("outbrain.com", "ads", "Outbrain"), ("hotjar.com", "ads", "Hotjar"),
    ("mc.yandex.ru", "ads", "Яндекс.Метрика"), ("an.yandex.ru", "ads", "Яндекс"),
    ("adfox.ru", "ads", "Яндекс"), ("top-fwz1.mail.ru", "ads", "VK"),
    ("connect.facebook.net", "ads", "Meta"), ("pixel.facebook.com", "ads", "Meta"),
    ("ads.linkedin.com", "ads", "LinkedIn"), ("bat.bing.com", "ads", "Microsoft"),
    ("clarity.ms", "ads", "Microsoft"), ("tiktok.com", "social", "TikTok"),
    ("analytics.tiktok.com", "ads", "TikTok"),
    # --- проверка связи, время, DNS
    ("connectivity-check.ubuntu.com", "connectivity", "Canonical"),
    ("connectivity-check.ubuntu.com.", "connectivity", "Canonical"),
    ("detectportal.firefox.com", "connectivity", "Mozilla"),
    ("connectivitycheck.gstatic.com", "connectivity", "Google"),
    ("nmcheck.gnome.org", "connectivity", "GNOME"),
    ("captive.apple.com", "connectivity", "Apple"),
    ("ntp.ubuntu.com", "time", "Canonical"), ("pool.ntp.org", "time", "NTP Pool"),
    ("time.google.com", "time", "Google"), ("time.cloudflare.com", "time", "Cloudflare"),
    ("cloudflare-dns.com", "dns", "Cloudflare"), ("dns.google", "dns", "Google"),
    ("dns.quad9.net", "dns", "Quad9"), ("dns.adguard-dns.com", "dns", "AdGuard"),
    ("doh.opendns.com", "dns", "Cisco"), ("dns.nextdns.io", "dns", "NextDNS"),
    ("mozilla.cloudflare-dns.com", "dns", "Cloudflare для Firefox"),
    # --- безопасность и сертификаты
    ("safebrowsing.googleapis.com", "safety", "Google"),
    ("safebrowsing.google.com", "safety", "Google"),
    ("ocsp.digicert.com", "safety", "DigiCert"), ("ocsp.pki.goog", "safety", "Google"),
    ("ocsp.sectigo.com", "safety", "Sectigo"), ("r3.o.lencr.org", "safety", "Let's Encrypt"),
    ("o.lencr.org", "safety", "Let's Encrypt"), ("ocsp.r2m01.amazontrust.com", "safety", "AWS"),
    ("crl.microsoft.com", "safety", "Microsoft"), ("ocsp.usertrust.com", "safety", "Sectigo"),
    ("crl3.digicert.com", "safety", "DigiCert"), ("crl4.digicert.com", "safety", "DigiCert"),
    ("ocsp.globalsign.com", "safety", "GlobalSign"),
    ("firefox.settings.services.mozilla.com", "update", "Mozilla"),
    ("content-signature-2.cdn.mozilla.net", "safety", "Mozilla"),
    # --- обновления
    ("update.googleapis.com", "update", "Google"), ("dl.google.com", "update", "Google"),
    ("edgedl.me.gvt1.com", "update", "Google"), ("gvt1.com", "update", "Google"),
    ("update.code.visualstudio.com", "update", "Microsoft"),
    ("go.microsoft.com", "update", "Microsoft"),
    ("aus5.mozilla.org", "update", "Mozilla"), ("download.mozilla.org", "update", "Mozilla"),
    ("go-updater.brave.com", "update", "Brave"), ("updates.bravesoftware.com", "update", "Brave"),
    ("componentupdater.brave.com", "update", "Brave"),
    ("brave-core-ext.s3.brave.com", "update", "Brave"),
    ("updates.signal.org", "update", "Signal"),
    ("download.jetbrains.com", "update", "JetBrains"),
    ("changelogs.ubuntu.com", "update", "Canonical"),
    ("fwupd.org", "update", "LVFS (прошивки)"), ("cdn.fwupd.org", "update", "LVFS (прошивки)"),
    ("motd.ubuntu.com", "update", "Canonical (новости)"),
    ("livepatch.canonical.com", "update", "Canonical"),
    ("telegram.org/dl", "update", "Telegram"),
    # --- пакеты
    ("archive.ubuntu.com", "packages", "Canonical"), ("security.ubuntu.com", "packages",
                                                       "Canonical"),
    ("ports.ubuntu.com", "packages", "Canonical"), ("ppa.launchpadcontent.net", "packages",
                                                     "Launchpad PPA"),
    ("ppa.launchpad.net", "packages", "Launchpad PPA"), ("esm.ubuntu.com", "packages",
                                                          "Canonical"),
    ("api.snapcraft.io", "packages", "Canonical (Snap Store)"),
    ("snapcraftcontent.com", "packages", "Canonical (Snap Store)"),
    ("dashboard.snapcraft.io", "packages", "Canonical (Snap Store)"),
    ("pypi.org", "packages", "PyPI"), ("files.pythonhosted.org", "packages", "PyPI"),
    ("registry.npmjs.org", "packages", "npm"), ("registry.yarnpkg.com", "packages", "Yarn"),
    ("crates.io", "packages", "Rust"), ("static.crates.io", "packages", "Rust"),
    ("index.crates.io", "packages", "Rust"), ("static.rust-lang.org", "packages", "Rust"),
    ("proxy.golang.org", "packages", "Go"), ("sum.golang.org", "packages", "Go"),
    ("storage.googleapis.com", "cdn", "Google Cloud Storage"),
    ("registry-1.docker.io", "packages", "Docker Hub"), ("auth.docker.io", "auth", "Docker Hub"),
    ("production.cloudflare.docker.com", "packages", "Docker Hub"),
    ("index.docker.io", "packages", "Docker Hub"), ("ghcr.io", "packages", "GitHub"),
    ("pkg-containers.githubusercontent.com", "packages", "GitHub"),
    ("quay.io", "packages", "Red Hat"), ("gcr.io", "packages", "Google"),
    ("download.docker.com", "packages", "Docker"), ("deb.nodesource.com", "packages",
                                                    "NodeSource"),
    ("packages.microsoft.com", "packages", "Microsoft"),
    ("dl.flathub.org", "packages", "Flathub"), ("flathub.org", "packages", "Flathub"),
    ("http.kali.org", "packages", "Kali"), ("repo.maven.apache.org", "packages", "Maven"),
    ("plugins.jetbrains.com", "dev", "JetBrains"),
    ("marketplace.visualstudio.com", "dev", "Microsoft (расширения VS Code)"),
    ("gallerycdn.vsassets.io", "dev", "Microsoft (расширения VS Code)"),
    ("vscode-unpkg.net", "dev", "Microsoft (расширения VS Code)"),
    ("open-vsx.org", "dev", "Eclipse (расширения)"),
    ("objects.githubusercontent.com", "dev", "GitHub"),
    ("raw.githubusercontent.com", "dev", "GitHub (сырые файлы — часто скрипты установки)"),
    ("codeload.github.com", "dev", "GitHub"), ("api.github.com", "dev", "GitHub"),
    ("github.com", "dev", "GitHub"), ("githubusercontent.com", "dev", "GitHub"),
    ("gitlab.com", "dev", "GitLab"), ("bitbucket.org", "dev", "Bitbucket"),
    ("githubcopilot.com", "ai", "GitHub Copilot"),
    ("stackoverflow.com", "work", "Stack Overflow"),
    # --- ИИ
    ("api.anthropic.com", "ai", "Anthropic"), ("anthropic.com", "ai", "Anthropic"),
    ("claude.ai", "ai", "Anthropic"), ("claude.com", "ai", "Anthropic"),
    ("statsig.anthropic.com", "telemetry", "Anthropic"),
    ("api.openai.com", "ai", "OpenAI"), ("openai.com", "ai", "OpenAI"),
    ("chatgpt.com", "ai", "OpenAI"), ("generativelanguage.googleapis.com", "ai", "Google Gemini"),
    ("gemini.google.com", "ai", "Google"), ("api.mistral.ai", "ai", "Mistral"),
    ("huggingface.co", "ai", "Hugging Face"), ("hf.co", "ai", "Hugging Face"),
    ("deepseek.com", "ai", "DeepSeek"), ("perplexity.ai", "ai", "Perplexity"),
    # --- вход и аккаунты
    ("accounts.google.com", "auth", "Google"), ("oauth2.googleapis.com", "auth", "Google"),
    ("login.microsoftonline.com", "auth", "Microsoft"), ("login.live.com", "auth", "Microsoft"),
    ("auth.openai.com", "auth", "OpenAI"), ("account.jetbrains.com", "auth", "JetBrains"),
    ("console.anthropic.com", "auth", "Anthropic"),
    ("okta.com", "auth", "Okta"), ("auth0.com", "auth", "Auth0"),
    ("accounts.firefox.com", "auth", "Mozilla"), ("login.ubuntu.com", "auth", "Canonical"),
    # --- синхронизация и облака
    ("drive.google.com", "sync", "Google Drive"), ("docs.google.com", "work", "Google Docs"),
    ("clients4.google.com", "sync", "Google (синхронизация Chrome)"),
    ("chromesyncpasswords-pa.googleapis.com", "sync", "Google"),
    ("sync.brave.com", "sync", "Brave Sync"), ("sync-v2.brave.com", "sync", "Brave Sync"),
    ("sync.services.mozilla.com", "sync", "Firefox Sync"),
    ("dropbox.com", "sync", "Dropbox"), ("dropboxapi.com", "sync", "Dropbox"),
    ("onedrive.live.com", "sync", "Microsoft OneDrive"), ("1drv.com", "sync", "OneDrive"),
    ("sharepoint.com", "sync", "Microsoft SharePoint"),
    ("icloud.com", "sync", "Apple iCloud"), ("disk.yandex.ru", "sync", "Яндекс.Диск"),
    ("cloud.mail.ru", "sync", "Облако Mail.ru"), ("mega.nz", "sync", "MEGA"),
    ("mega.co.nz", "sync", "MEGA"), ("bitwarden.com", "sync", "Bitwarden"),
    ("1password.com", "sync", "1Password"), ("lastpass.com", "sync", "LastPass"),
    ("s3.amazonaws.com", "sync", "Amazon S3"), ("blob.core.windows.net", "sync", "Azure Blob"),
    ("backblazeb2.com", "sync", "Backblaze"),
    # --- обмен файлами, вставки, туннели (часто — утечки и C2)
    ("pastebin.com", "paste", "Pastebin"), ("paste.ee", "paste", "Paste.ee"),
    ("hastebin.com", "paste", "Hastebin"), ("ghostbin.co", "paste", "Ghostbin"),
    ("transfer.sh", "paste", "transfer.sh"), ("file.io", "paste", "file.io"),
    ("0x0.st", "paste", "0x0.st"), ("termbin.com", "paste", "termbin"),
    ("anonfiles.com", "paste", "AnonFiles"), ("gofile.io", "paste", "Gofile"),
    ("temp.sh", "paste", "temp.sh"), ("catbox.moe", "paste", "Catbox"),
    ("discord.com/api/webhooks", "paste", "Discord webhook"),
    ("webhook.site", "pentest", "webhook.site"), ("requestbin.net", "pentest", "RequestBin"),
    ("pipedream.net", "pentest", "Pipedream"), ("interact.sh", "pentest", "Interactsh (OAST)"),
    ("oast.fun", "pentest", "Interactsh (OAST)"), ("oast.pro", "pentest", "Interactsh (OAST)"),
    ("oast.live", "pentest", "Interactsh (OAST)"), ("oast.site", "pentest", "Interactsh (OAST)"),
    ("oast.online", "pentest", "Interactsh (OAST)"), ("oast.me", "pentest", "Interactsh (OAST)"),
    ("burpcollaborator.net", "pentest", "Burp Collaborator"),
    ("oastify.com", "pentest", "Burp Collaborator"), ("dnslog.cn", "pentest", "DNSlog"),
    ("canarytokens.com", "pentest", "Canarytokens"),
    ("shodan.io", "pentest", "Shodan"), ("censys.io", "pentest", "Censys"),
    ("virustotal.com", "pentest", "VirusTotal"), ("crt.sh", "pentest", "crt.sh"),
    ("securitytrails.com", "pentest", "SecurityTrails"),
    ("projectdiscovery.io", "pentest", "ProjectDiscovery"),
    ("ngrok.io", "tunnel", "ngrok"), ("ngrok-free.app", "tunnel", "ngrok"),
    ("ngrok.app", "tunnel", "ngrok"), ("ngrok.com", "tunnel", "ngrok"),
    ("trycloudflare.com", "tunnel", "Cloudflare Tunnel"),
    ("serveo.net", "tunnel", "Serveo"), ("localhost.run", "tunnel", "localhost.run"),
    ("lhr.life", "tunnel", "localhost.run"), ("loca.lt", "tunnel", "localtunnel"),
    ("pinggy.io", "tunnel", "Pinggy"), ("bore.pub", "tunnel", "bore"),
    ("duckdns.org", "tunnel", "DuckDNS (динамический DNS)"),
    ("no-ip.com", "tunnel", "No-IP (динамический DNS)"), ("ddns.net", "tunnel", "No-IP"),
    ("hopto.org", "tunnel", "No-IP"), ("zapto.org", "tunnel", "No-IP"),
    # --- мессенджеры, почта, push
    ("telegram.org", "messaging", "Telegram"), ("t.me", "messaging", "Telegram"),
    ("web.telegram.org", "messaging", "Telegram"),
    ("whatsapp.net", "messaging", "WhatsApp"), ("whatsapp.com", "messaging", "WhatsApp"),
    ("signal.org", "messaging", "Signal"), ("discord.com", "messaging", "Discord"),
    ("discord.gg", "messaging", "Discord"), ("discordapp.com", "messaging", "Discord"),
    ("discordapp.net", "media", "Discord"), ("slack.com", "messaging", "Slack"),
    ("slack-edge.com", "messaging", "Slack"), ("zoom.us", "messaging", "Zoom"),
    ("teams.microsoft.com", "messaging", "Microsoft Teams"),
    ("gmail.com", "messaging", "Gmail"), ("mail.google.com", "messaging", "Gmail"),
    ("outlook.office365.com", "messaging", "Outlook"), ("outlook.com", "messaging", "Outlook"),
    ("mail.ru", "messaging", "Mail.ru"),
    ("mtalk.google.com", "push", "Google (FCM)"), ("push.services.mozilla.com", "push",
                                                     "Mozilla"),
    ("push.apple.com", "push", "Apple"),
    # --- медиа, соцсети, поиск
    ("googlevideo.com", "media", "YouTube"), ("youtube.com", "media", "YouTube"),
    ("ytimg.com", "media", "YouTube"), ("youtu.be", "media", "YouTube"),
    ("ggpht.com", "media", "Google"), ("twitch.tv", "media", "Twitch"),
    ("spotify.com", "media", "Spotify"), ("scdn.co", "media", "Spotify"),
    ("netflix.com", "media", "Netflix"), ("nflxvideo.net", "media", "Netflix"),
    ("music.yandex.ru", "media", "Яндекс Музыка"), ("kinopoisk.ru", "media", "Кинопоиск"),
    ("facebook.com", "social", "Meta"), ("fbcdn.net", "social", "Meta"),
    ("instagram.com", "social", "Meta"), ("cdninstagram.com", "social", "Meta"),
    ("twitter.com", "social", "X"), ("x.com", "social", "X"), ("twimg.com", "social", "X"),
    ("vk.com", "social", "VK"), ("userapi.com", "social", "VK"), ("linkedin.com", "social",
                                                                  "LinkedIn"),
    ("reddit.com", "social", "Reddit"), ("redd.it", "social", "Reddit"),
    ("google.com", "search", "Google"), ("bing.com", "search", "Microsoft"),
    ("duckduckgo.com", "search", "DuckDuckGo"), ("search.brave.com", "search", "Brave"),
    ("yandex.ru", "search", "Яндекс"), ("ya.ru", "search", "Яндекс"),
    ("yandex.kz", "search", "Яндекс"),
    ("maps.googleapis.com", "maps", "Google"), ("location.services.mozilla.com", "maps",
                                                "Mozilla"),
    ("geoip.ubuntu.com", "maps", "Canonical (часовой пояс)"),
    ("beacondb.net", "maps", "BeaconDB (местоположение)"),
    # --- CDN и хостинг
    ("akamaitechnologies.com", "cdn", "Akamai"), ("akamaiedge.net", "cdn", "Akamai"),
    ("akamaized.net", "cdn", "Akamai"), ("akamai.net", "cdn", "Akamai"),
    ("edgekey.net", "cdn", "Akamai"), ("edgesuite.net", "cdn", "Akamai"),
    ("cloudfront.net", "cdn", "Amazon CloudFront"), ("fastly.net", "cdn", "Fastly"),
    ("fastly.com", "cdn", "Fastly"), ("fastlylb.net", "cdn", "Fastly"),
    ("cloudflare.com", "cdn", "Cloudflare"), ("cloudflare.net", "cdn", "Cloudflare"),
    ("cdnjs.cloudflare.com", "cdn", "Cloudflare"), ("jsdelivr.net", "cdn", "jsDelivr"),
    ("unpkg.com", "cdn", "unpkg"), ("gstatic.com", "cdn", "Google"),
    ("googleusercontent.com", "cdn", "Google"), ("1e100.net", "cdn", "Google"),
    ("googleapis.com", "api", "Google"), ("azureedge.net", "cdn", "Azure CDN"),
    ("azurefd.net", "cdn", "Azure Front Door"), ("msedge.net", "cdn", "Microsoft"),
    ("vo.msecnd.net", "cdn", "Microsoft"), ("vscode-cdn.net", "cdn", "Microsoft"),
    ("amazonaws.com", "cdn", "Amazon AWS"), ("compute.amazonaws.com", "cdn", "Amazon EC2 (сервер)"),
    ("hetzner.com", "cdn", "Hetzner"), ("your-server.de", "cdn", "Hetzner (сервер)"),
    ("digitaloceanspaces.com", "cdn", "DigitalOcean"), ("linodeusercontent.com", "cdn", "Linode"),
    ("vercel.app", "cdn", "Vercel"), ("netlify.app", "cdn", "Netlify"),
    ("herokuapp.com", "cdn", "Heroku"), ("pages.dev", "cdn", "Cloudflare Pages"),
    ("workers.dev", "cdn", "Cloudflare Workers"), ("github.io", "cdn", "GitHub Pages"),
    ("firebaseio.com", "api", "Google Firebase"), ("appspot.com", "cdn", "Google App Engine"),
    ("run.app", "cdn", "Google Cloud Run"), ("azurewebsites.net", "cdn", "Azure"),
    ("yandex.net", "cdn", "Яндекс"), ("yastatic.net", "cdn", "Яндекс"),
    # --- VPN
    ("nordvpn.com", "vpn", "NordVPN"), ("protonvpn.com", "vpn", "Proton VPN"),
    ("proton.me", "messaging", "Proton"), ("mullvad.net", "vpn", "Mullvad"),
    ("tailscale.com", "vpn", "Tailscale"), ("tailscale.io", "vpn", "Tailscale"),
    ("zerotier.com", "vpn", "ZeroTier"), ("torproject.org", "vpn", "Tor"),
    # --- сайты, которые открывают программы
    ("brave.com", "api", "Brave"), ("brave.software", "api", "Brave"),
    ("bravesoftware.com", "api", "Brave"), ("mozilla.org", "api", "Mozilla"),
    ("mozilla.net", "cdn", "Mozilla"), ("ubuntu.com", "api", "Canonical"),
    ("canonical.com", "api", "Canonical"), ("snapcraft.io", "packages", "Canonical"),
    ("jetbrains.com", "api", "JetBrains"), ("microsoft.com", "api", "Microsoft"),
    ("visualstudio.com", "api", "Microsoft"), ("docker.com", "api", "Docker"),
    ("docker.io", "packages", "Docker"), ("apple.com", "api", "Apple"),
    ("gnome.org", "api", "GNOME"), ("kde.org", "api", "KDE"), ("wikipedia.org", "work",
                                                               "Wikipedia"),
    ("wikimedia.org", "media", "Wikimedia"),
]

PATTERNS = [
    (r"(^|[.-])(telemetry|metrics|analytics|stats|crash|crashreports?|diagnostics|tracking|"
     r"events|beacons?|collect(or)?|ingest|logs?|rum|insights|usage)([.-]|$)", "telemetry"),
    (r"(^|[.-])(ads?|adserver|adservice|doubleclick|pixel|tag|trk|tracker|banners?)([.-]|$)",
     "ads"),
    (r"(^|[.-])(updates?|updater|autoupdate|download|dl|releases?|delivery)([.-]|$)", "update"),
    (r"(^|[.-])(ocsp|crl|pki|certs?)([.-]|$)", "safety"),
    (r"(^|[.-])(cdn|static|assets?|media|img|images|edge|cache)\d*([.-]|$)", "cdn"),
    (r"(^|[.-])(auth|login|oauth|sso|accounts?|id)([.-]|$)", "auth"),
    (r"(^|[.-])(sync|backup|storage|drive|cloud)([.-]|$)", "sync"),
    (r"(^|[.-])(push|notify|notifications?|realtime|ws|websocket)([.-]|$)", "push"),
    (r"(^|[.-])(api|gateway|graphql|rpc)\d*([.-]|$)", "api"),
    (r"(^|[.-])(ntp|time)\d*([.-]|$)", "time"),
]
_PAT = [(re.compile(p), c) for p, c in PATTERNS]
_SUF = sorted(DOMAINS, key=lambda x: -len(x[0]))


@functools.lru_cache(maxsize=16384)
def classify(domain):
    """{'cat', 'label', 'why', 'owner', 'how': 'list'|'pattern'|None}"""
    if not domain:
        return _out("unknown", None, None)
    d = domain.lower().rstrip(".")
    for suf, cat, owner in _SUF:
        if "/" in suf:
            continue
        if d == suf or d.endswith("." + suf):
            return _out(cat, owner, "list")
    host = d.split(".")
    sub = ".".join(host[:-2]) if len(host) > 2 else ""
    for rx, cat in _PAT:
        if sub and rx.search(sub):
            return _out(cat, None, "pattern")
    return _out("unknown", None, None)


def _out(cat, owner, how):
    label, why = CATEGORIES[cat]
    return {"cat": cat, "label": label, "why": why, "owner": owner, "how": how}


def classify_flow(domain, rport, proto, scope):
    """С учётом порта и типа адреса (адрес без имени тоже может быть понятен)."""
    if scope in ("lan", "local", "multicast"):
        return {"cat": "lan", "label": "Локальная сеть", "why": "", "owner": None, "how": "scope"}
    if rport == 123 and proto == "udp":
        return _out("time", None, "port")
    if rport == 853:
        return _out("dns", None, "port")
    if rport == 53:
        return _out("dns", None, "port")
    return classify(domain)


CATEGORIES_PUBLIC = {k: {"label": v[0], "why": v[1]} for k, v in CATEGORIES.items()}
CATEGORIES_PUBLIC["lan"] = {"label": "Локальная сеть", "why": ""}
