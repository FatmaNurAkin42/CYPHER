# CYPHER - Network Surveillance System

CYPHER, yerel ağ trafiğini izlemek, canlı bağlantıları görüntülemek, saldırı/anomali belirtilerini tespit etmek ve cihaz envanteri çıkarmak için hazırlanmış Flask tabanlı bir ağ izleme uygulamasıdır.

> **Uyarı:** Bu proje paket yakalama, ARP probing, ARP spoofing, IP forwarding ve Windows güvenlik duvarı kuralı ekleme gibi ağ seviyesinde etkili işlemler içerir. Yalnızca sahibi olduğunuz veya açık yetki aldığınız ağlarda, test/öğrenme amacıyla kullanın.

## Özellikler

- Canlı paket yakalama ve trafik istatistikleri
- Socket.IO ile gerçek zamanlı dashboard güncellemeleri
- Port scan, SYN flood, brute force/flood, trafik anomalisi ve ARP spoofing tespiti
- Cihaz keşfi (MAC, vendor, OS, device type tahmini)
- Blacklist yönetimi ve Windows Firewall ile IP engelleme
- ARP spoofing tabanlı monitor modu (tüm cihaz trafiğini görüntüleme)
- 3D threat map sayfası
- SQLite ile alarm, trafik istatistiği ve blacklist kayıtları
- CSV alarm dışa aktarımı

## Proje Yapısı

```text
cypher/
├── main.py                  # Uygulama giriş noktası
├── config.py                # Eşikler, arayüz, veritabanı ve web ayarları
├── requirements.txt         # Python bağımlılıkları
├── api/
│   ├── app.py               # Flask uygulama fabrikası ve Socket.IO kurulumu
│   └── routes.py            # REST API endpointleri
├── backend/
│   ├── capture_engine.py    # Scapy ile paket yakalama ve istatistik üretimi
│   ├── detector.py          # Saldırı tespiti, cihaz keşfi, ARP yönetimi
│   └── models.py            # SQLite bağlantısı ve veri erişim sınıfları
├── data/
│   └── .gitkeep             # Veritabanı dosyaları bu dizinde oluşturulur
└── frontend/
    ├── index.html           # Dashboard
    ├── devices.html         # Cihaz envanteri
    ├── map.html             # 3D threat map
    ├── css/style.css
    └── js/
        ├── dashboard.js
        └── devices.js
```

## Gereksinimler

- **Windows** (önerilir). Kodda `netsh`, `arp`, `route` ve Windows `ping` çıktısı kullanılıyor.
- Python 3.11+
- **Npcap** (paket yakalama için). Kurulumda "WinPcap API-compatible Mode" seçilmelidir.
- Terminal **Yönetici olarak** çalıştırılmalıdır (Administrator).
- Harita ve grafik sayfaları CDN kaynakları kullanır (Chart.js, Socket.IO, Three.js).

## Kurulum

```powershell
# Sanal ortam oluşturun
python -m venv .venv

# Sanal ortamı etkinleştirin
.\.venv\Scripts\Activate.ps1

# Bağımlılıkları kurun
pip install -r requirements.txt
```

Npcap kurulu değilse [npcap.com](https://npcap.com) adresinden indirip kurun.

## Çalıştırma

**Yönetici olarak açılmış PowerShell** içinde:

```powershell
.\.venv\Scripts\Activate.ps1
python main.py
```

Uygulama varsayılan olarak şu adreste açılır: **http://localhost:5000**

Sayfalar:
- **Dashboard:** http://localhost:5000/
- **Cihazlar:** http://localhost:5000/devices.html
- **Threat Map:** http://localhost:5000/map.html

Durdurmak için terminalde `Ctrl+C` kullanın.

## Ayarlar

Temel ayarlar `config.py` içinde çevre değişkenleriyle özelleştirilebilir:

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `CYPHER_HOST` | `127.0.0.1` | Web sunucu adresi |
| `CYPHER_PORT` | `5000` | Web sunucu portu |
| `CYPHER_DEBUG` | `False` | Flask debug modu |
| `CYPHER_SECRET_KEY` | `dev-only-change-me` | Flask secret key |
| `CYPHER_CAPTURE_INTERFACE` | `None` | Ağ arayüzü (elle belirtmek için) |
| `CYPHER_DATABASE_PATH` | `data/netshield.db` | SQLite veritabanı yolu |

Alarm eşikleri de `config.py` içinde düzenlenebilir:
- `PORT_SCAN_THRESHOLD` (varsayılan: 40 port)
- `SYN_FLOOD_THRESHOLD` (varsayılan: 100 SYN/s)
- `BRUTE_FORCE_THRESHOLD` (varsayılan: 300 paket/s)
- `TRAFFIC_ANOMALY_MULTIPLIER` (varsayılan: 25x)

## API Özeti

| Metot | Endpoint | Açıklama |
|---|---|---|
| GET | `/api/alerts` | Alarm listesi (filtreleme destekler) |
| DELETE | `/api/alerts` | Tüm alarmları siler |
| GET | `/api/alerts/types` | Alarm türleri |
| GET | `/api/alerts/timeline` | Zaman çizelgesi verisi |
| GET | `/api/alerts/export` | CSV alarm çıktısı |
| PUT | `/api/alerts/<id>/read` | Alarmı okundu işaretler |
| GET | `/api/alerts/count` | Okunmamış alarm sayısı |
| GET | `/api/blacklist` | Blacklist kayıtları |
| POST | `/api/blacklist` | Blacklist'e IP ekler |
| DELETE | `/api/blacklist/<id>` | Blacklist kaydını siler |
| GET | `/api/stats` | Trafik istatistikleri |
| GET | `/api/capture/status` | Paket yakalama durumu |
| GET | `/api/devices` | Cihaz listesi |
| GET | `/api/devices/<ip>/connections` | Cihaz bağlantıları |
| POST | `/api/devices/<ip>/block` | IP'yi engeller (firewall + ARP spoof) |
| POST | `/api/devices/<ip>/unblock` | Engeli kaldırır |
| POST | `/api/monitor/start` | Monitor modunu başlatır |
| POST | `/api/monitor/stop` | Monitor modunu durdurur |
| GET | `/api/monitor/status` | Monitor durumu |
| GET | `/api/map/data` | Harita akış ve geo verisi |

## Güvenlik Notları

- Varsayılan host `127.0.0.1`'dir. Ağdaki diğer cihazlardan erişim için `CYPHER_HOST=0.0.0.0` kullanın.
- `CYPHER_SECRET_KEY` ortam değişkenini mutlaka özel bir değerle değiştirin.
- Monitor modu (ARP spoofing) ağdaki diğer cihazların bağlantısını etkileyebilir.
- Geo çözümleme için harici `ip-api.com` servisi kullanılır.
- Denemeleri izole bir laboratuvar ağında yapmanız önerilir.

## Lisans

Bu proje eğitim ve test amaçlıdır.
