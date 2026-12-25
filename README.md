# EdgeSentinelNode

A compact, production-minded **ESP32-S3** firmware node combining DHT11 environmental telemetry, health/observability endpoints, and a guardrailed control plane.

## Highlights
- **Memory hygiene:** Fixed-size ring buffer (`Sample`) and stack-allocated JSON formatting to avoid heap fragmentation.
- **Security & resilience:** Constant-time Bearer token check (`WWW-Authenticate`), per-IP rate limiting (`429`), `Cache-Control: no-store`, and non-blocking Wi-Fi reconnect.
- **Agent-ready API:** `/api/health`, `/api/telemetry`, and allowlisted `/api/control` actions (`toggle_alert_led`, `reset_minmax`).
- **Built-in UI:** Single-file dark-mode dashboard served at `/`.

## Hardware
- **MCU:** ESP32-S3
- **Sensor:** DHT11 on `GPIO 4`
- **Status LED:** `GPIO 2` (adjust to your board)

## Setup
1. Replace `WIFI_SSID`, `WIFI_PASSWORD`, and `API_BEARER_TOKEN` before flashing (never commit real secrets).
2. Flash `EdgeSentinelNode.ino` via Arduino IDE or PlatformIO.
3. Open `http://<device-ip>/` and authenticate with your Bearer token.
