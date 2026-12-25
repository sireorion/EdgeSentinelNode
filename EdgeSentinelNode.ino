/*
 * EdgeSentinelNode.ino
 * Production-minded ESP32-S3 telemetry & guardrailed control node.
 *
 * Design goals:
 *  - Fixed-size ring buffer for sample history (/api/history)
 *  - Bearer token authentication + basic per-client rate limiting
 *  - Health & observability endpoint (/api/health) for local/MCP consumers
 *  - Clean separation of read-only telemetry (/api/telemetry) and allowlisted actions (/api/control)
 *
 * Requires ArduinoJson 7 (install via Library Manager).
 */

#include <WiFi.h>
#include <WebServer.h>
#include <DHT.h>
#include <ArduinoJson.h>
#include <time.h>

// ============================================================================
// Configuration (replace before publishing; prefer secrets.h in local builds)
// ============================================================================
static const char* WIFI_SSID     = "YOUR_WIFI_SSID";
static const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

// Bearer token for /api/* endpoints (empty string disables auth - NOT recommended)
static const char* API_BEARER_TOKEN = "CHANGE_ME_STRONG_TOKEN";

// NTP sync, Swedish time with automatic DST
static const char* NTP_SERVER = "pool.ntp.org";
static const char* TZ_RULE    = "CET-1CEST,M3.5.0,M10.5.0/3";

// Hardware pins
static constexpr int DHT_PIN      = 4;
static constexpr int STATUS_LED   = 2;     // Check your board: many S3 boards have an RGB LED on 48 or 38
static constexpr uint8_t DHT_TYPE = DHT11;

// Timing & limits
static constexpr unsigned long SENSOR_INTERVAL_MS   = 3000;
static constexpr unsigned long RATE_LIMIT_WINDOW_MS = 1000;
static constexpr uint8_t       MAX_REQ_PER_WINDOW   = 15;
static constexpr size_t        RING_CAPACITY        = 60; // 3 min at 3s intervals

// Calibration offsets
static constexpr float TEMP_OFFSET_C = -1.7f;
static constexpr float HUM_OFFSET_PC = 0.0f;

DHT dht(DHT_PIN, DHT_TYPE);
WebServer server(80);

struct Sample {
  uint32_t epochSec;  // 0 = clock not yet synced
  float tempC;
  float humPct;
  bool valid;
};

struct RateBucket {
  IPAddress ip;
  uint32_t windowStartMs;
  uint8_t count;
  bool active;
};

static Sample ringBuf[RING_CAPACITY];
static size_t ringHead  = 0;
static size_t ringCount = 0;

static float lastTempC = NAN;
static float lastHumPct = NAN;
static float minTempC = 999.0f;
static float maxTempC = -999.0f;
static unsigned long lastGoodMs = 0;
static uint32_t sensorErrors = 0;
static unsigned long lastSensorMs = 0;
static bool alertLedEnabled = false;

static RateBucket buckets[8];

// ============================================================================
// Security helpers
// ============================================================================
bool constantTimeEquals(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); i++) {
    diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
  }
  return diff == 0;
}

bool isAuthorized() {
  String token(API_BEARER_TOKEN);
  if (token.length() == 0) return true;
  if (token == "CHANGE_ME_STRONG_TOKEN") return false; // refuse the public default
  if (!server.hasHeader("Authorization")) return false;

  String header = server.header("Authorization");
  const String prefix = "Bearer ";
  if (!header.startsWith(prefix)) return false;

  String provided = header.substring(prefix.length());
  provided.trim();
  return constantTimeEquals(provided, token);
}

bool allowRateLimit(IPAddress clientIp) {
  unsigned long now = millis();
  int freeSlot = -1;
  int oldest = 0;

  for (int i = 0; i < 8; i++) {
    if (buckets[i].active && buckets[i].ip == clientIp) {
      if (now - buckets[i].windowStartMs >= RATE_LIMIT_WINDOW_MS) {
        buckets[i].windowStartMs = now;
        buckets[i].count = 1;
        return true;
      }
      if (buckets[i].count >= MAX_REQ_PER_WINDOW) {
        return false;
      }
      buckets[i].count++;
      return true;
    }
    if (!buckets[i].active && freeSlot == -1) {
      freeSlot = i;
    }
    if (now - buckets[i].windowStartMs > now - buckets[oldest].windowStartMs) {
      oldest = i;
    }
  }

  int slot = (freeSlot != -1) ? freeSlot : oldest;
  buckets[slot] = {clientIp, now, 1, true};
  return true;
}

bool guardApiRequest() {
  if (!allowRateLimit(server.client().remoteIP())) {
    server.send(429, "application/json", "{\"error\":\"rate_limited\"}");
    return false;
  }
  if (!isAuthorized()) {
    server.sendHeader("WWW-Authenticate", "Bearer");
    server.send(401, "application/json", "{\"error\":\"unauthorized\"}");
    return false;
  }
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  return true;
}

// ============================================================================
// Telemetry & ring buffer
// ============================================================================
uint32_t currentEpoch() {
  time_t now;
  time(&now);
  return (now > 1700000000) ? static_cast<uint32_t>(now) : 0;
}

bool readingIsFresh() {
  return !isnan(lastTempC) && (millis() - lastGoodMs < 3 * SENSOR_INTERVAL_MS);
}

void pushSample(float t, float h, bool valid) {
  ringBuf[ringHead] = {currentEpoch(), t, h, valid};
  ringHead = (ringHead + 1) % RING_CAPACITY;
  if (ringCount < RING_CAPACITY) ringCount++;
}

void pollSensor() {
  float rawH = dht.readHumidity();
  float rawT = dht.readTemperature();

  if (isnan(rawH) || isnan(rawT)) {
    sensorErrors++;
    pushSample(NAN, NAN, false);
    return;
  }

  lastHumPct = rawH + HUM_OFFSET_PC;
  lastTempC  = rawT + TEMP_OFFSET_C;
  lastGoodMs = millis();

  if (lastTempC < minTempC) minTempC = lastTempC;
  if (lastTempC > maxTempC) maxTempC = lastTempC;

  pushSample(lastTempC, lastHumPct, true);
}

// ============================================================================
// HTTP handlers
// ============================================================================
static const char INDEX_HTML[] PROGMEM = R"HTML(
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>EdgeSentinel Node</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, sans-serif; }
    body { max-width: 760px; margin: 2rem auto; padding: 0 1rem; background: #0b1120; color: #e2e8f0; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: .75rem; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 1rem; }
    .val { font-size: 1.6rem; font-weight: 700; margin-top: .25rem; }
    .row { display: flex; gap: .5rem; margin: 1rem 0; flex-wrap: wrap; }
    input, button { font: inherit; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; padding: .55rem .8rem; }
    button { background: #2563eb; border-color: #2563eb; cursor: pointer; font-weight: 600; }
    pre { background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 1rem; overflow: auto; }
  </style>
</head>
<body>
  <h1>EdgeSentinel Node</h1>
  <div class="row">
    <input id="token" type="password" placeholder="Bearer token" style="flex:1;min-width:220px;" />
    <button id="refresh" type="button">Refresh</button>
    <button id="toggleLed" type="button">Toggle Alert LED</button>
  </div>
  <div class="cards">
    <div class="card"><div>Temperature</div><div id="temp" class="val">--.- °C</div></div>
    <div class="card"><div>Humidity</div><div id="hum" class="val">--.- %</div></div>
    <div class="card"><div>Free Heap</div><div id="heap" class="val">-- KB</div></div>
    <div class="card"><div>Wi-Fi RSSI</div><div id="rssi" class="val">-- dBm</div></div>
  </div>
  <pre id="raw">Enter token and click Refresh.</pre>
<script>
const $ = (id) => document.getElementById(id);
const hdrs = () => {
  const h = { "Content-Type": "application/json" };
  const t = $("token").value.trim();
  if (t) h["Authorization"] = "Bearer " + t;
  return h;
};
async function refresh() {
  const [telRes, hlthRes] = await Promise.all([
    fetch("/api/telemetry", { headers: hdrs() }),
    fetch("/api/health", { headers: hdrs() })
  ]);
  if (!telRes.ok || !hlthRes.ok) {
    $("raw").textContent = `Auth/Error: telemetry=${telRes.status}, health=${hlthRes.status}`;
    return;
  }
  const tel = await telRes.json();
  const hlth = await hlthRes.json();
  $("temp").textContent = tel.valid ? `${tel.temperature_c.toFixed(1)} °C` : "ERR";
  $("hum").textContent  = tel.valid ? `${tel.humidity_pct.toFixed(1)} %` : "ERR";
  $("heap").textContent = `${Math.round(hlth.free_heap_bytes / 1024)} KB`;
  $("rssi").textContent = `${hlth.wifi_rssi_dbm} dBm`;
  $("raw").textContent = JSON.stringify({ health: hlth, telemetry: tel }, null, 2);
}
async function toggleLed() {
  const cur = await fetch("/api/health", { headers: hdrs() });
  if (!cur.ok) { $("raw").textContent = `Auth/Error: ${cur.status}`; return; }
  const { alert_led } = await cur.json();
  const res = await fetch("/api/control", {
    method: "POST",
    headers: hdrs(),
    body: JSON.stringify({ action: "set_alert_led", state: !alert_led })
  });
  $("raw").textContent = await res.text();
  await refresh();
}
$("refresh").onclick = () => refresh().catch(e => $("raw").textContent = e.message);
$("toggleLed").onclick = () => toggleLed().catch(e => $("raw").textContent = e.message);
</script>
</body>
</html>
)HTML";

void handleRoot() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, "text/html", INDEX_HTML);
}

void handleHealth() {
  if (!guardApiRequest()) return;

  char buf[256];
  snprintf(
    buf, sizeof(buf),
    "{\"status\":\"ok\",\"uptime_s\":%lu,\"free_heap_bytes\":%u,\"wifi_rssi_dbm\":%d,\"sensor_errors\":%lu,\"alert_led\":%s}",
    millis() / 1000,
    static_cast<unsigned>(ESP.getFreeHeap()),
    WiFi.RSSI(),
    static_cast<unsigned long>(sensorErrors),
    alertLedEnabled ? "true" : "false"
  );
  server.send(200, "application/json", buf);
}

void handleTelemetry() {
  if (!guardApiRequest()) return;

  JsonDocument doc;
  bool valid = readingIsFresh();
  doc["valid"] = valid;
  if (valid) {
    doc["temperature_c"] = lastTempC;
    doc["humidity_pct"]  = lastHumPct;
  } else {
    doc["temperature_c"] = nullptr;
    doc["humidity_pct"]  = nullptr;
  }
  if (minTempC < 900.0f) {
    doc["min_temp_c"] = minTempC;
    doc["max_temp_c"] = maxTempC;
  }
  doc["ring_samples"] = ringCount;

  String out;
  serializeJson(doc, out);
  server.send(200, "application/json", out);
}

// Oldest first. Sent in chunks to avoid building one large String.
void handleHistory() {
  if (!guardApiRequest()) return;

  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "application/json", "");
  server.sendContent("{\"samples\":[");

  size_t start = (ringHead + RING_CAPACITY - ringCount) % RING_CAPACITY;
  for (size_t i = 0; i < ringCount; i++) {
    const Sample& s = ringBuf[(start + i) % RING_CAPACITY];

    char ts[16] = "null";
    if (s.epochSec > 0) {
      snprintf(ts, sizeof(ts), "%lu", static_cast<unsigned long>(s.epochSec));
    }

    char item[96];
    if (s.valid) {
      snprintf(item, sizeof(item), "%s{\"ts\":%s,\"temperature_c\":%.2f,\"humidity_pct\":%.2f}",
               i ? "," : "", ts, s.tempC, s.humPct);
    } else {
      snprintf(item, sizeof(item), "%s{\"ts\":%s,\"temperature_c\":null,\"humidity_pct\":null}",
               i ? "," : "", ts);
    }
    server.sendContent(item);
  }

  server.sendContent("]}");
  server.sendContent(""); // end of chunked response
}

void handleControl() {
  if (!guardApiRequest()) return;

  JsonDocument doc;
  if (deserializeJson(doc, server.arg("plain"))) {
    server.send(400, "application/json", "{\"error\":\"invalid_json\"}");
    return;
  }
  const char* action = doc["action"] | "";

  if (strcmp(action, "set_alert_led") == 0 && doc["state"].is<bool>()) {
    alertLedEnabled = doc["state"].as<bool>();
    digitalWrite(STATUS_LED, alertLedEnabled ? HIGH : LOW);
    server.send(200, "application/json", alertLedEnabled ? "{\"alert_led\":true}" : "{\"alert_led\":false}");
    return;
  }
  if (strcmp(action, "reset_minmax") == 0) {
    bool fresh = readingIsFresh();
    minTempC = fresh ? lastTempC : 999.0f;
    maxTempC = fresh ? lastTempC : -999.0f;
    server.send(200, "application/json", "{\"minmax_reset\":true}");
    return;
  }
  server.send(400, "application/json", "{\"error\":\"unsupported_action\"}");
}

void setup() {
  Serial.begin(115200);
  pinMode(STATUS_LED, OUTPUT);
  digitalWrite(STATUS_LED, LOW);

  dht.begin();
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  uint8_t tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < 40) {
    delay(250);
    tries++;
  }

  configTzTime(TZ_RULE, NTP_SERVER);

  const char* headers[] = {"Authorization"};
  server.collectHeaders(headers, 1);

  server.on("/", HTTP_GET, handleRoot);
  server.on("/api/health", HTTP_GET, handleHealth);
  server.on("/api/telemetry", HTTP_GET, handleTelemetry);
  server.on("/api/history", HTTP_GET, handleHistory);
  server.on("/api/control", HTTP_POST, handleControl);
  server.begin();

  pollSensor();
  lastSensorMs = millis();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    static unsigned long lastReconnect = 0;
    if (millis() - lastReconnect > 10000) {
      lastReconnect = millis();
      WiFi.reconnect();
    }
  }

  static bool ipPrinted = false;
  if (!ipPrinted && WiFi.status() == WL_CONNECTED) {
    ipPrinted = true;
    Serial.print("IP: ");
    Serial.println(WiFi.localIP());
  }

  server.handleClient();

  unsigned long now = millis();
  if (now - lastSensorMs >= SENSOR_INTERVAL_MS) {
    lastSensorMs = now;
    pollSensor();
  }
}
