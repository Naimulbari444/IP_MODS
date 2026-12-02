const express = require("express");
const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const FIREBASE_DB_URL = (process.env.FIREBASE_DB_URL || "").replace(/\/+$/, "");
const FIREBASE_DB_SECRET = process.env.FIREBASE_DB_SECRET || "";
const APP_SECRET = process.env.APP_SECRET || "change_this_secret";

function dbUrl(path) {
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  const authPart = FIREBASE_DB_SECRET ? `?auth=${encodeURIComponent(FIREBASE_DB_SECRET)}` : "";
  return `${FIREBASE_DB_URL}${cleanPath}.json${authPart}`;
}

async function fbGet(path) {
  const res = await fetch(dbUrl(path));
  if (!res.ok) return null;
  const text = await res.text();
  if (!text || text === "null") return null;
  return JSON.parse(text);
}

async function fbPatch(path, data) {
  const res = await fetch(dbUrl(path), {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
  return res.ok;
}

async function fbPut(path, data) {
  const res = await fetch(dbUrl(path), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
  return res.ok;
}

function normalizeVer(v) {
  return String(v || "").trim().toLowerCase().replace(/^v+/, "");
}

function cleanDevId(id) {
  return String(id || "").toUpperCase().replace(/[^A-Z0-9_]/g, "");
}

app.get("/", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/api/verify", async (req, res) => {
  try {
    if (!FIREBASE_DB_URL) {
      return res.status(500).json({ ok: false, message: "Server DB URL missing" });
    }

    const { key, deviceId, appVersion, clientToken } = req.body || {};
    if (clientToken !== APP_SECRET) {
      return res.status(401).json({ ok: false, message: "Unauthorized client" });
    }

    // 1. Check App Version
    const verInfo = await fbGet("/config/appVersion");
    if (verInfo && verInfo.version) {
      if (normalizeVer(verInfo.version) !== normalizeVer(appVersion)) {
        return res.json({
          ok: false,
          outdated: true,
          latestVersion: String(verInfo.version),
          updateLink: String(verInfo.updateLink || ""),
          message: "Outdated version"
        });
      }
    }

    // 2. Validate Key
    const cleanKey = String(key || "").trim().toUpperCase().replace(/[^A-Z0-9\-_]/g, "");
    if (!cleanKey) {
      return res.json({ ok: false, message: "Please enter secret key!" });
    }

    const keyData = await fbGet(`/keys/${cleanKey}`);
    if (!keyData || typeof keyData !== "object") {
      return res.json({ ok: false, message: "Invalid Key!" });
    }

    if (keyData.active !== true) {
      return res.json({ ok: false, message: "Key is disabled!" });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    let expiresAt = Number(keyData.expiresAt || 0);
    if (expiresAt > 9999999999) expiresAt = Math.floor(expiresAt / 1000);

    if (expiresAt > 0 && nowSec > expiresAt) {
      return res.json({ ok: false, message: "Key expired!", expiresAt });
    }

    // 3. First-login timer
    const durationDays = Number(keyData.durationDays || 0);
    if ((!expiresAt || expiresAt <= 0) && durationDays > 0) {
      expiresAt = nowSec + Math.floor(durationDays * 86400);
      await fbPatch(`/keys/${cleanKey}`, {
        activatedAt: nowSec,
        expiresAt: expiresAt
      });
    }

    // 4. Device lock check
    const devId = cleanDevId(deviceId);
    if (!devId) {
      return res.json({ ok: false, message: "Invalid device ID" });
    }

    const maxDevices = keyData.maxDevices !== undefined ? Number(keyData.maxDevices) : 1;
    const boundMap = {};

    if (keyData.devices && typeof keyData.devices === "object") {
      for (const [k, v] of Object.entries(keyData.devices)) {
        const ck = cleanDevId(k);
        if (ck && v !== false && v !== null) {
          boundMap[ck] = true;
        }
      }
    }
    if (Object.keys(boundMap).length === 0 && keyData.deviceId) {
      const single = cleanDevId(keyData.deviceId);
      if (single) boundMap[single] = true;
    }

    const alreadyBound = Boolean(boundMap[devId]);
    if (!alreadyBound) {
      if (maxDevices > 0 && Object.keys(boundMap).length >= maxDevices) {
        return res.json({ ok: false, message: "Device Max" });
      }
      await fbPut(`/keys/${cleanKey}/devices/${devId}`, true);
      await fbPut(`/keys/${cleanKey}/deviceId`, devId);
    }

    return res.json({
      ok: true,
      message: "Key Verified!",
      expiresAt: expiresAt || 0,
      durationDays: durationDays || 0
    });
  } catch (err) {
    return res.status(500).json({ ok: false, message: "Server error" });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
