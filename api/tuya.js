/**
 * Función Serverless para Vercel (/api/tuya) — Control Smart Life (Tuya Cloud API v2.0)
 * Configura en Vercel -> Settings -> Environment Variables:
 *   TUYA_CLIENT_ID     = tu Access ID de Tuya
 *   TUYA_CLIENT_SECRET = tu Access Secret de Tuya
 *   TUYA_ENDPOINT      = https://openapi.tuyaeu.com
 *   APP_PIN            = (opcional pero recomendado) contraseña/PIN para proteger tu casa
 */
const https = require('https');
const crypto = require('crypto');

let tokenCache = { accessToken: null, expiresAt: 0 };
const deviceSchemaCache = new Map();

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function hmacSha256HexUpper(secret, str) {
  return crypto.createHmac('sha256', secret).update(str, 'utf8').digest('hex').toUpperCase();
}

function normalizePathAndQuery(pathWithQuery) {
  const qIdx = pathWithQuery.indexOf('?');
  if (qIdx === -1) return pathWithQuery;
  const basePath = pathWithQuery.slice(0, qIdx);
  const queryStr = pathWithQuery.slice(qIdx + 1);
  const pairs = queryStr
    .split('&')
    .filter(Boolean)
    .map(p => {
      const idx = p.indexOf('=');
      return idx === -1 ? [p, ''] : [p.slice(0, idx), p.slice(idx + 1)];
    })
    .sort((a, b) => a[0].localeCompare(b[0]));
  return `${basePath}?${pairs.map(([k, v]) => `${k}=${v}`).join('&')}`;
}

function rawHttpsRequest(method, urlStr, headers, bodyStr) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      { hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method, headers },
      res => {
        let data = '';
        res.on('data', c => { data += c; });
        res.on('end', () => {
          try { resolve(JSON.parse(data)); }
          catch (err) { reject(new Error(`Respuesta no JSON de Tuya (${res.statusCode})`)); }
        });
      }
    );
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function getAccessToken(forceRefresh = false) {
  const CLIENT_ID = (process.env.TUYA_CLIENT_ID || '').trim();
  const CLIENT_SECRET = (process.env.TUYA_CLIENT_SECRET || '').trim();
  const ENDPOINT = (process.env.TUYA_ENDPOINT || 'https://openapi.tuyaeu.com').replace(/\/+$/, '');
  if (!CLIENT_ID || !CLIENT_SECRET) throw new Error('Faltan TUYA_CLIENT_ID y TUYA_CLIENT_SECRET en Vercel');

  const now = Date.now();
  if (!forceRefresh && tokenCache.accessToken && now < tokenCache.expiresAt - 60000) {
    return tokenCache.accessToken;
  }

  const reqPath = normalizePathAndQuery('/v1.0/token?grant_type=1');
  const t = String(now);
  const sign = hmacSha256HexUpper(CLIENT_SECRET, CLIENT_ID + t + ['GET', sha256Hex(''), '', reqPath].join('\n'));
  const res = await rawHttpsRequest('GET', ENDPOINT + reqPath, {
    client_id: CLIENT_ID, sign, t, sign_method: 'HMAC-SHA256'
  });

  if (!res || !res.success || !res.result || !res.result.access_token) {
    throw new Error(`Error token Tuya: ${res && res.msg ? res.msg : 'desconocido'}`);
  }
  tokenCache = { accessToken: res.result.access_token, expiresAt: now + Number(res.result.expire_time || 7200) * 1000 };
  return tokenCache.accessToken;
}

async function tuyaRequest(method, pathWithQuery, bodyObj = null, retryOnAuth = true) {
  const CLIENT_ID = (process.env.TUYA_CLIENT_ID || '').trim();
  const CLIENT_SECRET = (process.env.TUYA_CLIENT_SECRET || '').trim();
  const ENDPOINT = (process.env.TUYA_ENDPOINT || 'https://openapi.tuyaeu.com').replace(/\/+$/, '');
  const accessToken = await getAccessToken(false);
  const reqPath = normalizePathAndQuery(pathWithQuery);
  const bodyStr = bodyObj ? JSON.stringify(bodyObj) : '';
  const t = String(Date.now());
  const sign = hmacSha256HexUpper(CLIENT_SECRET, CLIENT_ID + accessToken + t + [method.toUpperCase(), sha256Hex(bodyStr), '', reqPath].join('\n'));

  const headers = { client_id: CLIENT_ID, access_token: accessToken, sign, t, sign_method: 'HMAC-SHA256' };
  if (bodyStr) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = Buffer.byteLength(bodyStr);
  }
  const res = await rawHttpsRequest(method.toUpperCase(), ENDPOINT + reqPath, headers, bodyStr);
  if (res && !res.success && res.code === 1010 && retryOnAuth) {
    await getAccessToken(true);
    return tuyaRequest(method, pathWithQuery, bodyObj, false);
  }
  return res;
}

function parseValuesJson(str, minDef, maxDef) {
  try {
    const obj = JSON.parse(str || '{}');
    return { min: typeof obj.min === 'number' ? obj.min : minDef, max: typeof obj.max === 'number' ? obj.max : maxDef };
  } catch (e) { return { min: minDef, max: maxDef }; }
}

async function getDeviceSchema(deviceId) {
  if (deviceSchemaCache.has(deviceId)) return deviceSchemaCache.get(deviceId);
  const res = await tuyaRequest('GET', `/v1.0/iot-03/devices/${deviceId}/functions`);
  const fns = (res && res.success && res.result && Array.isArray(res.result.functions)) ? res.result.functions : [];
  const byCode = new Map(fns.map(f => [f.code, f]));

  const switchCode = byCode.has('switch_led') ? 'switch_led' : (byCode.has('switch_1') ? 'switch_1' : (byCode.has('switch') ? 'switch' : 'switch_led'));
  const brightCode = byCode.has('bright_value_v2') ? 'bright_value_v2' : (byCode.has('bright_value') ? 'bright_value' : null);
  const brightRange = brightCode ? parseValuesJson(byCode.get(brightCode).values, brightCode.endsWith('v2') ? 10 : 25, brightCode.endsWith('v2') ? 1000 : 255) : { min: 10, max: 1000 };
  const tempCode = byCode.has('temp_value_v2') ? 'temp_value_v2' : (byCode.has('temp_value') ? 'temp_value' : null);
  const tempRange = tempCode ? parseValuesJson(byCode.get(tempCode).values, 0, tempCode.endsWith('v2') ? 1000 : 255) : { min: 0, max: 1000 };

  const schema = { switchCode, brightCode, brightRange, tempCode, tempRange, hasWorkMode: byCode.has('work_mode') };
  deviceSchemaCache.set(deviceId, schema);
  return schema;
}

function mapPct(pct, min, max) {
  return Math.round(min + (Math.max(0, Math.min(100, Number(pct))) / 100) * (max - min));
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-App-Pin');
  if (req.method === 'OPTIONS') return res.status(204).end();

  // Seguridad sin Firebase: si configuras APP_PIN en Vercel, nadie sin tu clave puede controlar tus luces
  // Acepta X-App-Pin, query ?pin= o cookie persistente de larga duración (mi_piso_3d_pin)
  const requiredPin = (process.env.APP_PIN || '').trim();
  if (requiredPin) {
    let cookiePin = '';
    const rawCookie = String(req.headers.cookie || '');
    if (rawCookie) {
      const m = rawCookie.match(/(?:^|;\s*)mi_piso_3d_pin=([^;]+)/);
      if (m) {
        try { cookiePin = decodeURIComponent(m[1]).trim(); } catch (e) { cookiePin = m[1].trim(); }
      }
    }
    const providedPin = String(req.headers['x-app-pin'] || (req.query && req.query.pin) || cookiePin || '').trim();
    if (providedPin !== requiredPin) {
      return res.status(401).json({ ok: false, authRequired: true, error: 'PIN incorrecto o requerido' });
    }
    // Cookie establecida desde el servidor (persiste 1 año incluso en Safari / iOS)
    const isHttps = String(req.headers['x-forwarded-proto'] || '').includes('https');
    const secureFlag = isHttps ? '; Secure' : '';
    res.setHeader('Set-Cookie', `mi_piso_3d_pin=${encodeURIComponent(requiredPin)}; Path=/; Max-Age=31536000; SameSite=Lax${secureFlag}`);
  }

  try {
    if (req.method === 'GET') {
      const action = (req.query && req.query.action) || 'health';
      if (action === 'health') {
        await getAccessToken(false);
        return res.status(200).json({ ok: true, message: 'Conectado a Smart Life (Tuya)' });
      }
      if (action === 'status') {
        const ids = String((req.query && req.query.ids) || '').split(',').map(s => s.trim()).filter(Boolean);
        const results = await Promise.all(ids.map(async id => {
          const [schema, st] = await Promise.all([getDeviceSchema(id), tuyaRequest('GET', `/v1.0/iot-03/devices/${id}/status`)]);
          if (!st || !st.success || !Array.isArray(st.result)) return { id, ok: false, error: st ? st.msg : 'Error' };
          const map = new Map(st.result.map(x => [x.code, x.value]));
          const on = Boolean(map.get(schema.switchCode));
          let brightness = null;
          if (schema.brightCode && typeof map.get(schema.brightCode) === 'number') {
            brightness = Math.max(5, Math.min(100, Math.round(((map.get(schema.brightCode) - schema.brightRange.min) / Math.max(1, schema.brightRange.max - schema.brightRange.min)) * 100)));
          }
          let colorTemp = null;
          if (schema.tempCode && typeof map.get(schema.tempCode) === 'number') {
            colorTemp = Math.max(0, Math.min(100, Math.round(((map.get(schema.tempCode) - schema.tempRange.min) / Math.max(1, schema.tempRange.max - schema.tempRange.min)) * 100)));
          }
          // Soporte sensores de temperatura y humedad Smart Life / Tuya
          let temperature = null;
          for (const tk of ['va_temperature', 'temp_current', 'temperature']) {
            if (typeof map.get(tk) === 'number') {
              const rawT = map.get(tk);
              temperature = rawT > 60 ? Number((rawT / 10).toFixed(1)) : Number(rawT);
              break;
            }
          }
          let humidity = null;
          for (const hk of ['va_humidity', 'humidity_value', 'humidity']) {
            if (typeof map.get(hk) === 'number') {
              const rawH = map.get(hk);
              humidity = rawH > 100 ? Math.round(rawH / 10) : Math.round(rawH);
              break;
            }
          }
          return { id, ok: true, on, brightness, colorTemp, temperature, humidity };
        }));
        return res.status(200).json({ ok: true, results });
      }
    }

    if (req.method === 'POST') {
      const payload = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
      const ids = Array.isArray(payload.ids) ? payload.ids.map(s => String(s).trim()).filter(Boolean) : [];
      if (!ids.length) return res.status(400).json({ ok: false, error: 'Falta ids' });

      const results = await Promise.all(ids.map(async id => {
        const schema = await getDeviceSchema(id);
        const commands = [];
        if (typeof payload.on === 'boolean') commands.push({ code: schema.switchCode, value: payload.on });
        const wantsAdjust = typeof payload.brightness === 'number' || typeof payload.colorTemp === 'number';
        if (wantsAdjust && payload.on !== false) {
          if (typeof payload.on !== 'boolean') commands.push({ code: schema.switchCode, value: true });
          if (schema.hasWorkMode) commands.push({ code: 'work_mode', value: 'white' });
        }
        if (typeof payload.brightness === 'number' && schema.brightCode && payload.on !== false) {
          commands.push({ code: schema.brightCode, value: mapPct(payload.brightness, schema.brightRange.min, schema.brightRange.max) });
        }
        if (typeof payload.colorTemp === 'number' && schema.tempCode && payload.on !== false) {
          commands.push({ code: schema.tempCode, value: mapPct(payload.colorTemp, schema.tempRange.min, schema.tempRange.max) });
        }
        const r = await tuyaRequest('POST', `/v1.0/iot-03/devices/${id}/commands`, { commands });
        return { id, ok: Boolean(r && r.success), error: r && !r.success ? r.msg : null };
      }));
      return res.status(results.every(r => r.ok) ? 200 : 207).json({ ok: results.every(r => r.ok), results });
    }

    return res.status(404).json({ ok: false, error: 'Not found' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
};
