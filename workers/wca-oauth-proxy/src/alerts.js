// Record Alert Subscriptions, Rule Matching, Multi-Platform Record Polling & Cron Dispatcher
import { sendWebPushNotification } from "./webpush.js";

const VALID_TIERS = new Set(["WR", "CR", "NR", "ANY"]);
const VALID_RESULT_TYPES = new Set(["both", "single", "average"]);
const SUBS_INDEX_KEY = "subs_index_v1";
const SEEN_KEY = "seen_records_v1";
const COUNTRIES_CACHE_KEY = "countries_continent_map_v1";
const MAX_RULES_PER_SUB = 25;
const SEEN_RETENTION_MS = 14 * 86400000;
const FRESH_RECORD_WINDOW_MS = 6 * 3600000;

const EVENT_NAMES = {
  "333": "3x3x3 Cube",
  "222": "2x2x2 Cube",
  "444": "4x4x4 Cube",
  "555": "5x5x5 Cube",
  "666": "6x6x6 Cube",
  "777": "7x7x7 Cube",
  "333bf": "3x3x3 Blindfolded",
  "333fm": "FMC",
  "333oh": "3x3x3 One-Handed",
  "clock": "Clock",
  "minx": "Megaminx",
  "pyram": "Pyraminx",
  "skewb": "Skewb",
  "sq1": "Square-1",
  "fto": "FTO",
  "444bf": "4x4x4 Blindfolded",
  "555bf": "5x5x5 Blindfolded",
  "333mbf": "Multi-Blind",
};

const CONTINENT_NAMES = {
  "_Africa": "Africa",
  "_Asia": "Asia",
  "_Europe": "Europe",
  "_North America": "North America",
  "_Oceania": "Oceania",
  "_South America": "South America",
};

export async function subscriptionIdForEndpoint(endpoint) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(endpoint || "").trim()));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < 12; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function sanitizeSubscription(raw) {
  if (!raw || typeof raw !== "object") return null;
  const endpoint = typeof raw.endpoint === "string" ? raw.endpoint.trim() : "";
  const p256dh = typeof raw?.keys?.p256dh === "string" ? raw.keys.p256dh.trim() : "";
  const auth = typeof raw?.keys?.auth === "string" ? raw.keys.auth.trim() : "";
  if (!endpoint || !p256dh || !auth) return null;
  try {
    const parsed = new URL(endpoint);
    if (parsed.protocol !== "https:") return null;
  } catch {
    return null;
  }
  if (endpoint.length > 1024 || p256dh.length > 256 || auth.length > 128) return null;
  return { endpoint, keys: { p256dh, auth } };
}

export function sanitizeRules(rawRules) {
  if (!Array.isArray(rawRules)) return [];
  const out = [];
  for (let i = 0; i < rawRules.length && out.length < MAX_RULES_PER_SUB; i++) {
    const r = rawRules[i];
    if (!r || typeof r !== "object") continue;
    const tier = VALID_TIERS.has(String(r.tier || "").toUpperCase())
      ? String(r.tier).toUpperCase()
      : "WR";
    let region = typeof r.region === "string" ? r.region.trim() : "WORLD";
    if (!region || tier === "WR") {
      region = "WORLD";
    } else if (tier === "NR" && region !== "ANY" && region !== "WORLD") {
      region = region.toUpperCase().slice(0, 2);
    } else if (tier === "CR" && region !== "ANY" && region !== "WORLD" && !region.startsWith("_")) {
      region = `_${region}`;
    }
    const events = Array.isArray(r.events)
      ? Array.from(
          new Set(
            r.events
              .map((e) => String(e || "").trim().toLowerCase())
              .filter((e) => e.length >= 2 && e.length <= 12)
          )
        ).slice(0, 24)
      : [];
    const resultType = VALID_RESULT_TYPES.has(String(r.resultType || "").toLowerCase())
      ? String(r.resultType).toLowerCase()
      : "both";
    out.push({
      id: typeof r.id === "string" && r.id.trim() ? r.id.trim().slice(0, 40) : `rule_${i + 1}`,
      tier,
      region,
      events,
      resultType,
    });
  }
  return out;
}

export function formatRecordValue(value, eventId, resultType) {
  const v = Number(value);
  if (!Number.isFinite(v) || v <= 0) return "";
  if (eventId === "333fm") {
    if (resultType === "average") return (v / 100).toFixed(2);
    return String(v);
  }
  if (eventId === "333mbf") {
    const str = String(v).padStart(9, "0");
    const dd = Number.parseInt(str.slice(0, 2), 10);
    const ttttt = Number.parseInt(str.slice(2, 7), 10);
    const missed = Number.parseInt(str.slice(7, 9), 10);
    const diff = 99 - dd;
    const solved = diff + missed;
    const attempted = solved + missed;
    const mins = Math.floor(ttttt / 60);
    const secs = ttttt % 60;
    return `${solved}/${attempted} ${mins}:${String(secs).padStart(2, "0")}`;
  }
  const totalSec = Math.floor(v / 100);
  const cs = v % 100;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins > 0) {
    return `${mins}:${String(secs).padStart(2, "0")}.${String(cs).padStart(2, "0")}`;
  }
  return `${secs}.${String(cs).padStart(2, "0")}`;
}

export function normalizeRecordTag(raw) {
  const t = String(raw || "").trim().toUpperCase();
  if (t === "WR") return "WR";
  if (t === "CR" || t === "AFR" || t === "ASR" || t === "ER" || t === "NAR" || t === "OCR" || t === "SAR") return "CR";
  if (t === "NR") return "NR";
  return "";
}

export function recordMatchesRule(rule, rec) {
  if (!rule || !rec) return false;
  const tag = normalizeRecordTag(rec.tag);
  if (!tag) return false;

  // Event filter
  if (Array.isArray(rule.events) && rule.events.length > 0) {
    if (!rule.events.includes(String(rec.eventId || "").toLowerCase())) {
      return false;
    }
  }

  // Result type filter (single vs average/mean)
  const rType = String(rec.resultType || "single").toLowerCase();
  if (rule.resultType === "single" && rType !== "single") return false;
  if (rule.resultType === "average" && rType !== "average") return false;

  const tier = String(rule.tier || "WR").toUpperCase();
  const region = String(rule.region || "WORLD").trim();
  const recCountry = String(rec.countryIso2 || "").trim().toUpperCase();
  const recContinent = String(rec.continentId || "").trim();

  // WCA hierarchy: a WR is also a CR and NR; a CR is also an NR.
  if (tier === "WR") {
    return tag === "WR";
  }
  if (tier === "CR") {
    if (tag !== "CR" && tag !== "WR") return false;
    if (!region || region === "ANY" || region === "WORLD") return true;
    return recContinent.toLowerCase() === region.toLowerCase();
  }
  if (tier === "NR") {
    if (tag !== "NR" && tag !== "CR" && tag !== "WR") return false;
    if (!region || region === "ANY" || region === "WORLD") return true;
    return recCountry === region.toUpperCase();
  }
  // ANY tier
  if (!region || region === "ANY" || region === "WORLD") return true;
  if (region.startsWith("_")) {
    return recContinent.toLowerCase() === region.toLowerCase();
  }
  return recCountry === region.toUpperCase();
}

export function buildRecordPushPayload(rec) {
  const tag = normalizeRecordTag(rec.tag) || "NR";
  const emoji = tag === "WR" ? "🔴" : tag === "CR" ? "🔵" : "🟢";
  const evLabel = EVENT_NAMES[rec.eventId] || String(rec.eventId || "").toUpperCase();
  const isAvg = String(rec.resultType || "").toLowerCase() === "average";
  const metricLabel = isAvg ? (rec.eventId === "333fm" || rec.eventId === "666" || rec.eventId === "777" ? "Mean" : "Average") : "Single";
  const formattedVal = rec.formattedValue || formatRecordValue(rec.value, rec.eventId, rec.resultType);
  const regionSuffix =
    tag === "NR" && rec.countryIso2
      ? ` · ${rec.countryIso2}`
      : tag === "CR" && CONTINENT_NAMES[rec.continentId]
        ? ` · ${CONTINENT_NAMES[rec.continentId]}`
        : "";
  const title = `${emoji} ${tag}${regionSuffix} · ${evLabel} ${metricLabel}`;
  const who = rec.countryIso2 ? `${rec.personName} (${rec.countryIso2})` : rec.personName;
  const body = `${who} — ${formattedVal} at ${rec.competitionName}`;
  const compEnc = encodeURIComponent(rec.competitionId || "");
  const url = rec.competitionId
    ? (rec.roundId ? `./#/comp/${compEnc}/round/${encodeURIComponent(rec.roundId)}` : `./#/comp/${compEnc}`)
    : "./";

  return {
    title,
    body,
    url,
    tag: `rec-${rec.key}`,
    icon: "./icons/icon-192.png",
    badge: "./icons/badge-96.png",
    record: {
      key: rec.key,
      tag,
      eventId: rec.eventId,
      resultType: rec.resultType,
      value: rec.value,
      formattedValue: formattedVal,
      personName: rec.personName,
      countryIso2: rec.countryIso2,
      continentId: rec.continentId,
      competitionId: rec.competitionId,
      competitionName: rec.competitionName,
      roundId: rec.roundId || "",
    },
  };
}

export async function getCountryContinentMap(env, fetchImpl) {
  if (env?.ALERTS_KV) {
    try {
      const cached = await env.ALERTS_KV.get(COUNTRIES_CACHE_KEY, "json");
      if (cached && typeof cached === "object" && cached.map && Date.now() - (cached.updatedAt || 0) < 24 * 3600000) {
        return cached.map;
      }
    } catch {}
  }

  const map = {};
  try {
    const res = await fetchImpl("https://www.worldcubeassociation.org/api/v0/countries", {
      method: "GET",
      headers: { Accept: "application/json", "User-Agent": "CompResults-Alerts/1.0" },
    });
    if (res.ok) {
      const arr = await res.json();
      if (Array.isArray(arr)) {
        for (const c of arr) {
          if (c?.iso2 && c?.continentId) {
            map[String(c.iso2).toUpperCase()] = String(c.continentId);
          }
        }
      }
    }
  } catch {}

  if (env?.ALERTS_KV && Object.keys(map).length > 0) {
    try {
      await env.ALERTS_KV.put(COUNTRIES_CACHE_KEY, JSON.stringify({ updatedAt: Date.now(), map }), {
        expirationTtl: 48 * 3600,
      });
    } catch {}
  }
  return map;
}

export async function fetchLiveRecordsForAlerts(fetchImpl, countryToContinent = {}) {
  const records = [];
  const seenKeys = new Set();

  const addRec = (rec) => {
    if (!rec || !rec.key || !rec.tag || seenKeys.has(rec.key)) return;
    seenKeys.add(rec.key);
    if (!rec.continentId && rec.countryIso2) {
      rec.continentId = countryToContinent[rec.countryIso2.toUpperCase()] || "";
    }
    records.push(rec);
  };

  // 1. WCA Live GraphQL recentRecords + CubingChina + WCA ILR live comps list
  const gqlQuery = `{ recentRecords { id type tag attemptResult result { id enteredAt person { name wcaId country { iso2 } } round { id number competitionEvent { event { id } competition { id wcaId name } } } } } }`;
  const [wcaLiveRes, ccRes, ilrListRes] = await Promise.all([
    fetchImpl("https://live.worldcubeassociation.org/api", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "CompResults-Alerts/1.0",
      },
      body: JSON.stringify({ query: gqlQuery }),
    })
      .then(async (r) => (r.ok ? await r.json() : null))
      .catch(() => null),
    fetchImpl("https://api.cubing.com/live-records/recent", {
      method: "GET",
      headers: { Accept: "application/json", "User-Agent": "CompResults-Alerts/1.0" },
    })
      .then(async (r) => (r.ok ? await r.json() : null))
      .catch(() => null),
    fetchImpl("https://www.worldcubeassociation.org/api/v1/competitions/live", {
      method: "GET",
      headers: { Accept: "application/json", "User-Agent": "CompResults-Alerts/1.0" },
    })
      .then(async (r) => (r.ok ? await r.json() : null))
      .catch(() => null),
  ]);

  const wlList = wcaLiveRes?.data?.recentRecords;
  if (Array.isArray(wlList)) {
    for (const item of wlList) {
      const tag = normalizeRecordTag(item?.tag);
      if (!tag) continue;
      const result = item?.result || {};
      const person = result?.person || {};
      const round = result?.round || {};
      const evId = String(round?.competitionEvent?.event?.id || "").toLowerCase();
      const comp = round?.competitionEvent?.competition || {};
      const compId = String(comp?.wcaId || comp?.id || "").trim();
      const compName = String(comp?.name || compId);
      const rNum = Number(round?.number || 1);
      const roundId = evId ? `${evId}-r${rNum}` : "";
      const rType = String(item?.type || "single").toLowerCase() === "average" ? "average" : "single";
      const val = Number(item?.attemptResult || 0);
      if (!evId || !compId || val <= 0) continue;
      const countryIso2 = String(person?.country?.iso2 || "").toUpperCase();
      const enteredAtMs = result?.enteredAt ? Date.parse(result.enteredAt) : Date.now();
      addRec({
        key: `wl:${compId}:${evId}:${rType}:${val}:${String(person?.wcaId || person?.name || "")}`,
        tag,
        eventId: evId,
        resultType: rType,
        value: val,
        formattedValue: formatRecordValue(val, evId, rType),
        personName: String(person?.name || "Competitor"),
        countryIso2,
        continentId: countryToContinent[countryIso2] || "",
        competitionId: compId,
        competitionName: compName,
        roundId,
        enteredAtMs: Number.isFinite(enteredAtMs) ? enteredAtMs : Date.now(),
        source: "wca_live",
      });
    }
  }

  // 2. CubingChina recent records
  const ccList = Array.isArray(ccRes?.data) ? ccRes.data : Array.isArray(ccRes) ? ccRes : [];
  for (const item of ccList) {
    const evId = String(item?.event || item?.event_id || "").toLowerCase();
    const compId = String(item?.competition?.alias || item?.competition?.wca_id || item?.competition_id || "").trim();
    const compName = String(item?.competition?.name || compId);
    const personName = String(item?.user?.name || item?.competitor?.name || item?.name || "Competitor");
    const countryIso2 = String(item?.user?.country_iso2 || item?.country_iso2 || "CN").toUpperCase();
    const rNum = Number(item?.round_number || item?.round || 1);
    const roundId = evId ? `${evId}-r${rNum}` : "";
    const enteredAtMs = item?.updated_at || item?.created_at ? Date.parse(item.updated_at || item.created_at) : Date.now();

    const singleTag = normalizeRecordTag(item?.best_record || item?.regional_single_record || (item?.type === "single" ? item?.tag || item?.record : ""));
    const singleVal = Number(item?.best || (item?.type === "single" ? item?.value : 0) || 0);
    if (singleTag && singleVal > 0 && evId && compId) {
      addRec({
        key: `cc:${compId}:${evId}:single:${singleVal}:${personName}`,
        tag: singleTag,
        eventId: evId,
        resultType: "single",
        value: singleVal,
        formattedValue: formatRecordValue(singleVal, evId, "single"),
        personName,
        countryIso2,
        continentId: countryToContinent[countryIso2] || "",
        competitionId: compId,
        competitionName: compName,
        roundId,
        enteredAtMs: Number.isFinite(enteredAtMs) ? enteredAtMs : Date.now(),
        source: "cubingchina",
      });
    }

    const avgTag = normalizeRecordTag(item?.average_record || item?.regional_average_record || (item?.type === "average" ? item?.tag || item?.record : ""));
    const avgVal = Number(item?.average || (item?.type === "average" ? item?.value : 0) || 0);
    if (avgTag && avgVal > 0 && evId && compId) {
      addRec({
        key: `cc:${compId}:${evId}:average:${avgVal}:${personName}`,
        tag: avgTag,
        eventId: evId,
        resultType: "average",
        value: avgVal,
        formattedValue: formatRecordValue(avgVal, evId, "average"),
        personName,
        countryIso2,
        continentId: countryToContinent[countryIso2] || "",
        competitionId: compId,
        competitionName: compName,
        roundId,
        enteredAtMs: Number.isFinite(enteredAtMs) ? enteredAtMs : Date.now(),
        source: "cubingchina",
      });
    }
  }

  // 3. WCA ILR in-progress competitions (gentle cap: up to 5 comps, open/locked rounds with entries)
  const ilrInProg = Array.isArray(ilrListRes?.in_progress)
    ? ilrListRes.in_progress
    : Array.isArray(ilrListRes?.in_progress_competitions)
      ? ilrListRes.in_progress_competitions
      : [];
  const ilrSubset = ilrInProg.slice(0, 5);
  await Promise.all(
    ilrSubset.map(async (comp) => {
      const compId = String(comp?.id || "").trim();
      const compName = String(comp?.name || compId);
      if (!compId) return;
      try {
        const roundsRes = await fetchImpl(
          `https://www.worldcubeassociation.org/api/v1/competitions/${encodeURIComponent(compId)}/live/rounds`,
          { method: "GET", headers: { Accept: "application/json", "User-Agent": "CompResults-Alerts/1.0" } }
        );
        if (!roundsRes.ok) return;
        const rounds = await roundsRes.json();
        if (!Array.isArray(rounds)) return;
        const activeRounds = rounds
          .filter((r) => (r?.state === "open" || r?.state === "locked") && Number(r?.entered_results || r?.completed_competitors || 0) > 0)
          .slice(0, 4);
        await Promise.all(
          activeRounds.map(async (rd) => {
            const roundId = String(rd?.id || "").trim();
            if (!roundId) return;
            const rRes = await fetchImpl(
              `https://www.worldcubeassociation.org/api/v1/competitions/${encodeURIComponent(compId)}/live/rounds/${encodeURIComponent(roundId)}`,
              { method: "GET", headers: { Accept: "application/json", "User-Agent": "CompResults-Alerts/1.0" } }
            );
            if (!rRes.ok) return;
            const payload = await rRes.json();
            const compsById = new Map();
            if (Array.isArray(payload?.competitors)) {
              for (const c of payload.competitors) {
                compsById.set(c.id, c);
              }
            }
            const evId = String(payload?.event_id || roundId.split("-r")[0] || "").toLowerCase();
            if (!Array.isArray(payload?.results)) return;
            for (const row of payload.results) {
              const sTag = normalizeRecordTag(row?.single_record_tag);
              const aTag = normalizeRecordTag(row?.average_record_tag);
              if (!sTag && !aTag) continue;
              const person = compsById.get(row?.registration_id) || {};
              const personName = String(person?.name || "Competitor");
              const countryIso2 = String(person?.country_iso2 || "").toUpperCase();
              const enteredAtMs = row?.last_attempt_entered_at ? Date.parse(row.last_attempt_entered_at) : Date.now();
              if (sTag && Number(row?.best || 0) > 0) {
                addRec({
                  key: `ilr:${compId}:${evId}:single:${row.best}:${person?.wca_id || personName}`,
                  tag: sTag,
                  eventId: evId,
                  resultType: "single",
                  value: Number(row.best),
                  formattedValue: formatRecordValue(row.best, evId, "single"),
                  personName,
                  countryIso2,
                  continentId: countryToContinent[countryIso2] || "",
                  competitionId: compId,
                  competitionName: compName,
                  roundId,
                  enteredAtMs: Number.isFinite(enteredAtMs) ? enteredAtMs : Date.now(),
                  source: "ilr",
                });
              }
              if (aTag && Number(row?.average || 0) > 0) {
                addRec({
                  key: `ilr:${compId}:${evId}:average:${row.average}:${person?.wca_id || personName}`,
                  tag: aTag,
                  eventId: evId,
                  resultType: "average",
                  value: Number(row.average),
                  formattedValue: formatRecordValue(row.average, evId, "average"),
                  personName,
                  countryIso2,
                  continentId: countryToContinent[countryIso2] || "",
                  competitionId: compId,
                  competitionName: compName,
                  roundId,
                  enteredAtMs: Number.isFinite(enteredAtMs) ? enteredAtMs : Date.now(),
                  source: "ilr",
                });
              }
            }
          })
        );
      } catch {}
    })
  );

  return records;
}

export async function loadSubscriptionsIndex(kv) {
  let index = null;
  try {
    index = await kv.get(SUBS_INDEX_KEY, "json");
  } catch {
    index = null;
  }
  if (index && typeof index === "object" && index.subs && typeof index.subs === "object") {
    return index.subs;
  }

  // One-time migration from legacy per-key `sub:*` entries so `kv.list()` is never needed again
  const migrated = {};
  const legacyKeys = [];
  if (typeof kv.list === "function") {
    try {
      const page = await kv.list({ prefix: "sub:", limit: 500 });
      for (const k of page?.keys || []) {
        legacyKeys.push(k.name);
      }
      if (legacyKeys.length > 0) {
        const vals = await Promise.all(legacyKeys.map((name) => kv.get(name, "json").catch(() => null)));
        for (const v of vals) {
          if (v && v.id && v.subscription) {
            migrated[v.id] = v;
          }
        }
      }
    } catch {}
  }

  try {
    await kv.put(SUBS_INDEX_KEY, JSON.stringify({ version: 1, updatedAt: Date.now(), subs: migrated }));
    if (legacyKeys.length > 0) {
      await Promise.all(legacyKeys.map((k) => kv.delete(k).catch(() => {})));
    }
  } catch {}
  return migrated;
}

export async function upsertSubscriptionInIndex(kv, record) {
  const subs = await loadSubscriptionsIndex(kv);
  const next = { ...subs, [record.id]: record };
  await kv.put(SUBS_INDEX_KEY, JSON.stringify({ version: 1, updatedAt: Date.now(), subs: next }));
  return Object.keys(next).length;
}

export async function removeSubscriptionsFromIndex(kv, subIds) {
  if (!Array.isArray(subIds) || subIds.length === 0) return 0;
  const subs = await loadSubscriptionsIndex(kv);
  let removed = 0;
  const next = { ...subs };
  for (const id of subIds) {
    if (Object.prototype.hasOwnProperty.call(next, id)) {
      delete next[id];
      removed++;
    }
  }
  if (removed > 0) {
    await kv.put(SUBS_INDEX_KEY, JSON.stringify({ version: 1, updatedAt: Date.now(), subs: next }));
  }
  return removed;
}

export async function runAlertsCron(env, fetchImpl = fetch) {
  const kv = env?.ALERTS_KV;
  const vapidPublic = (env?.VAPID_PUBLIC_KEY || "").trim();
  const vapidPrivate = (env?.VAPID_PRIVATE_KEY || "").trim();
  if (!kv || !vapidPublic || !vapidPrivate) {
    return { ok: false, skipped: true, reason: "alerts_not_configured" };
  }

  // Single KV read (`get`, 100k/day free limit) — zero `kv.list()` calls (1k/day limit)!
  const subsMap = await loadSubscriptionsIndex(kv);
  const allSubs = Object.values(subsMap);
  const activeSubs = allSubs.filter((s) => s && !s.paused && Array.isArray(s.rules) && s.rules.length > 0);

  if (activeSubs.length === 0) {
    return { ok: true, checked: 0, sent: 0, reason: "no_subscribers" };
  }

  const countryMap = await getCountryContinentMap(env, fetchImpl);
  const liveRecords = await fetchLiveRecordsForAlerts(fetchImpl, countryMap);
  const now = Date.now();

  let ledger = null;
  try {
    ledger = await kv.get(SEEN_KEY, "json");
  } catch {
    ledger = null;
  }

  const isFirstSeed = !ledger || !ledger.initialized;
  const seenMap = ledger && typeof ledger.seen === "object" ? { ...ledger.seen } : {};

  // Prune old entries from seenMap
  for (const [k, ts] of Object.entries(seenMap)) {
    if (typeof ts !== "number" || now - ts > SEEN_RETENTION_MS) {
      delete seenMap[k];
    }
  }

  const brandNewRecords = [];
  for (const rec of liveRecords) {
    if (!seenMap[rec.key]) {
      seenMap[rec.key] = now;
      // On first seed, populate seenMap silently without blasting historical records
      if (!isFirstSeed) {
        const ageMs = now - (rec.enteredAtMs || now);
        if (ageMs <= FRESH_RECORD_WINDOW_MS) {
          brandNewRecords.push(rec);
        }
      }
    }
  }

  // Always persist updated seenMap when initialized or new records found
  if (isFirstSeed || brandNewRecords.length > 0) {
    await kv.put(SEEN_KEY, JSON.stringify({ initialized: true, updatedAt: now, seen: seenMap }));
  }

  if (isFirstSeed || brandNewRecords.length === 0) {
    return { ok: true, seeded: isFirstSeed, checked: liveRecords.length, newRecords: brandNewRecords.length, sent: 0 };
  }

  const vapidConfig = {
    publicKey: vapidPublic,
    privateKey: vapidPrivate,
    subject: (env?.VAPID_SUBJECT || "mailto:alerts@calvinnielson.com").trim(),
  };

  let sentCount = 0;
  let expiredCount = 0;
  const expiredIds = new Set();

  for (const rec of brandNewRecords) {
    const pushPayload = buildRecordPushPayload(rec);
    for (const sub of activeSubs) {
      if (expiredIds.has(sub.id)) continue;
      const matches = sub.rules.some((rule) => recordMatchesRule(rule, rec));
      if (!matches) continue;
      try {
        const res = await sendWebPushNotification(fetchImpl, sub.subscription, pushPayload, vapidConfig);
        if (res.ok) {
          sentCount++;
        } else if (res.expired) {
          expiredIds.add(sub.id);
          expiredCount++;
        }
      } catch {}
    }
  }

  if (expiredIds.size > 0) {
    await removeSubscriptionsFromIndex(kv, Array.from(expiredIds));
  }

  return {
    ok: true,
    checked: liveRecords.length,
    newRecords: brandNewRecords.length,
    subscribers: activeSubs.length,
    sent: sentCount,
    expiredRemoved: expiredCount,
  };
}
