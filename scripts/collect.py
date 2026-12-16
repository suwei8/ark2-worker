#!/usr/bin/env python3
"""
Material snapshot archiver (paid-content leak monitor)
- enumerate materials via business_list (size=500) -> paid filter (is_public=0, price>0)
- per material fetch business_content + business_image + user_info(history)
- diff against local snapshot -> flag tampering
- output data/m/{id}.json + data/index.json + data/tamper_log.json
- files only rewritten when changed -> git diff = tamper evidence
"""
import json, urllib.request, hashlib, sys, os, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta

API   = os.environ["TARGET_API"]            # Actions secret, e.g. https://api.zheliaoxing.cn
TOKEN = os.environ["AUTH_TOKEN"]            # Actions secret, JWT
DATA  = os.environ.get("DATA_DIR", "data")
CST   = timezone(timedelta(hours=8))
WATCH = ["content", "images", "history", "title", "price"]
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 11) MicroMessenger/8.0.80",
      "Authorization": TOKEN, "X-Requested-With": "XMLHttpRequest"}
WORKERS = int(os.environ.get("WORKERS", "20"))

def g(path, retries=3):
    for i in range(retries):
        try:
            r = urllib.request.Request(API + "/" + path, headers=UA)
            return json.loads(urllib.request.urlopen(r, timeout=25).read())
        except Exception:
            if i == retries-1: raise
            time.sleep(1.2*(i+1))

def now(): return datetime.now(CST).isoformat(timespec="seconds")
def sha(s): return hashlib.sha256((s or "").encode()).hexdigest()[:16]

def enumerate_materials():
    """All materials, newest-first, until empty page."""
    out, page = [], 1
    while page <= 100:
        d = g(f"v1/mate/business_list?page={page}&size=500")
        items = (d.get("data") or {}).get("itemList") or []
        if not items: break
        out += items
        page += 1
        time.sleep(0.15)
    return out

def is_paid(m):
    return m.get("is_public") == 0 and float(m.get("price") or 0) > 0

def fetch_material(mid):
    """Three reads per material: text content, images, user_info(history)."""
    rec = {"content": "", "images": [], "history": ""}
    try:
        c = g(f"v1/mate/business_content?material_id={mid}")
        rec["content"] = c.get("data") or ""
    except Exception: pass
    try:
        im = g(f"v1/mate/business_image?material_id={mid}")
        rec["images"] = [u for u in (im.get("data") or []) if u]
    except Exception: pass
    try:
        u = g(f"v1/mate/user_info?material_id={mid}")
        rec["history"] = (u.get("data") or {}).get("history") or ""
    except Exception: pass
    return rec

def norm_record(mid, meta, det):
    return {
        "id": str(mid), "title": meta.get("title") or "", "price": meta.get("price"),
        "time": meta.get("time") or "", "status": meta.get("status"),
        "content": det.get("content") or "", "images": det.get("images") or [],
        "history": det.get("history") or "",
        "create_time": meta.get("time") or "",
        "sha": sha((det.get("content") or "") + "|" + json.dumps(det.get("images") or [], sort_keys=True) + "|" + (det.get("history") or "")),
    }

def diff_record(old, new):
    ch = {}
    for f in WATCH:
        if old.get(f) != new.get(f): ch[f] = {"old": old.get(f), "new": new.get(f)}
    return ch or None

def load_json(p):
    try: return json.load(open(p, encoding="utf-8"))
    except Exception: return None

def dump(path, obj):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    s = json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True)
    if os.path.exists(path) and open(path, encoding="utf-8").read() == s: return False
    open(path, "w", encoding="utf-8").write(s); return True

def main():
    ts = now()
    print(f"[{ts}] enumerating materials...", flush=True)
    mats = enumerate_materials()
    paid = {str(m["id"]): m for m in mats if is_paid(m)}
    print(f"materials={len(mats)} paid={len(paid)}", flush=True)

    # carry-forward: previously monitored paid materials stay monitored
    # even if they leave the paid filter (status flip is itself interesting)
    old_idx = load_json(os.path.join(DATA, "index.json")) or {}
    old_metas = {str(k): v for k, v in (old_idx.get("materials") or {}).items()}
    for mid, meta in old_metas.items():
        if mid not in paid and meta.get("monitored"):
            paid[mid] = {"id": str(mid), "title": meta.get("title") or "", "price": meta.get("price"),
                         "time": meta.get("time") or "", "status": meta.get("status")}
    print(f"monitoring set={len(paid)} (carried={len(paid)-sum(1 for m in mats if is_paid(m))})", flush=True)

    # fetch details concurrently
    details = {}
    def one(mid):
        try: return (mid, fetch_material(mid), None)
        except Exception as e: return (mid, None, str(e)[:100])
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(one, mid): mid for mid in paid}
        done = 0
        for f in as_completed(futs):
            mid, det, err = f.result()
            details[mid] = (det, err)
            done += 1
            if done % 500 == 0: print(f"  fetched {done}/{len(paid)}", flush=True)
    print(f"details fetched={len(details)}", flush=True)

    # diff + write sharded files: data/m/{md5(id)%300:03d}.json = {material_id: record}
    # (Cloudflare Pages caps deployments at 20k files; ~28k materials -> 300 shards)
    tamper_events, changed_files, mstats = [], 0, {}
    shard_cache, dirty = {}, set()
    def shard_of(mid): return format(int(hashlib.md5(mid.encode()).hexdigest(), 16) % 300, "03d")
    def get_shard(sk):
        if sk not in shard_cache:
            shard_cache[sk] = load_json(os.path.join(DATA, "m", sk + ".json")) or {}
        return shard_cache[sk]
    for mid, meta in paid.items():
        sk = shard_of(mid)
        shard = get_shard(sk)
        old_map = shard.get(mid) or {}
        det, err = details.get(mid, (None, "missing"))
        name = (meta.get("title") or "")[:40]
        if det is None:
            if old_map.get("deleted_at"):
                continue  # already marked deleted, don't re-event
            if old_map.get("id"):  # keep old record, count misses
                keep = dict(old_map)
                miss = (keep.get("detail_missing") or 0) + 1
                keep["detail_missing"] = miss
                if miss >= 3:
                    tamper_events.append({"at": ts, "material_id": mid, "title": name,
                        "fields": ["__removed__"]})
                    shard[mid] = {"id": mid, "deleted_at": ts}
                else:
                    shard[mid] = keep
                dirty.add(sk); changed_files += 1
                continue
            continue
        rec = norm_record(mid, meta, det)
        o = old_map if old_map.get("id") else None
        if o and (o.get("sha") != rec["sha"] or diff_record(o, rec)):
            ch = diff_record(o, rec) or {}
            rec["changes"] = (o.get("changes") or []) + [{"at": ts, "fields": ch}]
            rec["first_seen"] = o.get("first_seen", ts)
            rec["tampered"] = True
            tamper_events.append({"at": ts, "material_id": mid, "title": name,
                "fields": list(ch.keys())})
        elif o:
            rec["first_seen"] = o.get("first_seen", ts)
            if o.get("changes"): rec["changes"], rec["tampered"] = o["changes"], True
        else:
            rec["first_seen"] = ts
            if old_idx.get("materials", {}).get(mid):
                pass  # carried material reappearing is not an event
        rec.pop("detail_missing", None)
        shard[mid] = rec
        if not o or o.get("sha") != rec.get("sha") or diff_record(o, rec) \
           or o.get("price") != rec.get("price") or o.get("time") != rec.get("time") \
           or o.get("status") != rec.get("status") or o.get("title") != rec.get("title"):
            dirty.add(sk); changed_files += 1
        mstats[mid] = {"title": name, "price": rec.get("price"), "time": rec.get("time"),
                       "tampered": bool(rec.get("tampered")), "changes": len(rec.get("changes") or []),
                       "first_seen": rec.get("first_seen") or ts, "shard": sk, "monitored": True}
    shards_written = 0
    for sk in dirty:
        if dump(os.path.join(DATA, "m", sk + ".json"), shard_cache[sk]): shards_written += 1

    tamper_log = ((old_idx.get("tamper_log") or []) + tamper_events)[-2000:]
    idx = {"generated_at": ts,
        "run": {"materials_listed": len(mats), "paid_monitored": len(paid),
                "changed_materials": len(tamper_events), "files_changed": changed_files},
        "materials": mstats, "tamper_log": tamper_log}
    dump(os.path.join(DATA, "index.json"), idx)
    if tamper_events:
        dump(os.path.join(DATA, "tamper_log.json"), {"updated_at": ts, "events": tamper_log})
    print(f"paid={len(paid)} CHANGED={len(tamper_events)} files_changed={changed_files}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
