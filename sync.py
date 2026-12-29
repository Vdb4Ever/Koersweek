import os, json, base64, datetime as dt, pathlib
from garminconnect import Garmin
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

box = Fernet(os.environ["TOKEN_KEY"].strip())
saved = pathlib.Path("tokens.enc")
tokens = box.decrypt(saved.read_bytes()).decode() if saved.exists() else os.environ["GARMIN_TOKENS"].strip()
g = Garmin()
g.login(tokens)
saved.write_bytes(box.encrypt(g.client.dumps().encode()))  # vernieuwde sleutel bewaren

today = dt.date.today()
acts = g.get_activities_by_date((today - dt.timedelta(days=120)).isoformat(), today.isoformat())
rides = []
for a in acts:
    kind = a.get("activityType", {}).get("typeKey", "")
    if not any(w in kind for w in ("cycling", "biking", "ride")):
        continue
    rides.append({
        "date": a["startTimeLocal"][:10], "name": a.get("activityName"),
        "min": round((a.get("duration") or 0) / 60),
        "km": round((a.get("distance") or 0) / 1000, 1),
        "load": round(a.get("activityTrainingLoad") or (a.get("duration") or 0) / 60),
        "hr": a.get("averageHR"), "w": a.get("avgPower"),
        "z": [a.get(f"hrTimeInZone_{i}") or 0 for i in range(1, 6)],
    })

password = os.environ["SITE_PASSWORD"].encode()
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 600000).derive(password)
data = json.dumps({"updated": today.isoformat(), "rides": rides}).encode()
b = lambda x: base64.b64encode(x).decode()
pathlib.Path("docs").mkdir(exist_ok=True)
pathlib.Path("docs/data.json").write_text(json.dumps(
    {"salt": b(salt), "iv": b(iv), "data": b(AESGCM(key).encrypt(iv, data, None))}))
print("Sync gelukt")
