import os
import uuid
from datetime import datetime, timezone
from pymongo import MongoClient

MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongo:27017/seekguard")
USE_MONGO = bool(os.getenv("MONGO_URI"))

if USE_MONGO:
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
        client.admin.command('ping')
        db = client.get_database()
        print("Conectado a MongoDB")
    except Exception as e:
        print(f"Error conectando a MongoDB: {e}. Usando almacenamiento en memoria.")
        USE_MONGO = False

def _now():
    return datetime.now(timezone.utc).isoformat()

def _new_id():
    return uuid.uuid4().hex[:12]

def add_user(user):
    user["_id"] = _new_id()
    user["created_at"] = _now()
    if USE_MONGO:
        users_collection.insert_one(user)
    else:
        users.append(user)
    return user

def find_user_by_email(email):
    if USE_MONGO:
        return users_collection.find_one({"email": email})
    return next((u for u in users if u["email"] == email), None)

def find_user_by_id(user_id):
    if USE_MONGO:
        return users_collection.find_one({"_id": user_id})
    return next((u for u in users if u["id"] == user_id), None)

def get_alerts(severity=None, status=None):
    query = {}
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status
    if USE_MONGO:
        return list(alerts_collection.find(query))
    results = alerts
    if severity:
        results = [a for a in results if a.get("severity") == severity]
    if status:
        results = [a for a in results if a.get("status") == status]
    return results

def get_alert_by_id(alert_id):
    if USE_MONGO:
        return alerts_collection.find_one({"_id": alert_id})
    return next((a for a in alerts if a["id"] == alert_id), None)

def add_alert(data):
    alert = {
        "_id": _new_id(),
        "title": data.get("title", "Sin título"),
        "description": data.get("description", ""),
        "severity": data.get("severity", "medium"),
        "source": data.get("source", "manual"),
        "source_ip": data.get("source_ip", ""),
        "status": data.get("status", "new"),
        "created_at": _now(),
    }
    if USE_MONGO:
        alerts_collection.insert_one(alert)
    else:
        alerts.append(alert)
    return alert

def update_alert(alert_id, data):
    update_data = {k: v for k, v in data.items() if k in ("title", "description", "severity", "status")}
    update_data["updated_at"] = _now()
    if USE_MONGO:
        result = alerts_collection.update_one({"_id": alert_id}, {"$set": update_data})
        if result.modified_count:
            return alerts_collection.find_one({"_id": alert_id})
        return None
    alert = get_alert_by_id(alert_id)
    if alert:
        alert.update(update_data)
    return alert

def delete_alert(alert_id):
    if USE_MONGO:
        result = alerts_collection.delete_one({"_id": alert_id})
        return result.deleted_count > 0
    global alerts
    before = len(alerts)
    alerts = [a for a in alerts if a["id"] != alert_id]
    return len(alerts) < before

def get_traffic(protocol=None):
    query = {}
    if protocol:
        query["protocol"] = protocol
    if USE_MONGO:
        return list(traffic_collection.find(query))
    results = traffic_records
    if protocol:
        results = [r for r in results if r.get("protocol") == protocol]
    return results

def get_traffic_by_id(record_id):
    if USE_MONGO:
        return traffic_collection.find_one({"_id": record_id})
    return next((r for r in traffic_records if r["id"] == record_id), None)

def add_traffic(data):
    record = {
        "_id": _new_id(),
        "source_ip": data.get("source_ip"),
        "destination_ip": data.get("destination_ip"),
        "source_port": data.get("source_port"),
        "destination_port": data.get("destination_port"),
        "protocol": data.get("protocol", "TCP"),
        "bytes_transferred": data.get("bytes_transferred", 0),
        "packets": data.get("packets", 0),
        "classification": data.get("classification", "normal"),
        "analyzed_by": data.get("analyzed_by", "system"),
        "created_at": _now(),
    }
    if USE_MONGO:
        traffic_collection.insert_one(record)
    else:
        traffic_records.append(record)
    return record

def delete_traffic(record_id):
    if USE_MONGO:
        result = traffic_collection.delete_one({"_id": record_id})
        return result.deleted_count > 0
    global traffic_records
    before = len(traffic_records)
    traffic_records = [r for r in traffic_records if r["id"] != record_id]
    return len(traffic_records) < before

def get_incidents(status=None, priority=None):
    query = {}
    if status:
        query["status"] = status
    if priority:
        query["priority"] = priority
    if USE_MONGO:
        return list(incidents_collection.find(query))
    results = incidents
    if status:
        results = [i for i in results if i.get("status") == status]
    if priority:
        results = [i for i in results if i.get("priority") == priority]
    return results

def get_incident_by_id(incident_id):
    if USE_MONGO:
        return incidents_collection.find_one({"_id": incident_id})
    return next((i for i in incidents if i["id"] == incident_id), None)

def add_incident(data):
    incident = {
        "_id": _new_id(),
        "title": data.get("title", "Sin título"),
        "description": data.get("description", ""),
        "priority": data.get("priority", "medium"),
        "status": "open",
        "category": data.get("category", "other"),
        "affected_assets": data.get("affected_assets", []),
        "related_alerts": data.get("related_alerts", []),
        "assigned_to": data.get("assigned_to"),
        "actions_taken": [],
        "created_at": _now(),
        "updated_at": _now(),
    }
    if USE_MONGO:
        incidents_collection.insert_one(incident)
    else:
        incidents.append(incident)
    return incident

def update_incident(incident_id, data):
    update_data = {k: v for k, v in data.items() if k in ("title", "description", "priority", "status", "category", "assigned_to")}
    update_data["updated_at"] = _now()
    if "action" in data:
        update_data["actions_taken"] = {"description": data["action"], "timestamp": _now()}
    if USE_MONGO:
        result = incidents_collection.update_one({"_id": incident_id}, {"$set": update_data})
        if result.modified_count:
            return incidents_collection.find_one({"_id": incident_id})
        return None
    incident = get_incident_by_id(incident_id)
    if incident:
        incident.update(update_data)
    return incident

def delete_incident(incident_id):
    if USE_MONGO:
        result = incidents_collection.delete_one({"_id": incident_id})
        return result.deleted_count > 0
    global incidents
    before = len(incidents)
    incidents = [i for i in incidents if i["id"] != incident_id]
    return len(incidents) < before

def get_blocked_ips():
    if USE_MONGO:
        return list(blocked_ips_collection.find())
    return blocked_ips

def is_ip_blocked(ip):
    if USE_MONGO:
        return blocked_ips_collection.find_one({"ip": ip}) is not None
    return any(b["ip"] == ip for b in blocked_ips)

def block_ip(data):
    entry = {
        "_id": _new_id(),
        "ip": data["ip"],
        "reason": data.get("reason", "Bloqueo manual"),
        "blocked_by": data.get("blocked_by", "system"),
        "duration": data.get("duration"),
        "created_at": _now(),
    }
    if USE_MONGO:
        blocked_ips_collection.insert_one(entry)
    else:
        blocked_ips.append(entry)
    return entry

def unblock_ip(ip):
    if USE_MONGO:
        result = blocked_ips_collection.delete_one({"ip": ip})
        return result.deleted_count > 0
    global blocked_ips
    before = len(blocked_ips)
    blocked_ips = [b for b in blocked_ips if b["ip"] != ip]
    return len(blocked_ips) < before

users = []
alerts = []
traffic_records = []
incidents = []
blocked_ips = []

if USE_MONGO:
    users_collection = db["users"]
    alerts_collection = db["alerts"]
    traffic_collection = db["traffic"]
    incidents_collection = db["incidents"]
    blocked_ips_collection = db["blocked_ips"]
