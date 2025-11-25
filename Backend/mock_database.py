"""
Mock in-memory database for testing when MongoDB is unavailable.
This allows the application to work without a database connection.
"""
from typing import List, Optional, Dict
from datetime import datetime, timedelta
from timezone_utils import now_ist
import logging

logger = logging.getLogger(__name__)

# In-memory storage
attack_logs_storage = []

async def save_attack_log_mock(log_data: dict) -> str:
    """Save attack log to in-memory storage"""
    log_data["id"] = f"mock-{len(attack_logs_storage)}"
    attack_logs_storage.append(log_data)
    logger.info(f"✅ Saved attack log to mock storage (total: {len(attack_logs_storage)})")
    return log_data["id"]


def serialize_log(log: dict) -> dict:
    """Convert datetime objects to ISO format strings for JSON serialization"""
    serialized = log.copy()
    if "timestamp" in serialized and isinstance(serialized["timestamp"], datetime):
        serialized["timestamp"] = serialized["timestamp"].isoformat()
    # Handle nested datetime in top_attackers
    if "last_seen" in serialized and isinstance(serialized["last_seen"], datetime):
        serialized["last_seen"] = serialized["last_seen"].isoformat()
    return serialized

async def get_attack_logs_mock(skip: int, limit: int) -> List[dict]:
    """Get attack logs from in-memory storage"""
    # Sort by timestamp descending
    sorted_logs = sorted(attack_logs_storage, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
    # Serialize datetime objects to ISO strings
    return [serialize_log(log) for log in sorted_logs[skip:skip+limit]]

async def get_attack_by_id_mock(log_id: str) -> Optional[dict]:
    """Get specific attack log by ID"""
    for log in attack_logs_storage:
        if log.get("id") == log_id:
            return serialize_log(log)
    return None

async def get_dashboard_stats_mock() -> dict:
    """Get dashboard statistics from in-memory storage"""
    total_attempts = len(attack_logs_storage)
    malicious_attempts = sum(1 for log in attack_logs_storage if log.get("classification", {}).get("is_malicious", False))
    benign_attempts = total_attempts - malicious_attempts
    
    # Attack distribution
    attack_distribution = {}
    for log in attack_logs_storage:
        attack_type = log.get("classification", {}).get("attack_type", "UNKNOWN")
        attack_distribution[attack_type] = attack_distribution.get(attack_type, 0) + 1
    
    # Top attackers in last 24 hours
    last_24h = now_ist() - timedelta(hours=24)
    recent_malicious = [
        log for log in attack_logs_storage 
        if log.get("classification", {}).get("is_malicious", False) 
        and log.get("timestamp", datetime.min) >= last_24h
    ]
    
    ip_counts = {}
    for log in recent_malicious:
        ip = log.get("ip_address", "unknown")
        if ip not in ip_counts:
            ip_counts[ip] = {"count": 0, "last_seen": log.get("timestamp")}
        ip_counts[ip]["count"] += 1
        if log.get("timestamp") > ip_counts[ip]["last_seen"]:
            ip_counts[ip]["last_seen"] = log.get("timestamp")
    
    top_attackers = [
        {
            "ip": ip, 
            "count": data["count"], 
            "last_seen": data["last_seen"].isoformat() if isinstance(data["last_seen"], datetime) else data["last_seen"]
        }
        for ip, data in sorted(ip_counts.items(), key=lambda x: x[1]["count"], reverse=True)[:10]
    ]
    
    # Geographic distribution
    geo_map = {}
    for log in attack_logs_storage:
        if log.get("classification", {}).get("is_malicious", False) and log.get("geo_location"):
            geo = log["geo_location"]
            if geo.get("country"):
                key = f"{geo.get('country')}-{geo.get('city')}"
                if key not in geo_map:
                    geo_map[key] = {
                        "country": geo.get("country"),
                        "city": geo.get("city"),
                        "latitude": geo.get("latitude"),
                        "longitude": geo.get("longitude"),
                        "count": 0
                    }
                geo_map[key]["count"] += 1
    
    geo_locations = sorted(geo_map.values(), key=lambda x: x["count"], reverse=True)[:50]
    
    return {
        "total_attempts": total_attempts,
        "malicious_attempts": malicious_attempts,
        "benign_attempts": benign_attempts,
        "attack_distribution": attack_distribution,
        "top_attackers": top_attackers,
        "geo_locations": geo_locations
    }

async def get_logs_by_ip_mock(ip_address: str) -> List[dict]:
    """Get all logs for a specific IP address"""
    return [serialize_log(log) for log in attack_logs_storage if log.get("ip_address") == ip_address]

def clear_mock_storage():
    """Clear all mock data (for testing)"""
    global attack_logs_storage
    attack_logs_storage = []
    logger.info("🗑️ Cleared mock storage")
