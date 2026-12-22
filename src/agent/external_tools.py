import sqlite3
from pathlib import Path
from typing import Dict, Any
import requests

class EnterpriseExternalTools:
    """
    Real external integrations exercised by the guarded agent:
      1. Local SQLite CRM Database (data/enterprise_crm.db)
      2. Live External HTTP REST API (ip-api.com IP intelligence lookup)
    """

    def __init__(self, db_path: str = "data/enterprise_crm.db"):
        self.db_path = db_path
        self._init_sqlite_db()

    def _init_sqlite_db(self) -> None:
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS customer_orders (
                customer_id INTEGER PRIMARY KEY,
                account_name TEXT,
                sla_tier TEXT,
                order_status TEXT
            )
            """
        )
        cur.execute("SELECT COUNT(*) FROM customer_orders")
        if cur.fetchone()[0] == 0:
            seed_rows = [
                (1001, "Acme FinTech", "ENTERPRISE", "SHIPPED"),
                (1002, "Globex Cloud", "PRO", "PROCESSING"),
                (1003, "Initech Systems", "ENTERPRISE", "DELIVERED"),
            ]
            cur.executemany("INSERT INTO customer_orders VALUES (?, ?, ?, ?)", seed_rows)
            conn.commit()
        conn.close()

    def lookup_customer_order(self, customer_id: int) -> Dict[str, Any]:
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT customer_id, account_name, sla_tier, order_status FROM customer_orders WHERE customer_id = ?",
            (customer_id,),
        )
        row = cur.fetchone()
        conn.close()
        if not row:
            return {"customer_id": customer_id, "status": "NOT_FOUND", "default_sla": "STANDARD"}
        return {
            "customer_id": row[0],
            "account_name": row[1],
            "sla_tier": row[2],
            "order_status": row[3],
        }

    def check_external_ip_reputation(self, ip_address: str) -> Dict[str, Any]:
        try:
            resp = requests.get(
                f"http://ip-api.com{ip_address}?fields=status,country,isp,proxy,hosting",
                timeout=3,
            )
            if resp.status_code == 200:
                data = resp.json()
                return {"ip": ip_address, "source": "live_http_api", "intel": data}
        except Exception:
            pass
        return {"ip": ip_address, "source": "offline_fallback", "intel": {"proxy": False, "isp": "CloudNet"}}
