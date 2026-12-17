from contextlib import contextmanager
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "security_history.db"

ANALYSIS_TYPES = (
    "Phishing Analysis",
    "Security Log Analysis",
    "AI Cyber Assistant",
    "AI Security Agent",
    "Security Report",
)


class HistoryError(Exception):
    """Raised when the investigation database cannot be read or updated."""


def configure_database(path):
    """Point history storage at another SQLite file. Used by tests."""
    global DB_PATH
    DB_PATH = Path(path)


@contextmanager
def get_connection():
    conn = None
    try:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
    except sqlite3.Error as error:
        if conn is not None:
            conn.close()
        raise HistoryError(f"Could not open the investigation database: {error}") from error

    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _column_names(conn):
    return {row["name"] for row in conn.execute("PRAGMA table_info(investigations)")}


def initialize_database():
    """Create missing tables and add new columns without deleting rows."""
    try:
        with get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    analysis_type TEXT NOT NULL,
                    user_request TEXT NOT NULL,
                    result TEXT NOT NULL
                )
            """)

            existing = _column_names(conn)
            additions = {
                "status": "ALTER TABLE investigations ADD COLUMN status TEXT",
                "risk_level": "ALTER TABLE investigations ADD COLUMN risk_level TEXT",
                "processing_time": (
                    "ALTER TABLE investigations ADD COLUMN processing_time REAL"
                ),
            }
            for name, statement in additions.items():
                if name not in existing:
                    conn.execute(statement)

            conn.execute("""
                UPDATE investigations
                SET status = CASE
                    WHEN result LIKE 'Agent execution failed:%'
                      OR result LIKE 'Analysis failed:%'
                      OR result LIKE 'Gemini is temporarily%'
                      OR result LIKE 'Log analysis failed:%'
                      OR result LIKE 'The request failed:%'
                    THEN 'Failed'
                    ELSE 'Success'
                END
                WHERE status IS NULL OR TRIM(status) = ''
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_uid TEXT NOT NULL UNIQUE,
                    investigation_id INTEGER,
                    timestamp TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    analysis_type TEXT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_investigations_timestamp
                ON investigations(timestamp)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_investigations_type
                ON investigations(analysis_type)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_investigations_status
                ON investigations(status)
            """)
    except sqlite3.Error as error:
        raise HistoryError(f"Could not prepare the investigation database: {error}") from error


def _as_dict(row):
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}


def save_investigation(
    analysis_type,
    user_request,
    result,
    status="Success",
    risk_level=None,
    processing_time=None,
):
    if status not in ("Success", "Failed"):
        raise HistoryError("Status must be Success or Failed.")

    request_text = str(user_request or "").strip()
    result_text = str(result or "").strip()
    if not request_text or not result_text:
        raise HistoryError("Empty requests are not stored.")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_risk = (risk_level or "").strip().upper() or None
    if clean_risk not in (None, "LOW", "MEDIUM", "HIGH"):
        clean_risk = None

    try:
        with get_connection() as conn:
            previous = conn.execute("""
                SELECT id, timestamp
                FROM investigations
                WHERE analysis_type = ?
                  AND user_request = ?
                  AND result = ?
                  AND IFNULL(status, '') = ?
                ORDER BY id DESC
                LIMIT 1
            """, (analysis_type, request_text, result_text, status)).fetchone()

            if previous:
                previous_time = datetime.strptime(
                    previous["timestamp"], "%Y-%m-%d %H:%M:%S"
                )
                if (datetime.now() - previous_time).total_seconds() < 20:
                    return previous["id"]

            cursor = conn.execute("""
                INSERT INTO investigations (
                    timestamp, analysis_type, user_request, result,
                    status, risk_level, processing_time
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp,
                analysis_type,
                request_text,
                result_text,
                status,
                clean_risk,
                processing_time,
            ))
            return cursor.lastrowid
    except sqlite3.Error as error:
        raise HistoryError(f"Could not save the investigation: {error}") from error


def get_investigation(investigation_id):
    try:
        with get_connection() as conn:
            row = conn.execute("""
                SELECT id, timestamp, analysis_type, user_request, result,
                       status, risk_level, processing_time
                FROM investigations
                WHERE id = ?
            """, (investigation_id,)).fetchone()
            return _as_dict(row)
    except sqlite3.Error as error:
        raise HistoryError(f"Could not load investigation {investigation_id}: {error}") from error


def _filter_clause(search, analysis_type, status, date_from, date_to):
    clauses = []
    params = []

    if analysis_type and analysis_type != "All":
        clauses.append("analysis_type = ?")
        params.append(analysis_type)

    if status and status != "All":
        clauses.append("status = ?")
        params.append(status)

    if date_from:
        clauses.append("timestamp >= ?")
        params.append(f"{date_from} 00:00:00")

    if date_to:
        clauses.append("timestamp < ?")
        end = datetime.strptime(str(date_to), "%Y-%m-%d") + timedelta(days=1)
        params.append(end.strftime("%Y-%m-%d %H:%M:%S"))

    if search and search.strip():
        escaped = (
            search.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        clauses.append(
            "(user_request LIKE ? ESCAPE '\\' OR result LIKE ? ESCAPE '\\' "
            "OR analysis_type LIKE ? ESCAPE '\\')"
        )
        like = f"%{escaped}%"
        params.extend([like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, params


def query_investigations(
    search="",
    analysis_type="All",
    status="All",
    date_from=None,
    date_to=None,
    limit=8,
    offset=0,
):
    where, params = _filter_clause(
        search, analysis_type, status, date_from, date_to
    )
    limit = max(1, min(int(limit), 50))
    offset = max(0, int(offset))

    try:
        with get_connection() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS total FROM investigations {where}",
                params,
            ).fetchone()["total"]
            rows = conn.execute(f"""
                SELECT id, timestamp, analysis_type, user_request, result,
                       status, risk_level, processing_time
                FROM investigations
                {where}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
            """, [*params, limit, offset]).fetchall()
            return [_as_dict(row) for row in rows], total
    except sqlite3.Error as error:
        raise HistoryError(f"Could not search investigations: {error}") from error


def get_recent_investigations(limit=8):
    rows, _total = query_investigations(limit=limit, offset=0)
    return rows


def list_analysis_types():
    try:
        with get_connection() as conn:
            rows = conn.execute("""
                SELECT DISTINCT analysis_type
                FROM investigations
                WHERE analysis_type IS NOT NULL AND TRIM(analysis_type) != ''
                ORDER BY analysis_type
            """).fetchall()
    except sqlite3.Error as error:
        raise HistoryError(f"Could not list analysis types: {error}") from error

    found = [row["analysis_type"] for row in rows]
    ordered = [name for name in ANALYSIS_TYPES if name in found]
    ordered.extend(name for name in found if name not in ordered)
    return ordered


def get_dashboard_stats():
    try:
        with get_connection() as conn:
            totals = conn.execute("""
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'Success' THEN 1 ELSE 0 END) AS successful,
                    SUM(CASE WHEN status = 'Failed' THEN 1 ELSE 0 END) AS failed,
                    SUM(CASE WHEN UPPER(IFNULL(risk_level, '')) = 'HIGH' THEN 1 ELSE 0 END) AS high_risk
                FROM investigations
            """).fetchone()
            reports = conn.execute("SELECT COUNT(*) AS total FROM reports").fetchone()["total"]
            by_day = conn.execute("""
                SELECT SUBSTR(timestamp, 1, 10) AS day, COUNT(*) AS total
                FROM investigations
                GROUP BY day
                ORDER BY day
            """).fetchall()
            by_type = conn.execute("""
                SELECT analysis_type, COUNT(*) AS total
                FROM investigations
                GROUP BY analysis_type
                ORDER BY total DESC
            """).fetchall()
            by_risk = conn.execute("""
                SELECT UPPER(risk_level) AS risk_level, COUNT(*) AS total
                FROM investigations
                WHERE risk_level IS NOT NULL AND TRIM(risk_level) != ''
                GROUP BY UPPER(risk_level)
                ORDER BY total DESC
            """).fetchall()
            recent = conn.execute("""
                SELECT id, timestamp, analysis_type, status, risk_level,
                       processing_time, user_request
                FROM investigations
                ORDER BY id DESC
                LIMIT 6
            """).fetchall()
    except sqlite3.Error as error:
        raise HistoryError(f"Could not load dashboard statistics: {error}") from error

    return {
        "total": totals["total"] or 0,
        "successful": totals["successful"] or 0,
        "failed": totals["failed"] or 0,
        "high_risk": totals["high_risk"] or 0,
        "reports": reports or 0,
        "by_day": [(row["day"], row["total"]) for row in by_day],
        "by_type": [(row["analysis_type"], row["total"]) for row in by_type],
        "by_risk": [(row["risk_level"], row["total"]) for row in by_risk],
        "recent": [_as_dict(row) for row in recent],
    }


def save_report_record(report_uid, investigation_id, title, file_name, analysis_type):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO reports (
                    report_uid, investigation_id, timestamp,
                    title, file_name, analysis_type
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                report_uid,
                investigation_id,
                timestamp,
                title,
                file_name,
                analysis_type,
            ))
            return cursor.lastrowid
    except sqlite3.Error as error:
        raise HistoryError(f"Could not record the generated report: {error}") from error


def list_reports(limit=20):
    try:
        with get_connection() as conn:
            rows = conn.execute("""
                SELECT id, report_uid, investigation_id, timestamp,
                       title, file_name, analysis_type
                FROM reports
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [_as_dict(row) for row in rows]
    except sqlite3.Error as error:
        raise HistoryError(f"Could not list reports: {error}") from error
