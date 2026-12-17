import pandas as pd


def analyze_login_logs(df):

    required_columns = {
        "timestamp",
        "source_ip",
        "username",
        "status"
    }

    if not required_columns.issubset(df.columns):

        missing = required_columns - set(df.columns)

        raise ValueError(
            f"Missing required columns: {', '.join(missing)}"
        )

    df = df.copy()

    df["status"] = (
        df["status"].astype(str).str.strip().str.lower()
    )

    failed = df[df["status"] == "failed"]

    successful = df[df["status"] == "success"]

    findings = []

    # Detect repeated failed login attempts

    failed_counts = failed.groupby("source_ip").size()

    for ip, count in failed_counts.items():

        if count >= 5:

            findings.append({
                "type": "Repeated Login Failures",
                "ip": str(ip),
                "count": int(count),
                "risk": "HIGH",
                "description": (
                    f"{count} failed login attempts "
                    f"were recorded from {ip}."
                )
            })

    # Detect successful login after repeated failures

    for ip in failed["source_ip"].unique():

        ip_logs = df[df["source_ip"] == ip].copy()

        ip_logs["_time"] = pd.to_datetime(
            ip_logs["timestamp"], errors="coerce", utc=True
        )

        ip_logs = ip_logs.sort_values("_time")

        failed_streak = 0

        for _, row in ip_logs.iterrows():

            if pd.isna(row["_time"]):
                continue

            if row["status"] == "failed":

                failed_streak += 1

            elif row["status"] == "success":

                if failed_streak >= 5:

                    findings.append({
                        "type": "Successful Login After Failures",
                        "ip": str(ip),
                        "count": failed_streak,
                        "risk": "HIGH",
                        "description": (
                            f"A successful login from {ip} "
                            f"followed {failed_streak} "
                            "failed login attempts."
                        )
                    })

                failed_streak = 0

    # Calculate summary

    summary = {
        "total_events": len(df),
        "failed_attempts": len(failed),
        "successful_attempts": len(successful),
        "suspicious_events": len(findings)
    }

    return summary, findings