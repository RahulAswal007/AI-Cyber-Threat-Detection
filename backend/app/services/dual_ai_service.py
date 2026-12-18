
"""
Dual AI Architecture:
1. Sentinel Master AI: Admin / Sub-Admin threat overseer.
2. Aegis User Guardian AI: Translates threat assessments into user guidance.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime
from sqlalchemy.orm import Session
import logging

from app.models.user import User
from app.models.threat import Threat
from app.models.notification import Notification
from app.routers.websocket import manager
from app.services.email_service import send_admin_advisory_email

logger = logging.getLogger(__name__)

_inter_ai_audit_log: List[Dict[str, Any]] = []


def get_threat_subtype(threat: Threat) -> str:
    reason = (threat.detection_reason or "").upper()

    if "SUBTYPE: DATA_TAMPERING" in reason:
        return "DATA_TAMPERING"

    if "SUBTYPE: DATA_DELETION" in reason:
        return "DATA_DELETION"

    return threat.threat_type


class SentinelMasterAI:
    def __init__(self):
        self.name = "SOC Sentinel Master AI"
        self.version = "v3.2-NeuralSOC"
        self.status = "ONLINE_MONITORING"
        self.mode = "ACTIVE_DEFENSE_OVERSEER"

    def is_escalation_worthy(self, threat_type: str, severity: str) -> bool:
        critical_types = {
            "UNAUTHORIZED_ACCESS",
            "SUSPICIOUS_LOGIN",
            "DATA_TAMPERING",
            "DATA_DELETION",
            "DATA_EXFILTRATION",
            "SQL_INJECTION",
            "BRUTE_FORCE",
            "MALWARE"
        }

        return severity in ("CRITICAL", "HIGH") or threat_type in critical_types

    async def process_threat_event(
        self,
        db: Session,
        user: User,
        threat: Threat
    ) -> Optional[Dict[str, Any]]:

        threat_subtype = get_threat_subtype(threat)

        if not self.is_escalation_worthy(threat_subtype, threat.severity):
            return None

        forensic_verdict = self._generate_forensic_verdict(
            threat,
            threat_subtype
        )

        aegis_ai = AegisUserGuardianAI()
        user_guidance = aegis_ai.translate_for_user(
            threat,
            forensic_verdict,
            threat_subtype
        )

        notif = Notification(
            user_id=user.id,
            title=f"🤖 Sentinel AI Alert: {user_guidance['headline']}",
            message=user_guidance["explanation"],
            notification_type="system",
            severity=threat.severity,
            threat_id=threat.id
        )

        try:
            db.add(notif)
            db.commit()
            db.refresh(notif)
        except Exception:
            db.rollback()
            logger.exception("Failed to save Sentinel AI notification.")
            return None

        relay_record = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "sender_ai": self.name,
            "target_ai": aegis_ai.name,
            "target_user": user.email,
            "threat_type": threat.threat_type,
            "threat_subtype": threat_subtype,
            "severity": threat.severity,
            "source_attacker_ip": threat.source_ip,
            "target_proxy_ip": threat.destination_ip,
            "status": "DELIVERED_TO_USER",
            "forensic_verdict": forensic_verdict,
            "user_headline": user_guidance["headline"]
        }

        _inter_ai_audit_log.insert(0, relay_record)

        if len(_inter_ai_audit_log) > 50:
            _inter_ai_audit_log.pop()

        await manager.send_to_user(
            str(user.id),
            {
                "type": "dual_ai_alert",
                "data": {
                    "id": str(notif.id),
                    "sender_ai": self.name,
                    "receiver_ai": aegis_ai.name,
                    "headline": user_guidance["headline"],
                    "explanation": user_guidance["explanation"],
                    "recommended_action": user_guidance["action"],
                    "attacker_ip": threat.source_ip,
                    "proxy_ip": threat.destination_ip,
                    "severity": threat.severity,
                    "threat_type": threat.threat_type,
                    "threat_subtype": threat_subtype,
                    "created_at": notif.created_at.isoformat() + "Z"
                }
            }
        )

        admins = db.query(User).filter(
            User.role.in_(["admin", "analyst"])
        ).all()

        for adm in admins:
            if adm.id != user.id:
                await manager.send_to_user(
                    str(adm.id),
                    {
                        "type": "sentinel_ai_relay",
                        "data": relay_record
                    }
                )

        try:
            email_payload = {
                "title": f"🤖 Sentinel Master AI Alert: {user_guidance['headline']}",
                "message": (
                    f"{user_guidance['explanation']}\n\n"
                    f"🛡️ Aegis Guidance: {user_guidance['action']}"
                ),
                "sender_role": "SOC Sentinel Master AI",
                "sender_email": "sentinel-ai@cyberguard.dev",
                "proxy_ip": threat.destination_ip,
                "attacker_ip": threat.source_ip,
                "severity": threat.severity
            }

            await send_admin_advisory_email(
                user.email,
                email_payload
            )

        except Exception:
            logger.exception(
                "Failed to dispatch Sentinel AI email to %s",
                user.email
            )

        return relay_record

    def _generate_forensic_verdict(
        self,
        threat: Threat,
        threat_subtype: str
    ) -> str:

        if threat_subtype == "UNAUTHORIZED_ACCESS":
            return (
                f"Unauthorized access attempt from {threat.source_ip}."
            )

        if threat_subtype == "DATA_TAMPERING":
            return (
                f"Possible database record modification attempt from "
                f"{threat.source_ip} on port {threat.destination_port}."
            )

        if threat_subtype == "DATA_DELETION":
            return (
                f"Possible destructive database activity from "
                f"{threat.source_ip}."
            )

        if threat_subtype == "DATA_EXFILTRATION":
            return (
                f"Possible outbound data exfiltration from "
                f"{threat.source_ip}."
            )

        if threat_subtype == "SQL_INJECTION":
            return (
                f"Database-directed traffic requiring SQL injection "
                f"investigation from {threat.source_ip}."
            )

        if threat_subtype == "BRUTE_FORCE":
            return (
                f"Possible repeated credential attempts from "
                f"{threat.source_ip}."
            )

        return (
            f"{threat.severity} {threat_subtype.replace('_', ' ')} "
            f"activity detected from {threat.source_ip}."
        )


class AegisUserGuardianAI:
    def __init__(self):
        self.name = "Aegis Endpoint Guardian AI"
        self.version = "v3.2-AegisShield"
        self.status = "ACTIVE_PROTECTING"
        self.mode = "ENDPOINT_DATA_SHIELD"

    def translate_for_user(
        self,
        threat: Threat,
        forensic_verdict: str,
        threat_subtype: Optional[str] = None
    ) -> Dict[str, str]:

        t = threat_subtype or threat.threat_type
        attacker = threat.source_ip
        proxy = threat.destination_ip or "Unknown"

        if t == "UNAUTHORIZED_ACCESS":
            return {
                "headline": "Unauthorized Access Attempt Detected",
                "explanation": (
                    f"An unauthorized access pattern was detected from "
                    f"{attacker} targeting {proxy}."
                ),
                "action": "Investigate the source and review account security."
            }

        if t == "DATA_TAMPERING":
            return {
                "headline": "Possible Database Modification Attempt",
                "explanation": (
                    f"Traffic from {attacker} matched a database "
                    "modification pattern. Further investigation is required."
                ),
                "action": (
                    "Review database audit logs and verify record integrity."
                )
            }

        if t == "DATA_DELETION":
            return {
                "headline": "Possible Database Deletion Attempt",
                "explanation": (
                    f"Traffic from {attacker} matched a potentially "
                    "destructive database activity pattern."
                ),
                "action": (
                    "Inspect database logs and verify backup availability."
                )
            }

        if t == "DATA_EXFILTRATION":
            return {
                "headline": "Possible Data Exfiltration Detected",
                "explanation": (
                    f"Unusual outbound traffic associated with {attacker} "
                    "may indicate attempted data transfer."
                ),
                "action": (
                    "Review outbound connections and investigate possible "
                    "data exposure."
                )
            }

        if t == "SQL_INJECTION":
            return {
                "headline": "Suspicious Database Traffic Detected",
                "explanation": (
                    f"Database-directed traffic from {attacker} requires "
                    "inspection for possible SQL injection."
                ),
                "action": (
                    "Review application queries and input validation."
                )
            }

        if t == "BRUTE_FORCE":
            return {
                "headline": "Possible Brute-Force Activity Detected",
                "explanation": (
                    f"Repeated credential-attempt traffic associated "
                    f"with {attacker} was detected."
                ),
                "action": (
                    "Review authentication logs and enforce MFA."
                )
            }

        return {
            "headline": f"{threat.severity} Suspicious Traffic Detected",
            "explanation": (
                f"{forensic_verdict} Target: {proxy}."
            ),
            "action": (
                "Investigate the event and verify whether mitigation is needed."
            )
        }


sentinel_master_ai = SentinelMasterAI()
aegis_user_ai = AegisUserGuardianAI()


def get_inter_ai_logs() -> List[Dict[str, Any]]:
    return _inter_ai_audit_log
