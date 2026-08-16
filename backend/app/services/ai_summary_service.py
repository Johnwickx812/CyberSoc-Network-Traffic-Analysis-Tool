"""AI Evidence-Based Summary Service using Google GenAI SDK.

STRICT PRINCIPLE:
- Gemini is NEVER the primary detection engine.
- Detections are performed 100% by native analysis engines (Heuristics, Suricata, Sigma, Threat Intel).
- Gemini only consumes detected facts and produces evidence-based executive & analyst summaries.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from app.config import get_settings

logger = logging.getLogger(__name__)


def generate_fallback_summary(
    findings: list[dict[str, Any]],
    iocs: dict[str, Any] | None,
    timeline: list[dict[str, Any]] | None,
    threat_intel: dict[str, Any] | None,
    mitre_mapping: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Deterministic fallback summary when Gemini API is unconfigured or unreachable."""
    key_findings = []
    recommended_actions = []

    for f in findings[:5]:
        title = f.get("title") or f.get("finding") or "Observed Anomaly"
        src = f.get("source_ip", "Unknown Host")
        dst = f.get("destination_ip", "Target")
        key_findings.append(f"{title} detected involving {src} -> {dst}.")

        rec = f.get("recommended_action") or f.get("recommendation")
        if rec and rec not in recommended_actions:
            recommended_actions.append(rec)

    if not key_findings:
        key_findings.append("No critical security anomalies or threats detected in network capture.")
    
    if not recommended_actions:
        recommended_actions.extend([
            "Maintain baseline network flow monitoring.",
            "Ensure endpoint security agents remain up-to-date.",
            "Verify perimeter firewall ingress/egress filtering rules."
        ])

    ti = threat_intel or {}
    ti_hits = ti.get("malicious_count", 0)
    ti_str = f" Threats corroborated by threat intelligence: {ti_hits} malicious indicators flagged." if ti_hits > 0 else ""

    exec_summary = (
        f"Automated network analysis evaluated {len(findings)} technical finding(s) "
        f"and {len(iocs.get('items', [])) if iocs else 0} extracted indicator(s).{ti_str} "
        f"Primary findings show evidence of: {', '.join([k[:60] for k in key_findings[:3]])}."
    )

    analyst_summary = (
        f"Technical SOC Analysis Summary:\n"
        f"- Total Detections: {len(findings)}\n"
        f"- Timeline Events Analyzed: {len(timeline or [])}\n"
        f"- MITRE ATT&CK Detections: {len(mitre_mapping or [])}\n"
        f"All Detections were verified via internal heuristic and signature rule engines."
    )

    mitre_str = (
        f"Mapped {len(mitre_mapping or [])} MITRE ATT&CK techniques based strictly on observed packet facts: "
        + ", ".join([f"{m.get('technique_id')}: {m.get('technique_name')}" for m in (mitre_mapping or [])[:5]])
        if mitre_mapping else "No MITRE ATT&CK techniques mapped to observed traffic."
    )

    return {
        "executive_summary": exec_summary,
        "analyst_summary": analyst_summary,
        "key_findings_summary": key_findings,
        "recommended_actions": recommended_actions,
        "mitre_attack_summary": mitre_str,
        "ai_generated": False,
        "engine": "Deterministic Platform Engine (Fallback)",
    }


async def generate_ai_summary(
    findings: list[dict[str, Any]],
    iocs: dict[str, Any] | None,
    timeline: list[dict[str, Any]] | None,
    threat_intel: dict[str, Any] | None,
    mitre_mapping: list[dict[str, Any]] | None,
    filename: str | None = None,
) -> dict[str, Any]:
    """Generate evidence-based summary using Google GenAI SDK.
    
    Strictly follows:
    - Never invents findings, IOCs, or techniques not present in input parameters.
    - Consumes final findings data provided by detection engines.
    """
    settings = get_settings()
    api_key = settings.gemini_api_key

    if not api_key:
        logger.info("GEMINI_API_KEY not configured. Using deterministic fallback summary.")
        return generate_fallback_summary(findings, iocs, timeline, threat_intel, mitre_mapping)

    # Prepare evidence payload for Gemini
    evidence_payload = {
        "filename": filename or "network_capture.pcap",
        "findings_count": len(findings),
        "findings": [
            {
                "rule_id": f.get("rule_id", "N/A"),
                "title": f.get("title") or f.get("finding"),
                "category": f.get("category"),
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "confidence_score": f.get("confidence_score"),
                "source_ip": f.get("source_ip"),
                "destination_ip": f.get("destination_ip"),
                "destination_port": f.get("destination_port"),
                "evidence": f.get("evidence", [])[:5],
                "explanation": f.get("analyst_explanation") or f.get("plain_summary"),
            }
            for f in findings[:15]
        ],
        "iocs_extracted": [
            {"type": item.get("type"), "value": item.get("value"), "reputation": item.get("reputation")}
            for item in (iocs.get("items", []) if iocs else [])[:15]
        ],
        "mitre_techniques": [
            {"id": m.get("technique_id"), "name": m.get("technique_name"), "tactic": m.get("tactic")}
            for m in (mitre_mapping or [])[:10]
        ],
        "timeline_highlights": [
            {"timestamp": str(e.get("timestamp")), "type": e.get("type"), "summary": e.get("summary")}
            for e in (timeline or [])[:10]
            if e.get("is_suspicious")
        ]
    }

    prompt = (
        "You are a Senior Security Operations Center (SOC) Lead Analyst.\n"
        "Your task is to summarize the following network forensic evidence and engine detections.\n\n"
        "STRICT CONSTRAINTS:\n"
        "1. DO NOT invent, hallucinate, or assume any IP addresses, IOCs, findings, MITRE codes, or attack stages that are NOT explicitly listed in the provided JSON payload.\n"
        "2. Keep all text strictly evidence-based, concise, professional, and directly actionable.\n"
        "3. Output MUST be valid JSON with EXACTLY these key names:\n"
        "   - executive_summary (string)\n"
        "   - analyst_summary (string)\n"
        "   - key_findings_summary (array of strings)\n"
        "   - recommended_actions (array of strings)\n"
        "   - mitre_attack_summary (string)\n\n"
        f"EVIDENCE PAYLOAD:\n{json.dumps(evidence_payload, indent=2)}\n"
    )

    models_to_try = ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash", "gemini-3.6-flash"]

    try:
        from google import genai
        client = genai.Client(api_key=api_key)

        for model in models_to_try:
            try:
                logger.info("Attempting Gemini AI summary generation using model %s", model)
                response = client.models.generate_content(
                    model=model,
                    contents=prompt,
                )
                raw_text = getattr(response, "text", "") or ""
                if not isinstance(raw_text, str):
                    raw_text = ""
                text = raw_text or ""
                
                # Extract JSON block safely with logging and null safety
                if text and "```json" in text:
                    parts = (text or "").split("```json")
                    if len(parts) > 1 and parts[1]:
                        p1 = parts[1]
                        text = (p1 or "").split("```")[0].strip()
                elif text and "```" in text:
                    parts = (text or "").split("```")
                    if len(parts) > 1 and parts[1]:
                        p1 = parts[1]
                        text = (p1 or "").split("```")[0].strip()

                if text:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        # Validate all fields for null safety
                        parsed["executive_summary"] = parsed.get("executive_summary") or "Executive summary pending analyst review."
                        parsed["analyst_summary"] = parsed.get("analyst_summary") or "Analyst summary pending review."
                        parsed["key_findings_summary"] = parsed.get("key_findings_summary") if isinstance(parsed.get("key_findings_summary"), list) else []
                        parsed["recommended_actions"] = parsed.get("recommended_actions") if isinstance(parsed.get("recommended_actions"), list) else []
                        parsed["mitre_attack_summary"] = parsed.get("mitre_attack_summary") or "MITRE ATT&CK mapping pending."
                        parsed["ai_generated"] = True
                        parsed["engine"] = f"Gemini ({model})"
                        logger.info("Successfully generated AI summary using %s", model)
                        return parsed
            except Exception as model_err:
                logger.warning("Gemini model %s failed: %s", model, model_err)

    except Exception as exc:
        logger.error("Failed to initialize or call Gemini API: %s", exc)

    logger.warning("Falling back to platform deterministic summary generation.")
    return generate_fallback_summary(findings, iocs, timeline, threat_intel, mitre_mapping)
