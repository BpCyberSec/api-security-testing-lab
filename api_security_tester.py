#!/usr/bin/env python3
"""
API Security Testing Lab - OWASP API Security Top 10
Author: Brian Pascal
Target: DVAPI (Damn Vulnerable API) or any REST API
Output: API_Security_Assessment_Report.pdf

Demo mode: Runs against sample_api_responses.json (no live target needed)
Live mode: Set LIVE_TARGET=http://localhost:8080 and TARGET_MODE=live
"""

import json
import os
import sys
import requests
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

DARK_BG   = colors.HexColor("#0d1117")
PANEL_BG  = colors.HexColor("#161b22")
BORDER    = colors.HexColor("#30363d")
RED       = colors.HexColor("#f85149")
ORANGE    = colors.HexColor("#e3743a")
YELLOW    = colors.HexColor("#d29922")
GREEN     = colors.HexColor("#3fb950")
BLUE      = colors.HexColor("#58a6ff")
PURPLE    = colors.HexColor("#bc8cff")
TEXT_MAIN = colors.HexColor("#e6edf3")
TEXT_DIM  = colors.HexColor("#8b949e")

SEV_COLORS    = {"Critical": RED, "High": ORANGE, "Medium": YELLOW, "Low": GREEN}
SEV_SCORES    = {"Critical": 25, "High": 10, "Medium": 4, "Low": 1}
SEV_ORDER     = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

def hex_str(c):
    return "%02x%02x%02x" % (int(c.red*255), int(c.green*255), int(c.blue*255))

def S(name, **kw):
    return ParagraphStyle(name, **kw)

STYLES = {
    "title":   S("title",   fontSize=24, textColor=TEXT_MAIN, fontName="Helvetica-Bold", alignment=TA_CENTER, spaceAfter=6),
    "sub":     S("sub",     fontSize=11, textColor=TEXT_DIM,  fontName="Helvetica",      alignment=TA_CENTER, spaceAfter=4),
    "h1":      S("h1",      fontSize=15, textColor=BLUE,      fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6),
    "h2":      S("h2",      fontSize=11, textColor=TEXT_MAIN, fontName="Helvetica-Bold", spaceBefore=8,  spaceAfter=4),
    "body":    S("body",    fontSize=9,  textColor=TEXT_MAIN, fontName="Helvetica",      spaceAfter=4, leading=13),
    "code":    S("code",    fontSize=7.5,textColor=GREEN,     fontName="Courier",        spaceAfter=3, backColor=PANEL_BG, leftIndent=8),
    "label":   S("label",   fontSize=8,  textColor=BLUE,      fontName="Helvetica-Bold", spaceAfter=1),
    "small":   S("small",   fontSize=7.5,textColor=TEXT_DIM,  fontName="Helvetica",      spaceAfter=2),
    "centered":S("centered",fontSize=9,  textColor=TEXT_MAIN, fontName="Helvetica",      alignment=TA_CENTER),
}

def load_sample():
    with open("sample_api_responses.json") as f:
        return json.load(f)

def run_live_tests(base_url):
    """Attempt basic connectivity and run safe probe tests against live target."""
    results = []
    print(f"  Connecting to {base_url}...")
    try:
        r = requests.get(f"{base_url}/api/docs", timeout=5)
        results.append({
            "test": "API Documentation Exposure",
            "status": r.status_code,
            "finding": "Swagger/OpenAPI docs accessible" if r.status_code == 200 else "Docs not found (good)",
            "severity": "Medium" if r.status_code == 200 else "Pass"
        })
    except requests.exceptions.ConnectionError:
        print(f"  [!] Could not connect to {base_url} -- running in demo mode")
        return None

    try:
        r = requests.get(f"{base_url}/api/v1/users/1", timeout=5)
        results.append({
            "test": "Unauthenticated Object Access",
            "status": r.status_code,
            "finding": "User data returned without auth" if r.status_code == 200 else "Properly requires authentication",
            "severity": "Critical" if r.status_code == 200 else "Pass"
        })
    except Exception:
        pass

    return results

def compute_risk(results):
    score = 0
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in results:
        sev = r["severity"]
        score += SEV_SCORES.get(sev, 0)
        if sev in counts:
            counts[sev] += 1
    score = min(score, 100)
    if score >= 80:
        return score, "CRITICAL RISK", RED
    elif score >= 60:
        return score, "HIGH RISK", ORANGE
    elif score >= 40:
        return score, "MEDIUM RISK", YELLOW
    return score, "LOW RISK", GREEN

def tbl_style(hdr=BLUE):
    return TableStyle([
        ("BACKGROUND",    (0,0),(-1,0), hdr),
        ("TEXTCOLOR",     (0,0),(-1,0), DARK_BG),
        ("FONTNAME",      (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0),(-1,-1), 8),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [DARK_BG, PANEL_BG]),
        ("TEXTCOLOR",     (0,1),(-1,-1), TEXT_MAIN),
        ("FONTNAME",      (0,1),(-1,-1), "Helvetica"),
        ("GRID",          (0,0),(-1,-1), 0.4, BORDER),
        ("VALIGN",        (0,0),(-1,-1), "TOP"),
        ("TOPPADDING",    (0,0),(-1,-1), 4),
        ("BOTTOMPADDING", (0,0),(-1,-1), 4),
        ("LEFTPADDING",   (0,0),(-1,-1), 6),
        ("RIGHTPADDING",  (0,0),(-1,-1), 6),
    ])

def page_bg(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(DARK_BG)
    canvas.rect(0, 0, letter[0], letter[1], fill=1, stroke=0)
    canvas.setFillColor(TEXT_DIM)
    canvas.setFont("Helvetica", 7)
    canvas.drawString(0.5*inch, 0.35*inch, "Brian Pascal | API Security Assessment | OWASP API Top 10")
    canvas.drawRightString(letter[0]-0.5*inch, 0.35*inch, f"Page {doc.page}")
    canvas.restoreState()

def build_pdf(data, output="API_Security_Assessment_Report.pdf"):
    W = letter[0] - 1.3*inch
    doc = SimpleDocTemplate(output, pagesize=letter,
                            leftMargin=0.65*inch, rightMargin=0.65*inch,
                            topMargin=0.75*inch, bottomMargin=0.65*inch)
    target = data["target"]
    results = sorted(data["test_results"], key=lambda r: SEV_ORDER.get(r["severity"], 9))
    score, rating, rating_c = compute_risk(results)
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in results:
        if r["severity"] in counts:
            counts[r["severity"]] += 1

    story = []

    # Cover
    story += [Spacer(1, 0.4*inch)]
    story.append(Paragraph("API SECURITY ASSESSMENT", STYLES["title"]))
    story.append(Paragraph("OWASP API Security Top 10 | 2023 Edition", STYLES["sub"]))
    story += [Spacer(1, 0.1*inch)]
    story.append(HRFlowable(width=W, thickness=1.5, color=BLUE))
    story += [Spacer(1, 0.1*inch)]
    story.append(Paragraph(
        f'<font color="#{hex_str(rating_c)}">RISK RATING: {rating}  ({score}/100)</font>',
        ParagraphStyle("rc", fontSize=13, textColor=rating_c, fontName="Helvetica-Bold",
                       alignment=TA_CENTER, spaceAfter=12)))

    cover = [
        ["Target API",       target["name"]],
        ["Base URL",         target["base_url"]],
        ["API Version",      target["version"]],
        ["Assessment Date",  datetime.now().strftime("%Y-%m-%d")],
        ["Assessor",         "Brian Pascal"],
        ["Framework",        "OWASP API Security Top 10 (2023)"],
        ["Total Tests",      str(len(results))],
        ["Mode",             "Demo (sample_api_responses.json)"],
    ]
    ct = Table(cover, colWidths=[1.8*inch, 4.7*inch])
    ct.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(0,-1), PANEL_BG),
        ("TEXTCOLOR",    (0,0),(0,-1), BLUE),
        ("FONTNAME",     (0,0),(0,-1), "Helvetica-Bold"),
        ("BACKGROUND",   (1,0),(1,-1), DARK_BG),
        ("TEXTCOLOR",    (1,0),(1,-1), TEXT_MAIN),
        ("FONTSIZE",     (0,0),(-1,-1), 9),
        ("GRID",         (0,0),(-1,-1), 0.4, BORDER),
        ("TOPPADDING",   (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING",  (0,0),(-1,-1), 8),
    ]))
    story.append(ct)
    story += [Spacer(1, 0.12*inch)]

    stat_data = [["Critical", "High", "Medium", "Low"],
                 [str(counts["Critical"]), str(counts["High"]),
                  str(counts["Medium"]), str(counts["Low"])]]
    st = Table(stat_data, colWidths=[W/4]*4)
    st.setStyle(TableStyle([
        ("BACKGROUND", (0,0),(0,0), RED),
        ("BACKGROUND", (1,0),(1,0), ORANGE),
        ("BACKGROUND", (2,0),(2,0), YELLOW),
        ("BACKGROUND", (3,0),(3,0), GREEN),
        ("TEXTCOLOR",  (0,0),(-1,0), DARK_BG),
        ("TEXTCOLOR",  (0,1),(-1,1), TEXT_MAIN),
        ("FONTNAME",   (0,0),(-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0),(-1,-1), 10),
        ("ALIGN",      (0,0),(-1,-1), "CENTER"),
        ("GRID",       (0,0),(-1,-1), 0.4, BORDER),
        ("TOPPADDING", (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
    ]))
    story.append(st)

    # OWASP coverage table
    story += [Spacer(1, 0.12*inch)]
    owasp = [["OWASP Category", "Finding ID", "Severity"]]
    for r in results:
        owasp.append([r["owasp_category"], r["id"], r["severity"]])
    ot = Table(owasp, colWidths=[3.4*inch, 0.75*inch, 0.85*inch])
    ostyle = tbl_style(PURPLE)
    for i, r in enumerate(results, 1):
        c = SEV_COLORS.get(r["severity"], TEXT_MAIN)
        ostyle.add("TEXTCOLOR", (2,i),(2,i), c)
        ostyle.add("FONTNAME",  (2,i),(2,i), "Helvetica-Bold")
    ot.setStyle(ostyle)
    story.append(ot)
    story.append(PageBreak())

    # Exec summary
    story.append(Paragraph("Executive Summary", STYLES["h1"]))
    story.append(HRFlowable(width=W, thickness=0.5, color=BORDER))
    story += [Spacer(1, 0.08*inch)]
    story.append(Paragraph(
        f"Security testing of <b>{target['name']}</b> covering all 10 OWASP API Security Top 10 categories "
        f"identified <b>{len(results)} findings</b> with an overall risk score of <b>{score}/100 ({rating})</b>. "
        f"The testing was conducted against a deliberately vulnerable API target (DVAPI) to demonstrate "
        f"real-world API attack techniques and corresponding remediation strategies.", STYLES["body"]))
    story.append(Paragraph(
        f"<b>{counts['Critical']} Critical</b> findings were identified including Broken Object Level "
        "Authorization (BOLA), JWT algorithm confusion enabling authentication bypass, SSRF achieving AWS "
        "metadata credential theft, and a live legacy API endpoint returning password hashes unauthenticated. "
        "These findings represent the most impactful vulnerabilities in the OWASP API Top 10 and are "
        "routinely exploited in real-world breaches.", STYLES["body"]))
    story.append(Paragraph(
        "Immediate remediation should prioritize: (1) implementing object-level authorization on all data "
        "endpoints, (2) disabling the legacy v1 API, (3) adding SSRF protection to webhook functionality, "
        "and (4) fixing JWT algorithm validation to reject alg=none tokens.",
        STYLES["body"]))
    story += [Spacer(1, 0.1*inch)]

    # Summary table
    summary = [["ID", "Test Name", "Endpoint", "HTTP", "Status", "Severity"]]
    for r in results:
        summary.append([
            r["id"], r["test_name"][:35], r["endpoint"][:30],
            r["method"], str(r["response_status"]), r["severity"]
        ])
    sm = Table(summary, colWidths=[0.55*inch, 2.0*inch, 1.85*inch, 0.5*inch, 0.55*inch, 0.7*inch])
    smstyle = tbl_style(BLUE)
    for i, r in enumerate(results, 1):
        c = SEV_COLORS.get(r["severity"], TEXT_MAIN)
        smstyle.add("TEXTCOLOR", (5,i),(5,i), c)
        smstyle.add("FONTNAME",  (5,i),(5,i), "Helvetica-Bold")
    sm.setStyle(smstyle)
    story.append(sm)
    story.append(PageBreak())

    # Detail cards
    story.append(Paragraph("Detailed Findings", STYLES["h1"]))
    story.append(HRFlowable(width=W, thickness=0.5, color=BORDER))
    story += [Spacer(1, 0.1*inch)]

    for r in results:
        sev_c = SEV_COLORS.get(r["severity"], TEXT_MAIN)
        story.append(Paragraph(
            f'<font color="#{hex_str(sev_c)}">[{r["severity"]}]</font>  {r["id"]} -- {r["test_name"]}',
            STYLES["h2"]))

        meta = [
            ["OWASP Category", r["owasp_category"]],
            ["Endpoint",       f"{r['method']} {r['endpoint']}"],
            ["Response Code",  str(r["response_status"])],
        ]
        mt = Table(meta, colWidths=[1.3*inch, W-1.3*inch])
        mt.setStyle(TableStyle([
            ("BACKGROUND",  (0,0),(0,-1), PANEL_BG),
            ("TEXTCOLOR",   (0,0),(0,-1), BLUE),
            ("FONTNAME",    (0,0),(0,-1), "Helvetica-Bold"),
            ("BACKGROUND",  (1,0),(1,-1), DARK_BG),
            ("TEXTCOLOR",   (1,0),(1,-1), TEXT_MAIN),
            ("FONTSIZE",    (0,0),(-1,-1), 8),
            ("GRID",        (0,0),(-1,-1), 0.4, BORDER),
            ("TOPPADDING",  (0,0),(-1,-1), 3),
            ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ("LEFTPADDING", (0,0),(-1,-1), 6),
        ]))
        story.append(mt)
        story += [Spacer(1, 0.05*inch)]

        req = r.get("test_request", {})
        req_str = json.dumps(req, indent=2)
        story.append(Paragraph("Test Request", STYLES["label"]))
        story.append(Paragraph(req_str.replace("\n", "<br/>").replace(" ", "&nbsp;"), STYLES["code"]))

        story.append(Paragraph("Finding", STYLES["label"]))
        story.append(Paragraph(r["finding"], STYLES["body"]))
        story.append(Paragraph("Remediation", STYLES["label"]))
        story.append(Paragraph(r["remediation"], STYLES["body"]))
        story.append(HRFlowable(width=W, thickness=0.3, color=BORDER))
        story += [Spacer(1, 0.06*inch)]

    story.append(PageBreak())

    # OWASP reference table
    story.append(Paragraph("OWASP API Security Top 10 -- 2023 Reference", STYLES["h1"]))
    story.append(HRFlowable(width=W, thickness=0.5, color=BORDER))
    story += [Spacer(1, 0.08*inch)]
    ref = [
        ["Category", "Name", "Tested"],
        ["API1:2023", "Broken Object Level Authorization (BOLA)", "YES -- API-01"],
        ["API2:2023", "Broken Authentication",                    "YES -- API-02"],
        ["API3:2023", "Broken Object Property Level Authorization","YES -- API-03"],
        ["API4:2023", "Unrestricted Resource Consumption",        "YES -- API-04"],
        ["API5:2023", "Broken Function Level Authorization",      "YES -- API-05"],
        ["API6:2023", "Unrestricted Access to Sensitive Business Flows","YES -- API-06"],
        ["API7:2023", "Server Side Request Forgery (SSRF)",       "YES -- API-07"],
        ["API8:2023", "Security Misconfiguration",                "YES -- API-08"],
        ["API9:2023", "Improper Inventory Management",            "YES -- API-09"],
        ["API10:2023","Unsafe Consumption of APIs",               "YES -- API-10"],
    ]
    rt = Table(ref, colWidths=[1.2*inch, 3.5*inch, 1.5*inch])
    rtstyle = tbl_style(GREEN)
    for i in range(1, len(ref)):
        if "YES" in ref[i][2]:
            rtstyle.add("TEXTCOLOR", (2,i),(2,i), GREEN)
    rt.setStyle(rtstyle)
    story.append(rt)

    doc.build(story, onFirstPage=page_bg, onLaterPages=page_bg)
    print(f"Report saved: {output}")

def main():
    print("=" * 54)
    print("API SECURITY TESTING LAB")
    print("OWASP API Security Top 10 (2023)")
    print("=" * 54)

    mode = os.environ.get("TARGET_MODE", "demo")
    base_url = os.environ.get("LIVE_TARGET", "http://localhost:8080")

    if mode == "live":
        print(f"\n[LIVE MODE] Target: {base_url}")
        live_results = run_live_tests(base_url)
        if live_results is None:
            print("[!] Falling back to demo mode")
            mode = "demo"

    if mode == "demo":
        print("\n[DEMO MODE] Using sample_api_responses.json")
        print("Set TARGET_MODE=live and LIVE_TARGET=http://your-dvapi-host to run live tests")

    data = load_sample()
    results = data["test_results"]
    score, rating, rating_c = compute_risk(results)
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in results:
        if r["severity"] in counts:
            counts[r["severity"]] += 1

    print(f"\nTarget : {data['target']['name']}")
    print(f"Tests  : {len(results)}")
    print()
    for r in results:
        sev = r["severity"]
        print(f"  [{sev:8}] {r['id']} -- {r['test_name']}")
    print()
    print(f"  Critical : {counts['Critical']}")
    print(f"  High     : {counts['High']}")
    print(f"  Medium   : {counts['Medium']}")
    print(f"  Low      : {counts['Low']}")
    print()
    print(f"Risk Score : {score}/100")
    print(f"Risk Rating: {rating}")
    print()
    print("Generating PDF report...")
    build_pdf(data)

if __name__ == "__main__":
    main()
