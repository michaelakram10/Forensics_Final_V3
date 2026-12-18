#!/usr/bin/env python3
"""Build the professional slide deck: report/Project09_Presentation.pptx (16:9, speaker notes included).

  python3 tools/deliverables/build_deck.py
"""
import json
import re
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
REP = ROOT / "report"
FIG = REP / "figures"

NAVY = RGBColor(0x0F, 0x2A, 0x4A)
NAVY2 = RGBColor(0x16, 0x38, 0x60)
BLUE = RGBColor(0x1B, 0x64, 0xBE)
SKY = RGBColor(0x33, 0x8C, 0xED)
LIGHT = RGBColor(0xF4, 0xF6, 0xF9)
LINE = RGBColor(0xD9, 0xDE, 0xE5)
INK = RGBColor(0x1F, 0x1F, 0x1F)
GREY = RGBColor(0x5F, 0x63, 0x68)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
AMBER = RGBColor(0xB4, 0x5F, 0x06)
SEV = {"CRITICAL": (RGBColor(0xDC, 0x3C, 0x3D), WHITE), "HIGH": (RGBColor(0xF1, 0x8A, 0x59), INK),
       "MEDIUM": (RGBColor(0xFB, 0xB3, 0x15), INK), "LOW": (RGBColor(0x33, 0x8C, 0xED), WHITE)}
RATE = {"Certain": (RGBColor(0x0F, 0x4A, 0x96), WHITE), "Likely": (RGBColor(0x25, 0x7D, 0xE0), WHITE),
        "Inferred": (RGBColor(0x84, 0xB9, 0xF3), INK)}
FONT = "Calibri"
W, H = Inches(13.333), Inches(7.5)


class Deck:
    def __init__(self):
        self.prs = Presentation()
        self.prs.slide_width, self.prs.slide_height = W, H
        self.blank = self.prs.slide_layouts[6]
        self.n = 0

    # ------------------------------------------------------------ primitives
    def rect(self, s, x, y, w, h, fill, line=None, shape=MSO_SHAPE.RECTANGLE, radius=None):
        sh = s.shapes.add_shape(shape, x, y, w, h)
        sh.fill.solid()
        sh.fill.fore_color.rgb = fill
        if line:
            sh.line.color.rgb = line
            sh.line.width = Pt(1)
        else:
            sh.line.fill.background()
        sh.shadow.inherit = False
        if radius is not None and shape == MSO_SHAPE.ROUNDED_RECTANGLE:
            sh.adjustments[0] = radius
        return sh

    def text(self, s, x, y, w, h, content, size=16, color=INK, bold=False, align=PP_ALIGN.LEFT,
             anchor=MSO_ANCHOR.TOP, font=FONT, spacing=1.1, bullets=False, after=6):
        tb = s.shapes.add_textbox(x, y, w, h)
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = Inches(0.05)
        tf.margin_top = tf.margin_bottom = Inches(0.03)
        tf.vertical_anchor = anchor
        lines = content if isinstance(content, list) else [content]
        for i, line in enumerate(lines):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.alignment = align
            p.line_spacing = spacing
            p.space_after = Pt(after)
            lsize, lcolor, lbold = size, color, bold
            if isinstance(line, tuple):
                line, opts = line
                lsize, lcolor, lbold = opts.get("size", size), opts.get("color", color), opts.get("bold", bold)
            if bullets:
                line = "•  " + line
            for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", line):
                if not part:
                    continue
                r = p.add_run()
                if part.startswith("**"):
                    r.text, r.font.bold = part[2:-2], True
                elif part.startswith("`"):
                    r.text = part[1:-1]
                    r.font.name = "Consolas"
                    r.font.bold = lbold
                else:
                    r.text, r.font.bold = part, lbold
                if not part.startswith("`"):
                    r.font.name = font
                r.font.size = Pt(lsize)
                r.font.color.rgb = lcolor
        return tb

    def chip(self, s, x, y, label, fill, ink, w=None, size=11):
        w = w or Inches(0.16 + 0.095 * len(label))
        sh = self.rect(s, x, y, w, Inches(0.32), fill, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.3)
        tf = sh.text_frame
        tf.margin_left = tf.margin_right = Inches(0.04)
        tf.margin_top = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = label
        r.font.size, r.font.bold, r.font.color.rgb, r.font.name = Pt(size), True, ink, FONT
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        return w

    def picture(self, s, path, x, y, w=None, h=None, border=True):
        pic = s.shapes.add_picture(str(path), x, y, w, h)
        if border:
            pic.line.color.rgb = LINE
            pic.line.width = Pt(0.75)
        return pic

    def table(self, s, x, y, w, header, rows, col_w=None, size=12, row_h=0.4, sev_col=None, rate_col=None,
              right=()):
        shp = s.shapes.add_table(len(rows) + 1, len(header), x, y, w, Inches(row_h * (len(rows) + 1)))
        t = shp.table
        tblPr = shp._element.graphic.graphicData.tbl.tblPr
        tblPr.set("bandRow", "0")
        tblPr.set("firstRow", "0")
        if col_w:
            for i, cw in enumerate(col_w):
                t.columns[i].width = Inches(cw)
        for r in range(len(rows) + 1):
            t.rows[r].height = Inches(row_h)
            for c in range(len(header)):
                cell = t.cell(r, c)
                val = header[c] if r == 0 else str(rows[r - 1][c])
                cell.margin_left = cell.margin_right = Inches(0.08)
                cell.margin_top = cell.margin_bottom = Inches(0.03)
                cell.vertical_anchor = MSO_ANCHOR.MIDDLE
                fill, ink, bold = (NAVY, WHITE, True) if r == 0 else ((LIGHT if r % 2 == 0 else WHITE), INK, False)
                if r and sev_col == c and val.upper() in SEV:
                    fill, ink = SEV[val.upper()]
                    val, bold = val.upper(), True
                if r and rate_col == c and val in RATE:
                    fill, ink = RATE[val]
                    bold = True
                cell.fill.solid()
                cell.fill.fore_color.rgb = fill
                tf = cell.text_frame
                tf.word_wrap = True
                p = tf.paragraphs[0]
                p.alignment = PP_ALIGN.RIGHT if (c in right and r) else PP_ALIGN.LEFT
                for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", val):
                    if not part:
                        continue
                    run = p.add_run()
                    if part.startswith("**"):
                        run.text, run.font.bold = part[2:-2], True
                    elif part.startswith("`"):
                        run.text = part[1:-1]
                        run.font.name = "Consolas"
                    else:
                        run.text, run.font.bold = part, bold
                    if not part.startswith("`"):
                        run.font.name = FONT
                    run.font.size = Pt(size)
                    run.font.color.rgb = ink
        return shp

    def notes(self, s, text):
        s.notes_slide.notes_text_frame.text = text

    # ------------------------------------------------------------ slide frames
    def content(self, title, kicker=None):
        s = self.prs.slides.add_slide(self.blank)
        self.n += 1
        self.rect(s, 0, 0, W, H, WHITE)
        self.rect(s, 0, 0, Inches(0.14), H, BLUE)
        if kicker:
            self.text(s, Inches(0.6), Inches(0.32), Inches(10), Inches(0.35), kicker.upper(), size=12, color=BLUE,
                      bold=True)
        self.text(s, Inches(0.6), Inches(0.6), Inches(12), Inches(0.8), title, size=30, color=NAVY, bold=True)
        self.rect(s, Inches(0.6), Inches(7.0), Inches(12.13), Emu(9525), LINE)
        self.text(s, Inches(0.6), Inches(7.05), Inches(9), Inches(0.3),
                  "Project 09 · Network Session Reconstruction & Real-Time Detection", size=10, color=GREY)
        self.text(s, Inches(11.73), Inches(7.05), Inches(1), Inches(0.3), str(self.n), size=10, color=GREY,
                  align=PP_ALIGN.RIGHT)
        return s

    def section(self, number, title, sub):
        s = self.prs.slides.add_slide(self.blank)
        self.n += 1
        self.rect(s, 0, 0, W, H, NAVY)
        self.rect(s, 0, Inches(5.2), W, Inches(2.3), NAVY2)
        self.text(s, Inches(0.9), Inches(1.75), Inches(3), Inches(1.45), number, size=72, color=SKY, bold=True)
        self.text(s, Inches(0.9), Inches(3.2), Inches(11), Inches(1), title, size=40, color=WHITE, bold=True)
        self.text(s, Inches(0.9), Inches(4.15), Inches(11), Inches(0.8), sub, size=18,
                  color=RGBColor(0xB8, 0xC7, 0xDA))
        return s


def kpi(d, s, x, y, w, value, label, color=NAVY, h=Inches(1.25)):
    d.rect(s, x, y, w, h, LIGHT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
    d.text(s, x + Inches(0.15), y + Inches(0.12), w - Inches(0.3), Inches(0.6), value, size=30, color=color,
           bold=True)
    d.text(s, x + Inches(0.15), y + Inches(0.72), w - Inches(0.3), Inches(0.5), label, size=12, color=GREY)


def build():
    d = Deck()
    demo = json.loads((REP / "realtime_demo" / "summary.json").read_text())
    lat = json.loads((FIG / "pro" / "live_latency.json").read_text())

    # 1 ── title
    s = d.prs.slides.add_slide(d.blank)
    d.n += 1
    d.rect(s, 0, 0, W, H, NAVY)
    d.rect(s, Inches(8.9), 0, Inches(4.433), H, NAVY2)
    d.picture(s, FIG / "realtime" / "dashboard_mid_attack.png", Inches(7.4), Inches(1.35), w=Inches(5.6),
              border=False)
    d.text(s, Inches(0.8), Inches(1.4), Inches(6.4), Inches(0.4), "DIGITAL FORENSICS · PROJECT 09", size=14,
           color=SKY, bold=True)
    d.text(s, Inches(0.8), Inches(1.9), Inches(6.5), Inches(2.4),
           "Network Session Reconstruction & Real-Time Intrusion Detection", size=34, color=WHITE, bold=True,
           spacing=1.0)
    d.text(s, Inches(0.8), Inches(4.35), Inches(6.3), Inches(0.9),
           "Four incidents rebuilt from packet evidence, and a live monitor that catches them as they happen",
           size=17, color=RGBColor(0xB8, 0xC7, 0xDA))
    d.rect(s, Inches(0.8), Inches(5.45), Inches(1.2), Emu(28575), SKY)
    d.text(s, Inches(0.8), Inches(5.6), Inches(7.4), Inches(1.1),
           ["Michael Akram · Yousef Basem · Mahgoub Hany", "Mohamed Mohamed Fawzy · Yasser Yasser Mahmmoud",
            ("December 2026", {"color": RGBColor(0x8F, 0xA3, 0xBD), "size": 13})],
           size=14, color=WHITE, after=2)
    d.notes(s, "Welcome. We reconstructed four network incidents from sealed packet captures, proved every number "
               "with two independent tools, and then extended the project into a real-time monitor that detects "
               "the same attacks live. The screenshot on the right is the live dashboard during our demo.")

    # 2 ── agenda
    s = d.content("Agenda", "Overview")
    items = [("01", "Objectives & evidence", "What we were asked to prove, and how evidence was protected"),
             ("02", "Forensic methodology", "Zeek + TShark, exact reconciliation, confidence ratings"),
             ("03", "Four case reconstructions", "SSH · SQL injection · DNS tunnel · TLS beaconing"),
             ("04", "Real-time monitoring", "Architecture, 14 detection rules, live dashboard"),
             ("05", "Live demo & validation", "Detection speed, regression test, agreement with findings"),
             ("06", "Limits & recommendations", "What packets cannot prove, and how to defend")]
    for i, (num, head, sub) in enumerate(items):
        col, row = i % 2, i // 2
        x, y = Inches(0.6 + col * 6.2), Inches(1.75 + row * 1.6)
        d.rect(s, x, y, Inches(5.9), Inches(1.35), LIGHT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
        d.text(s, x + Inches(0.25), y + Inches(0.22), Inches(1), Inches(0.9), num, size=34, color=SKY, bold=True)
        d.text(s, x + Inches(1.35), y + Inches(0.22), Inches(4.4), Inches(0.45), head, size=19, color=NAVY,
               bold=True)
        d.text(s, x + Inches(1.35), y + Inches(0.7), Inches(4.4), Inches(0.6), sub, size=13, color=GREY)
    d.notes(s, "Six parts: objectives and evidence handling, the methodology, the four cases, the new real-time "
               "system, the live demo with its validation, and finally limits and recommendations.")

    # 3 ── objectives
    s = d.content("From packets to proof — and from proof to prevention", "Objectives")
    d.text(s, Inches(0.6), Inches(1.7), Inches(6.2), Inches(4.8), [
        "**Reconstruct** each session from the capture alone: who, when, how much, which technique",
        "**Prove every number twice** with independent tools and explain every difference",
        "**Rate every conclusion** — Certain, Likely or Inferred — and state what packets cannot show",
        "**Detect in real time**: the same techniques, within seconds, with sealed evidence"],
        size=18, bullets=True, after=14)
    kpi(d, s, Inches(7.3), Inches(1.75), Inches(2.6), "4", "incidents reconstructed")
    kpi(d, s, Inches(10.1), Inches(1.75), Inches(2.6), "41", "rated findings")
    kpi(d, s, Inches(7.3), Inches(3.2), Inches(2.6), "Δ = 0", "Zeek ↔ TShark delta")
    kpi(d, s, Inches(10.1), Inches(3.2), Inches(2.6), "14", "real-time rules")
    kpi(d, s, Inches(7.3), Inches(4.65), Inches(2.6), f"{demo['alert_total']}", "live-demo alerts")
    kpi(d, s, Inches(10.1), Inches(4.65), Inches(2.6), "4 / 4", "replay self-test PASS")
    d.notes(s, "Our four objectives. The numbers on the right summarise the outcome: four incidents, 41 rated "
               "findings, zero delta between the two tools, fourteen live rules, fifteen alerts in the live demo, "
               "and a four-out-of-four pass when the sealed evidence is replayed through the live engine.")

    # 4 ── evidence
    s = d.content("Sealed evidence and chain of custody", "Evidence")
    d.table(s, Inches(0.6), Inches(1.65), Inches(12.1),
            ["Evidence", "Provenance", "Packets", "SHA-256 (first 16)"],
            [["case01.pcap", "**Real** loopback SSH capture", "107", "`771e90d78db4d11c…`"],
             ["case02.pcap", "Synthetic SQLi + exfiltration", "203", "`e7980e5a135355fe…`"],
             ["case03.pcap", "**Real** loopback dnscat2 capture", "890", "`e06cac58e6204357…`"],
             ["case04.pcap", "Synthetic TLS beaconing", "2,032", "`eb59e98b1fcf78c3…`"],
             ["session_merged.pcap", "**Live** real-time demo (dumpcap)", "948",
              "`c13b2d821a683525…`"]],
            col_w=[3.0, 4.6, 1.6, 2.9], size=14, row_h=0.48, right=(2,))
    steps = ["Hash at acquisition (SHA-256)", "Store read-only (chmod 444)", "Re-verify before every run",
             "Log every action (custody CSV)"]
    for i, st in enumerate(steps):
        x = Inches(0.6 + i * 3.05)
        d.rect(s, x, Inches(4.95), Inches(2.85), Inches(0.95), NAVY if i % 2 == 0 else BLUE,
               shape=MSO_SHAPE.CHEVRON if i else MSO_SHAPE.PENTAGON)
        d.text(s, x + Inches(0.35), Inches(5.05), Inches(2.2), Inches(0.75), st, size=13, color=WHITE, bold=True,
               anchor=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.CENTER)
    d.text(s, Inches(0.6), Inches(6.15), Inches(12), Inches(0.6),
           "The real-time monitor applies the same rules automatically: every 60-second capture segment is hashed, "
           "made read-only and logged the moment it closes.", size=14, color=GREY)
    d.notes(s, "Five pieces of evidence. Two cases are real loopback captures, two are synthetic Scapy "
               "reconstructions, and the fifth is the capture from our live demo. Every file is hashed, read-only, "
               "and re-verified before analysis; the custody log records every action.")

    # 5 ── methodology
    s = d.content("Forensic methodology: measure twice, rate once", "Methodology")
    steps = [("Seal", "SHA-256 + read-only"), ("Zeek 9.0.1", "conn · ssh · http · dns · ssl"),
             ("TShark + tcpdump", "independent measurement"), ("Reconcile", "flows · packets · bytes"),
             ("Timeline", "evidence-referenced"), ("Rate", "Certain · Likely · Inferred")]
    for i, (a, b) in enumerate(steps):
        x = Inches(0.6 + i * 2.03)
        d.rect(s, x, Inches(1.8), Inches(1.95), Inches(1.45), NAVY if i % 2 == 0 else BLUE,
               shape=MSO_SHAPE.CHEVRON if i else MSO_SHAPE.PENTAGON)
        d.text(s, x + Inches(0.3), Inches(1.88), Inches(1.45), Inches(1.3), [(a, {"bold": True, "size": 15}),
               (b, {"size": 11, "color": RGBColor(0xD6, 0xE4, 0xF5)})], color=WHITE, align=PP_ALIGN.CENTER,
               anchor=MSO_ANCHOR.MIDDLE, after=2)
    d.table(s, Inches(0.6), Inches(3.75), Inches(7.4), ["Rating", "Meaning"],
            [["Certain", "Directly visible and reproduced by both tools"],
             ["Likely", "Strongly supported interpretation of measured facts"],
             ["Inferred", "Plausible, beyond what the packets prove"]], col_w=[1.7, 5.7], size=14, row_h=0.5,
            rate_col=0)
    d.rect(s, Inches(8.4), Inches(3.75), Inches(4.3), Inches(2.0), LIGHT, shape=MSO_SHAPE.ROUNDED_RECTANGLE,
           radius=0.06)
    d.text(s, Inches(8.65), Inches(3.9), Inches(3.9), Inches(1.8), [
        ("Byte identity checked in every case", {"bold": True, "color": NAVY, "size": 15}),
        ("Σ frame.len − 14 × packets", {"size": 18, "color": BLUE, "bold": True}),
        ("= Σ ip.len = Zeek Σ ip_bytes", {"size": 18, "color": BLUE, "bold": True}),
        ("The only tool difference is the 14-byte Ethernet header.", {"size": 12, "color": GREY})], after=4)
    d.notes(s, "Six steps. The key idea is that every number is measured by Zeek and independently by TShark, "
               "and they must match exactly. Each conclusion then gets one rating; observation and interpretation "
               "are rated separately so a strong measurement never props up a weak claim.")

    # 6 ── results at a glance
    s = d.content("Four incidents at a glance", "Results")
    cards = [("01", "SSH sessions", "REAL", "3 completed sessions; auth heuristic F → T", "T1110.001*", "9 findings"),
             ("02", "SQL injection + exfil", "SYNTHETIC", "11 injections; 28,370 B CSV stolen, hash ×2",
              "T1190 · T1048.003", "11 findings"),
             ("03", "dnscat2 DNS tunnel", "REAL", "445/445 queries carry the dnscat signature", "T1071.004 · T1572",
              "11 findings"),
             ("04", "TLS C2 beaconing", "SYNTHETIC", "46 beacons, median 56.9 s; 86 KB upload", "T1071.001 · T1041",
              "10 findings")]
    for i, (num, name, prov, line, att, nf) in enumerate(cards):
        x = Inches(0.6 + i * 3.05)
        d.rect(s, x, Inches(1.7), Inches(2.85), Inches(4.9), LIGHT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.05)
        d.rect(s, x, Inches(1.7), Inches(2.85), Inches(0.12), BLUE)
        d.text(s, x + Inches(0.2), Inches(1.95), Inches(2.5), Inches(0.7), f"Case {num}", size=14, color=BLUE,
               bold=True)
        d.text(s, x + Inches(0.2), Inches(2.3), Inches(2.5), Inches(0.9), name, size=21, color=NAVY, bold=True,
               spacing=1.0)
        d.chip(s, x + Inches(0.2), Inches(3.25), prov, NAVY if prov == "REAL" else GREY, WHITE, size=10)
        d.text(s, x + Inches(0.2), Inches(3.75), Inches(2.5), Inches(1.4), line, size=14, color=INK)
        d.text(s, x + Inches(0.2), Inches(5.25), Inches(2.5), Inches(0.4), att, size=12, color=GREY, font="Consolas")
        d.text(s, x + Inches(0.2), Inches(5.75), Inches(2.5), Inches(0.5), nf, size=14, color=BLUE, bold=True)
    d.text(s, Inches(0.6), Inches(6.62), Inches(12), Inches(0.3), "* consistent with — not proven from encrypted "
           "traffic", size=11, color=GREY)
    d.notes(s, "One card per case. Note the provenance: cases one and three are real lab captures, two and four "
               "are synthetic. We'll go through each in turn.")

    # 7-10 ── cases
    case_slides = [
        ("Case 01 — SSH sessions on loopback", "Real capture",
         ROOT / "cases/case01_ssh_sessions/viz/case01_ssh_sessions_timeline.png",
         ["**3 completed SSH sessions** in 34.4 s: one short (0.12 s), two long (19.9 s, 14.2 s)",
          "Identical banners: `libssh_0.12.2` → `OpenSSH_10.6p1`",
          "Zeek auth heuristic: 0 / 5 / 5 attempts, success unset / **F** / **T**",
          "**No port scan, no burst** of short sessions"],
         [("F1.1 sessions & counts", "Certain"), ("F1.5 repeated auth exchanges", "Likely"),
          ("F1.7 successful login", "Likely"), ("F1.8 tool / commands", "Inferred")],
         "Three real SSH sessions. Banners are cleartext so they are Certain; the authentication outcome comes from "
         "Zeek's heuristic over encrypted packets, so it is only Likely. We explicitly found no brute-force burst."),
        ("Case 02 — SQL injection and data exfiltration", "Synthetic",
         ROOT / "cases/case02_web_sqli/viz/case02_web_sqli_timeline.png",
         ["Cleartext login `admin / password`",
          "**11 injections in 7 s** by a sqlmap user agent: schema, 5 password hashes",
          "`INTO OUTFILE` stages customers.csv in the web root",
          "**28,370 B CSV downloaded** — identical SHA-256 from Zeek and TShark"],
         [("F2.4 11 injections", "Certain"), ("F2.10 CSV exfiltrated", "Certain"), ("F2.8 sqlmap tool", "Likely"),
          ("F2.9 OUTFILE write", "Likely")],
         "A full attack chain in cleartext HTTP: login, injection, staging, exfiltration. The stolen file was carved "
         "by two tools with the same hash. The file write itself is Likely because we only see it being available "
         "thirty seconds later."),
        ("Case 03 — dnscat2 DNS tunnel", "Real capture",
         ROOT / "cases/case03_dns_tunnel/viz/case03_dns_tunnel_timeline.png",
         ["**445 / 445 queries** start with the `dnscat.` signature",
          "CNAME 164 · MX 150 · TXT 131 over one UDP flow (298.5 s)",
          "Polling rate **doubles 1.01 → 2.06 q/s** when a second session marker appears",
          "Payload encrypted — structure, size and timing only"],
         [("F3.1 dnscat2 identified", "Certain"), ("F3.7 encrypted payload", "Certain"),
          ("F3.10 two sessions", "Likely"), ("F3.8 interactive C2", "Inferred")],
         "A real dnscat2 capture. The signature in every query makes tool identity Certain. The rate doubling with "
         "a new session marker tells us two sessions were polling — Likely, since the content is encrypted."),
        ("Case 04 — Periodic TLS beaconing", "Synthetic",
         ROOT / "cases/case04_c2_beacon/viz/case04_c2_beacon_timeline.png",
         ["**46 attempts** to port 8443, **median 56.9 s** apart",
          "Primary C2 .50 fails twice → fail-over to **.51, same SNI**",
          "4.2 KB tasking-sized response, then a 2.3 KB upload",
          "**86,263 B upload** to the backup C2 at 14:31:37 UTC"],
         [("F4.1 46 attempts", "Certain"), ("F4.2b C2 beaconing", "Likely"), ("F4.5 fail-over", "Likely"),
          ("F4.7b exfiltration", "Inferred")],
         "Regular beaconing on a non-standard port, with fail-over to a backup IP using the same SNI. The 86 KB "
         "upload is a Certain measurement, but calling it exfiltration is Inferred because TLS hides the content."),
    ]
    for title, prov, img, pts, ratings, note in case_slides:
        s = d.content(title, prov)
        d.picture(s, img, Inches(0.6), Inches(1.6), w=Inches(7.3))
        d.text(s, Inches(8.25), Inches(1.6), Inches(4.5), Inches(3.2), pts, size=15, bullets=True, after=10)
        d.text(s, Inches(8.25), Inches(4.75), Inches(4.5), Inches(0.35), "KEY RATINGS", size=11, color=GREY,
               bold=True)
        for j, (lab, rt) in enumerate(ratings):
            y = Inches(5.12 + j * 0.42)
            d.chip(s, Inches(8.25), y, rt, *RATE[rt], w=Inches(1.15), size=11)
            d.text(s, Inches(9.5), y - Inches(0.02), Inches(3.3), Inches(0.35), lab, size=13)
        d.notes(s, note)

    # 11 ── validation
    s = d.content("Two independent tools, zero difference", "Validation")
    d.table(s, Inches(0.6), Inches(1.7), Inches(8.2), ["Case", "Flows", "Packets", "IP bytes", "Status"],
            [["01", "3 / 3", "107 / 107", "15,916 / 15,916", "CONFIRMED"],
             ["02", "3 / 3", "203 / 203", "105,459 / 105,459", "CONFIRMED"],
             ["03", "1 / 1", "890 / 890", "104,305 / 104,305", "CONFIRMED"],
             ["04", "52 / 52", "2,032 / 2,032", "849,392 / 849,392", "CONFIRMED"]],
            col_w=[1.0, 1.4, 1.9, 2.4, 1.5], size=15, row_h=0.55, right=(1, 2, 3))
    d.text(s, Inches(0.6), Inches(4.75), Inches(8.2), Inches(1.6), [
        "Values shown as **Zeek / TShark**. Independent nfdump NetFlow records reconcile exactly as well.",
        "Explained differences only: 14 B Ethernet header per frame, MIME sniffing vs Content-Type, "
        "boolean flag formats."], size=14, color=GREY, after=8)
    d.rect(s, Inches(9.2), Inches(1.7), Inches(3.5), Inches(4.4), NAVY, shape=MSO_SHAPE.ROUNDED_RECTANGLE,
           radius=0.06)
    d.text(s, Inches(9.2), Inches(2.3), Inches(3.5), Inches(1.4), "Δ = 0", size=66, color=WHITE, bold=True,
           align=PP_ALIGN.CENTER)
    d.text(s, Inches(9.45), Inches(3.9), Inches(3.0), Inches(1.8),
           "on flows, packets and IP bytes in all four cases", size=17, color=RGBColor(0xB8, 0xC7, 0xDA),
           align=PP_ALIGN.CENTER)
    d.notes(s, "Every count matches exactly between Zeek and TShark. This is what lets us call the measurements "
               "Certain.")

    # 12 ── confidence
    s = d.content("Honest confidence: 21 Certain · 15 Likely · 5 Inferred", "Confidence")
    d.picture(s, FIG / "pro" / "fig_confidence.png", Inches(0.6), Inches(1.65), w=Inches(8.4))
    d.text(s, Inches(9.35), Inches(1.75), Inches(3.4), Inches(4.8), [
        ("What the network cannot prove", {"bold": True, "color": NAVY, "size": 17}),
        "Encrypted content (SSH, dnscat2, TLS)", "Credential validity and host effects",
        "Tool identity beyond banners and user agents", "Purpose of an upload",
        ("Those stay Likely or Inferred — even when expected.", {"color": BLUE, "bold": True})],
        size=14, after=9)
    d.notes(s, "Most measurements are Certain. Interpretations that depend on heuristics or encrypted content are "
               "Likely or Inferred, and we kept them there.")

    # 13 ── section real-time
    s = d.section("04", "Real-time monitoring", "From after-the-fact analysis to detection while the attack runs")
    d.notes(s, "Now the second half: making the project work in real time.")

    # 14 ── architecture
    s = d.content("Architecture: real-time path feeds the forensic path", "Real-time system")
    d.picture(s, FIG / "pro" / "fig_architecture.png", Inches(0.97), Inches(1.5), w=Inches(11.4), border=False)
    d.text(s, Inches(0.6), Inches(6.45), Inches(12.1), Inches(0.5),
           "One command: `./realtime.sh demo` · live interface, paced replay or instant replay — identical alerts, "
           "because rules use packet time", size=14, color=GREY)
    d.notes(s, "tshark streams dissected packets into our detection engine while dumpcap keeps a sealed ring "
               "buffer. Alerts flow to the dashboard and the incident report. Sealed evidence can be handed to the "
               "full offline pipeline with one command.")

    # 15 ── rules
    s = d.content("14 detection rules mapped to MITRE ATT&CK", "Detection engine")
    rules = [("NET-001", "Port scan", "≥15 ports / 30 s", "HIGH"), ("SSH-001", "Repeated SSH", "≥3 / 120 s", "MEDIUM"),
             ("SSH-002", "SSH brute force", "≥10 / 120 s", "HIGH"), ("SSH-003", "Scripted client", "library banner", "LOW"),
             ("WEB-001", "SQL injection", "SQLi syntax in URI", "HIGH"), ("WEB-002", "Attack-tool UA", "sqlmap, nikto…", "MEDIUM"),
             ("WEB-003", "OUTFILE staging", "INTO OUTFILE", "CRITICAL"), ("WEB-004", "Exfil after SQLi", "file to injector", "CRITICAL"),
             ("WEB-005", "Cleartext creds", "password form", "MEDIUM"), ("DNS-001", "dnscat2", "dnscat. label", "CRITICAL"),
             ("DNS-002", "DNS tunnel", "long/high entropy", "HIGH"), ("C2-001", "Beaconing", "CV ≤ 0.35, ≥5 conns", "HIGH"),
             ("C2-002", "SNI rotation", "1 SNI, ≥2 IPs", "MEDIUM"), ("C2-003", "Upload to C2", "≥50 KB to beacon", "CRITICAL")]
    for i, (rid, name, logic, sev) in enumerate(rules):
        col, row = i % 4, i // 4
        x, y = Inches(0.6 + col * 3.05), Inches(1.65 + row * 1.28)
        d.rect(s, x, y, Inches(2.88), Inches(1.12), LIGHT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
        d.text(s, x + Inches(0.15), y + Inches(0.1), Inches(1.4), Inches(0.35), rid, size=12, color=BLUE, bold=True,
               font="Consolas")
        d.chip(s, x + Inches(1.6), y + Inches(0.1), sev, *SEV[sev], w=Inches(1.13), size=9)
        d.text(s, x + Inches(0.15), y + Inches(0.42), Inches(2.6), Inches(0.35), name, size=15, color=NAVY,
               bold=True)
        d.text(s, x + Inches(0.15), y + Inches(0.75), Inches(2.6), Inches(0.3), logic, size=11, color=GREY)
    d.text(s, Inches(6.75), Inches(5.55), Inches(6), Inches(1.2), [
        ("Stateful, per packet", {"bold": True, "color": NAVY}),
        "Repeated hits fold into one alert with a counter; all thresholds are command-line options."],
        size=13, after=3)
    d.notes(s, "Fourteen rules: one per technique in our four cases, plus a port-scan rule. Each maps to ATT&CK. "
               "Beacon detection drops outlier intervals so one missed beacon doesn't hide the pattern, and "
               "standard ports need more evidence, which avoids flagging ordinary HTTPS.")

    # 16 ── dashboard
    s = d.content("Live dashboard", "Real-time system")
    d.picture(s, FIG / "realtime" / "dashboard_mid_attack.png", Inches(0.6), Inches(1.5), h=Inches(5.35))
    d.text(s, Inches(9.45), Inches(1.6), Inches(3.3), Inches(5.2), [
        ("Updated every second", {"bold": True, "color": NAVY, "size": 16}),
        "Packets, volume, rate", "Protocol mix and top talkers", "Alerts by severity with ATT&CK IDs",
        "Click an alert → packet-level evidence", "Rule status: armed / fired", "Sealed segments + custody log",
        "Download incident report & CSV"], size=13, bullets=False, after=8)
    d.notes(s, "This is the real dashboard mid-attack. SQL injection and DNS tunnel alerts are already live, while "
               "the C2 rules are still armed because beaconing hasn't started yet.")

    # 17 ── live demo results
    s = d.content("Live demo: every attack caught while still running", "Results")
    d.picture(s, FIG / "pro" / "fig_live_timeline.png", Inches(0.6), Inches(1.55), w=Inches(8.0), border=False)
    kpi(d, s, Inches(8.95), Inches(1.6), Inches(1.85), f"{demo['packets']:,}", "packets", h=Inches(1.15))
    kpi(d, s, Inches(10.95), Inches(1.6), Inches(1.8), f"{demo['alert_total']}", "alerts", h=Inches(1.15))
    d.table(s, Inches(8.95), Inches(2.95), Inches(3.8), ["Scenario", "1st alert"],
            [[r["scenario"], f"{r['to_first']} s"] for r in lat], col_w=[2.5, 1.3], size=12, row_h=0.4, right=(1,))
    d.text(s, Inches(8.95), Inches(5.5), Inches(3.8), Inches(1.3), [
        "All **14 / 14 rules** fired; **0 alerts** in the benign phase.",
        "Engine delay ≤ **0.25 s** per alert."], size=13, after=4)
    d.notes(s, "During the live demo every attack was detected while it was still running: the port scan in 0.4 "
               "seconds, SQL injection in under a second, and beaconing in 9.4 seconds, because periodicity needs "
               "five connections. Nothing fired during benign browsing.")

    # 18 ── real-time validation
    s = d.content("The live engine agrees with the forensic findings", "Validation")
    d.table(s, Inches(0.6), Inches(1.7), Inches(7.6), ["Sealed case replayed", "Rules fired", "Result"],
            [["Case 01 — SSH", "SSH-001, SSH-003", "PASS"], ["Case 02 — SQLi", "WEB-001 … WEB-005", "PASS"],
             ["Case 03 — DNS", "DNS-001, DNS-002", "PASS"], ["Case 04 — C2", "C2-001, C2-002, C2-003", "PASS"]],
            col_w=[2.6, 3.6, 1.4], size=15, row_h=0.55)
    d.text(s, Inches(0.6), Inches(4.75), Inches(7.6), Inches(1.9), [
        "**Case 01** raises *repeated sessions* but **not** brute force — matching finding F1.9.",
        "**Case 04** flags both C2 IPs, the shared SNI and the 86 KB upload — but **not** the benign HTTPS "
        "sessions (F4.8).", "Replaying the live capture reproduces all 15 alerts exactly."], size=14, after=8)
    d.rect(s, Inches(8.7), Inches(1.7), Inches(4.0), Inches(4.4), NAVY, shape=MSO_SHAPE.ROUNDED_RECTANGLE,
           radius=0.06)
    d.text(s, Inches(8.7), Inches(2.35), Inches(4.0), Inches(1.4), "4 / 4", size=66, color=WHITE, bold=True,
           align=PP_ALIGN.CENTER)
    d.text(s, Inches(8.95), Inches(3.95), Inches(3.5), Inches(1.6), "sealed cases detected correctly by "
           "`./realtime.sh test`", size=17, color=RGBColor(0xB8, 0xC7, 0xDA), align=PP_ALIGN.CENTER)
    d.notes(s, "We validated the live engine against the sealed evidence. Importantly it agrees with our careful "
               "offline conclusions, including the negative ones: no brute force in Case 01, no alert on the benign "
               "HTTPS in Case 04.")

    # 19 ── limits & recommendations
    s = d.content("Limitations and recommendations", "Lessons")
    d.text(s, Inches(0.6), Inches(1.6), Inches(5.8), Inches(0.4), "LIMITATIONS", size=13, color=AMBER, bold=True)
    d.text(s, Inches(0.6), Inches(2.0), Inches(5.8), Inches(4.6), [
        "Encrypted payloads hide content and purpose",
        "Loopback and synthetic data; live demo is a lab exercise",
        "No host evidence (EDR, auth logs)",
        "Signature and threshold rules can be evaded; tune per network",
        "Single sensor; high-rate links need a dedicated probe"], size=15, bullets=True, after=10)
    d.text(s, Inches(6.9), Inches(1.6), Inches(5.8), Inches(0.4), "RECOMMENDATIONS", size=13, color=BLUE, bold=True)
    d.text(s, Inches(6.9), Inches(2.0), Inches(5.8), Inches(4.6), [
        "Parameterised queries; DB account without FILE privilege",
        "HTTPS only; key-only SSH with rate limiting",
        "Force internal DNS; alert on long / TXT-heavy queries",
        "Egress filtering on non-standard ports; SNI/JA3 reputation",
        "Deploy the monitor on a SPAN/TAP with ring-buffer retention",
        "Correlate with endpoint telemetry to move Likely → Certain"], size=15, bullets=True, after=10)
    d.notes(s, "The limits are mostly encryption and the lab nature of the data. The recommendations map directly "
               "to each case, plus operational deployment of the monitor.")

    # 20 ── conclusion
    s = d.prs.slides.add_slide(d.blank)
    d.n += 1
    d.rect(s, 0, 0, W, H, NAVY)
    d.text(s, Inches(0.9), Inches(0.8), Inches(11), Inches(0.5), "KEY TAKEAWAYS", size=14, color=SKY, bold=True)
    takeaways = [("Reconstructed", "4 incidents entirely from packet evidence"),
                 ("Proven twice", "Zeek and TShark agree exactly: Δ = 0"),
                 ("Rated honestly", "21 Certain · 15 Likely · 5 Inferred"),
                 ("Detected live", "14 rules, every attack caught within seconds"),
                 ("Evidence-grade", "sealed, hashed and logged automatically")]
    for i, (a, b) in enumerate(takeaways):
        y = Inches(1.5 + i * 0.95)
        d.rect(s, Inches(0.9), y + Inches(0.12), Inches(0.12), Inches(0.55), SKY)
        d.text(s, Inches(1.25), y, Inches(3.6), Inches(0.8), a, size=26, color=WHITE, bold=True)
        d.text(s, Inches(4.9), y + Inches(0.07), Inches(7.6), Inches(0.8), b, size=20,
               color=RGBColor(0xB8, 0xC7, 0xDA))
    d.text(s, Inches(0.9), Inches(6.45), Inches(11.5), Inches(0.6),
           "Questions?   ·   Live demo:  ./realtime.sh demo   →   http://127.0.0.1:5000", size=18, color=WHITE,
           bold=True)
    d.notes(s, "To summarise: four incidents reconstructed, every number proven twice, conclusions rated honestly, "
               "and a real-time system that catches the same attacks live with evidence-grade handling. "
               "We can run the live demo now.")

    out = REP / "Project09_Presentation.pptx"
    d.prs.save(out)
    print("wrote", out.relative_to(ROOT), f"({d.n} slides)")


if __name__ == "__main__":
    build()
