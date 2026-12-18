#!/usr/bin/env python3
"""Build the professional forensic report: report/Project09_Forensic_Report.docx

  python3 tools/deliverables/build_report.py

All numbers come from the sealed case analysis (report/FINAL_REPORT.md,
report/confidence_matrix.md, cases/*/report/verify_counts.md) and from the
recorded real-time demo (report/realtime_demo/). Figures: tools/deliverables/make_figures.py.
"""
import json
import re
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[2]
REP = ROOT / "report"
FIG = REP / "figures"
NAVY = RGBColor(0x0F, 0x2A, 0x4A)
BLUE = RGBColor(0x1B, 0x64, 0xBE)
GREY = RGBColor(0x5F, 0x63, 0x68)
INK = RGBColor(0x1F, 0x1F, 0x1F)
FONT = "Calibri"
TODAY = date(2026, 12, 18)

SEV_FILL = {"CRITICAL": "DC3C3D", "HIGH": "F18A59", "MEDIUM": "FBB315", "LOW": "338CED"}
RATING_FILL = {"Certain": "0F4A96", "Likely": "257DE0", "Inferred": "84B9F3"}


# ------------------------------------------------------------------ helpers

def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def cell_margins(table, top=60, bottom=60, left=90, right=90):
    tblPr = table._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for k, v in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        el = OxmlElement(f"w:{k}")
        el.set(qn("w:w"), str(v))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tblPr.append(mar)


def borders(table, color="D0D5DD", sz=4, inside=True):
    tblPr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    edges = ["top", "left", "bottom", "right"] + (["insideH", "insideV"] if inside else [])
    for e in edges:
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:color"), color)
        b.append(el)
    tblPr.append(b)


def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    trPr.append(el)


def no_split(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:cantSplit")
    el.set(qn("w:val"), "true")
    trPr.append(el)


def rich(par, text, size=None, color=None, bold_all=False, mono_ticks=True):
    """Add text with **bold** and `code` spans."""
    parts = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for p in parts:
        if not p:
            continue
        if p.startswith("**") and p.endswith("**"):
            r = par.add_run(p[2:-2])
            r.bold = True
        elif p.startswith("`") and p.endswith("`") and mono_ticks:
            r = par.add_run(p[1:-1])
            r.font.name = "Consolas"
            r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
            r.font.color.rgb = RGBColor(0x1B, 0x3A, 0x6B)
        else:
            r = par.add_run(p)
        if bold_all:
            r.bold = True
        if size:
            r.font.size = Pt(size)
        if color is not None:
            r.font.color.rgb = color
    return par


def field(par, instr):
    r = par.add_run()
    f1 = OxmlElement("w:fldChar")
    f1.set(qn("w:fldCharType"), "begin")
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = instr
    f2 = OxmlElement("w:fldChar")
    f2.set(qn("w:fldCharType"), "separate")
    t = OxmlElement("w:t")
    t.text = "Right-click → Update field" if "TOC" in instr else "1"
    f3 = OxmlElement("w:fldChar")
    f3.set(qn("w:fldCharType"), "end")
    for el in (f1, it, f2, t, f3):
        r._r.append(el)


class Report:
    def __init__(self):
        self.d = Document()
        self.fig_n = 0
        self.tab_n = 0
        self._styles()

    # -------------------------------------------------------------- styles
    def _styles(self):
        st = self.d.styles
        normal = st["Normal"]
        normal.font.name = FONT
        normal.font.size = Pt(10.5)
        normal.font.color.rgb = INK
        normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        pf = normal.paragraph_format
        pf.space_after = Pt(6)
        pf.line_spacing = 1.15
        for lvl, size, color, before in ((1, 18, NAVY, 18), (2, 13.5, BLUE, 14), (3, 11.5, NAVY, 10)):
            h = st[f"Heading {lvl}"]
            h.font.name = FONT
            h.font.size = Pt(size)
            h.font.bold = True
            h.font.color.rgb = color
            h.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
            rf = h.element.rPr.rFonts
            for a in ("w:ascii", "w:hAnsi", "w:cs"):
                rf.set(qn(a), FONT)
            h.paragraph_format.space_before = Pt(before)
            h.paragraph_format.space_after = Pt(6)
            h.paragraph_format.keep_with_next = True
        cap = st["Caption"]
        cap.font.name = FONT
        cap.font.size = Pt(9)
        cap.font.italic = True
        cap.font.color.rgb = GREY
        for name in ("List Bullet", "List Number"):
            st[name].font.name = FONT
            st[name].font.size = Pt(10.5)
            st[name].paragraph_format.space_after = Pt(3)
        sec = self.d.sections[0]
        sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
        sec.left_margin = sec.right_margin = Cm(2.2)
        sec.top_margin, sec.bottom_margin = Cm(2.2), Cm(2.0)

    # -------------------------------------------------------------- blocks
    def h(self, text, lvl=1):
        return self.d.add_heading(text, lvl)

    def p(self, text, size=None, color=None, align=None, after=None, italic=False):
        par = self.d.add_paragraph()
        rich(par, text, size, color)
        if italic:
            for r in par.runs:
                r.italic = True
        if align:
            par.alignment = align
        if after is not None:
            par.paragraph_format.space_after = Pt(after)
        return par

    def bullets(self, items, style="List Bullet"):
        for it in items:
            par = self.d.add_paragraph(style=style)
            rich(par, it)

    def callout(self, title, text, fill="EAF2FC", bar="1B64BE"):
        t = self.d.add_table(rows=1, cols=1)
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        c = t.cell(0, 0)
        shade(c, fill)
        tcPr = c._tc.get_or_add_tcPr()
        tb = OxmlElement("w:tcBorders")
        left = OxmlElement("w:left")
        left.set(qn("w:val"), "single")
        left.set(qn("w:sz"), "24")
        left.set(qn("w:color"), bar)
        tb.append(left)
        tcPr.append(tb)
        cell_margins(t, 100, 100, 180, 140)
        par = c.paragraphs[0]
        r = par.add_run(title)
        r.bold = True
        r.font.color.rgb = NAVY
        for line in text if isinstance(text, list) else [text]:
            q = c.add_paragraph()
            q.paragraph_format.space_after = Pt(2)
            rich(q, line, size=10)
        self.d.add_paragraph().paragraph_format.space_after = Pt(2)

    def table(self, header, rows, widths=None, caption=None, font=9, sev_col=None, rating_col=None,
              zebra=True, align_right=()):
        if caption:
            self.tab_n += 1
            cp = self.d.add_paragraph(style="Caption")
            rich(cp, f"**Table {self.tab_n}.** {caption}")
            cp.paragraph_format.keep_with_next = True
            for r in cp.runs:
                r.italic = False
        t = self.d.add_table(rows=1, cols=len(header))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        borders(t)
        cell_margins(t)
        hdr = t.rows[0]
        repeat_header(hdr)
        for i, txt in enumerate(header):
            c = hdr.cells[i]
            shade(c, "0F2A4A")
            par = c.paragraphs[0]
            r = par.add_run(txt)
            r.bold = True
            r.font.size = Pt(font)
            r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
            if i in align_right:
                par.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        for ri, row in enumerate(rows):
            cells = t.add_row().cells
            no_split(t.rows[-1])
            for i, txt in enumerate(row):
                c = cells[i]
                c.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
                par = c.paragraphs[0]
                par.paragraph_format.space_after = Pt(0)
                txt = str(txt)
                if sev_col is not None and i == sev_col and txt.upper() in SEV_FILL:
                    shade(c, SEV_FILL[txt.upper()])
                    r = par.add_run(txt.upper())
                    r.bold = True
                    r.font.size = Pt(font - 0.5)
                    dark = txt.upper() in ("HIGH", "MEDIUM")
                    r.font.color.rgb = RGBColor(0x0B, 0x0B, 0x0B) if dark else RGBColor(0xFF, 0xFF, 0xFF)
                    continue
                if rating_col is not None and i == rating_col and txt in RATING_FILL:
                    shade(c, RATING_FILL[txt])
                    r = par.add_run(txt)
                    r.bold = True
                    r.font.size = Pt(font - 0.5)
                    r.font.color.rgb = RGBColor(0x0B, 0x0B, 0x0B) if txt == "Inferred" else RGBColor(0xFF, 0xFF, 0xFF)
                    continue
                if zebra and ri % 2 == 1:
                    shade(c, "F4F6F9")
                rich(par, txt, size=font)
                if i in align_right:
                    par.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        if widths:
            for row in t.rows:
                for i, w in enumerate(widths):
                    row.cells[i].width = Cm(w)
        sp = self.d.add_paragraph()
        sp.paragraph_format.space_after = Pt(4)
        return t

    def figure(self, path, caption, width=16.5):
        self.fig_n += 1
        par = self.d.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.keep_with_next = True
        par.add_run().add_picture(str(path), width=Cm(width))
        cp = self.d.add_paragraph(style="Caption")
        cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        rich(cp, f"**Figure {self.fig_n}.** {caption}")

    def page_break(self):
        self.d.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # -------------------------------------------------------------- header/footer
    def header_footer(self):
        sec = self.d.sections[0]
        sec.different_first_page_header_footer = True
        hp = sec.header.paragraphs[0]
        hp.text = ""
        r = hp.add_run("Project 09 — Network Session Reconstruction  |  Forensic Report v2.0")
        r.font.size = Pt(8.5)
        r.font.color.rgb = GREY
        hp.add_run("\t\t")
        r2 = hp.add_run("TLP:AMBER — Academic lab exercise")
        r2.font.size = Pt(8.5)
        r2.bold = True
        r2.font.color.rgb = RGBColor(0xB4, 0x5F, 0x06)
        fp = sec.footer.paragraphs[0]
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = fp.add_run("Page ")
        r.font.size = Pt(8.5)
        r.font.color.rgb = GREY
        field(fp, "PAGE")
        r = fp.add_run(" of ")
        r.font.size = Pt(8.5)
        r.font.color.rgb = GREY
        field(fp, "NUMPAGES")

    def save(self, path):
        # Ask Word to refresh the TOC and page fields when the document is opened.
        settings = self.d.settings.element
        upd = OxmlElement("w:updateFields")
        upd.set(qn("w:val"), "true")
        settings.append(upd)
        self.d.save(path)


# ------------------------------------------------------------------ content

def load_demo():
    demo = REP / "realtime_demo"
    s = json.loads((demo / "summary.json").read_text())
    lat = json.loads((FIG / "pro" / "live_latency.json").read_text())
    return s, lat


def pcap_packets(path):
    import subprocess
    out = subprocess.run(["capinfos", "-c", "-M", str(path)], capture_output=True, text=True).stdout
    return int(re.search(r"Number of packets:\s+(\d+)", out).group(1))


def build():
    R = Report()
    d = R.d
    s, lat = load_demo()
    demo_sha = (REP / "realtime_demo" / "evidence" / "session_merged.pcap.sha256").read_text().split()[0]
    demo_pkts = pcap_packets(REP / "realtime_demo" / "evidence" / "session_merged.pcap")

    # ============================================================ cover
    for _ in range(3):
        d.add_paragraph()
    p = R.p("DIGITAL FORENSICS · PROJECT 09", size=11, color=BLUE)
    p.runs[0].bold = True
    t = d.add_paragraph()
    r = t.add_run("Network Session Reconstruction\n& Real-Time Intrusion Detection")
    r.bold = True
    r.font.size = Pt(28)
    r.font.color.rgb = NAVY
    R.p("Forensic investigation report — four reconstructed incidents and a live monitoring capability",
        size=13, color=GREY, after=24)
    bar = d.add_table(rows=1, cols=1)
    shade(bar.cell(0, 0), "1B64BE")
    bar.cell(0, 0).paragraphs[0].add_run(" ").font.size = Pt(2)
    d.add_paragraph()
    meta = [("Document", "Forensic Report, version 2.0 (supersedes FINAL_REPORT v1.2)"),
            ("Date", TODAY.strftime("%d %B %Y")),
            ("Classification", "TLP:AMBER — academic lab exercise; synthetic and loopback data only"),
            ("Evidence", "4 sealed case pcaps + 1 sealed live-capture session (SHA-256 verified)"),
            ("Prepared by", "Michael Akram · Yousef Basem · Mahgoub Hany · Mohamed Mohamed Fawzy · "
                            "Yasser Yasser Mahmmoud")]
    mt = d.add_table(rows=0, cols=2)
    cell_margins(mt, 50, 50, 0, 80)
    for k, v in meta:
        c = mt.add_row().cells
        c[0].width, c[1].width = Cm(3.6), Cm(12.8)
        rk = c[0].paragraphs[0].add_run(k.upper())
        rk.bold = True
        rk.font.size = Pt(9)
        rk.font.color.rgb = GREY
        rich(c[1].paragraphs[0], v, size=10.5)
    for _ in range(6):
        d.add_paragraph()
    R.p("Tools: Zeek 9.0.1 · TShark/dumpcap 4.6.9 · tcpdump 4.99.6 · nfdump · Python 3.14 (Flask, pandas, "
        "matplotlib) · Kali Linux", size=9, color=GREY)
    R.page_break()

    # ============================================================ document control + TOC
    R.h("Document control", 1)
    R.table(["Version", "Date", "Change", "Owner"], [
        ["1.0", "2026-11-18", "Initial four-case reconstruction (Markdown/PDF)", "Report team"],
        ["1.2", "2026-11-18", "Re-audit: real captures for Cases 01/03, split ratings, nfdump reconciliation",
         "Report team"],
        ["2.0", TODAY.isoformat(), "Real-time monitoring system, live demo evidence, professional report and deck",
         "Report team"]], widths=[1.8, 2.6, 9.4, 2.8], caption="Revision history")
    R.table(["Role", "Responsibility", "Assigned to"], [
        ["Evidence custody & presentation", "Custody log, sealing, capinfos, pcap notes, presentation",
         "Michael Akram"],
        ["Zeek analysis & cross-tool verification", "Zeek logs, tshark/tcpdump outputs, reconciliation",
         "Yousef Basem"],
        ["Timeline & visualisation", "Timeline builder, charts, flow diagrams", "Mahgoub Hany"],
        ["Confidence ratings & methodology", "Confidence matrix, rating rubric, methodology", "Mohamed Mohamed Fawzy"],
        ["Report writing & data provenance", "Case reports, this document, provenance, appendices",
         "Yasser Yasser Mahmmoud"]], widths=[4.8, 7.4, 4.4], caption="Team roles")
    R.h("Contents", 1)
    tp = d.add_paragraph()
    field(tp, 'TOC \\o "1-2" \\h \\z \\u')
    R.p("Word offers to update the table of contents when the file is opened — choose **Yes**. "
        "(Or right-click the table → Update Field.)", size=9, color=GREY)
    R.page_break()

    # ============================================================ 1 executive summary
    R.h("1. Executive summary", 1)
    R.p("This report presents the forensic reconstruction of four network incidents from sealed packet captures "
        "and introduces a **real-time monitoring capability** that detects the same attack techniques while "
        "traffic is still flowing. Every quantitative claim was measured by two independent tools (Zeek and "
        "TShark) and reconciled exactly; every conclusion carries one confidence rating "
        "(Certain, Likely or Inferred).")
    R.table(["Case", "Provenance", "Incident", "Key conclusion", "ATT&CK"], [
        ["01", "**Real** loopback capture", "SSH sessions with repeated authentication",
         "3 completed SSH sessions; Zeek auth heuristic F then T", "T1110.001 (consistent with)"],
        ["02", "Synthetic (Scapy)", "SQL injection → database dump exfiltration",
         "11 injections; customers.csv (28,370 B) exfiltrated, identical hash from 2 tools", "T1190, T1048.003"],
        ["03", "**Real** loopback capture", "dnscat2 DNS tunnel",
         "445/445 queries carry the dnscat signature; payload encrypted", "T1071.004, T1572"],
        ["04", "Synthetic (Scapy)", "Periodic TLS C2 beaconing on 8443",
         "46 attempts, median 56.9 s; 86,263 B upload to the backup C2 IP", "T1071.001, T1008, T1041"]],
        widths=[1.1, 3.0, 3.8, 6.0, 2.7], caption="Incidents at a glance", font=8.5)
    R.h("Key results", 3)
    R.bullets([
        "**All four Zeek ↔ TShark reconciliations are CONFIRMED** with zero delta on flows, packets and IP bytes.",
        "**41 findings**: 21 Certain, 15 Likely, 5 Inferred — observation and interpretation are rated separately.",
        f"**Real-time monitor**: 14 detection rules, a live web dashboard, automatic evidence sealing and incident "
        f"reporting. In the recorded live demo it raised **{s['alert_total']} alerts covering all 14 rules** from "
        f"{s['packets']:,} packets, with no false positive on the benign traffic.",
        "**Every attack was detected while still in progress** — between 0.4 s (port scan) and 9.4 s "
        "(C2 beaconing, which needs five connections to establish periodicity) after it started. "
        "Engine processing delay never exceeded 0.25 s per alert.",
        "**Replaying the four sealed case pcaps through the live engine reproduces the expected detections "
        "4/4 (PASS)**, so the real-time rules are validated against the court-grade offline findings.",
    ])
    R.callout("Honesty statement", [
        "Cases 01 and 03 are **real lab captures on loopback**; Cases 02 and 04 are **synthetic Scapy "
        "reconstructions**. The live demo is a loopback lab exercise. None of this is traffic from a real victim.",
        "The analysis was manual-guided, not blind. Real-time alerts are triage leads: they are confirmed by the "
        "offline pipeline before they are reported as findings."], fill="FFF6E5", bar="B45F06")

    # ============================================================ 2 scope
    R.h("2. Scope, objectives and evidence", 1)
    R.h("2.1 Objectives", 2)
    R.bullets([
        "Reconstruct each network session from the packet capture alone: who talked to whom, when, how much, "
        "and with what technique.",
        "Prove each measurement twice with independent tools and document every discrepancy.",
        "Rate the confidence of every conclusion and state what the network evidence cannot show.",
        "Extend the project from after-the-fact analysis to **real-time detection**, with the same evidence "
        "integrity guarantees (hashing, read-only storage, custody log).",
    ])
    R.h("2.2 Evidence inventory", 2)
    R.table(["Item", "Description", "Packets", "SHA-256"], [
        ["case01.pcap", "Real loopback SSH capture (tcpdump on lo)", "107",
         "`771e90d78db4d11cfda58d345b490f612986c06c4e72627252f2c916de280c99`"],
        ["case02.pcap", "Synthetic SQLi + HTTP exfiltration", "203",
         "`e7980e5a135355fe2535a7df9bebb7dfbf73805edafd51a011a3e0fa3d5823c9`"],
        ["case03.pcap", "Real loopback dnscat2 capture", "890",
         "`e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb`"],
        ["case04.pcap", "Synthetic TLS beaconing", "2,032",
         "`eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675`"],
        ["session_merged.pcap", "Live real-time demo capture (dumpcap on lo, 2026-12-18)", f"{demo_pkts:,}",
         f"`{demo_sha}`"]],
        widths=[3.0, 5.2, 1.6, 6.8], caption="Sealed evidence (verify with `sha256sum -c`)", font=8,
        align_right=(2,))
    R.h("2.3 Evidence handling and chain of custody", 2)
    R.p("Each capture was hashed with SHA-256 at acquisition, stored read-only (`chmod 444`) with a `.sha256` "
        "sidecar, and re-verified before every analysis run (`tools/run_zeek.sh` refuses to run on a hash "
        "mismatch). The project custody log (`custody/custody_log.csv`, 18 entries) records acquisition, "
        "the replacement of two superseded synthetic captures by real ones, and every analysis session. The "
        "real-time monitor applies the same rules automatically: each 60-second capture segment is hashed, "
        "made read-only and written to a per-session custody log the moment it closes.")

    # ============================================================ 3 methodology
    R.h("3. Methodology", 1)
    R.h("3.1 Environment", 2)
    R.table(["Component", "Version / value"], [
        ["Operating system", "Kali Linux (analysis account `kali`)"], ["Zeek", "9.0.1"],
        ["TShark / dumpcap / capinfos", "4.6.9"], ["tcpdump", "4.99.6"], ["nfdump / nfpcapd", "1.7.x"],
        ["Python", "3.14.7 — pandas 2.3.3, matplotlib 3.10.9, numpy 2.4.6, Flask, paramiko"],
        ["Time zone", "All times UTC (`export TZ=UTC`)"]], widths=[5, 11.6], caption="Analysis environment")
    R.h("3.2 Offline forensic pipeline", 2)
    R.bullets([
        "**Seal** — hash the pcap, store read-only, log custody.",
        "**Zeek** — produce conn, ssh, http, dns, ssl, files and software logs (TSV + JSON).",
        "**Independent measurement** — TShark and tcpdump recompute flows, packets and bytes; nfpcapd/nfdump "
        "produces independent NetFlow records.",
        "**Reconcile** — flows, packets and IP bytes must match exactly; the identity "
        "Σ frame.len − 14 × packets = Σ ip.len is checked in every case.",
        "**Timeline & visualisation** — evidence-referenced timeline CSVs and 220-dpi charts from Zeek JSON.",
        "**Rate** — each finding receives exactly one rating; mixed statements are split.",
    ], style="List Number")
    R.h("3.3 Confidence rating rubric", 2)
    R.table(["Rating", "Meaning", "Typical evidence"], [
        ["Certain", "Directly visible in the artifacts and reproduced by both tools", "Counts, hashes, cleartext fields"],
        ["Likely", "Strongly supported interpretation of measured facts", "Heuristics, timing, sequence"],
        ["Inferred", "Plausible, but beyond what the network evidence proves", "Intent, encrypted content, purpose"]],
        widths=[2.4, 7.4, 6.8], caption="Rating definitions (full rubric: `report/methodology.md` §5)", rating_col=0)
    R.figure(FIG / "pro" / "fig_confidence.png",
             "Distribution of confidence ratings per case. Darker blue indicates stronger evidence.")

    # ============================================================ 4 real-time system
    R.h("4. Real-time monitoring system", 1)
    R.p("The original pipeline answers *what happened* hours after the fact. The real-time system answers "
        "*what is happening now*. It reuses the project's dissectors and evidence rules, and adds a streaming "
        "detection engine, a live dashboard and automatic incident reporting (`tools/realtime/`).")
    R.figure(FIG / "pro" / "fig_architecture.png",
             "Architecture: the real-time path (top) feeds sealed evidence into the offline forensic path (bottom).")
    R.h("4.1 Components", 2)
    R.table(["Component", "File", "Function"], [
        ["Capture & replay", "`monitor.py`", "Streams packets from a live interface (`tshark -l`) or replays a "
         "pcap at real or accelerated speed"],
        ["Evidence keeper", "`monitor.py`", "dumpcap ring buffer (60 s segments); each closed segment is "
         "SHA-256 hashed, made read-only and logged; segments are merged into a classic pcap at stop"],
        ["Detection engine", "`detectors.py`", "14 stateful rules evaluated per packet using packet timestamps; "
         "repeated hits fold into one alert with a hit counter"],
        ["Dashboard", "`dashboard.html`", "Flask + Server-Sent Events, 1 s refresh: KPIs, packet rate, "
         "protocols, alert feed with evidence, rule status, custody"],
        ["Incident report", "`monitor.py`", "Markdown report, alerts CSV/JSONL, summary JSON, custody CSV"],
        ["Attack simulator", "`attack_sim.py`", "Loopback-only lab services and attack traffic for "
         "demonstration and testing"],
        ["Regression test", "`selftest.py`", "Replays the four sealed cases and checks expected rules (PASS/FAIL)"]],
        widths=[3.2, 3.0, 10.4], caption="Real-time system components", font=8.5)
    R.h("4.2 Detection rules", 2)
    R.table(["Rule", "Detection", "Logic (default threshold)", "Severity", "ATT&CK"], [
        ["NET-001", "TCP port scan", "SYNs to ≥ 15 distinct ports from one source in 30 s", "HIGH", "T1046"],
        ["SSH-001", "Repeated SSH sessions", "≥ 3 SSH sessions from one source in 120 s", "MEDIUM", "T1110.001"],
        ["SSH-002", "SSH brute force", "≥ 10 SSH sessions from one source in 120 s", "HIGH", "T1110.001"],
        ["SSH-003", "Scripted SSH client", "Client banner is a library (libssh, paramiko, …)", "LOW", "T1059"],
        ["WEB-001", "SQL injection", "Request URI matches SQLi syntax (quotes, UNION SELECT, ORDER BY, …)",
         "HIGH", "T1190"],
        ["WEB-002", "Attack-tool user agent", "sqlmap, nikto, nmap, hydra, gobuster, …", "MEDIUM", "T1595.002"],
        ["WEB-003", "INTO OUTFILE staging", "Injected query writes rows to a server file", "CRITICAL", "T1074.001"],
        ["WEB-004", "Exfiltration after SQLi", "2xx file/CSV response to a client that injected", "CRITICAL",
         "T1048.003"],
        ["WEB-005", "Cleartext credentials", "HTTP form with a password field", "MEDIUM", "T1078, T1040"],
        ["DNS-001", "dnscat2 signature", "Query name starts with the label `dnscat`", "CRITICAL", "T1071.004"],
        ["DNS-002", "DNS tunnelling", "≥ 10 long (≥ 52 chars) or high-entropy queries in 60 s", "HIGH",
         "T1071.004, T1048"],
        ["C2-001", "Periodic beaconing", "≥ 5 connections to one endpoint, median ≥ 1.5 s, jitter CV ≤ 0.35 "
         "(≥ 8 on standard ports)", "HIGH", "T1071.001, T1571"],
        ["C2-002", "SNI on many IPs", "Same TLS SNI contacted on ≥ 2 IPs (infrastructure rotation)", "MEDIUM",
         "T1008, T1568"],
        ["C2-003", "Large upload to C2", "≥ 50 KB client→server in one session to a beaconing endpoint",
         "CRITICAL", "T1041"]],
        widths=[1.7, 3.2, 7.0, 2.0, 2.7], caption="Detection rule set (all thresholds are command-line options)",
        sev_col=3, font=8)
    R.p("**Design choices.** Rules use packet timestamps, never the wall clock, so a live interface, a paced "
        "replay and an instant replay of the same traffic produce identical alerts. Beacon detection discards "
        "intervals outside 0.5–1.5 × the median, so a single follow-up session or a missed beacon (both present "
        "in Case 04) does not hide the periodicity. The benign HTTPS sessions in Case 04 (six connections on "
        "port 443) do not trigger C2-001, because standard ports need eight periodic connections.")

    # ============================================================ 5 case findings
    R.h("5. Case findings", 1)
    R.p("Each case summary below lists the reconstructed sequence, the headline findings with their ratings, "
        "and the limits of the evidence. Full tables (41 findings, with evidence references and justification) "
        "are in `report/confidence_matrix.md` and `report/FINAL_REPORT.md`.")

    cases = [
        dict(t="5.1 Case 01 — SSH sessions on loopback (real capture)",
             summary="A real 107-packet capture of three completed SSH sessions from a loopback client to "
                     "`127.0.0.1:22` over 34.4 s: one short session (0.12 s) and two long sessions (19.9 s and "
                     "14.2 s). All sessions present the client banner `SSH-2.0-libssh_0.12.2` and server banner "
                     "`SSH-2.0-OpenSSH_10.6p1 Debian-1`. Zeek records 0 / 5 / 5 authentication attempts with "
                     "`auth_success` unset / F / T. There is no port scan and no burst of short sessions.",
             fig=ROOT / "cases/case01_ssh_sessions/viz/case01_ssh_sessions_timeline.png",
             cap="Case 01 — three SSH sessions on loopback, 2026-11-16 (UTC).",
             rows=[["F1.1", "Three completed TCP SSH sessions; 107 frames, 15,916 IP bytes, both tools agree", "Certain"],
                   ["F1.2", "Identical banners, algorithms and host key in all sessions", "Certain"],
                   ["F1.4", "Long sessions 19.86 s / 14.20 s; 18/18 per-stream counters match", "Certain"],
                   ["F1.5", "Repeated encrypted authentication-like exchanges (Zeek auth_attempts = 5)", "Likely"],
                   ["F1.7", "Second long session ends auth_success = T — consistent with successful login", "Likely"],
                   ["F1.8", "Tool identity, credentials and commands cannot be determined", "Inferred"]],
             lim="Encrypted SSH payload; Zeek authentication fields are heuristics; no host evidence; tool "
                 "identity unknown (libssh is a library)."),
        dict(t="5.2 Case 02 — SQL injection and database exfiltration (synthetic)",
             summary="A Firefox session logged in with cleartext `admin/password`; a sqlmap-UA session then made "
                     "11 injections in 7 s, enumerating the schema, five password hashes and staging "
                     "`/var/www/html/dump/customers.csv` with `INTO OUTFILE`. Thirty seconds later a curl session "
                     "downloaded the file: 28,370 B, 501 lines, SHA-256 `9b44747e…ca4c6`, identical from Zeek and "
                     "TShark extraction.",
             fig=ROOT / "cases/case02_web_sqli/viz/case02_web_sqli_timeline.png",
             cap="Case 02 — SQL injection, OUTFILE staging and CSV exfiltration (UTC).",
             rows=[["F2.2", "Credentials admin/password sent in cleartext to /login.php", "Certain"],
                   ["F2.4", "The `id` parameter was injected 11 times", "Certain"],
                   ["F2.5", "Injection succeeded: SQL error, extra rows, ORDER BY differential", "Certain"],
                   ["F2.8", "Automated tool consistent with sqlmap (UA + 0.4–0.9 s cadence)", "Likely"],
                   ["F2.9", "Dump file written to the web root via INTO OUTFILE", "Likely"],
                   ["F2.10", "customers.csv (28,370 B) downloaded; identical hash from two tools", "Certain"]],
             lim="No server-side evidence: cookie validity and OUTFILE write success are inferred; the "
                 "User-Agent is spoofable."),
        dict(t="5.3 Case 03 — dnscat2 DNS tunnel on loopback (real capture)",
             summary="All 445 query names begin with the `dnscat.` signature and carry only hex labels, a direct "
                     "identification of dnscat2. Records rotate between CNAME (164), MX (150) and TXT (131) over a "
                     "single UDP flow lasting 298.5 s. The polling rate doubles from 1.01 to 2.06 queries/s at "
                     "t = 118.8 s when a second session marker (`0x9658`) appears, and falls back at t = 256 s.",
             fig=ROOT / "cases/case03_dns_tunnel/viz/case03_dns_tunnel_timeline.png",
             cap="Case 03 — 445 dnscat2 query/response pairs over one loopback UDP flow (UTC).",
             rows=[["F3.1", "dnscat2 identified from the `dnscat.` signature on 445/445 queries", "Certain"],
                   ["F3.3", "Covert channel in CNAME/MX/TXT records with hex labels", "Certain"],
                   ["F3.4b", "Overlapping markers suggest two concurrent logical channels", "Likely"],
                   ["F3.7", "Payload is encrypted; only structure is recoverable", "Certain"],
                   ["F3.8", "Bidirectional volume indicates interactive C2 rather than bulk exfiltration", "Inferred"],
                   ["F3.10", "Rate doubling indicates two sessions polling, not one client speeding up", "Likely"]],
             lim="Loopback only; encrypted payload; no legitimate DNS baseline; no console log retained."),
        dict(t="5.4 Case 04 — Periodic TLS beaconing (synthetic)",
             summary="Between 14:00 and 14:43 UTC, 192.168.56.40 made 46 attempts to port 8443: 20 answered by "
                     "203.0.113.50, two unanswered, then 24 to 203.0.113.51 with the same SNI "
                     "`updates.cdn-lab.test`. The median interval is 56.9 s. Outliers: a 4,219 B tasking-sized "
                     "response followed 6 s later by a 2,302 B upload, and an 86,263 B upload at 14:31:37 UTC.",
             fig=ROOT / "cases/case04_c2_beacon/viz/case04_c2_beacon_timeline.png",
             cap="Case 04 — TLS beaconing with fail-over to a backup IP and a large upload (UTC).",
             rows=[["F4.1", "46 connection attempts to two IPs on 8443 (20 + 2 unanswered + 24)", "Certain"],
                   ["F4.2a", "Periodic: medians 56.6 s / 57.1 s, MAD 3.5 s / 2.4 s", "Certain"],
                   ["F4.2b", "The periodic pattern is consistent with C2 beaconing", "Likely"],
                   ["F4.5", "Fail-over to .51 with identical SNI and byte pattern", "Likely"],
                   ["F4.7a", "86,263 B left the host in one session to .51", "Certain"],
                   ["F4.7b", "That upload was exfiltration", "Inferred"]],
             lim="Encrypted TLS; synthetic TLS omits the Certificate message; purpose of uploads not visible."),
    ]
    for c in cases:
        R.h(c["t"], 2)
        R.p(c["summary"])
        R.figure(c["fig"], c["cap"], width=16)
        R.table(["ID", "Finding", "Rating"], c["rows"], widths=[1.6, 12.6, 2.4],
                caption=f"Headline findings — {c['t'].split(' — ')[0][4:]}", rating_col=2, font=8.5)
        R.p(f"**Limitations.** {c['lim']}", size=9.5, color=GREY)

    # ============================================================ 6 validation
    R.h("6. Validation and cross-tool verification", 1)
    R.h("6.1 Zeek ↔ TShark reconciliation", 2)
    R.table(["Case", "Flows (Zeek / TShark)", "Packets", "IP bytes", "Status"], [
        ["01", "3 / 3", "107 / 107", "15,916 / 15,916", "CONFIRMED"],
        ["02", "3 / 3", "203 / 203", "105,459 / 105,459", "CONFIRMED"],
        ["03", "1 / 1", "890 / 890", "104,305 / 104,305", "CONFIRMED"],
        ["04", "52 / 52", "2,032 / 2,032", "849,392 / 849,392", "CONFIRMED"]],
        widths=[1.4, 4.0, 3.4, 4.6, 3.2], caption="Independent reconciliation, delta = 0 in every case",
        align_right=(1, 2, 3))
    R.p("The only systematic difference between the tools is exactly 14 bytes per frame (the Ethernet header): "
        "Σ frame.len − 14 × packets = Σ ip.len held in all four cases. Independent nfdump NetFlow records "
        "reconcile exactly on packets and bytes (`report/netflow_reconciliation.md`).")
    R.h("6.2 Real-time engine regression test", 2)
    R.p("`tools/realtime/selftest.py` streams each sealed case pcap through the live detection engine packet by "
        "packet and checks that the expected rules fire and that rules belonging to other cases do not.")
    R.table(["Case", "Packets", "Rules fired", "Result"], [
        ["Case 01 — SSH", "107", "SSH-001, SSH-003", "PASS"],
        ["Case 02 — SQLi", "203", "WEB-001, WEB-002, WEB-003, WEB-004, WEB-005", "PASS"],
        ["Case 03 — DNS tunnel", "890", "DNS-001, DNS-002", "PASS"],
        ["Case 04 — C2 beacon", "2,032", "C2-001, C2-002, C2-003", "PASS"]],
        widths=[4.0, 2.0, 8.4, 2.2], caption="Replay of sealed evidence through the real-time engine (4/4 PASS)",
        align_right=(1,))
    R.p("The real-time conclusions agree with the offline findings: Case 01 raises *repeated sessions* (MEDIUM) "
        "but **not** brute force, matching finding F1.9 that the capture contains no burst of many short sessions; "
        "Case 04 flags both C2 IPs, the shared SNI and the 86 KB upload, but not the benign port-443 sessions "
        "(finding F4.8).")

    # ============================================================ 7 live demo
    R.h("7. Live demonstration results", 1)
    R.p(f"On {TODAY.isoformat()} the monitor captured the loopback interface live while the attack simulator "
        f"ran six scenarios: benign browsing, a port scan, an SSH brute force, a SQL injection with exfiltration, "
        f"a dnscat2-style DNS tunnel and TLS beaconing to two C2 addresses ending in a 90 KB upload. The "
        f"session analysed **{s['packets']:,} packets** over {s['capture_span']:.0f} s and raised "
        f"**{s['alert_total']} alerts** (critical {s['severity']['critical']}, high {s['severity']['high']}, "
        f"medium {s['severity']['medium']}, low {s['severity']['low']}). All 14 rules fired and the benign phase "
        f"raised none.")
    R.figure(FIG / "realtime" / "dashboard_mid_attack.png",
             "Dashboard captured mid-attack: SQL injection and DNS tunnel alerts are live; C2 rules are still armed.",
             width=16.5)
    R.figure(FIG / "pro" / "fig_live_timeline.png",
             "Attack phases (shaded) and the moment each alert was raised, in packet time.")
    R.table(["Scenario", "First alert", "Time to first alert", "Alerts", "Max processing delay"],
            [[r["scenario"], r["first_rule"], f"{r['to_first']} s", r["alerts"], f"{r['max_proc_ms']} ms"]
             for r in lat], widths=[3.8, 2.6, 3.6, 2.0, 4.6], caption="Detection speed in the live demo",
            align_right=(2, 3, 4))
    R.p("Time to first alert measures how much attack traffic a rule needs; processing delay measures how long "
        "the engine took from seeing the packet to raising the alert. Beaconing is by nature the slowest to "
        "confirm, because periodicity needs several connections.")
    alerts = sorted(s["alerts"], key=lambda a: a["id"])
    R.table(["#", "Severity", "Rule", "Detection", "Target", "Hits", "First seen (UTC)"],
            [[a["id"], a["severity"].upper(), a["rule"], a["title"], a["dst"], a["count"],
              a["first_seen_utc"][11:23]] for a in alerts],
            widths=[0.8, 2.0, 1.7, 5.4, 3.2, 1.1, 2.4], caption="Alerts raised in the live demo",
            sev_col=1, font=7.5, align_right=(5,))
    R.p(f"The session's evidence was sealed automatically (4 ring-buffer segments plus the merged capture, "
        f"SHA-256 `{demo_sha[:16]}…`, {demo_pkts:,} packets — dumpcap keeps writing for a moment after the live "
        f"analyser stops, hence two more than analysed live). Running the full offline pipeline on it "
        f"(`tools/analyze_pcap.py`) produced a complete case tree whose Zeek ↔ TShark reconciliation is CONFIRMED "
        f"with zero delta (139/139 flows, 948/948 packets, 280,152/280,152 IP bytes), which closes the loop from "
        f"live alert to court-grade evidence. Replaying the sealed live capture through the engine reproduced all "
        f"{s['alert_total']} alerts exactly.")

    # ============================================================ 8 limitations
    R.h("8. Limitations", 1)
    R.bullets([
        "**Encryption** — SSH, dnscat2 and TLS payloads cannot be read; content, commands and purpose remain "
        "Likely or Inferred.",
        "**Loopback and synthetic data** — real captures have no distinct attacker/victim IPs; two cases are "
        "Scapy reconstructions; the live demo is a lab exercise.",
        "**No host evidence** — credential validity, file writes and process activity are not observable on "
        "the network.",
        "**Signature and threshold detection** — rules can be evaded (e.g. renamed dnscat label, randomised "
        "beacon jitter > CV 0.35, slow brute force). Thresholds are tunable and should be baselined per network.",
        "**Single sensor** — the monitor runs on one host; very high traffic rates would need a dedicated "
        "sensor (Zeek cluster or Suricata) feeding the same rules.",
    ])

    # ============================================================ 9 recommendations
    R.h("9. Recommendations", 1)
    R.table(["Priority", "Recommendation", "Addresses"], [
        ["1", "Parameterise SQL queries; restrict the DB account (no FILE privilege, no write to web root)",
         "Case 02"],
        ["2", "Enforce HTTPS and remove cleartext login forms", "Case 02 (WEB-005)"],
        ["3", "SSH: key-only authentication, fail2ban / PerSourcePenalties, no direct root login", "Case 01"],
        ["4", "Force all DNS through internal resolvers; alert on long, high-entropy and TXT-heavy queries",
         "Case 03"],
        ["5", "Egress filtering on non-standard ports; JA3/SNI reputation; alert on periodic connections",
         "Case 04"],
        ["6", "Deploy the real-time monitor on a SPAN/TAP port with ring-buffer evidence retention", "All"],
        ["7", "Correlate network alerts with endpoint telemetry (EDR, auth logs) to move Likely → Certain",
         "All"]], widths=[1.6, 11.4, 3.6], caption="Prioritised recommendations")

    # ============================================================ 10 conclusion
    R.h("10. Conclusion", 1)
    R.p("The four incidents were reconstructed entirely from packet evidence, measured twice with independent "
        "tools, and reconciled exactly. Conclusions are rated honestly: what the packets prove is Certain, what "
        "they strongly suggest is Likely, and what lies beyond them is Inferred. The new real-time capability "
        "detects the same techniques within seconds, keeps sealed evidence as it goes, and was validated against "
        "the sealed cases and in a live demonstration — turning a post-incident analysis project into an "
        "operational detection and response workflow.")

    # ============================================================ appendices
    R.page_break()
    R.h("Appendix A — How to run the project", 1)
    R.p("Full step-by-step guide: `docs/HOW_TO_RUN.md`. Quick reference:")
    R.table(["Step", "Command", "Result"], [
        ["1. Install", "`pip install -r requirements.txt`", "Python dependencies"],
        ["2. Check", "`./realtime.sh check`", "Verifies tools and capture permission"],
        ["3. Self-test", "`./realtime.sh test`", "4/4 PASS on the sealed cases"],
        ["4. Live demo", "`./realtime.sh demo`", "Monitor + attacks + dashboard at http://127.0.0.1:5000"],
        ["5. Live capture", "`./realtime.sh live eth0`", "Monitor a real interface until Ctrl-C"],
        ["6. Replay a case", "`./realtime.sh replay 4 50`", "Case 04 replayed 50× faster on the dashboard"],
        ["7. Offline analysis", "`./realtime.sh analyze <pcap>`", "Full Zeek/TShark/nfdump case tree"],
        ["8. Verify evidence", "`sha256sum -c *.sha256`", "Integrity check of any sealed pcap"]],
        widths=[3.0, 6.2, 7.4], caption="Command reference", font=8.5)
    R.h("Appendix B — Output files", 1)
    R.table(["Location", "Content"], [
        ["`cases/<case>/`", "Sealed pcap, Zeek logs, TShark/tcpdump output, timeline, charts, flows, report"],
        ["`report/confidence_matrix.md`", "All 41 findings with evidence references and justification"],
        ["`report/REALTIME_TEST_RESULTS.md`", "Real-time engine regression results"],
        ["`report/realtime_demo/`", "Recorded live session: incident report, alerts, custody, sealed pcap"],
        ["`~/forensics-live/<session>/`", "Every new live or replay session (created automatically)"],
        ["`custody/custody_log.csv`", "Project chain of custody"]], widths=[5.6, 11.0],
        caption="Where to find the evidence", font=8.5)
    R.h("Appendix C — Glossary", 1)
    R.table(["Term", "Meaning"], [
        ["pcap", "Packet capture file — the raw evidence"], ["Zeek", "Network security monitor that turns "
         "packets into protocol logs"], ["TShark", "Command-line Wireshark: packet dissector used as the "
         "second measurement tool"], ["ATT&CK", "MITRE knowledge base of adversary techniques (Txxxx IDs)"],
        ["Beaconing", "Malware contacting its C2 server at regular intervals"],
        ["C2", "Command and control: the attacker's server"], ["CV", "Coefficient of variation — standard "
         "deviation ÷ mean; low CV means regular timing"], ["SNI", "Server Name Indication — the hostname sent "
         "in cleartext in a TLS ClientHello"], ["SSE", "Server-Sent Events — browser push channel used by the "
         "dashboard"], ["TLP:AMBER", "Traffic Light Protocol — limited distribution"]],
        widths=[3.0, 13.6], caption="Glossary", font=8.5)

    R.header_footer()
    out = REP / "Project09_Forensic_Report.docx"
    R.save(out)
    print("wrote", out.relative_to(ROOT))


if __name__ == "__main__":
    build()
