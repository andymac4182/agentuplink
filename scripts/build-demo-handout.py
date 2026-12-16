#!/usr/bin/env python3
"""Render the public one-page guest walkthrough. Requires reportlab."""
from pathlib import Path
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas

ROOT = Path(__file__).resolve().parents[1]
DEMO = "https://demo.agentuplink.dev/"
GUIDE = "https://agentuplink.dev/docs/architecture"
INK, INK2, PAPER = "#10283b", "#3d5665", "#fbf8f2"
ORANGE, RUST, RULE = "#ee7940", "#a53e0c", "#d5d8d2"
BOLD, TEXT, MONO = "Helvetica-Bold", "Helvetica", "Courier-Bold"
W, H = A4


def render(out):
    page = Canvas(str(out), pagesize=A4, invariant=1, pageCompression=1)
    page.setTitle("Agent Uplink | Try the live AWS demo")
    page.setAuthor("Agent Uplink")
    page.setSubject("A five-minute guided HTTP proxy demonstration for guests")

    def words(x, top, text, size, face=TEXT, color=INK, width=None):
        if x + page.stringWidth(text, face, size) > (x + width if width else W - 36):
            raise ValueError(f"Text leaves its column at {top}")
        page.setFillColor(HexColor(color))
        page.setFont(face, size)
        page.drawString(x, H - top, text)

    def stroke(points, color=RULE, thickness=1):
        page.setStrokeColor(HexColor(color))
        page.setLineWidth(thickness)
        for (x, y), (a, b) in zip(points, points[1:]):
            page.line(x, H - y, a, H - b)

    def panel(x, y, w, h, color, radius=0):
        page.setFillColor(HexColor(color))
        page.roundRect(x, H - y - h, w, h, radius, stroke=0, fill=1)

    def link(url, x, y, w, h):
        page.linkURL(url, (x, H - y - h, x + w, H - y), relative=0, thickness=0)

    panel(0, 0, W, H, PAPER)
    page.setLineCap(1)
    stroke([(43, 50), (58, 35)], RUST, 3)
    stroke([(46, 35), (58, 35), (58, 47)], RUST, 3)
    words(70, 50, "Agent Uplink", 19, BOLD)
    words(393, 48, "GUEST GUIDE   /   5 MIN", 11, MONO, RUST)
    stroke([(42, 71), (W - 42, 71)])
    words(42, 128, "One group, two exit nodes", 40, BOLD)
    words(42, 161, "Send a status check from your phone or laptop. See which exit node", 15, TEXT, INK2)
    words(42, 182, "answers, then send it again. Your host will approve your browser.", 15, TEXT, INK2)

    panel(42, 213, W - 84, 159, INK, 13)
    words(62, 245, "OPEN THE LIVE DEMO", 11, MONO, "#ffc098")
    words(62, 281, "demo.agentuplink.dev", 26, BOLD, "#ffffff")
    words(62, 313, "Tap the address or scan the QR code.", 14, TEXT, "#e8eff1")
    words(62, 335, "No installation or password needed.", 14, TEXT, "#e8eff1")
    page.drawImage(str(ROOT / "site/phone-qr.png"), W - 181, H - 351, 117, 117)
    link(DEMO, 42, 213, W - 84, 159)

    rows = [
        ("Pair your browser",
         "Choose the hosted test. Send the eight digits privately to your host.",
         "Keep the page open. The code expires in three minutes."),
        ("Run the same request twice",
         "Leave Hosted group selected and tap Run request twice. Compare",
         "the replies. The group picks an online exit node for each new call."),
        ("Try each route directly",
         "Select Hosted A, then Hosted B. Run a request on each. Even if both",
         "group calls went to one node, these two checks show who answered."),
    ]
    for index, (title, line1, line2) in enumerate(rows, start=1):
        y = 417 + (index - 1) * 92
        words(42, y, f"0{index}", 16, MONO, RUST)
        words(86, y, title, 18, BOLD)
        words(86, y + 24, line1, 13.5, TEXT, INK2)
        words(86, y + 43, line2, 13.5, TEXT, INK2)
        if index < 3:
            stroke([(86, y + 63), (W - 42, y + 63)])

    panel(42, 668, W - 84, 74, "#efece3", 8)
    for i, (name, answer) in enumerate([("HOSTED A", "aws-demo"), ("HOSTED B", "aws-demo-replica")]):
        x = 61 + i * 248
        words(x, 694, name, 10.5, MONO, RUST)
        words(x, 722, answer, 17, MONO)
    stroke([(288, 684), (288, 726)], "#c8cac3")
    words(42, 770, "Both exit nodes run on one AWS host. Sign out when you finish.", 13, TEXT, INK2)
    words(42, 790, "Your session lasts up to ten minutes.", 13, TEXT, INK2)
    words(376, 790, "See how the tunnel works", 13, BOLD, RUST)
    stroke([(376, 794), (534, 794)], RUST, 0.7)
    link(GUIDE, 373, 773, 167, 26)
    page.showPage()
    page.save()


if __name__ == "__main__":
    render(ROOT / "site/agent-uplink-demo.pdf")
