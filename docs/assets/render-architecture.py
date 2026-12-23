"""Render the GitHub architecture animation: Canary as a ring around the enterprise.

Requires Pillow and DejaVu Sans. Run: python3 docs/assets/render-architecture.py
"""
from math import hypot
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SIZE = (1200, 680)
BG = "#101820"
PANEL = "#16212b"
CARD = "#202f3b"
LINE = "#344552"
TEXT = "#f1f4f6"
MUTED = "#b0bfca"
MODEL = "#c3a4fa"
ENTERPRISE = "#61e1c0"
CANARY = "#f9df80"
FLOW = "#8fc5ff"
DENY = "#ff8a80"

FONT = Path("/usr/share/fonts/truetype/dejavu")
FONT_CACHE = {}


def label(draw, point, value, size, color=TEXT, bold=False, anchor="lt"):
    key = (size, bold)
    if key not in FONT_CACHE:
        name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
        FONT_CACHE[key] = ImageFont.truetype(str(FONT / name), size)
    draw.text(point, value, font=FONT_CACHE[key], fill=color, anchor=anchor)


# Geometry: agents outside on the left; the Canary ring; the enterprise inside the ring.
OUTER = (300, 150, 1160, 540)
INNER = (344, 206, 1116, 484)
AGENTS = {
    "coding": (56, 222, "Coding agent", "repositories · CI"),
    "support": (56, 312, "Support agent", "tickets · refunds"),
    "any": (56, 402, "Any model", "any vendor or harness"),
}
SYSTEMS = {
    "tools": (364, "Tools & MCP", "verify the receipt", True),
    "saas": (550, "SaaS & data", "behind the gateway", True),
    "money": (736, "Payments", "pass + a person", True),
    "people": (922, "People", "approve · verify", False),
}
CARD_TOP, CARD_BOTTOM, CARD_WIDTH = 290, 392, 172

STAGES = [
    ("Every action crosses the ring",
     "Agents and models stay outside. Whatever they want to do inside the enterprise must enter through Canary.",
     {"support", "edge"}, [(246, 347), (322, 347), (322, 195), (420, 195)], FLOW),
    ("Decide at the edge",
     "Ordered deterministic checks decide. Judges only advise and can add caution. A held action waits for a person.",
     {"edge"}, [(420, 195), (980, 195)], FLOW),
    ("A pass bound to the exact bytes",
     "Canary issues a single-use pass. The tool verifies the signed receipt against the bytes it receives.",
     {"edge", "tools"}, [(980, 195), (1000, 195), (1000, 272), (520, 272), (520, CARD_TOP)], FLOW),
    ("No way around the ring",
     "A direct call without a pass is refused. Each system checks for itself, and the gateway holds the credentials.",
     {"coding"}, [(246, 257), (318, 257)], DENY),
    ("Watch what happens inside",
     "Outcomes and runtime signals feed monitoring. An incident holds the deployment or revokes its approvals.",
     {"tools", "loop"}, [(520, CARD_BOTTOM), (520, 512), (980, 512)], FLOW),
    ("Tighten the edge",
     "The loop feeds back: a hold or a revocation stops the next action, not just this one.",
     {"loop", "edge"}, [(980, 512), (1138, 512), (1138, 195), (980, 195)], FLOW),
    ("Prove the perimeter",
     "Verifiers probe every system from where agents run. The perimeter register shows what is enforced and what is not.",
     {"loop", "tools", "saas", "money", "proof"},
     [(1060, 512), (1060, 430), (380, 430)], ENTERPRISE),
]


def point_on_path(points, fraction):
    lengths = [hypot(b[0] - a[0], b[1] - a[1]) for a, b in zip(points, points[1:])]
    distance = fraction * sum(lengths)
    for a, b, length in zip(points, points[1:], lengths):
        if distance <= length:
            return tuple(start + (end - start) * distance / length for start, end in zip(a, b))
        distance -= length
    return points[-1]


def ring(draw, active):
    left, top, right, bottom = OUTER
    draw.rounded_rectangle(OUTER, radius=26, fill="#2a2412", outline=CANARY, width=3)
    # Highlight the edge (top band) or the assurance loop (bottom band) when a stage uses them.
    if "edge" in active:
        draw.rounded_rectangle((left + 3, top + 3, right - 3, INNER[1] - 4), radius=22, fill="#4a3d12")
    if "loop" in active:
        draw.rounded_rectangle((left + 3, INNER[3] + 4, right - 3, bottom - 3), radius=22, fill="#4a3d12")
    draw.rounded_rectangle(INNER, radius=16, fill="#13262a", outline="#2f6f66", width=2)
    label(draw, (left + 24, top + 17), "1  EDGE", 15, CANARY, True)
    label(draw, (left + 110, top + 19), "identity · policy · judge swarm (advice only) · approval · single-use pass", 13, TEXT)
    label(draw, (left + 24, INNER[3] + 18), "3  ASSURANCE LOOP", 15, CANARY, True)
    label(draw, (left + 220, INNER[3] + 20), "monitoring · incidents · holds · perimeter probes · coverage · journal", 13, TEXT)
    label(draw, (INNER[0] + 20, INNER[1] + 14), "2  ENTERPRISE, INSIDE THE RING", 15, ENTERPRISE, True)
    label(draw, (INNER[0] + 20, INNER[1] + 38), "Every system checks the pass itself. Probes prove it.", 13, MUTED)
    # The one way in: a gate on the left side of the ring.
    draw.rectangle((left - 4, 332, left + 4, 362), fill=CANARY)


def frame(index, fraction):
    title, detail, active, path, color = STAGES[index]
    image = Image.new("RGB", SIZE, BG)
    draw = ImageDraw.Draw(image)
    label(draw, (40, 29), "CANARY  /  SYSTEM ARCHITECTURE", 15, CANARY, True)
    label(draw, (40, 57), "Canary around the enterprise", 37, TEXT, True)
    label(draw, (40, 109), "Agents outside. Every system inside. Every action crosses one ring.", 18, MUTED)

    draw.rounded_rectangle((40, 150, 262, 540), radius=15, fill=PANEL, outline=LINE, width=2)
    draw.rounded_rectangle((55, 168, 60, 192), radius=2, fill=MODEL)
    label(draw, (69, 171), "Outside the ring", 19, MODEL, True)
    label(draw, (56, 199), "Agents and models", 13, MUTED)
    for key, (left, top, heading, caption) in AGENTS.items():
        draw.rounded_rectangle((left, top, 246, top + 70), radius=11, fill=CARD,
                               outline=MODEL if key in active else "#405361", width=2)
        label(draw, (left + 12, top + 14), heading, 15, MODEL, True)
        label(draw, (left + 12, top + 41), caption, 12, MUTED)

    ring(draw, active)
    for key, (left, heading, caption, probed) in SYSTEMS.items():
        on = key in active
        draw.rounded_rectangle((left, CARD_TOP, left + CARD_WIDTH, CARD_BOTTOM), radius=11, fill=CARD,
                               outline=ENTERPRISE if on else "#405361", width=2)
        label(draw, (left + 12, CARD_TOP + 14), heading, 15, ENTERPRISE, True)
        label(draw, (left + 12, CARD_TOP + 40), caption, 12, TEXT)
        if "proof" in active and probed:
            draw.rounded_rectangle((left + 12, CARD_TOP + 66, left + 100, CARD_TOP + 88), radius=6, fill=ENTERPRISE)
            label(draw, (left + 56, CARD_TOP + 77), "ENFORCED", 11, "#0b3530", True, "mm")

    draw.line(path, fill=color, width=4, joint="curve")
    x, y = point_on_path(path, fraction)
    if color == DENY and fraction >= 0.99:
        draw.line((x - 11, y - 11, x + 11, y + 11), fill=DENY, width=5)
        draw.line((x - 11, y + 11, x + 11, y - 11), fill=DENY, width=5)
        label(draw, (x + 2, y - 30), "refused", 13, DENY, True, "mm")
    else:
        draw.ellipse((x - 8, y - 8, x + 8, y + 8), fill=color, outline=TEXT, width=2)

    draw.rounded_rectangle((40, 556, 1160, 652), radius=14, fill="#182d42", outline=FLOW, width=2)
    label(draw, (58, 571), f"ONE ACTION, END TO END  /  {index + 1:02d} OF {len(STAGES):02d}", 13, FLOW, True)
    label(draw, (58, 593), title, 23, TEXT, True)
    label(draw, (58, 627), detail, 15, TEXT)
    return image


if __name__ == "__main__":
    output = Path(__file__).with_name("canary-architecture.gif")
    frames = [frame(index, step / 8) for index in range(len(STAGES)) for step in range(9)]
    durations = [110 if step < 8 else 1500 for _ in STAGES for step in range(9)]
    frames[0].save(output, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
