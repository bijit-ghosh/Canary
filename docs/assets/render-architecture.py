"""Render the GitHub architecture animation. Requires Pillow and DejaVu Sans."""
from math import hypot
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SIZE = (1200, 680)
BG = "#101820"
TEXT = "#f1f4f6"
MUTED = "#b0bfca"
MODEL = "#c3a4fa"
ENTERPRISE = "#61e1c0"
CANARY = "#f9df80"
FLOW = "#8fc5ff"

FONT = Path("/usr/share/fonts/truetype/dejavu")
FONT_CACHE = {}


def label(draw, point, value, size, color=TEXT, bold=False):
    key = (size, bold)
    if key not in FONT_CACHE:
        name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
        FONT_CACHE[key] = ImageFont.truetype(str(FONT / name), size)
    draw.text(point, value, font=FONT_CACHE[key], fill=color, anchor="lt")


LANES = [
    (40, 310, MODEL, "Model providers", "Examples of upstream runtimes"),
    (380, 654, ENTERPRISE, "Enterprise systems", "Workflow and human review"),
    (728, 1160, CANARY, "Canary platform", "One policy and evidence service"),
]
CARDS = {
    "model": (56, 230, 294, MODEL, "Model runtime", "OpenAI · Anthropic · Gemini", "or self-hosted models"),
    "adapter": (396, 230, 638, ENTERPRISE, "Trusted tool adapter", "Freezes the action request", "and enforces the claim"),
    "tool": (396, 330, 638, ENTERPRISE, "Enterprise tool", "SaaS API · internal API", "or automation worker"),
    "team": (396, 430, 638, ENTERPRISE, "Operator and verifier", "Own remediation, evaluation", "and independent review"),
    "policy": (744, 230, 1144, CANARY, "Policy engine and admission", "Checks scope, controls and fresh evidence", "before issuing a single-use claim"),
    "risk": (744, 330, 1144, CANARY, "Assurance and incident response", "Assesses actions, holds deployments", "and records verified remediation"),
    "audit": (744, 430, 1144, CANARY, "Audit journal and export", "Links decisions and outcome evidence", "for offline checkpoint verification"),
}
STAGES = [
    ("Propose an action", "An upstream model produces an intent. The enterprise adapter freezes the action bytes.",
     ("model", "adapter"), [(294, 266), (396, 266)]),
    ("Check policy and claim", "Canary checks the deployment, controls, approvals and current independent validations.",
     ("adapter", "policy"), [(638, 266), (744, 266)]),
    ("Execute and report", "The adapter checks the single-use claim, dispatches once, and sends the action outcome.",
     ("policy", "adapter", "tool", "risk"),
     [(744, 278), (638, 278), (692, 278), (692, 366), (638, 366), (744, 366)]),
    ("Hold and remediate", "A failed validation or reported execution can open an incident and block new admission.",
     ("risk", "team"), [(744, 382), (678, 382), (678, 466), (638, 466)]),
    ("Verify and release the hold", "An independent verifier submits fresh passing checks and records the review.",
     ("team", "risk"), [(638, 480), (704, 480), (704, 382), (744, 382)]),
    ("Export evidence", "The journal ties approval, claims, outcomes and remediation to verifiable checkpoints.",
     ("risk", "audit"), [(1122, 402), (1122, 430)]),
]


def point_on_path(points, fraction):
    lengths = [hypot(b[0] - a[0], b[1] - a[1]) for a, b in zip(points, points[1:])]
    distance = fraction * sum(lengths)
    for a, b, length in zip(points, points[1:], lengths):
        if distance <= length:
            return tuple(start + (end - start) * distance / length for start, end in zip(a, b))
        distance -= length
    return points[-1]


def frame(index, fraction):
    title, detail, active, path = STAGES[index]
    image = Image.new("RGB", SIZE, BG)
    draw = ImageDraw.Draw(image)
    label(draw, (40, 29), "CANARY  /  SYSTEM ARCHITECTURE", 15, CANARY, True)
    label(draw, (40, 57), "From model intent to verified action", 37, TEXT, True)
    label(draw, (40, 109), "Model-agnostic assurance at the enterprise tool boundary", 18, MUTED)
    for left, right, color, heading, caption in LANES:
        draw.rounded_rectangle((left, 155, right, 532), radius=15, fill="#16212b", outline="#344552", width=2)
        draw.rounded_rectangle((left + 15, 173, left + 20, 197), radius=2, fill=color)
        label(draw, (left + 29, 176), heading, 21, color, True)
        label(draw, (left + 16, 205), caption, 13, MUTED)
    for key, (left, top, right, color, heading, line1, line2) in CARDS.items():
        draw.rounded_rectangle((left, top, right, top + 82), radius=11, fill="#202f3b",
                               outline=color if key in active else "#405361", width=2)
        label(draw, (left + 13, top + 13), heading, 16, color, True)
        label(draw, (left + 13, top + 39), line1, 13, TEXT)
        label(draw, (left + 13, top + 58), line2, 13, MUTED)

    draw.line(path, fill=FLOW, width=4, joint="curve")
    x, y = point_on_path(path, fraction)
    draw.ellipse((x - 8, y - 8, x + 8, y + 8), fill=FLOW, outline=TEXT, width=2)

    draw.rounded_rectangle((40, 552, 1160, 652), radius=14, fill="#182d42", outline=FLOW, width=2)
    label(draw, (58, 569), f"END-TO-END FLOW  /  {index + 1:02d} OF {len(STAGES):02d}", 13, FLOW, True)
    label(draw, (58, 591), title, 23, TEXT, True)
    label(draw, (58, 626), detail, 15, TEXT)
    return image


if __name__ == "__main__":
    output = Path(__file__).with_name("canary-architecture.gif")
    frames = [frame(index, step / 8) for index in range(len(STAGES)) for step in range(9)]
    durations = [110 if step < 8 else 1300 for _ in STAGES for step in range(9)]
    frames[0].save(output, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
