"""Draw the site's house-style figures and write them into the pages under docs/.

    python scripts/house_style/build_figures.py

Each page holds marker comments; the text between them is replaced on every run, so the script can be rerun safely:
    <!--HK:DEFS-->...<!--/HK:DEFS-->          the shared hatch patterns (once per page)
    <!--HK:FIG name-->...<!--/HK:FIG name-->  one figure
The drawings use drawkit (vendored from the house kit, MIT, see drawkit/LICENSE). Pages ship the SVG, not this script.
Every word in a drawing comes from the page it sits on.
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from drawkit.scene import Scene, defs  # noqa: E402

DOCS = HERE.parents[1] / "docs"
LABELS = ("Illustrative", "Our reading")


def four_blocks():
    """Whitepaper section 4: the four building blocks a reply passes through, left to right on one bench."""
    S = Scene(14, gp=False)
    S.slab(-1, -1, 30, 10, .5, grid=2)
    S.shadow(0, 1, 28, 6, 1.0, 1.0)
    # a belt the reply travels along, one continuous block
    S.box(0, 3.4, .5, 21.5, 1.6, .35, key=1)
    # 1. sealed recipe book: a closed book with a seal on its cover (the one thing in focus)
    S.sub("sealed recipe book")
    S.box(1, 1.6, .85, 5, 5.2, 1.6, cls="focus", key=20)
    S.halo((3.5, 4.2, .85), 4.2, key=19)
    # 2. live safety valve: a pipe over the belt with a hand wheel
    S.sub("live safety valve")
    S.box(9, 2.6, .85, 4, 3.2, 3.2, key=30)
    S.cyl("z", (11, 4.2), 1.2, 4.05, 4.6, key=31)
    S.cyl("z", (11, 4.2), .3, 4.6, 5.6, key=32)
    # 3. sign-off gate: two posts and a closed bar across the belt
    S.sub("sign-off gate")
    S.box(16.5, 1.4, .5, .7, .7, 5, key=40)
    S.box(16.5, 6.4, .5, .7, .7, 5, key=42)
    S.box(16.6, 1.8, 4.2, .5, 5, .5, key=43)
    # 4. receipt book: one continuous block of pages, three witness stamps on top
    S.sub("receipt book")
    S.box(21.5, 1.8, .85, 5, 5, 2.4, key=50)
    for i, (px, py) in enumerate(((22.8, 3.2), (25.2, 3.2), (24, 5.4))):
        S.cyl("z", (px, py), .7, 3.25, 3.75, key=51 + i)
    S.callout((3.5, 4.2, 2.45), -10, -56, "1", "Sealed Recipe Book", "rules locked to formulas", state="focus", side="above")
    S.callout((11, 5.8, 1.5), -70, 96, "2", "Live Safety Valve", "checks every word in flight", side="below")
    S.callout((16.85, 4.3, 4.7), 20, -60, "3", "Human Sign-Off Gate", "a named specialist approves", side="above")
    S.callout((24, 6.8, 1.6), 0, 70, "4", "Three-Witness Receipt Book", "co-signed, append-only", side="below")
    return S.figure("Four building blocks: a sealed recipe book, a live safety valve, a human sign-off gate and a "
                    "three-witness receipt book, in a row", "Illustrative", n=1,
                    caption="Every answer passes four mechanical checks, in this order", labels_ok=LABELS)


def five_layers():
    """Architecture deck slide 1: the five layers a request falls through, top to bottom, lifted apart."""
    S = Scene(14, gp=False)
    S.shadow(0, 0, 10, 7, 1.4, 1.4)
    gap = 3.2
    for (px, py) in ((0, 7), (10, 7), (10, 0)):
        S.line((px, py, .5), (px, py, 4 * gap), "dash", key=-5)
    for k in range(5):           # k = 0 is the bottom layer (layer 5); k = 4 is the top (layer 1)
        layer = 5 - k
        S.sub(f"layer {layer}")
        S.box(0, 0, k * gap, 10, 7, .5, cls="focus" if layer == 2 else "", key=k * 10)
        S.flat([(1, 1, k * gap + .501), (9, 1, k * gap + .501), (9, 6, k * gap + .501), (1, 6, k * gap + .501)],
               "ln-fill", key=k * 10 + 1)
    names = {1: "Front door", 2: "Sealed rulebook", 3: "Live safety valve", 4: "Vault and sign-off", 5: "Receipt book"}
    for k in range(5):
        layer = 5 - k
        right = layer % 2 == 1
        at = (10, 3.5, k * gap + .25) if right else (0, 7, k * gap + .25)
        S.callout(at, 40 if right else -40, -6, str(layer), names[layer],
                  state="focus" if layer == 2 else "", side="right" if right else "left", phone=layer <= 3)
    return S.figure("Five layers stacked from the front door at the top to the receipt book at the bottom",
                    "Illustrative", n=1, caption="Five-layer end-to-end control plane architecture", labels_ok=LABELS)


FIGURES = {"whitepaper.html": {"four-blocks": four_blocks}, "architecture-deck.html": {"five-layers": five_layers}}


def main() -> None:
    for page, figs in FIGURES.items():
        path = DOCS / page
        src = path.read_text(encoding="utf-8")
        src, n = re.subn(r"<!--HK:DEFS-->.*?<!--/HK:DEFS-->", lambda _: f"<!--HK:DEFS-->{defs()}<!--/HK:DEFS-->", src, flags=re.S)
        assert n == 1, f"{page}: expected one HK:DEFS marker, found {n}"
        for name, fn in figs.items():
            html = fn()
            pat = rf"<!--HK:FIG {re.escape(name)}-->.*?<!--/HK:FIG {re.escape(name)}-->"
            src, n = re.subn(pat, lambda _: f"<!--HK:FIG {name}-->{html}<!--/HK:FIG {name}-->", src, flags=re.S)
            assert n == 1, f"{page}: expected one marker for {name}, found {n}"
        path.write_text(src, encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
