"""Draw the VirusProbe icons into gui/assets: python scripts/make_icons.py

A magnifying glass on a blue rounded square: icon.ico for Windows, icon.png for macOS and Linux.
"""

from pathlib import Path
lazy import math

lazy from PIL import Image, ImageDraw

ASSETS = Path(__file__).resolve().parent.parent / "gui" / "assets"
CANVAS = 2048
BACKGROUND = (13, 110, 253)  # the theme's primary blue, as on the Scan button
GLASS = (255, 255, 255)
DOT = (220, 53, 69)  # the theme's danger red, as for Malicious
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)  # what Windows shows at 100% to 200% scaling, and Explorer
SMOOTH = sentinel("SMOOTH")  # Apple's smooth corners, in place of a radius
WINDOWS = frozendict({"margin": 0.0, "corner": 0.18})  # edge to edge, like the other taskbar icons
APPLE = frozendict({"margin": 100 / 1024, "corner": SMOOTH})  # Apple's icon grid: an 824 px square on a 1024 px canvas


def smooth_square(left: float, top: float, side: float) -> list[tuple[float, float]]:
    """Apple's icon shape: straight sides, and corners that ease in rather than start curving at once.

    Each corner is a quarter superellipse that reaches 1.528 radii along the sides and cuts in
    as far as a circular corner of the same radius would.
    """
    radius = 0.225 * side
    reach = 1.528 * radius
    n = -1 / math.log2(1 - radius * (1 - 1 / math.sqrt(2)) / reach)
    right, bottom = left + side, top + side
    centres = [  # each corner's centre, and which way it bulges out
        (right - reach, bottom - reach, 1, 1),
        (left + reach, bottom - reach, -1, 1),
        (left + reach, top + reach, -1, -1),
        (right - reach, top + reach, 1, -1),
    ]
    points = []
    for corner, (x, y, sx, sy) in enumerate(centres):
        for step in range(257):
            angle = (corner + step / 256) * math.pi / 2
            dx = abs(math.cos(angle)) ** (2 / n)
            dy = abs(math.sin(angle)) ** (2 / n)
            points.append((x + sx * reach * dx, y + sy * reach * dy))
    return points


def draw(margin: float, corner: float | SMOOTH) -> Image.Image:
    """The icon on a CANVAS px canvas, the square `margin` in from each edge. `corner` is the
    corners' radius as a share of the square, or SMOOTH for Apple's smooth corners."""
    image = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)
    start, side = margin * CANVAS, (1 - 2 * margin) * CANVAS

    def at(fraction: float) -> float:
        return start + fraction * side

    def disc(x: float, y: float, radius: float, fill: tuple[int, int, int]) -> None:
        pen.ellipse((x - radius, y - radius, x + radius, y + radius), fill=fill)

    if corner is SMOOTH:
        pen.polygon(smooth_square(at(0), at(0), side), fill=BACKGROUND)
    else:
        pen.rounded_rectangle((at(0), at(0), at(1), at(1)), radius=corner * side, fill=BACKGROUND)
    centre = at(0.413)
    handle_end = at(0.822)
    handle_width = 0.139 * side
    pen.line((centre, centre, handle_end, handle_end), fill=GLASS, width=round(handle_width))
    disc(handle_end, handle_end, handle_width / 2, GLASS)
    disc(centre, centre, 0.304 * side, GLASS)
    disc(centre, centre, 0.122 * side, DOT)
    return image


def main() -> None:
    draw(**APPLE).resize((512, 512), Image.Resampling.LANCZOS).save(ASSETS / "icon.png")
    draw(**WINDOWS).save(ASSETS / "icon.ico", sizes=[(n, n) for n in ICO_SIZES])  # Pillow scales it to each size
    print(f"Wrote icon.png and icon.ico to {ASSETS}")


if __name__ == "__main__":
    main()
