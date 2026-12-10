"""Draw the VirusProbe icons into gui/assets: python scripts/make_icons.py

A red shield with a white tick, on a charcoal rounded square: the app's own dark grey and red.
One drawing, made large and scaled down so the edges stay smooth, saved twice: icon.png (macOS
and Linux, including PyInstaller's --icon on macOS) and icon.ico, which holds the sizes Windows
picks from for the title bar, taskbar and the .exe in Explorer. Each also makes the notice's icon.
"""

from pathlib import Path

from PIL import Image, ImageDraw

ASSETS = Path(__file__).resolve().parent.parent / "gui" / "assets"
CANVAS = 2048
BACKGROUND = (35, 39, 46)  # charcoal
SHIELD = (231, 76, 60)  # the red of Malicious
TICK = (255, 255, 255)
_CURVE_STEPS = 64
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)  # what Windows shows at 100% to 200% scaling, and Explorer


def _shield(centre: float, top: float, width: float, height: float) -> list[tuple[float, float]]:
    """A shield outline: a flat top, straight sides, then curves meeting in a point at the bottom."""
    half = width / 2
    shoulder = top + height * 0.42  # where the sides start to curve in
    bottom = top + height
    right = []
    for i in range(_CURVE_STEPS + 1):  # a quadratic curve from the right shoulder to the point
        t = i / _CURVE_STEPS
        control = (centre + half, top + height * 0.82)
        x = (1 - t) ** 2 * (centre + half) + 2 * (1 - t) * t * control[0] + t**2 * centre
        y = (1 - t) ** 2 * shoulder + 2 * (1 - t) * t * control[1] + t**2 * bottom
        right.append((x, y))
    left = [(2 * centre - x, y) for x, y in reversed(right[:-1])]  # the mirror image, back up
    return [(centre - half, top), (centre + half, top), *right, *left]


def draw(size: int = CANVAS) -> Image.Image:
    """The icon, drawn on a `size` px canvas."""
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)

    def px(fraction: float) -> float:
        return fraction * size

    inset = px(0.04)
    pen.rounded_rectangle((inset, inset, size - inset, size - inset), radius=px(0.22), fill=BACKGROUND)

    width, height = px(0.62), px(0.72)
    top = (size - height) / 2 - px(0.01)
    pen.polygon(_shield(px(0.5), top, width, height), fill=SHIELD)

    # The tick: two strokes with round ends and a round elbow.
    stroke = round(px(0.105))
    points = [
        (px(0.5) - width * 0.25, top + height * 0.47),
        (px(0.5) - width * 0.05, top + height * 0.66),
        (px(0.5) + width * 0.27, top + height * 0.30),
    ]
    pen.line(points, fill=TICK, width=stroke, joint="curve")
    for x, y in (points[0], points[-1]):
        pen.ellipse((x - stroke / 2, y - stroke / 2, x + stroke / 2, y + stroke / 2), fill=TICK)
    return image


def main() -> None:
    icon = draw().resize((512, 512), Image.Resampling.LANCZOS)
    icon.save(ASSETS / "icon.png")
    icon.save(ASSETS / "icon.ico", sizes=[(n, n) for n in ICO_SIZES])  # Pillow scales it to each size
    print(f"Wrote icon.png and icon.ico to {ASSETS}")


if __name__ == "__main__":
    main()
