"""Draw the VirusProbe icons into gui/assets: python scripts/make_icons.py

A white magnifying glass with a red dot in the lens, on a blue rounded square: the app's Scan
button blue and Malicious red. Drawn large and scaled down so the edges stay smooth, and saved
twice: icon.ico, which holds the sizes Windows picks from for the title bar, taskbar and the .exe
in Explorer, and icon.png (macOS and Linux, including PyInstaller's --icon on macOS). Each also
makes the notice's icon.
"""

from pathlib import Path

from PIL import Image, ImageDraw

ASSETS = Path(__file__).resolve().parent.parent / "gui" / "assets"
CANVAS = 2048
BACKGROUND = (13, 110, 253)  # the theme's primary blue, as on the Scan button
GLASS = (255, 255, 255)
DOT = (220, 53, 69)  # the theme's danger red, as for Malicious
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)  # what Windows shows at 100% to 200% scaling, and Explorer
WINDOWS = {"margin": 0.0, "corner": 0.18}  # edge to edge, like the other taskbar icons
APPLE = {"margin": 100 / 1024, "corner": 0.225}  # Apple's app icon grid: an 824 px square on a 1024 px canvas


def draw(margin: float, corner: float, size: int = CANVAS) -> Image.Image:
    """The icon on a `size` px canvas, the square `margin` in from each edge; `corner` is the
    corners' radius as a share of the square."""
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)
    start, side = margin * size, (1 - 2 * margin) * size

    def at(fraction: float) -> float:
        return start + fraction * side

    def disc(x: float, y: float, radius: float, fill: tuple[int, int, int]) -> None:
        pen.ellipse((x - radius, y - radius, x + radius, y + radius), fill=fill)

    pen.rounded_rectangle((at(0), at(0), at(1), at(1)), radius=corner * side, fill=BACKGROUND)
    centre, handle_end, handle_width = at(0.413), at(0.822), 0.139 * side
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
