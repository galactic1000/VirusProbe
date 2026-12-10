import pytest

from gui.view import _contrast, _readable

WHITE, BLACK, TEXT_ON_WHITE, TEXT_ON_DARK = "#ffffff", "#000000", "#212529", "#ffffff"


def test_contrast_runs_from_1_to_21() -> None:
    assert _contrast(WHITE, WHITE) == pytest.approx(1)
    assert _contrast(BLACK, WHITE) == pytest.approx(21)
    assert _contrast(WHITE, BLACK) == _contrast(BLACK, WHITE)


@pytest.mark.parametrize("colour", ["#18bc9c", "#b8960b", "#3498db", "#e8651a"])  # the theme's pale ones
def test_pale_colours_are_darkened_on_white(colour) -> None:
    readable = _readable(colour, WHITE, TEXT_ON_WHITE)
    assert _contrast(readable, WHITE) >= 4.5
    assert _contrast(readable, WHITE) < 6  # only as far as needed: still its own colour


def test_a_readable_colour_is_left_alone() -> None:
    assert _readable("#f1c40f", "#222222", TEXT_ON_DARK) == "#f1c40f"
