import pytest

from crypto_lab.alphabet import ALPHABETS, normalize, only_letters


def test_normalize_folds_accents():
    assert normalize("Café mañAna", "es") == "cafe manana"


def test_normalize_folds_yo():
    assert normalize("ЁЖИК", "ru") == "ежик"


def test_normalize_keeps_short_i():
    # й не должен разваливаться на и + диакритику
    assert normalize("СЛОВОЙ", "ru") == "словой"


def test_only_letters():
    assert only_letters(normalize("Привет, мир! 123", "ru"), "ru") == "приветмир"


def test_unknown_lang():
    with pytest.raises(KeyError):
        normalize("x", "fr")
