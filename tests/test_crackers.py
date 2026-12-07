import random

import pytest

from crypto_lab.alphabet import ALPHABETS, normalize, only_letters
from crypto_lab.ciphers import CryptoError, caesar, substitution, vigenere
from crypto_lab.crackers import (crack_auto, crack_caesar, crack_substitution,
                                 crack_vigenere)

corpus = {}
for lang in ("es", "ru", "en"):
    with open(f"crypto_lab/data/corpus_{lang}.txt", encoding="utf-8") as f:
        corpus[lang] = f.read()


def test_caesar_crack_es():
    src = corpus["es"][:430]
    r = crack_caesar(caesar(src, 7, "es", True), "es")
    assert r.key == "7"
    assert r.plaintext == normalize(src, "es")
    assert r.confidence >= 0.3


def test_caesar_crack_ru_auto():
    src = corpus["ru"][:430]
    r = crack_caesar(caesar(src, 11, "ru", True))
    assert r.lang == "ru" and r.key == "11"
    assert r.plaintext == normalize(src, "ru")


def test_caesar_crack_en():
    src = corpus["en"][:430]
    r = crack_caesar(caesar(src, 3, "en", True), "en")
    assert r.plaintext == normalize(src, "en")


def test_vigenere_crack_es():
    src = corpus["es"][:430]
    r = crack_vigenere(vigenere(src, "CLAVE", "es", True), "es")
    assert r.key == "clave"
    assert r.plaintext == normalize(src, "es")
    assert r.confidence >= 0.3


def test_vigenere_crack_ru_auto():
    src = corpus["ru"][:430]
    r = crack_vigenere(vigenere(src, "ЛИМОН", "ru", True))
    assert r.lang == "ru" and r.key == "лимон"
    assert r.plaintext == normalize(src, "ru")


def test_vigenere_short_text_refused():
    with pytest.raises(CryptoError):
        crack_vigenere("слишком короткий текст", "ru")


def test_substitution_crack_es():
    src = only_letters(normalize(corpus["es"], "es"), "es")[:400]
    alphabet = ALPHABETS["es"]
    shuffled = list(alphabet)
    random.Random(9).shuffle(shuffled)
    enc_map = dict(zip(alphabet, shuffled))
    ciphered = "".join(enc_map[ch] for ch in src)
    r = crack_substitution(ciphered, "es")
    acc = sum(a == b for a, b in zip(r.plaintext, src)) / len(src)
    assert acc >= 0.95


def test_substitution_garbage_is_honest():
    src = only_letters(normalize(corpus["es"], "es"), "es")[:400]
    rng = random.Random(3)
    garbage = "".join(rng.choice(ALPHABETS["es"]) for _ in range(400))
    r = crack_substitution(garbage, "es")
    assert r.confidence < 0.12


def test_auto_picks_right_cipher():
    src = corpus["es"][:430]
    r = crack_auto(caesar(src, 7, "es", True))
    assert r.cipher == "Цезарь" and r.key == "7"

    r = crack_auto(vigenere(src, "CLAVE", "es", True))
    assert r.cipher == "Виженер" and r.key == "clave"


def test_auto_garbage_reports_low_confidence():
    rng = random.Random(4)
    garbage = " ".join(
        "".join(rng.choice("абвгдежзийклмнопрстуфхцчшщъыьэюя") for _ in range(6))
        for _ in range(40))
    r = crack_auto(garbage)
    assert r.confidence < 0.12
    assert r.notes


def test_auto_too_short():
    with pytest.raises(CryptoError):
        crack_auto("ххвя эщнйц ызэ")
