import pytest

from crypto_lab.alphabet import normalize
from crypto_lab.ciphers import CryptoError, caesar, substitution, vigenere


def test_caesar_roundtrip():
    text = "Привет, мир! Тест 123."
    enc = caesar(text, 7, "ru", encrypt=True)
    dec = caesar(enc, 7, "ru", encrypt=False)
    assert dec == normalize(text, "ru")


def test_caesar_wraps():
    assert caesar("я", 1, "ru", encrypt=True) == normalize("а", "ru")[:1]


def test_vigenere_roundtrip():
    text = "El café de la mañana, un poder especial."
    enc = vigenere(text, "CLAVE", "es", encrypt=True)
    dec = vigenere(enc, "clave", "es", encrypt=False)
    assert dec == normalize(text, "es")


def test_vigenere_key_is_normalized():
    assert vigenere("abc", "AB", "en", encrypt=True) == "acc"


def test_vigenere_rejects_digit_key():
    with pytest.raises(CryptoError):
        vigenere("abc", "12", "en", encrypt=True)


def test_substitution_roundtrip():
    text = "hola mundo"
    mapping = dict(zip("abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm"))
    enc = substitution(text, mapping, "es", encrypt=True)
    dec = substitution(enc, {v: k for k, v in mapping.items()}, "es", encrypt=True)
    assert dec == text


def test_empty_text_raises():
    with pytest.raises(CryptoError):
        caesar("", 1, "en", encrypt=True)
