"""Три классических шифра: Цезарь, Виженер и простая подстановка.

Все функции работают с уже нормализованным текстом; знаки, не входящие
в алфавит (пробелы, знаки препинания, цифры), проходят насквозь -
так вскрытый текст остаётся читаемым.
"""
from .alphabet import ALPHABETS, normalize


class CryptoError(Exception):
    """Ошибка шифрования или вскрытия."""


def _check(text, lang):
    if lang not in ALPHABETS:
        raise CryptoError(f"нет такого языка: {lang}")
    if not text:
        raise CryptoError("пустой текст")


def _shift_char(ch, k, alphabet, encrypt=True):
    i = alphabet.find(ch)
    if i < 0:
        return ch
    return alphabet[(i + k) % len(alphabet)] if encrypt else alphabet[(i - k) % len(alphabet)]


def caesar(text, key, lang, encrypt=True):
    """Цезарь: единый сдвиг по алфавиту. Текст нормализуется заранее:
    диакритика сворачивается (cafe -> cafe), регистр приводится к нижнему."""
    _check(text, lang)
    text = normalize(text, lang)
    alphabet = ALPHABETS[lang]
    key = int(key) % len(alphabet)
    return "".join(_shift_char(ch, key, alphabet, encrypt) for ch in text)


def vigenere(text, key, lang, encrypt=True):
    """Виженер: сдвиг повторяющегося ключа-слова. Текст нормализуется
    заранее, как и в caesar."""
    _check(text, lang)
    text = normalize(text, lang)
    alphabet = ALPHABETS[lang]
    key = "".join(ch for ch in normalize(key, lang) if ch in alphabet)
    if not key:
        raise CryptoError("ключ должен содержать буквы алфавита")
    n = len(alphabet)
    shifts = [alphabet.find(ch) for ch in key]
    out, i = [], 0
    for ch in text:
        if ch in alphabet:
            k = shifts[i % len(shifts)]
            out.append(_shift_char(ch, k if encrypt else -k, alphabet, True))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def substitution(text, mapping, lang, encrypt=True):
    """Подстановка: mapping - словарь cipher->plain (расшифровка) или
    plain->cipher (шифрование). Текст нормализуется заранее; буквы вне
    карты остаются как есть."""
    _check(text, lang)
    text = normalize(text, lang)
    alphabet = ALPHABETS[lang]
    if not mapping:
        raise CryptoError("пустая карта подстановки")
    out = []
    for ch in text:
        if encrypt:
            out.append(mapping.get(ch, ch))
        else:
            out.append(mapping.get(ch, ch))
    return "".join(out)
