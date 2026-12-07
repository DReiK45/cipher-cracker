"""Алфавиты и нормализация текста.

Агент криптоанализа работает с тремя языками: английский, испанский
и русский. Диакритика сворачивается (á -> a, ё -> е), в анализе остаются
только буквы выбранного алфавита.
"""
import unicodedata

ALPHABETS = {
    "en": "abcdefghijklmnopqrstuvwxyz",
    "es": "abcdefghijklmnopqrstuvwxyz",   # ñ сворачивается в n
    "ru": "абвгдежзийклмнопрстуфхцчшщъыьэюя",  # ё сворачивается в е
}

_LANG_NAMES = {"en": "английский", "es": "испанский", "ru": "русский"}


def lang_name(lang):
    return _LANG_NAMES.get(lang, lang)


def normalize(text, lang):
    """Приводит текст к нижнему регистру и к буквам нужного алфавита.

    Диакритика снимается (cafe -> cafe), ё сворачивается в е. Кириллическое
    й защищаем заглушкой: NFD разваливает его на и + диакритику, что ломало
    бы сдвиги Цезаря и Виженера.
    """
    if lang not in ALPHABETS:
        raise KeyError(f"нет такого языка: {lang}")
    s = unicodedata.normalize("NFC", text.lower())
    s = s.replace("\u0451", "\u0435")   # ё -> е (в любой позиции)
    s = s.replace("\u0439", "\u0001")  # й -> заглушка
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return s.replace("\u0001", "\u0439")


def only_letters(text, lang):
    """Оставляет только буквы алфавита - для статистики."""
    letters = set(ALPHABETS[lang])
    return "".join(ch for ch in text if ch in letters)
