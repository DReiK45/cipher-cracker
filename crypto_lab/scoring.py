"""Статистика языка: частоты букв, индекс совпадения, биграммная модель.

Профили строятся из встроенных текстовых корпусов (crypto_lab/data/) -
никаких внешних загрузок, всё работает офлайн.
"""
import os
import unicodedata
from collections import Counter
from dataclasses import dataclass

from .alphabet import ALPHABETS, normalize, only_letters

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
_LANGS = ("ru", "es", "en")


class CryptoError(Exception):
    """Ошибка шифрования или вскрытия."""


@dataclass
class LetterProfile:
    lang: str
    freqs: dict          # буква -> доля от 0 до 1
    ic: float            # ожидаемый индекс совпадения


@dataclass
class BigramModel:
    lang: str
    logs: dict           # биграмма -> log(P), буквы без логов получают floor
    floor: float

    def score(self, letters):
        return sum(self.logs.get(letters[i:i + 2], self.floor)
                   for i in range(len(letters) - 1))


_profiles = {}


def letter_profile(lang):
    """Профиль частот букв из корпуса языка."""
    if lang in _profiles:
        return _profiles[lang]
    text = corpus_text(lang)
    letters = only_letters(text, lang)
    if len(letters) < 200:
        raise CryptoError(f"корпус слишком короткий: {lang}")
    counts = Counter(letters)
    total = sum(counts.values())
    freqs = {ch: c / total for ch, c in counts.items()}
    ic = sum((c / total) ** 2 for c in counts.values()) * len(letters) / (len(letters) - 1)
    prof = LetterProfile(lang=lang, freqs=freqs, ic=ic)
    _profiles[lang] = prof
    return prof


_bigrams = {}


def bigram_model(lang):
    """Биграммная модель: log(P) каждой биграммы корпуса."""
    if lang in _bigrams:
        return _bigrams[lang]
    letters = only_letters(corpus_text(lang), lang)
    counts = Counter(letters[i:i + 2] for i in range(len(letters) - 1))
    total = sum(counts.values())
    logs = {bg: log2(c / total) for bg, c in counts.items()}
    model = BigramModel(lang=lang, logs=logs, floor=log2(0.01 / total))
    _bigrams[lang] = model
    return model


def corpus_text(lang):
    path = os.path.join(DATA_DIR, f"corpus_{lang}.txt")
    if not os.path.exists(path):
        raise CryptoError(f"нет корпуса для языка: {lang}")
    with open(path, encoding="utf-8") as f:
        return f.read()


def detect_language(text):
    """Определяет язык по частотам букв (хи-квадрат против всех профилей)."""
    best = None
    for lang in _LANGS:
        letters = only_letters(normalize(text, lang), lang)
        if len(letters) < 30:
            continue
        prof = letter_profile(lang)
        chi = chi2(letters, prof)
        if best is None or chi < best[1]:
            best = (lang, chi)
    return best[0] if best else None


def chi2(letters, profile):
    """Хи-квадрат наблюдаемых частот против профиля языка."""
    counts = Counter(letters)
    n = len(letters)
    stat = 0.0
    for ch, p in profile.freqs.items():
        expected = p * n
        stat += (counts.get(ch, 0) - expected) ** 2 / expected
    for ch, c in counts.items():
        if ch not in profile.freqs:
            stat += c * c / c
    return stat


def index_of_coincidence(letters):
    """IC: вероятность, что две случайные буквы текста совпадают."""
    counts = Counter(letters)
    n = sum(counts.values())
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def average_column_ic(text, k):
    """Средний IC по k столбцам - для поиска длины ключа Виженера."""
    letters = text
    ics = []
    for i in range(k):
        col = letters[i::k]
        if len(col) > 1:
            ics.append(index_of_coincidence(col))
    return sum(ics) / len(ics) if ics else 0.0


def log2(x):
    import math
    return math.log(x, 2)


# Самые частые слова каждого языка. Используются как независимая проверка
# качества расшифровки: биграммная модель можно перехитрить, слова - нет.
COMMON_WORDS = {
    "es": """el la los las de del que y en un una es por con no se su para como
             pero mas sin sobre tambien hay este esta eso son fue muy cuando todo
             ya o si mi me lo al le han ano anos vida gente dia cada vez casa
             tiempo noche algo quien entre solo todos despues desde ser era hasta
             donde dice hacer hacer porque nada poco bien otro otra nadie""".split(),
    "ru": """и в не на я что он с как а то все она так его но да ты к у же вы за
             бы по только ее мне было вот от меня еще нет о из теперь когда даже
             ну вдруг ли если уже или ни был до там потом себя где есть надо для
             мы их чем была этот почти чтобы сейчас можно при всегда конечно над
             после через это ими весь день год жизнь люди время дело очень свой
             свою своего еще никто много без более весь снова""".split(),
    "en": """the of and to in a is that it for as with was on are by this be from
             or an which one had not but what all were when we there can been
             more if will no most my they so at has do first then time out into
             than its only other new some could two may every people year work
             day good make just know take like because about after before write
             test code data system""".split(),
}

_common_sets = {}


def common_words(lang):
    if lang not in _common_sets:
        _common_sets[lang] = set(COMMON_WORDS[lang])
    return _common_sets[lang]


def word_confidence(plaintext, lang):
    """Доля слов расшифровки, которые есть среди самых частых слов языка.

    Независимая от биграмм метрика: у перехитрившего модель мусора её нет.
    """
    import re
    tokens = re.findall(r"[a-zа-яёñ]+", plaintext.lower())
    if not tokens:
        return 0.0
    words = common_words(lang)
    hit = sum(1 for t in tokens if t in words)
    return round(hit / len(tokens), 3)
