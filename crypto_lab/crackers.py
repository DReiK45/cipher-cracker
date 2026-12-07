"""Вскрытие шифров без ключа: три метода и автоопределение.

Методы классические - статистика вместо нейросетей:
- Цезарь: перебор сдвигов, хи-квадрат против частот языка.
- Виженер: перебор длин ключа по индексу совпадения, каждый столбец -
  отдельный Цезарь.
- Подстановка: частотная стартовая карта + подъём на холм по биграммам
  (инкрементальный пересчёт оценки при обмене двух букв).

Уверенность у всех методов единая и честная: доля слов расшифровки,
которые есть среди самых частых слов языка. Биграммную модель подъём
на холм может перехитрить, а реальные слова - нет.
"""
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .alphabet import ALPHABETS, lang_name, normalize, only_letters
from .ciphers import CryptoError, caesar, vigenere
from .scoring import (average_column_ic, bigram_model, chi2, corpus_text,
                      detect_language, letter_profile, word_confidence)


@dataclass
class Report:
    """Результат вскрытия: что нашли и насколько уверены."""
    cipher: str
    lang: str
    plaintext: str
    key: str = ""
    confidence: float = 0.0
    notes: list = field(default_factory=list)

    def render(self):
        conf = ("высокая" if self.confidence >= 0.30 else
                "средняя" if self.confidence >= 0.12 else "низкая")
        lines = [f"Шифр: {self.cipher}, язык: {lang_name(self.lang)}"]
        if self.key:
            lines.append(f"Ключ: {self.key}")
        lines.append(f"Уверенность: {conf} ({round(self.confidence * 100)}%)")
        lines.append(f"Текст: {self.plaintext}")
        for n in self.notes:
            lines.append(f"Примечание: {n}")
        return "\n".join(lines)


def _require_letters(text, lang, minimum):
    letters = only_letters(normalize(text, lang), lang)
    if len(letters) < minimum:
        raise CryptoError(f"слишком короткий текст: {len(letters)} букв, "
                          f"нужно хотя бы {minimum}")
    return letters


# --- Цезарь ---------------------------------------------------------------

def crack_caesar(text, lang=None):
    """Перебирает все сдвиги, выбирает лучший по хи-квадрату. При
    lang=None пробует все языки и оставляет самый правдоподобный."""
    if lang is None:
        reports = []
        for candidate_lang in ALPHABETS:
            try:
                reports.append(crack_caesar(text, candidate_lang))
            except CryptoError:
                pass
        if not reports:
            raise CryptoError("не смог определить язык: текст слишком короткий")
        return max(reports, key=lambda r: r.confidence)
    _require_letters(text, lang, 20)
    profile = letter_profile(lang)
    alphabet = ALPHABETS[lang]
    scores = {}
    for shift in range(len(alphabet)):
        candidate = caesar(text, -shift, lang, encrypt=True)
        scores[shift] = chi2(only_letters(normalize(candidate, lang), lang), profile)
    best = min(scores, key=scores.get)
    plaintext = caesar(text, -best, lang, encrypt=True)
    return Report(cipher="Цезарь", lang=lang, plaintext=plaintext,
                  key=str(best), confidence=word_confidence(plaintext, lang),
                  notes=[f"проверено {len(alphabet)} сдвигов"])


# --- Виженер --------------------------------------------------------------

def _column_key(col, lang):
    """Лучший сдвиг для одного столбца по хи-квадрату."""
    profile = letter_profile(lang)
    alphabet = ALPHABETS[lang]
    counts = Counter(col)
    n = len(col)
    scores = []
    for shift in range(len(alphabet)):
        stat = 0.0
        for ch, p in profile.freqs.items():
            expected = p * n
            observed = counts.get(alphabet[(alphabet.find(ch) + shift) % len(alphabet)], 0)
            stat += (observed - expected) ** 2 / expected
        scores.append(stat)
    return scores.index(min(scores))


def crack_vigenere(text, lang=None, max_key_len=12):
    """Перебирает длины ключа от 2 до min(max_key_len, буквы // 30), для
    каждой собирает ключ по столбцам и оценивает расшифровку по словам.
    Работает при >= 60 буквах в тексте."""
    if lang is None:
        reports = []
        for candidate_lang in ALPHABETS:
            try:
                reports.append(crack_vigenere(text, candidate_lang, max_key_len))
            except CryptoError:
                pass
        if not reports:
            raise CryptoError("текст коротковат для Виженера: нужно хотя бы "
                              "60 букв")
        return max(reports, key=lambda r: r.confidence)
    letters = _require_letters(text, lang, 60)
    max_k = min(max_key_len, len(letters) // 30)
    if max_k < 2:
        raise CryptoError(f"текст коротковат для Виженера: нужно хотя бы "
                          f"60 букв, чтобы различить ключи длиной 2+")

    best_report, best_conf = None, -1.0
    for k in range(2, max_k + 1):
        key = "".join(ALPHABETS[lang][_column_key(letters[i::k], lang)]
                      for i in range(k))
        plaintext = vigenere(text, key, lang, encrypt=False)
        conf = word_confidence(plaintext, lang)
        if conf > best_conf:
            best_report, best_conf = (key, plaintext, conf), conf
    key, plaintext, conf = best_report
    notes = [f"длина ключа {len(key)}; проверены длины 2..{max_k}"]
    if conf < 0.12:
        notes.append("ключ, скорее всего, неверный: текст слишком короткий "
                     "или шифр не Виженер")
    return Report(cipher="Виженер", lang=lang, plaintext=plaintext, key=key,
                  confidence=conf, notes=notes)


# --- Подстановка ----------------------------------------------------------

class _HillClimb:
    """Подъём на холм с инкрементальным пересчётом биграммной оценки.

    Хранит шифротекст как список индексов пар (a, b) и для каждой буквы
    списки пар, в которых она участвует. Обмен двух букв пересчитывает
    только затронутые биграммы - в сотни раз быстрее полного прохода.
    """

    def __init__(self, letters, lang):
        self.alphabet = ALPHABETS[lang]
        self.model = bigram_model(lang)
        self.index = {ch: i for i, ch in enumerate(self.alphabet)}
        self.pairs = []
        self.first_of = defaultdict(list)
        self.second_of = defaultdict(list)
        for i in range(len(letters) - 1):
            a, b = letters[i], letters[i + 1]
            ia, ib = self.index.get(a, -1), self.index.get(b, -1)
            if ia >= 0 and ib >= 0:
                pid = len(self.pairs)
                self.pairs.append((ia, ib))
                self.first_of[ia].append(pid)
                self.second_of[ib].append(pid)
        self.perm = list(range(len(self.alphabet)))  # индекс шифра -> индекс текста
        self._score_cache = {}

    def full_score(self):
        logs, floor = self.model.logs, self.model.floor
        plain = self.alphabet
        total = 0.0
        for ia, ib in self.pairs:
            bg = plain[self.perm[ia]] + plain[self.perm[ib]]
            total += logs.get(bg, floor)
        return total

    def _pair_value(self, pid, perm):
        logs, floor = self.model.logs, self.model.floor
        plain = self.alphabet
        ia, ib = self.pairs[pid]
        return logs.get(plain[perm[ia]] + plain[perm[ib]], floor)

    def try_swap(self, ia, ib):
        """Оценка обмена двух букв без его применения."""
        affected = set(self.first_of[ia]) | set(self.second_of[ia])
        affected |= set(self.first_of[ib]) | set(self.second_of[ib])
        delta = 0.0
        for pid in affected:
            old = self._pair_value(pid, self.perm)
            self.perm[ia], self.perm[ib] = self.perm[ib], self.perm[ia]
            new = self._pair_value(pid, self.perm)
            self.perm[ia], self.perm[ib] = self.perm[ib], self.perm[ia]
            delta += new - old
        return delta

    def apply_swap(self, ia, ib, delta):
        self.perm[ia], self.perm[ib] = self.perm[ib], self.perm[ia]
        self.score += delta

    def decode_index(self, cipher_index):
        return self.alphabet[self.perm[cipher_index]]


def _frequency_start(counts, lang, rng):
    """Стартовая карта: частые буквы шифра -> частые буквы корпуса."""
    profile = letter_profile(lang)
    alphabet = ALPHABETS[lang]
    cipher_sorted = [c for c, _ in counts.most_common()]
    plain_sorted = sorted(alphabet, key=lambda p: -profile.freqs.get(p, 0.0))
    unseen = [c for c in alphabet if c not in set(cipher_sorted)]
    mapping = dict(zip(cipher_sorted + unseen, plain_sorted))
    if rng.random() < 0.6:   # лёгкое встряхивание, чтобы рестарты отличались
        a, b = rng.sample(alphabet, 2)
        mapping[a], mapping[b] = mapping[b], mapping[a]
    return mapping


def crack_substitution(text, lang=None, restarts=12, steps=2000, seed=1337):
    """Подъём на холм по биграммам с рестартами от частотной карты."""
    if lang is None:
        reports = []
        for candidate_lang in ALPHABETS:
            try:
                reports.append(crack_substitution(text, candidate_lang,
                                                  restarts, steps, seed))
            except CryptoError:
                pass
        if not reports:
            raise CryptoError("текст коротковат для подстановки: нужно "
                              "хотя бы 120 букв, лучше 300+")
        return max(reports, key=lambda r: r.confidence)
    letters = _require_letters(text, lang, 120)
    alphabet = ALPHABETS[lang]
    index = {ch: i for i, ch in enumerate(alphabet)}
    rng = random.Random(seed)
    counts = Counter(ch for ch in letters)
    climb = _HillClimb(letters, lang)

    best_perm, best_score = None, float("-inf")
    for _ in range(restarts):
        start = _frequency_start(counts, lang, rng)
        climb.perm = [index[start[alphabet[i]]] for i in range(len(alphabet))]
        climb.score = climb.full_score()
        for _ in range(steps):
            ia, ib = rng.sample(range(len(alphabet)), 2)
            delta = climb.try_swap(ia, ib)
            if delta > 0:
                climb.apply_swap(ia, ib, delta)
        if climb.score > best_score:
            best_perm, best_score = list(climb.perm), climb.score

    climb.perm = best_perm
    mapping = {ch: climb.decode_index(index[ch]) for ch in index}
    plaintext = "".join(mapping.get(ch, ch) for ch in text)
    conf = word_confidence(plaintext, lang)
    notes = [f"рестартов: {restarts}, шагов на рестарт: {steps}"]
    if conf < 0.12:
        notes.append("вероятнее всего, текст слишком короткий для уверенного "
                     "вскрытия подстановки: чем длиннее, тем точнее")
    return Report(cipher="подстановка", lang=lang, plaintext=plaintext,
                  key="", confidence=conf, notes=notes)


# --- Автоопределение ------------------------------------------------------

def crack_auto(text):
    """Пробует все шифры на всех языках и выбирает самый правдоподобный."""
    attempts = (
        (crack_caesar, "Цезарь"),
        (crack_vigenere, "Виженер"),
        (crack_substitution, "подстановка"),
    )
    candidates, errors = [], []
    for fn, name in attempts:
        try:
            candidates.append(fn(text))
        except CryptoError as e:
            errors.append(f"{name}: {e}")
    if not candidates:
        raise CryptoError("вскрыть не удалось: " + "; ".join(errors))
    best = max(candidates, key=lambda r: r.confidence)
    if best.confidence < 0.12:
        best.notes.append("уверенность низкая: возможно, это другой шифр "
                          "или текст слишком короткий")
    return best
