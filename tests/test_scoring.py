import random

from crypto_lab.alphabet import normalize, only_letters
from crypto_lab.scoring import (chi2, detect_language, index_of_coincidence,
                                letter_profile, word_confidence)

corpus = {}
for lang in ("es", "ru", "en"):
    with open(f"crypto_lab/data/corpus_{lang}.txt", encoding="utf-8") as f:
        corpus[lang] = f.read()


def test_profiles_exist():
    for lang in ("es", "ru", "en"):
        prof = letter_profile(lang)
        assert abs(sum(prof.freqs.values()) - 1.0) < 0.01
        assert prof.ic > 0.04


def test_ic_natural_beats_random():
    letters = only_letters(normalize(corpus["en"], "en"), "en")
    rng = random.Random(1)
    uniform = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(300))
    assert index_of_coincidence(letters) > index_of_coincidence(uniform)


def test_detect_language():
    assert detect_language(corpus["es"][:300]) == "es"
    assert detect_language(corpus["ru"][:300]) == "ru"
    assert detect_language(corpus["en"][:300]) == "en"


def test_word_confidence_separates_real_and_garbage():
    real = "el cafe de la manana tiene un poder especial en el barrio"
    garbage = "ххвя эщнйц ызэючхшй кюэьчфю нэющчыюиэцж квзоэ эщнйц"
    assert word_confidence(real, "es") > 0.4
    assert word_confidence(garbage, "ru") < 0.05


def test_chi2_prefers_matching_profile():
    from crypto_lab.ciphers import caesar
    prof = letter_profile("es")
    src = corpus["es"][:400]
    natural = only_letters(normalize(src, "es"), "es")
    ciphered = only_letters(caesar(src, 5, "es", True), "es")
    assert chi2(natural, prof) < chi2(ciphered, prof)
