"""Консольный интерфейс: шифрование, вскрытие и живое демо."""
import argparse
import sys
from importlib import resources

from .ciphers import CryptoError, caesar, substitution, vigenere
from .crackers import crack_auto, crack_caesar, crack_substitution, crack_vigenere

_DEMO = (
    "El café de la mañana tiene un poder especial: el olor del café recién "
    "molido cambia el humor de todo el barrio. En la esquina hay una panadería "
    "pequeña donde el pan del día anterior cuesta la mitad."
)

def _corpus(lang):
    """Начало корпуса нужного языка: демо-тексту хватает 430 символов."""
    from . import data
    return (resources.files(data) / f"corpus_{lang}.txt").read_text(
        encoding="utf-8")[:430]

_EXAMPLES = {
    "caesar": _DEMO,
    "vigenere": None,     # берём из корпуса, чтобы демо вскрытия сработали
    "substitution": None,
}

_KEYS = {"caesar": 7, "vigenere": "ЛИМОН", "substitution": None}


def _sub_key():
    import random
    letters = list("abcdefghijklmnopqrstuvwxyz")
    random.Random(42).shuffle(letters)
    return dict(zip("abcdefghijklmnopqrstuvwxyz", letters))


def main(argv=None):
    argv = list(sys.argv[1:]) if argv is None else list(argv)
    parser = argparse.ArgumentParser(
        prog="crypto-lab",
        description="Классические шифры и их вскрытие: Цезарь, Виженер, подстановка")
    sub = parser.add_subparsers(dest="cmd")

    p_enc = sub.add_parser("encrypt", help="зашифровать текст")
    p_enc.add_argument("text")
    p_enc.add_argument("--cipher", choices=["caesar", "vigenere", "substitution"],
                       required=True)
    p_enc.add_argument("--key", required=True)
    p_enc.add_argument("--lang", default="ru", choices=["ru", "es", "en"])

    p_break = sub.add_parser("break", help="вскрыть шифр без ключа")
    p_break.add_argument("text")
    p_break.add_argument("--lang", default=None, choices=["ru", "es", "en"])

    sub.add_parser("demo", help="зашифровать и вскрыть три классических шифра")

    args = parser.parse_args(argv)
    if args.cmd is None:
        parser.print_help()
        return 0
    try:
        if args.cmd == "encrypt":
            return _encrypt(args)
        if args.cmd == "break":
            report = (crack_caesar(args.text, args.lang)
                      if args.lang else crack_auto(args.text))
            print(report.render())
            return 0
        if args.cmd == "demo":
            return _demo(_corpus)
    except CryptoError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 1
    return 0


def _encrypt(args):
    if args.cipher == "caesar":
        result = caesar(args.text, int(args.key), args.lang, encrypt=True)
        print(f"Шифр Цезаря, сдвиг {args.key}, язык {args.lang}:")
    elif args.cipher == "vigenere":
        result = vigenere(args.text, args.key, args.lang, encrypt=True)
        print(f"Шифр Виженера, ключ «{args.key}», язык {args.lang}:")
    else:
        mapping = _sub_key()
        result = substitution(args.text, mapping, args.lang, encrypt=True)
        print("Шифр подстановки (случайная карта), язык {0}:".format(args.lang))
    print(result)
    return 0


def _demo(corpus_loader):
    import random
    for name, source in (("Цезарь", "caesar"), ("Виженер", "vigenere"),
                         ("подстановка", "substitution")):
        text = _EXAMPLES[source] or corpus_loader(
            "ru" if source == "vigenere" else "es")
        if source == "caesar":
            ciphered = caesar(text, 7, "es", encrypt=True)
            key = "сдвиг 7"
        elif source == "vigenere":
            ciphered = vigenere(text, "ЛИМОН", "ru", encrypt=True)
            key = "ключ ЛИМОН"
        else:
            letters = list("abcdefghijklmnopqrstuvwxyz")
            random.Random(42).shuffle(letters)
            mapping = dict(zip("abcdefghijklmnopqrstuvwxyz", letters))
            ciphered = substitution(text, mapping, "es", encrypt=True)
            key = "случайная карта"
        report = crack_auto(ciphered)
        print("=" * 62)
        print(f"[{name}] зашифровано ({key}):")
        print(f"  {ciphered[:90]}...")
        print(report.render())
    print("=" * 62)
    return 0
