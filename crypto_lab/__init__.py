"""crypto-lab: шифруем, вскрываем и показываем, как это работает."""
from .alphabet import ALPHABETS, lang_name, normalize, only_letters
from .ciphers import CryptoError, caesar, substitution, vigenere
from .crackers import Report, crack_auto, crack_caesar, crack_substitution, crack_vigenere
from .scoring import BigramModel, LetterProfile, detect_language, index_of_coincidence

__all__ = ["ALPHABETS", "lang_name", "normalize", "only_letters",
           "CryptoError", "caesar", "vigenere", "substitution",
           "Report", "crack_auto", "crack_caesar", "crack_substitution",
           "crack_vigenere", "BigramModel", "LetterProfile",
           "detect_language", "index_of_coincidence"]
__version__ = "0.1.0"
