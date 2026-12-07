from crypto_lab.cli import main


def test_encrypt_caesar(capsys):
    code = main(["encrypt", "тест", "--cipher", "caesar", "--key", "3"])
    assert code == 0
    assert "Шифр Цезаря" in capsys.readouterr().out


def test_break_caesar(capsys):
    text = "гуржф мж в ерфхг акжфж лцзф фнжфзж кое ерж"
    code = main(["break", text])
    assert code == 0
    assert "Шифр" in capsys.readouterr().out


def test_demo(capsys):
    code = main(["demo"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Цезарь" in out and "Виженер" in out and "подстановка" in out
