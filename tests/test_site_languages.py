import sys
import time
import unittest
from unittest import mock

from tests.test_typosquat_sites import _load_typosquat_sites

UPSTREAM = "OpenCore Legacy Patcher"  # Dortania's app, which the articles are about


class TestLanguages(unittest.TestCase):
    def setUp(self) -> None:
        self.ts = _load_typosquat_sites()
        self.languages = self.ts.languages

    def threats(self, body: str) -> list:
        page = f"<html><head><title>{UPSTREAM}</title></head><body>{body}</body></html>"
        with (
            mock.patch.object(self.ts, "fetch", return_value=(200, "", "")),
            mock.patch.object(self.ts, "hosted_malware", return_value=[]),
        ):
            return self.ts.attack_names(self.ts.site_threats(page, "https://lookalike.example/"))

    def test_every_word_is_found_in_lowercase_and_capitals(self) -> None:
        tables = {k: v for k, v in vars(self.languages).items() if k.isupper() and isinstance(v, dict) and "zh" in v}
        self.assertGreater(len(tables), 10)
        for name, table in tables.items():
            pattern = self.languages.pattern(table)
            for lang, line in table.items():
                for word in line.split("|"):
                    text = word.replace("*", "").replace("~", " ")
                    for shown in (text, text.upper(), text.capitalize()):
                        with self.subTest(table=name, lang=lang, text=shown):
                            self.assertTrue(pattern.search(self.ts.fold(f"x {shown} x")))

    def test_download_buttons(self) -> None:
        for label in ("Скачать", "СКАЧАТЬ", "Завантажити", "İndir", "Télécharger", "Letöltés", "立即下载", "無料ダウンロード", "تحميل"):
            with self.subTest(label=label):
                self.assertEqual(self.ts.download_links(f'<a href="/x">{label}</a>', "https://a.example/"), {"https://a.example/x"})
        for label in ("Indirect boot", "О проекте", "关于"):
            with self.subTest(label=label):
                self.assertEqual(self.ts.download_links(f'<a href="/x">{label}</a>', "https://a.example/"), set())

    def test_clickfix(self) -> None:
        for body in ("Подтвердите, что вы человек. Нажмите клавиши Windows + R, затем Ctrl + V",
                     "请确认您是真人：按 Windows 键 + R，然后粘贴", "Bestätigen Sie, dass Sie ein Mensch sind: Windows-Taste + R, dann Strg + V",
                     "Confirme que você é humano. Abra o Terminal e cole o comando"):
            with self.subTest(body=body):
                self.assertEqual(self.threats(body), ["ClickFix (malicious copy and paste)"])

    def test_other_attacks(self) -> None:
        self.assertEqual(self.threats("Пароль от архива: 1234"), ["Scanner evasion (encrypted download)"])
        self.assertEqual(self.threats("解压密码：1234"), ["Scanner evasion (encrypted download)"])
        self.assertEqual(self.threats("Tarayıcınız güncel değil"), ["Fake browser update (drive-by)"])
        self.assertEqual(self.threats("输入您的助记词 <input name=a>"), ["Crypto wallet phishing"])

    def test_ordinary_guides_are_not_attacks(self) -> None:
        for body in ("Откройте Терминал и вставьте команду. Эта страница защищена reCAPTCHA.",
                     "Terminal öffnen und den Befehl einfügen. Geschützt durch reCAPTCHA.",
                     "请打开终端并输入命令。FileVault 需要密码。", "Ihren Wiederherstellungsschlüssel eingeben <input name=a>",
                     "Introduzca la contraseña de administrador. Abra el Terminal."):
            with self.subTest(body=body):
                self.assertEqual(self.threats(body), [])

    def test_fake_404_and_parked_pages(self) -> None:
        for title in ("Страница не найдена", "页面不存在", "P&aacute;gina no encontrada", "ページが見つかりません", "Sayfa Bulunamadı"):
            with self.subTest(title=title):
                self.assertTrue(self.ts.is_fake_404("lookalike.example", 200, f"<title>{title}</title>"))
        self.assertFalse(self.ts.is_fake_404("lookalike.example", 200, "<title>Диск не найден: что делать</title>"))
        for text in ("Домен продаётся", "此域名出售", "Ce domaine est à vendre"):
            with self.subTest(text=text):
                self.assertTrue(self.ts.for_sale("https://lookalike.example/", f"<p>{text}</p>"))

    def test_article_claims(self) -> None:
        def claim(text):
            return self.ts.t2_claim(self.ts.fold(text))
        for text in (f"{UPSTREAM} теперь поддерживает Mac с чипом T2.", f"{UPSTREAM}现已支持T2芯片的Mac。",
                     f"{UPSTREAM}がT2チップ搭載Macに対応。", f"{UPSTREAM} ondersteunt nu T2-Macs.",
                     f"{UPSTREAM} obsługuje teraz komputery Mac z T2."):
            with self.subTest(text=text):
                self.assertTrue(claim(text))
        for text in (f"{UPSTREAM} не поддерживает Mac с чипом T2.", f"{UPSTREAM}不支持T2芯片的Mac。",
                     f"{UPSTREAM}はT2チップ搭載Macに対応していません。", f"{UPSTREAM} ondersteunt geen T2-Macs.",
                     f"{UPSTREAM} T2 Mac'leri desteklemiyor.", f"{UPSTREAM} přidává Tahoe, ale nepodporuje T2.",
                     f"{UPSTREAM}支持T2芯片吗？请看下文。", f"Поддерживает ли {UPSTREAM} чип T2?"):
            with self.subTest(text=text):
                self.assertEqual(claim(text), "")
        self.assertEqual(self.ts.false_claim(self.ts.fold(f"{UPSTREAM}支持macOS 27和更多系统。"))[0], "macos27")
        self.assertIsNone(self.ts.false_claim(self.ts.fold(f"{UPSTREAM} не поддерживает macOS 27.")))

    def test_unofficial_notice(self) -> None:
        for text in ("неофициальный проект", "非官方版本", "nieoficjalna wersja", "projet non officiel"):
            with self.subTest(text=text):
                self.assertTrue(self.ts.UNOFFICIAL.search(self.ts.fold(text)))

    def test_encodings(self) -> None:
        decode = self.languages.decode_page
        for codec, name, text in (("cp1251", "windows-1251", "Скачать"), ("gb18030", "gb2312", "下载"),
                                  ("cp932", "Shift_JIS", "ダウンロード"), ("cp949", "euc-kr", "다운로드"), ("cp1254", "iso-8859-9", "İndir")):
            with self.subTest(name=name):
                self.assertEqual(decode(text.encode(codec), f"text/html; charset={name}"), text)
                self.assertIn(text, decode(f'<meta charset="{name}"><p>{text}'.encode(codec), "text/html"))
        self.assertEqual(decode("下载".encode("utf-16"), "text/html"), "下载")
        # Python codecs that aren't page encodings, unknown names and broken bytes don't stop the check
        for name in ("zip", "rot13", "unicode_escape", "utf-7", "nonsense"):
            self.assertEqual(decode("Скачать".encode(), f"text/html; charset={name}"), "Скачать")
        self.assertIn("\ufffd", decode(b"\xff\x81a", "text/html"))
        # A script that only contains such a tag as text isn't a page
        self.assertEqual(decode('"<meta charset=gbk>é"'.encode(), "text/javascript"), '"<meta charset=gbk>é"')

    def test_long_pages_do_not_stall_the_checks(self) -> None:
        text = self.ts.fold("вставьте " * 60_000 + "a" * 300_000 + "粘贴" * 100_000)
        start = time.monotonic()
        for name, pattern in vars(self.ts).items():
            if name in ("HUMAN_CHECK_WORDS", "RUN_WORDS", "SEED_WORDS", "ARCHIVE_PASSWORD", "FAKE_UPDATE", "FOR_SALE", "UNOFFICIAL"):
                pattern.search(text)
        self.assertLess(time.monotonic() - start, 60)


if __name__ == "__main__":
    sys.exit(unittest.main())
