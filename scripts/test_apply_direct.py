import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from apply_direct import SOURCE, apply, convert, dump, filter_proxy, load_rules


class DirectRulesTest(unittest.TestCase):
    def test_domain_boundaries(self):
        fixed = {"+.bybit.com", "+.binance.com", "bybit-exchange.github.io"}
        covered = {"bybit.com", "+.bybit.com", "api.bybit.com", "+.sub.bybit.com",
                   "*.binance.com", "a.b.binance.com", "bybit-exchange.github.io"}
        keep = {"notbybit.com", "binance.com.example.org", "+.github.io",
                "other.github.io", "docs.bybit-exchange.github.io"}
        self.assertEqual(filter_proxy(covered | keep, fixed), keep)

    def test_invalid_fixed_list(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "fixed.txt"
            for content in ("", "+.binance.com", "+.binance.com\n+.bybit.com\n+.com"):
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_rules(path)

    def test_repeated_build_with_overlapping_upstream_rules(self):
        with TemporaryDirectory() as folder:
            out = Path(folder)
            text = out / "fixture.txt"
            for name in ("direct", "proxy", "gfw", "greatfire"):
                text.write_text("bybit.com\n.binance.com\n+.example.org\n", encoding="utf-8")
                convert("text", text, out / f"{name}.mrs")

            fixed = load_rules(SOURCE)
            for _ in range(2):
                apply(out)
                self.assertEqual(dump(out / "exchange-direct.mrs", text), fixed)
                self.assertEqual(dump(out / "direct.mrs", text), fixed | {"+.example.org"})
                for name in ("proxy", "gfw", "greatfire"):
                    self.assertEqual(dump(out / f"{name}.mrs", text), {"+.example.org"})


if __name__ == "__main__":
    unittest.main()
