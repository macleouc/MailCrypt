"""Pruebas del corrector ortográfico local y del sonido de aviso."""

import unittest
from unittest import mock

from mailcrypt import sound, spell

try:
    import spellchecker  # noqa: F401

    HAVE_PYSPELL = True
except ImportError:
    HAVE_PYSPELL = False

HUNSPELL_ES = bool(spell.find_hunspell() and "es" in spell.hunspell_dictionaries())


class WordSplitTests(unittest.TestCase):
    def test_words_with_accents_and_apostrophes(self):
        words = [w for _s, _e, w in spell.split_words("Canción, ñandú y don't: l’aigua; 123 abc_def")]
        self.assertEqual(words, ["Canción", "ñandú", "y", "don't", "l’aigua", "abc", "def"])

    def test_offsets_point_at_the_word(self):
        text = "hola  mundoo"
        for s, e, w in spell.split_words(text):
            self.assertEqual(text[s:e], w)

    def test_very_long_tokens_are_skipped(self):
        self.assertEqual(spell.split_words("a" * 200), [])


@unittest.skipUnless(HUNSPELL_ES, "hunspell con diccionario español no instalado")
class HunspellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = spell.create_backend("es")

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def test_engine_is_hunspell(self):
        self.assertEqual(self.b.name, "hunspell")

    def test_detects_misspellings(self):
        self.assertEqual(self.b.misspelled(["hola", "casaa", "canción", "mundoo"]), {"casaa", "mundoo"})

    def test_suggestions(self):
        self.assertIn("casa", self.b.suggest("casaa"))
        self.assertLessEqual(len(self.b.suggest("casaa", limit=3)), 3)

    def test_correct_word_has_no_suggestions_and_is_cached(self):
        self.assertEqual(self.b.misspelled(["hola"]), set())
        self.assertEqual(self.b.suggest("hola"), [])

    def test_hostile_input_cannot_inject_commands(self):
        # en modo -a, un «*» o «&» al inicio son órdenes: el prefijo «^» las neutraliza
        self.assertEqual(self.b.misspelled(["hola"]), set())
        self.b.misspelled(["*hola", "&hola", "@hola", "!hola"])  # no debe romper ni colgar
        self.assertEqual(self.b.misspelled(["casaa"]), {"casaa"})

    def test_two_languages(self):
        if "en" not in spell.hunspell_dictionaries():
            self.skipTest("sin diccionario inglés")
        b = spell.create_backend("es+en")
        try:
            self.assertEqual(b.misspelled(["hola", "hello", "helloo"]), {"helloo"})
        finally:
            b.close()


@unittest.skipUnless(HAVE_PYSPELL, "pyspellchecker no instalado")
class PySpellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with mock.patch.object(spell, "find_hunspell", return_value=None):
            cls.b = spell.create_backend("es")

    def test_fallback_engine(self):
        self.assertEqual(self.b.name, "pyspellchecker")

    def test_detects_and_suggests(self):
        self.assertEqual(self.b.misspelled(["hola", "casa", "casaa"]), {"casaa"})
        self.assertIn("casa", self.b.suggest("casaa"))

    def test_capitalised_word_is_not_an_error_and_suggestion_keeps_case(self):
        self.assertEqual(self.b.misspelled(["Hola"]), set())
        self.assertTrue(all(s[:1].isupper() for s in self.b.suggest("Casaa")))


class FactoryTests(unittest.TestCase):
    def test_no_engine_means_unavailable(self):
        real_import = __import__

        def no_spellchecker(name, *a, **k):
            if name == "spellchecker":
                raise ImportError(name)
            return real_import(name, *a, **k)

        with mock.patch.object(spell, "find_hunspell", return_value=None), mock.patch("builtins.__import__", no_spellchecker):
            self.assertEqual(spell.available_languages(), [])
            self.assertIsNone(spell.create_backend("es"))

    def test_broken_hunspell_falls_back_instead_of_crashing(self):
        with mock.patch.object(spell, "find_hunspell", return_value="/no/existe"), mock.patch.object(
            spell, "hunspell_dictionaries", return_value={"es": spell.Path("/no/existe/es_ES")}
        ):
            b = spell.create_backend("es")  # pyspellchecker o None, pero sin excepción
        if b:
            b.close()
            self.assertEqual(b.name, "pyspellchecker")


class SoundTests(unittest.TestCase):
    def setUp(self):
        sound._last = 0.0

    def test_rate_limited(self):
        with mock.patch.object(sound, "sys", mock.Mock(platform="linux")), mock.patch.object(
            sound, "_linux_command", return_value=["echo"]
        ), mock.patch.object(sound, "_spawn", return_value=True) as sp:
            self.assertTrue(sound.play_notification())
            self.assertFalse(sound.play_notification())  # ráfaga: no vuelve a sonar
            self.assertEqual(sp.call_count, 1)
            self.assertTrue(sound.play_notification(force=True))

    def test_falls_back_to_bell_when_no_player(self):
        bell = mock.Mock()
        with mock.patch.object(sound, "sys", mock.Mock(platform="linux")), mock.patch.object(sound, "_linux_command", return_value=None):
            self.assertTrue(sound.play_notification(fallback=bell))
        bell.assert_called_once()

    def test_never_raises(self):
        def boom():
            raise RuntimeError("sin audio")

        with mock.patch.object(sound, "sys", mock.Mock(platform="linux")), mock.patch.object(
            sound, "_linux_command", side_effect=boom
        ):
            self.assertFalse(sound.play_notification())  # sin fallback
            self.assertFalse(sound.play_notification(fallback=boom, force=True))

    def test_spawn_failure_is_reported(self):
        with mock.patch.object(sound.subprocess, "Popen", side_effect=OSError("no existe")):
            self.assertFalse(sound._spawn(["nada"]))


if __name__ == "__main__":
    unittest.main()
