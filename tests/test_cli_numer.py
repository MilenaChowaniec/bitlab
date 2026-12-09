"""Testy numeru polaczenia [nr] w poleceniach bloków, transakcji i komunikatow (bitlab/cli.py).

Dwa polaczenia z udawanymi wezlami: polecenie z numerem musi trafic do wlasciwego wezla.
"""

import contextlib
import io
import logging
import unittest
from unittest import mock

from bitlab import cli
from bitlab.logi import log
from bitlab.polaczenie import Polaczenie

from .udawany_wezel import UdawanyWezel, czekaj_az, wspolna_petla

HASH = "11" * 32


def setUpModule():
    log.addHandler(logging.NullHandler())


def wynik(polecenie, argumenty):
    """Uruchamia polecenie i zwraca to, co wypisalo na ekran"""
    ekran = io.StringIO()
    with contextlib.redirect_stdout(ekran):
        polecenie(argumenty)
    return ekran.getvalue()


class TestRozdzielNumer(unittest.TestCase):

    def test_numer_i_reszta(self):
        self.assertEqual(cli._rozdziel_numer(["2", HASH]), (["2"], [HASH]))
        self.assertEqual(cli._rozdziel_numer([HASH]), ([], [HASH]))
        self.assertEqual(cli._rozdziel_numer([]), ([], []))

    def test_hash_z_samych_cyfr_to_nie_numer(self):
        self.assertEqual(cli._rozdziel_numer(["1" * 64]), ([], ["1" * 64]))

    def test_tylko_istniejacy(self):
        with mock.patch.dict(cli.polaczenia, {1: None}, clear=True):
            self.assertEqual(cli._rozdziel_numer(["1", "hej"], tylko_istniejacy=True), (["1"], ["hej"]))
            # nie ma polaczenia 5: "5" to poczatek tekstu, nie numer
            self.assertEqual(cli._rozdziel_numer(["5", "hej"], tylko_istniejacy=True), ([], ["5", "hej"]))


class TestPoleceniaZNumerem(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()

    def setUp(self):
        self.wezly = [UdawanyWezel(), UdawanyWezel()]
        self.polaczenia = []
        for w in self.wezly:
            p = Polaczenie("127.0.0.1", w.port, self.petla)
            p.polacz()
            self.polaczenia.append(p)
        lista = {1: self.polaczenia[0], 2: self.polaczenia[1]}
        self.lista = mock.patch.dict(cli.polaczenia, lista, clear=True)
        self.lista.start()

    def tearDown(self):
        self.lista.stop()
        for p in self.polaczenia:
            p.rozlacz()
        for w in self.wezly:
            w.zamknij()

    def odebral(self, nr, nazwa):
        return czekaj_az(lambda: nazwa in self.wezly[nr - 1].odebrane)

    def test_bez_numeru_przy_dwoch_polaczeniach(self):
        self.assertIn("podaj numer", wynik(cli.polecenie_inv, []))
        self.assertIn("podaj numer", wynik(cli.polecenie_getdata, [HASH]))

    def test_message_do_wybranego_wezla(self):
        self.assertIn("wyslano message: hej 1", wynik(cli.polecenie_message, ["2", "hej", "1"]))
        self.assertTrue(self.odebral(2, "message"))
        self.assertNotIn("message", self.wezly[0].odebrane)

    def test_getdata_getblocks_reject_alert_z_numerem(self):
        wynik(cli.polecenie_getdata, ["1", HASH, "tx"])
        wynik(cli.polecenie_getblocks, ["2", HASH])
        wynik(cli.polecenie_reject, ["1", "tx", "16", "zly", "powod"])
        wynik(cli.polecenie_alert, ["2", "aabb"])
        self.assertTrue(self.odebral(1, "getdata"))
        self.assertTrue(self.odebral(2, "getblocks"))
        self.assertTrue(self.odebral(1, "reject"))
        self.assertTrue(self.odebral(2, "alert"))

    def test_getheaders_z_numerem(self):
        with mock.patch("bitlab.polaczenie.LIMIT_HEADERS", 0.3):
            wynik(cli.polecenie_getheaders, ["2", HASH])
        self.assertTrue(self.odebral(2, "getheaders"))

    def test_podglad_z_numerem(self):
        self.polaczenia[1].ostatnia_message = "od wezla 2"
        self.assertIn("od wezla 2", wynik(cli.polecenie_message, ["2"]))
        self.assertIn("brak odebranej wiadomosci inv", wynik(cli.polecenie_inv, ["1"]))
        self.assertIn("nie ogloszil jeszcze zadnej transakcji", wynik(cli.polecenie_tx, ["2"]))
        self.assertIn("brak odebranej wiadomosci block", wynik(cli.polecenie_block, ["1"]))
        self.assertIn("brak odebranej wiadomosci reject", wynik(cli.polecenie_reject, ["2"]))
        self.assertIn("brak odebranej wiadomosci alert", wynik(cli.polecenie_alert, ["1"]))

    def test_nieistniejacy_numer(self):
        self.assertIn("nie ma polaczenia nr 7", wynik(cli.polecenie_block, ["7"]))
        self.assertIn("nie ma polaczenia nr 7", wynik(cli.polecenie_getdata, ["7", HASH]))


if __name__ == "__main__":
    unittest.main()
