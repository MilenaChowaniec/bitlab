"""Testy pobierania ostatniej transakcji: relay w version, ogloszenia tx w inv, getdata + notfound,
polecenie tx. Na udawanym wezle, bez internetu.
"""

import contextlib
import io
import logging
import time
import unittest
from unittest import mock

from bitlab import cli
from bitlab.logi import log
from bitlab.polaczenie import Polaczenie
from bitlab.wiadomosci import podwojny_sha256, zbuduj_inv, zbuduj_wiadomosc

from .test_wiadomosci import minimal_tx_bytes
from .udawany_wezel import UdawanyWezel, czekaj_az, wspolna_petla

TX = minimal_tx_bytes()
HASH_TX = podwojny_sha256(TX)[::-1].hex()
INNY_HASH = "77" * 32
HASH_BLOKU = "22" * 32


def setUpModule():
    log.addHandler(logging.NullHandler())


def notfound(hash_hex):
    return zbuduj_wiadomosc("notfound", zbuduj_inv([{"typ": "tx", "hash": hash_hex}])[24:])


class TestOstatniaTransakcja(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()

    def setUp(self):
        self.wezly, self.polaczenia = [], []

    def tearDown(self):
        for p in self.polaczenia:
            p.rozlacz()
        for w in self.wezly:
            w.zamknij()

    def polacz(self, **zachowanie):
        w = UdawanyWezel(**zachowanie)
        self.wezly.append(w)
        p = Polaczenie("127.0.0.1", w.port, self.petla)
        self.polaczenia.append(p)
        p.polacz()
        return w, p

    def test_prosimy_o_ogloszenia_transakcji(self):
        w, _ = self.polacz()
        version = dict(w.odebrane_tresci)["version"]
        self.assertEqual(version[-1], 1) # relay = 1

    def test_ogloszenia_tx_osobno_od_inventory(self):
        inv_blok = zbuduj_inv([{"typ": "block", "hash": HASH_BLOKU}])
        inv_tx = zbuduj_inv([{"typ": "tx", "hash": INNY_HASH}, {"typ": "tx", "hash": HASH_TX}])
        _, p = self.polacz(wysyla_po_przywitaniu=inv_blok + inv_tx)
        self.assertTrue(czekaj_az(lambda: len(p.ogloszone_tx) == 2))
        self.assertEqual(list(p.ogloszone_tx), [INNY_HASH, HASH_TX]) # najnowsza na koncu
        # inv z samymi transakcjami nie zastapil listy blokow
        self.assertEqual([w["hash"] for w in p.ostatnie_inventory], [HASH_BLOKU])

    def test_pobierz_tx(self):
        _, p = self.polacz(odpowiedzi={"getdata": zbuduj_wiadomosc("tx", TX)})
        tx = p.pobierz_tx(HASH_TX)
        self.assertIsNotNone(tx)
        self.assertEqual(tx["hash"], HASH_TX)
        self.assertFalse(p.nie_znaleziono)

    def test_notfound_konczy_czekanie(self):
        _, p = self.polacz(odpowiedzi={"getdata": notfound(INNY_HASH)})
        start = time.monotonic()
        self.assertIsNone(p.pobierz_tx(INNY_HASH))
        self.assertTrue(p.nie_znaleziono)
        self.assertLess(time.monotonic() - start, 3) # nie czekalismy pelnego limitu
        self.assertTrue(p.aktywne)

    def test_brak_odpowiedzi(self):
        _, p = self.polacz()
        with mock.patch("bitlab.polaczenie.LIMIT_TX", 0.3):
            self.assertIsNone(p.pobierz_tx(INNY_HASH))
        self.assertFalse(p.nie_znaleziono)

    def wynik_polecenia(self, p, argumenty):
        ekran = io.StringIO()
        with mock.patch.dict(cli.polaczenia, {1: p}, clear=True), contextlib.redirect_stdout(ekran):
            cli.polecenie_tx(argumenty)
        return ekran.getvalue()

    def test_polecenie_tx_pobiera_najnowsza_ogloszona(self):
        inv_tx = zbuduj_inv([{"typ": "tx", "hash": HASH_TX}])
        _, p = self.polacz(wysyla_po_przywitaniu=inv_tx, odpowiedzi={"getdata": zbuduj_wiadomosc("tx", TX)})
        self.assertTrue(czekaj_az(lambda: p.ogloszone_tx))
        ekran = self.wynik_polecenia(p, [])
        self.assertIn(f"najnowsza transakcja ogloszona przez wezel: {HASH_TX}", ekran)
        self.assertIn(f"tx: {HASH_TX}", ekran)

    def test_polecenie_tx_z_hashem_i_notfound(self):
        _, p = self.polacz(odpowiedzi={"getdata": notfound(INNY_HASH)})
        self.assertIn("notfound", self.wynik_polecenia(p, [INNY_HASH]))

    def test_polecenie_tx_bez_ogloszen(self):
        _, p = self.polacz()
        self.assertIn("nie ogloszil jeszcze zadnej transakcji", self.wynik_polecenia(p, []))


if __name__ == "__main__":
    unittest.main()
