"""Testy polaczen (bitlab/polaczenie.py + bitlab/petla.py) na udawanym wezle.

Bez internetu: kazdy test uruchamia swoj udawany wezel na 127.0.0.1.
Uruchomienie (z glownego folderu projektu):
    python -m unittest -v
"""

import logging
import selectors
import socket
import threading
import unittest
from unittest import mock

from bitlab.logi import log
from bitlab.petla import PetlaZdarzen
from bitlab.polaczenie import Polaczenie
from bitlab.wiadomosci import (
    odczytaj_reject, zbuduj_alert, zbuduj_inv, zbuduj_message, zbuduj_reject, zbuduj_wiadomosc,
)

from .udawany_wezel import LICZBA_PINGU_WEZLA, UdawanyWezel, czekaj_az, wspolna_petla


def setUpModule():
    log.addHandler(logging.NullHandler())


class TestPolaczenie(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()

    def setUp(self):
        self.wezly = []     
        self.polaczenia = []  

    def tearDown(self):
        # sprzatanie po kazdym tescie
        for p in self.polaczenia:
            p.rozlacz()
        for w in self.wezly:
            w.zamknij()

    # pomocnicze

    def wezel(self, **zachowanie):
        w = UdawanyWezel(**zachowanie)
        self.wezly.append(w)
        return w

    def polacz(self, wezel):
        p = Polaczenie("127.0.0.1", wezel.port, self.petla)
        self.polaczenia.append(p)
        p.polacz()
        return p

    # testy

    def test_przywitanie(self):
        w = self.wezel()
        p = self.polacz(w)
        self.assertTrue(p.aktywne)
        self.assertEqual(p.stan, "gotowe")
        self.assertEqual(p.version["nazwa"], "/BitLab:0.1/") 
        self.assertEqual(p.version["widzi_nas"]["ip"], "127.0.0.1")
        self.assertTrue(czekaj_az(lambda: len(w.odebrane) >= 2), "wezel nie dostal od nas verack")
        self.assertEqual(w.odebrane[:2], ["version", "verack"]) 

    def test_nasz_ping(self):
        p = self.polacz(self.wezel())
        czas = p.wyslij_ping()
        self.assertIsNotNone(czas)
        self.assertGreaterEqual(czas, 0)
        self.assertEqual(p.ostatni_ping, czas)

    def test_odpowiadamy_pongiem_na_ping_wezla(self):
        w = self.wezel(pinguje_nas=True)
        p = self.polacz(w)
        self.assertTrue(czekaj_az(lambda: w.pongi), "wezel nie dostal od nas pong")
        self.assertEqual(w.pongi, [LICZBA_PINGU_WEZLA]) # pong z ta sama liczba co ping
        self.assertTrue(czekaj_az(lambda: p.pingi == 1), f"licznik pingow: {p.pingi}, a powinien 1")

    def test_brak_pong(self):
        p = self.polacz(self.wezel(odpowiada_na_ping=False))
        with mock.patch("bitlab.polaczenie.LIMIT_PINGU", 0.5): 
            self.assertIsNone(p.wyslij_ping())
        self.assertTrue(p.aktywne) # brak pong nie zrywa polaczenia

    def test_wezel_sam_sie_rozlacza(self):
        p = self.polacz(self.wezel(rozlacza_po_przywitaniu=True))
        self.assertTrue(czekaj_az(lambda: not p.aktywne), "nie zauwazylismy rozlaczenia")
        self.assertEqual(p.stan, "zamkniete")
        self.assertIsNotNone(p.blad)

    def test_nasz_disconnect(self):
        w = self.wezel()
        p = self.polacz(w)
        p.rozlacz()
        self.assertEqual(p.stan, "zamkniete")
        self.assertTrue(w.rozlaczony.wait(3), "wezel nie zauwazyl naszego rozlaczenia")

    def test_odmowa_polaczenia(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = Polaczenie("127.0.0.1", port, self.petla)
        with self.assertRaises(OSError):
            p.polacz()
        self.assertEqual(p.stan, "zamkniete")

    def test_wezel_milczy(self):
        w = self.wezel(wita=False)
        p = Polaczenie("127.0.0.1", w.port, self.petla)
        with mock.patch("bitlab.polaczenie.LIMIT_PRZYWITANIA", 0.5):
            with self.assertRaises(TimeoutError):
                p.polacz()
        self.assertEqual(p.stan, "zamkniete")

    def test_kilka_polaczen_jeden_watek_sieci(self):
        wezly = [self.wezel() for _ in range(3)]
        polaczenia = [self.polacz(w) for w in wezly]

        for p in polaczenia:
            self.assertTrue(p.aktywne)
            self.assertIsNotNone(p.wyslij_ping())

        watki = [t.name for t in threading.enumerate() if t.name != "udawany-wezel"]
        self.assertEqual(sorted(watki), ["MainThread", "siec"])

    def test_kolejka_wysylania_wolny_wezel(self):
        w = self.wezel(zajety_po_przywitaniu=2)
        p = self.polacz(w)
        wiadomosc = zbuduj_wiadomosc("block", bytes(65536))
        ile = 160

        for _ in range(ile):
            zrobione = self.petla.zlec(p._wyslij, wiadomosc)
        self.assertTrue(zrobione.wait(3)) 

        self.assertGreater(len(p.kolejka), 0, "wszystko poszlo od razu - kolejka nie byla potrzebna")
        self.assertTrue(self.petla.selector.get_key(p.gniazdo).events & selectors.EVENT_WRITE)


        self.assertTrue(czekaj_az(lambda: w.odebrane.count("block") == ile, limit=30),
                        f"wezel dostal {w.odebrane.count('block')} z {ile} wiadomosci")
        self.assertTrue(czekaj_az(lambda: not p.kolejka))

        self.assertTrue(czekaj_az(
            lambda: not self.petla.selector.get_key(p.gniazdo).events & selectors.EVENT_WRITE))
        self.assertTrue(p.aktywne)

    def test_zla_suma_kontrolna_reject_i_polaczenie_zostaje(self):
        zepsuta = bytearray(zbuduj_wiadomosc("ping", bytes(8)))
        zepsuta[-1] ^= 0xFF
        w = self.wezel(wysyla_po_przywitaniu=bytes(zepsuta) + zbuduj_wiadomosc("ping", bytes(8)))
        p = self.polacz(w)
        self.assertTrue(czekaj_az(lambda: "reject" in w.odebrane), f"wezel dostal: {w.odebrane}")
        reject = odczytaj_reject(dict(w.odebrane_tresci)["reject"])
        self.assertEqual((reject["komenda"], reject["kod"], reject["powod"]), ("ping", 1, "zla suma kontrolna"))
        self.assertTrue(czekaj_az(lambda: p.pingi == 1)) # dobry ping po zlym zostal obsluzony
        self.assertTrue(p.aktywne)

    def test_wysyla_getdata_i_getblocks(self):
        w = self.wezel()
        p = self.polacz(w)
        hash_hex = "11" * 32
        self.assertTrue(p.wyslij_getdata([{"typ": "block", "hash": hash_hex}]))
        self.assertTrue(p.wyslij_getblocks([hash_hex]))
        self.assertTrue(czekaj_az(lambda: "getdata" in w.odebrane and "getblocks" in w.odebrane))

    def test_odbiera_i_zapamietuje_inv(self):
        p = self.polacz(self.wezel())
        tresc = zbuduj_inv([{"typ": "block", "hash": "22" * 32}])[24:]
        self.petla.zlec(p._obsluz, "inv", tresc).wait(2)
        self.assertEqual(len(p.ostatnie_inventory), 1)
        self.assertEqual(p.ostatnie_inventory[0]["typ_nazwa"], "block")
        self.assertEqual(p.ostatnie_inventory[0]["hash"], "22" * 32)

    def test_wysyla_message_reject_alert(self):
        w = self.wezel()
        p = self.polacz(w)
        self.assertTrue(p.wyslij_message("hej"))
        self.assertTrue(p.wyslij_reject("block", 16, "zly"))
        self.assertTrue(p.wyslij_alert(b"aa", b"bb"))
        self.assertTrue(czekaj_az(lambda: "message" in w.odebrane and "reject" in w.odebrane and "alert" in w.odebrane))

    def test_odbiera_i_zapamietuje_message_reject_alert(self):
        p = self.polacz(self.wezel())
        self.petla.zlec(p._obsluz, "message", zbuduj_message("diagnostyka")[24:]).wait(2)
        self.petla.zlec(p._obsluz, "reject", zbuduj_reject("tx", 1, "powod")[24:]).wait(2)
        self.petla.zlec(p._obsluz, "alert", zbuduj_alert(b"abc", b"sig")[24:]).wait(2)

        self.assertEqual(p.ostatnia_message, "diagnostyka")
        self.assertEqual((p.ostatni_reject["komenda"], p.ostatni_reject["kod"]), ("tx", 1))
        self.assertEqual(p.ostatni_alert, {"payload": b"abc", "podpis": b"sig"})

    def test_odbiera_i_zapamietuje_tx_i_block(self):
        p = self.polacz(self.wezel())
        tx = (
            b"\x01\x00\x00\x00\x01" + bytes(32) + b"\xff\xff\xff\xff\x00\xff\xff\xff\xff"
            + b"\x01\x00\xf2\x05\x2a\x01\x00\x00\x00\x00\x00\x00\x00"
        )
        tx = (
            b"\x01\x00\x00\x00\x01" + bytes(32) + b"\xff\xff\xff\xff\x00\xff\xff\xff\xff"
            + b"\x01" + b"\x00\xf2\x05\x2a\x01\x00\x00\x00" + b"\x00" + b"\x00\x00\x00\x00"
        )
        block = (
            b"\x02\x00\x00\x00" + bytes.fromhex("11" * 32)[::-1] + bytes.fromhex("22" * 32)[::-1]
            + b"\x00\xf1\x53\x65\xff\xff\x00\x1d\x7b\x00\x00\x00\x01" + tx
        )
        self.petla.zlec(p._obsluz, "tx", tx).wait(2)
        self.petla.zlec(p._obsluz, "block", block).wait(2)
        self.assertIsNotNone(p.ostatnia_tx)
        self.assertEqual(p.ostatnia_tx["wejscia"], 1)
        self.assertIsNotNone(p.ostatni_block)
        self.assertEqual(p.ostatni_block["tx_count"], 1)


if __name__ == "__main__":
    unittest.main()
