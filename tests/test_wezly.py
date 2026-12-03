"""Testy odkrywania wezlow 
"""

import logging
import socket
import struct
import time
import unittest
from unittest import mock
from bitlab.adresy import MAX_ADRESOW, odczytaj_addr, zbuduj_addr, zbuduj_getaddr
from bitlab.logi import log
from bitlab.polaczenie import Polaczenie
from bitlab.wezly import RejestrAdresow, adres_sensowny, STALE_WEZLY, odkryj_wezly, pobierz_z_dns_seed, szukaj_rekurencyjnie, szukaj_wezlow, wybierz_kandydatow
from bitlab.wiadomosci import MAGIC, odczytaj_naglowek
from .udawany_wezel import UdawanyWezel, czekaj_az, wspolna_petla


def setUpModule():
    log.addHandler(logging.NullHandler())

ADDR_HEX = (
    "02"                                                                         
    "00f15365" "0904000000000000" "00000000000000000000ffff" "87b58d89" "208d"
    "01000000" "0000000000000000" "20010db8000000000000000000000001" "479d"
)

ADRESY = [
    {"czas": 1_700_000_000, "uslugi": 1033, "ip": "135.181.141.137", "port": 8333},
    {"czas": 1, "uslugi": 0, "ip": "2001:db8::1", "port": 18333},
]


class TestAddr(unittest.TestCase):

    def test_getaddr_bajt_w_bajt(self):
        oczekiwane = bytes.fromhex("f9beb4d9" "676574616464720000000000" "00000000" "5df6e0e2")
        self.assertEqual(zbuduj_getaddr(), oczekiwane)

    def test_odczyt_bajt_w_bajt(self):
        self.assertEqual(odczytaj_addr(bytes.fromhex(ADDR_HEX)), ADRESY)

    def test_budowanie_bajt_w_bajt(self):
        w = zbuduj_addr(ADRESY)
        nazwa, dlugosc, _ = odczytaj_naglowek(w[:24])
        self.assertEqual(w[:4], MAGIC)
        self.assertEqual(nazwa, "addr")
        self.assertEqual(dlugosc, 1 + 2 * 30)
        self.assertEqual(w[24:].hex(), ADDR_HEX)

    def test_port_jest_big_endian_a_czas_little_endian(self):
        wpis = bytes.fromhex(ADDR_HEX)[1:31]
        self.assertEqual(wpis[:4], struct.pack("<I", 1_700_000_000))
        self.assertEqual(wpis[28:], b"\x20\x8d")

    def test_zero_adresow(self):
        self.assertEqual(odczytaj_addr(b"\x00"), [])

    def test_wiele_adresow_varint_na_3_bajtach(self):
        adresy = [{"czas": i, "uslugi": 1, "ip": f"10.0.{i // 250}.{i % 250 + 1}", "port": 8333}
                  for i in range(300)]
        tresc = zbuduj_addr(adresy)[24:]
        self.assertEqual(tresc[:3], b"\xfd\x2c\x01") # 300 = fd 2c 01
        self.assertEqual(odczytaj_addr(tresc), adresy)

    def test_za_malo_bajtow(self):
        for zle in (b"", bytes.fromhex(ADDR_HEX)[:-1], bytes.fromhex(ADDR_HEX)[:31]):
            with self.subTest(dlugosc=len(zle)):
                with self.assertRaises(ValueError):
                    odczytaj_addr(zle)

    def test_za_duzo_adresow(self):
        with self.assertRaises(ValueError):
            odczytaj_addr(b"\xfd" + struct.pack("<H", MAX_ADRESOW + 1) + bytes(30 * (MAX_ADRESOW + 1)))
        with self.assertRaises(ValueError):
            zbuduj_addr([ADRESY[0]] * (MAX_ADRESOW + 1))


class TestRejestr(unittest.TestCase):

    def test_bez_duplikatow_i_nowszy_czas(self):
        r = RejestrAdresow()
        r.dodaj("1.2.3.4", 8333, uslugi=1, czas=100)
        r.dodaj("1.2.3.4", 8333, uslugi=1, czas=200)
        r.dodaj("1.2.3.4", 8333, uslugi=1, czas=50)
        r.dodaj("1.2.3.4", 8334, czas=100)
        self.assertEqual(len(r), 2)
        self.assertEqual(r.wszystkie()[0]["czas"], 200)

    def test_dodaj_wiele_z_addr(self):
        r = RejestrAdresow()
        r.dodaj_wiele(ADRESY, zrodlo="addr:test")
        r.dodaj_wiele(ADRESY, zrodlo="addr:test")
        self.assertEqual([w["ip"] for w in r.wszystkie()], ["135.181.141.137", "2001:db8::1"])

    def test_wszystkie_zwraca_kopie(self):
        r = RejestrAdresow()
        r.dodaj("1.2.3.4", 8333, czas=100)
        r.wszystkie()[0]["czas"] = 999
        self.assertEqual(r.wszystkie()[0]["czas"], 100)

    def test_dns_nie_nadpisuje_prawdziwych_uslug(self):
        r = RejestrAdresow()
        r.dodaj("2.2.2.2", 8333, uslugi=1033, zrodlo="addr:x")
        r.dodaj("2.2.2.2", 8333, uslugi=1, zrodlo="dns:seed")
        self.assertEqual(r.wszystkie()[0]["uslugi"], 1033)
    
    def test_czas_z_przyszlosci_jest_przycinany(self):
        r = RejestrAdresow()
        r.dodaj("1.2.3.4", 8333, czas=4294967295)
        self.assertLessEqual(r.wszystkie()[0]["czas"], int(time.time()) + 600)
  
    def test_czas_zero_zostaje_na_koncu(self):
        r = RejestrAdresow()
        r.dodaj("1.1.1.1", 8333, czas=0)
        r.dodaj("2.2.2.2", 8333, czas=500)
        self.assertEqual([w["ip"] for w in r.wszystkie()], ["2.2.2.2", "1.1.1.1"])

    def test_adres_sensowny(self):
        self.assertTrue(adres_sensowny("8.8.8.8", 8333))
        self.assertTrue(adres_sensowny("2001:db8::1", 8333))
        self.assertFalse(adres_sensowny("8.8.8.8", 0))
        self.assertFalse(adres_sensowny("0.0.0.0", 8333))
        self.assertFalse(adres_sensowny("224.0.0.1", 8333))
        self.assertFalse(adres_sensowny("nie-ip", 8333))

    def test_dodaj_wiele_odrzuca_smieci(self):
        r = RejestrAdresow()
        r.dodaj_wiele([{"ip": "8.8.8.8", "port": 8333, "czas": 1},
                       {"ip": "0.0.0.0", "port": 8333, "czas": 1},
                       {"ip": "9.9.9.9", "port": 0, "czas": 1}], zrodlo="addr:x")
        self.assertEqual(len(r), 1)

    def test_limit_rejestru(self):
        r = RejestrAdresow()
        with mock.patch("bitlab.wezly.MAX_REJESTR", 2):
            for i in range(1, 6):
                r.dodaj(f"1.1.1.{i}", 8333)
        self.assertEqual(len(r), 2)

    def test_stale_wezly_maja_poprawne_pola(self):
        adresy = [(w["ip"], w["port"]) for w in STALE_WEZLY]
        self.assertEqual(len(adresy), len(set(adresy)))
        for w in STALE_WEZLY:
            self.assertTrue(adres_sensowny(w["ip"], w["port"]))
            self.assertIn("uslugi", w)

def odpowiedz_dns(*adresy):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 8333)) for ip in adresy]


class TestDns(unittest.TestCase):

    def test_seed_bez_powtorzen(self):
        with mock.patch("socket.getaddrinfo", return_value=odpowiedz_dns("1.1.1.1", "2.2.2.2", "1.1.1.1")):
            wyniki = pobierz_z_dns_seed("seed.test")
        self.assertEqual([w["ip"] for w in wyniki], ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(wyniki[0]["port"], 8333)

    def test_seed_z_bledem(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("brak seeda")):
            self.assertEqual(pobierz_z_dns_seed("zly.test"), [])

    def test_odkryj_wezly_dns_i_lista_stala(self):
        def dns(seed, port, *reszta, **kw):
            if seed == "zly.test":
                raise socket.gaierror("brak seeda")
            return odpowiedz_dns("1.1.1.1", "2.2.2.2")

        r = RejestrAdresow()
        with mock.patch("socket.getaddrinfo", side_effect=dns):
            odkryj_wezly(r, seedy=["dobry.test", "zly.test"])
        self.assertEqual(len(r), 2 + len(STALE_WEZLY))
        self.assertTrue(any(w["zrodlo"] == "dns:dobry.test" for w in r.wszystkie()))


class TestGetaddr(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()

    def setUp(self):
        self.wezly = []
        self.polaczenia = []
        self.rejestr = RejestrAdresow()

    def tearDown(self):
        for p in self.polaczenia:
            p.rozlacz()
        for w in self.wezly:
            w.zamknij()

    def polacz(self, **zachowanie):
        w = UdawanyWezel(**zachowanie)
        self.wezly.append(w)
        p = Polaczenie("127.0.0.1", w.port, self.petla)
        p.przy_adresach = lambda adresy: self.rejestr.dodaj_wiele(adresy, zrodlo="test")
        self.polaczenia.append(p)
        p.polacz()
        return w, p

    def test_getaddr_i_addr(self):
        w, p = self.polacz(adresy_dla_getaddr=ADRESY + [{"czas": 5, "uslugi": 1, "ip": "8.8.8.8", "port": 8333}])
        adresy = p.wyslij_getaddr()
        self.assertEqual([a["ip"] for a in adresy], ["135.181.141.137", "2001:db8::1", "8.8.8.8"])
        self.assertEqual(adresy[0], ADRESY[0])
        self.assertEqual(len(self.rejestr), 3)
        self.assertIn("getaddr", w.odebrane)
        self.assertTrue(p.aktywne)

    def test_wezel_milczy(self):
        _, p = self.polacz()
        with mock.patch("bitlab.polaczenie.LIMIT_GETADDR", 0.5):
            self.assertEqual(p.wyslij_getaddr(), [])
        self.assertTrue(p.aktywne)
        self.assertEqual(len(self.rejestr), 0)

    def test_adres_ogloszony_przez_wezel_to_nie_odpowiedz_na_getaddr(self):
        ogloszony = {"czas": 7, "uslugi": 1, "ip": "9.9.9.9", "port": 8333}
        _, p = self.polacz(oglasza_adres=ogloszony, adresy_dla_getaddr=ADRESY)
        self.assertTrue(czekaj_az(lambda: len(self.rejestr) == 1), "ogloszony adres nie dostal sie do rejestru")
        adresy = p.wyslij_getaddr()
        self.assertEqual(adresy, ADRESY)
        self.assertEqual(len(self.rejestr), 3)

    def test_uszkodzony_addr_nie_zrywa_polaczenia(self):
        _, p = self.polacz()
        zly = bytes.fromhex(ADDR_HEX)[:-1]
        self.petla.zlec(p._obsluz, "addr", zly).wait(2)
        self.assertTrue(p.aktywne)
        self.assertEqual(len(self.rejestr), 0)

    def test_blad_w_przy_adresach_nie_zabija_petli(self):
        _, p = self.polacz(adresy_dla_getaddr=ADRESY)
        p.przy_adresach = mock.Mock(side_effect=RuntimeError("blad w czyjejs funkcji"))
        self.assertEqual(len(p.wyslij_getaddr()), 2)
        self.assertIsNotNone(p.wyslij_ping())

    def test_getaddr_gdy_wezel_sie_rozlacza(self):
        _, p = self.polacz(rozlacza_po_przywitaniu=True)
        self.assertTrue(czekaj_az(lambda: not p.aktywne))
        start = time.monotonic()
        self.assertEqual(p.wyslij_getaddr(), [])
        self.assertLess(time.monotonic() - start, 1)

class TestStatystyki(unittest.TestCase):

    def test_statystyki(self):
        r = RejestrAdresow()
        r.dodaj("1.1.1.1", 8333, uslugi=1, czas=0, zrodlo="dns:seed.test")
        r.dodaj("2.2.2.2", 8333, uslugi=1033, czas=100, zrodlo="addr:3.3.3.3:8333") 
        r.dodaj("2001:db8::1", 8333, uslugi=0, czas=50, zrodlo="addr:3.3.3.3:8333")
        self.assertEqual(r.statystyki(), {
            "wszystkie": 3, "ipv4": 2, "ipv6": 1,
            "pelne": 2,
            "ograniczone": 0,
            "segwit": 1,
            "zrodla": {"dns": 1, "addr": 2},
        })

    def test_pusty_rejestr(self):
        st = RejestrAdresow().statystyki()
        self.assertEqual((st["wszystkie"], st["pelne"], st["zrodla"]), (0, 0, {}))

    def test_wezly_ograniczone(self):
        r = RejestrAdresow()
        r.dodaj("1.1.1.1", 8333, uslugi=1024 | 8, zrodlo="addr:x")
        r.dodaj("2.2.2.2", 8333, uslugi=1 | 1024, zrodlo="addr:x") 
        r.dodaj("3.3.3.3", 8333, uslugi=0, zrodlo="addr:x")
        st = r.statystyki()
        self.assertEqual((st["pelne"], st["ograniczone"], st["segwit"]), (1, 1, 1))

class TestSzukanieWezlow(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()

    def setUp(self):
        self.wezly = []
        self.rejestr = RejestrAdresow()

    def tearDown(self):
        for w in self.wezly:
            w.zamknij()

    def wezel(self, numer, czas=1000):
        """Udawany wezel, ktory zna dwa adresy 10.<numer>.0.1 i 10.<numer>.0.2; wpisany do rejestru"""
        znane = [{"czas": 5, "uslugi": 1, "ip": f"10.{numer}.0.{i}", "port": 8333} for i in (1, 2)]
        w = UdawanyWezel(adresy_dla_getaddr=znane)
        self.wezly.append(w)
        self.rejestr.dodaj("127.0.0.1", w.port, uslugi=1, czas=czas, zrodlo="test")
        return w

    def martwy_adres(self, czas=10):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.rejestr.dodaj("127.0.0.1", port, uslugi=1, czas=czas, zrodlo="test")

    def test_odpytuje_wezly_i_zbiera_adresy(self):
        for numer in (1, 2, 3):
            self.wezel(numer)
        self.martwy_adres()
        wyniki = szukaj_wezlow(self.rejestr, self.petla, set(), ile=10)

        self.assertEqual(len(wyniki), 4)
        dobre = [w for w in wyniki if w["blad"] is None]
        zle = [w for w in wyniki if w["blad"] is not None]
        self.assertEqual(len(dobre), 3)
        self.assertEqual(len(zle), 1)
        self.assertTrue(all(w["program"] == "/BitLab:0.1/" and w["adresy"] == 2 for w in dobre))
        self.assertEqual(len(self.rejestr), 4 + 6)

    def test_nie_pyta_drugi_raz_o_ten_sam_wezel(self):
        w1, w2 = self.wezel(1), self.wezel(2)
        odpytane = {("127.0.0.1", w1.port)}
        self.assertEqual(wybierz_kandydatow(self.rejestr, 10, odpytane), [("127.0.0.1", w2.port)])

    def test_odpytane_zapisuje_sie_po_crawlu(self):
        w = self.wezel(1)
        odpytane = set()
        szukaj_wezlow(self.rejestr, self.petla, odpytane)
        self.assertIn(("127.0.0.1", w.port), odpytane)

    def test_limit_i_pomijanie_ipv6(self):
        for numer in (1, 2, 3):
            self.wezel(numer)
        self.rejestr.dodaj("2001:db8::1", 8333, czas=99999, zrodlo="test")
        wyniki = szukaj_wezlow(self.rejestr, self.petla, set(), ile=2)
        self.assertEqual(len(wyniki), 2)
        self.assertTrue(all(w["ip"] == "127.0.0.1" for w in wyniki))

    def test_najswiezsze_najpierw(self):
        stary = self.wezel(1, czas=100)
        nowy = self.wezel(2, czas=900)
        wyniki = szukaj_wezlow(self.rejestr, self.petla, set(), ile=1)
        self.assertEqual(wyniki[0]["port"], nowy.port)
        self.assertNotEqual(wyniki[0]["port"], stary.port)

    def test_callback_po_kazdym_wezle(self):
        for numer in (1, 2):
            self.wezel(numer)
        zebrane = []
        szukaj_wezlow(self.rejestr, self.petla, set(), przy_wyniku=zebrane.append)
        self.assertEqual(len(zebrane), 2)
    
    def test_rekurencyjnie_odkrywa_kolejny_poziom(self):
        b = self.wezel(1)
        c = self.wezel(2)
        adresy_a = [{"czas": 5, "uslugi": 1, "ip": "127.0.0.1", "port": x.port} for x in (b, c)]
        a = UdawanyWezel(adresy_dla_getaddr=adresy_a)
        self.wezly.append(a)
        self.rejestr = RejestrAdresow() 
        self.rejestr.dodaj("127.0.0.1", a.port, uslugi=1, czas=1000, zrodlo="test")
        wyniki = szukaj_rekurencyjnie(self.rejestr, self.petla, set(), ile=10, rundy=2)
        self.assertEqual(len(wyniki), 3) 
        self.assertTrue(all(w["blad"] is None for w in wyniki))

if __name__ == "__main__":
    unittest.main()