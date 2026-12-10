"""Testy: szczegoly transakcji (SegWit, adresy), poprawnosc bloku, szukanie bloku w lancuchu,
wysylanie inv/tx/block/headers i odpowiedzi na getdata/getheaders od wezla.
"""

import contextlib
import io
import logging
import struct
import unittest
from unittest import mock

from bitlab import bloki, cli
from bitlab.bloki import (
    GENESIS, Lancuch, cel_z_bits, merkle_root, sprawdz_blok, sprawdz_naglowki, sprawdz_pow,
)
from bitlab.logi import log
from bitlab.magazyn import Magazyn
from bitlab.polaczenie import Polaczenie
from bitlab.skrypty import opisz_skrypt
from bitlab.wiadomosci import (
    WITNESS, odczytaj_block, odczytaj_headers, odczytaj_lancuch_pytania, odczytaj_tx,
    odczytaj_wektory_inventories, podwojny_sha256, zbuduj_getdata, zbuduj_getheaders, zbuduj_headers,
    zbuduj_varint, zbuduj_wiadomosc,
)

from .udawany_wezel import UdawanyWezel, czekaj_az, wspolna_petla

# blok genesis (wysokosc 0) - prawdziwe bajty z sieci Bitcoin
GENESIS_BAJTY = bytes.fromhex(
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67"
    "768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c01010000000100000000000000000000000000"
    "00000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32"
    "303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e"
    "6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de"
    "b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
)


def setUpModule():
    log.addHandler(logging.NullHandler())


def tx_segwit():
    """Transakcja SegWit: 1 wejscie z 2 elementami witness, 1 wyjscie P2WPKH"""
    wejscie = bytes(range(32)) + struct.pack("<I", 1) + b"\x00" + struct.pack("<I", 0xFFFFFFFD)
    wyjscie = struct.pack("<q", 123_456) + b"\x16\x00\x14" + bytes(20)
    witness = b"\x02" + b"\x03abc" + b"\x02de"
    return (struct.pack("<i", 2) + b"\x00\x01" + b"\x01" + wejscie + b"\x01" + wyjscie
            + witness + struct.pack("<I", 0)), \
        struct.pack("<i", 2) + b"\x01" + wejscie + b"\x01" + wyjscie + struct.pack("<I", 0)


class TestSkrypty(unittest.TestCase):
    """Wektory z BIP173 / BIP350 i znane adresy"""

    def test_adresy(self):
        przyklady = [
            ("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac", "P2PKH", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            ("a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87", "P2SH", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),
            ("0014751e76e8199196d454941c45d1b3a323f1433bd6", "P2WPKH", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            ("00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", "P2WSH",
             "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"),
            ("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "P2TR",
             "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
        ]
        for skrypt, typ, adres in przyklady:
            self.assertEqual(opisz_skrypt(bytes.fromhex(skrypt)), (typ, adres))

    def test_op_return_i_niestandardowy(self):
        self.assertEqual(opisz_skrypt(bytes.fromhex("6a0548656c6c6f")), ("OP_RETURN", None))
        self.assertEqual(opisz_skrypt(b"\x51"), ("niestandardowy", None))


class TestTransakcje(unittest.TestCase):

    def test_segwit(self):
        calosc, bez_witness = tx_segwit()
        tx = odczytaj_tx(calosc)
        self.assertTrue(tx["segwit"])
        self.assertEqual(tx["hash"], podwojny_sha256(bez_witness)[::-1].hex()) # txid bez witness
        self.assertEqual(tx["wtxid"], podwojny_sha256(calosc)[::-1].hex())
        self.assertEqual(tx["bajty_bez_witness"], bez_witness)
        self.assertEqual(tx["lista_wejsc"][0]["witness"], [b"abc", b"de"])
        self.assertEqual(tx["lista_wejsc"][0]["indeks"], 1)
        self.assertEqual(tx["lista_wyjsc"][0]["wartosc"], 123_456)
        self.assertEqual(tx["waga"], len(bez_witness) * 3 + len(calosc))

    def test_szczegoly_na_ekranie(self):
        tx = odczytaj_block(GENESIS_BAJTY)["transakcje"][0]
        ekran = io.StringIO()
        with contextlib.redirect_stdout(ekran):
            cli.wypisz_tx(tx)
        self.assertIn("coinbase", ekran.getvalue())
        self.assertIn("50.00000000 BTC", ekran.getvalue())
        self.assertIn("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", ekran.getvalue()) # adres Satoshiego


class TestPoprawnoscBloku(unittest.TestCase):

    def test_genesis_poprawny(self):
        blok = odczytaj_block(GENESIS_BAJTY)
        self.assertEqual(blok["hash"], GENESIS)
        wyniki = {nazwa: ok for nazwa, ok, _ in sprawdz_blok(blok)}
        self.assertEqual(wyniki["proof-of-work"], True)
        self.assertEqual(wyniki["Merkle Root"], True)
        self.assertEqual(wyniki["coinbase"], True)
        self.assertEqual(wyniki["waga"], True)

    def test_zmieniona_transakcja_psuje_merkle(self):
        zly = bytearray(GENESIS_BAJTY)
        zly[-5] ^= 1 # bajt w skrypcie wyjscia coinbase
        wyniki = {nazwa: ok for nazwa, ok, _ in sprawdz_blok(odczytaj_block(bytes(zly)))}
        self.assertFalse(wyniki["Merkle Root"])
        self.assertTrue(wyniki["proof-of-work"]) # naglowek ten sam

    def test_zmieniony_nonce_psuje_pow(self):
        zly = bytearray(GENESIS_BAJTY)
        zly[76] ^= 1
        self.assertFalse(sprawdz_pow(bytes(zly[:80])))

    def test_cel_z_bits(self):
        self.assertEqual(cel_z_bits(0x1D00FFFF), 0xFFFF << 208)
        self.assertEqual(cel_z_bits(0x1B0404CB), 0x0404CB << 192) # przyklad z dokumentacji Bitcoina

    def test_merkle(self):
        a, b, c = "aa" * 32, "bb" * 32, "cc" * 32
        h = lambda x, y: podwojny_sha256(bytes.fromhex(x)[::-1] + bytes.fromhex(y)[::-1])[::-1].hex()
        self.assertEqual(merkle_root([a]), a)
        self.assertEqual(merkle_root([a, b, c]), h(h(a, b), h(c, c))) # nieparzyscie: c z samym soba


# --- sztuczny lancuch naglowkow do szukania bloku (latwy cel, zeby dalo sie "wykopac") ---
LATWE_BITS = 0x207FFFFF


def wykop_naglowek(prev_hex, i):
    for nonce in range(1000):
        surowy = (struct.pack("<i", 1) + bytes.fromhex(prev_hex)[::-1] + bytes(32)
                  + struct.pack("<III", 1_600_000_000 + i, LATWE_BITS, nonce))
        if int.from_bytes(podwojny_sha256(surowy), "little") <= cel_z_bits(LATWE_BITS):
            return surowy
    raise AssertionError("nie udalo sie wykopac")


def sztuczny_lancuch(ile):
    naglowki, prev = [], GENESIS
    for i in range(ile):
        surowy = wykop_naglowek(prev, i)
        naglowki.append(surowy)
        prev = podwojny_sha256(surowy)[::-1].hex()
    return naglowki


def hash_naglowka(surowy):
    return podwojny_sha256(surowy)[::-1].hex()


class TestSiec(unittest.TestCase):
    """Na udawanym wezle: szukanie bloku, pobieranie bloku, wysylanie i odpowiedzi"""

    @classmethod
    def setUpClass(cls):
        cls.petla = wspolna_petla()
        cls.lancuch_sztuczny = sztuczny_lancuch(2500)

    def setUp(self):
        self.wezly, self.polaczenia = [], []
        self.lancuch = Lancuch()
        self.magazyn = Magazyn()
        latki = [
            mock.patch("bitlab.bloki.CEL_MAKSYMALNY", 2 ** 256), # latwy cel jest wiekszy niz w sieci
            mock.patch.object(bloki, "lancuch", self.lancuch),
            mock.patch.object(cli, "lancuch", self.lancuch),
            mock.patch("bitlab.polaczenie.lancuch", self.lancuch),
            mock.patch.object(cli, "magazyn", self.magazyn),
            mock.patch("bitlab.polaczenie.magazyn", self.magazyn),
        ]
        for latka in latki:
            latka.start()
            self.addCleanup(latka.stop)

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

    def odpowiedz_headers(self, lancuch_wezla):
        hashe = [hash_naglowka(n) for n in lancuch_wezla]

        def odpowiedz(tresc):
            locatory, _ = odczytaj_lancuch_pytania(tresc)
            start = 0 if locatory[0] == GENESIS else hashe.index(locatory[0]) + 1
            return zbuduj_headers(lancuch_wezla[start:start + 2000])
        return odpowiedz

    def ekran(self, polecenie, argumenty, p):
        wynik = io.StringIO()
        with mock.patch.dict(cli.polaczenia, {1: p}, clear=True), contextlib.redirect_stdout(wynik):
            polecenie(argumenty)
        return wynik.getvalue()

    def test_znajdz_blok_po_wysokosci(self):
        _, p = self.polacz(odpowiedzi={"getheaders": self.odpowiedz_headers(self.lancuch_sztuczny)})
        with contextlib.redirect_stdout(io.StringIO()):
            hash_hex = cli.znajdz_hash_bloku(p, 2300) # dwa getheaders: 2000 + 500
        self.assertEqual(hash_hex, hash_naglowka(self.lancuch_sztuczny[2299]))
        self.assertEqual(self.lancuch.wysokosc(hash_hex), 2300)

    def test_zly_pow_w_naglowkach_odrzucony(self):
        zepsuty = list(self.lancuch_sztuczny)
        zepsuty[10] = zepsuty[10][:72] + struct.pack("<I", 0x1D00FFFF) + zepsuty[10][76:] # trudny cel
        _, p = self.polacz(odpowiedzi={"getheaders": self.odpowiedz_headers(zepsuty)})
        wynik = io.StringIO()
        with contextlib.redirect_stdout(wynik):
            self.assertIsNone(cli.znajdz_hash_bloku(p, 100))
        self.assertIn("niepoprawne naglowki", wynik.getvalue())

    def test_pobierz_blok_i_sprawdz(self):
        w, p = self.polacz(odpowiedzi={"getdata": zbuduj_wiadomosc("block", GENESIS_BAJTY)})
        ekran = self.ekran(cli.polecenie_block, [GENESIS], p)
        self.assertIn("[OK] proof-of-work", ekran)
        self.assertIn("[OK] Merkle Root", ekran)
        self.assertIn("blok POPRAWNY", ekran)
        getdata = odczytaj_wektory_inventories(dict(w.odebrane_tresci)["getdata"])
        self.assertEqual(getdata[0]["typ"], 2 | WITNESS) # prosimy o blok z danymi witness
        self.assertIsNotNone(self.magazyn.block(GENESIS))

    def test_odpowiedz_na_getdata_od_wezla(self):
        calosc, bez_witness = tx_segwit()
        tx = odczytaj_tx(calosc)
        self.magazyn.dodaj_tx(tx["hash"], calosc)
        self.magazyn.dodaj_block(GENESIS, GENESIS_BAJTY)
        prosba = zbuduj_getdata([
            {"typ": 1 | WITNESS, "hash": tx["hash"]}, # z witness
            {"typ": "tx", "hash": tx["hash"]}, # bez witness
            {"typ": "block", "hash": GENESIS},
            {"typ": "tx", "hash": "ee" * 32}, # nie mamy
        ])
        w, p = self.polacz(wysyla_po_przywitaniu=prosba)
        self.assertTrue(czekaj_az(lambda: "notfound" in w.odebrane))
        tresci = [(n, t) for n, t in w.odebrane_tresci if n in ("tx", "block", "notfound")]
        self.assertEqual([n for n, _ in tresci], ["tx", "tx", "block", "notfound"])
        self.assertEqual(tresci[0][1], calosc)
        self.assertEqual(tresci[1][1], bez_witness)
        self.assertEqual(tresci[2][1], GENESIS_BAJTY)
        self.assertEqual(odczytaj_wektory_inventories(tresci[3][1])[0]["hash"], "ee" * 32)

    def test_odpowiedz_na_getheaders_od_wezla(self):
        for i, surowy in enumerate(self.lancuch_sztuczny[:30], 1):
            self.lancuch.dodaj(i, odczytaj_headers(zbuduj_varint(1) + surowy + b"\x00")[0])
        w, p = self.polacz(wysyla_po_przywitaniu=zbuduj_getheaders([hash_naglowka(self.lancuch_sztuczny[9])]))
        self.assertTrue(czekaj_az(lambda: "headers" in w.odebrane))
        naglowki = odczytaj_headers(dict(w.odebrane_tresci)["headers"])
        self.assertEqual(len(naglowki), 20) # znamy 30, wezel ma 10
        self.assertIsNone(sprawdz_naglowki(naglowki, hash_naglowka(self.lancuch_sztuczny[9])))

    def test_polecenia_wysylania(self):
        calosc, _ = tx_segwit()
        txid = odczytaj_tx(calosc)["hash"]
        self.magazyn.dodaj_block(GENESIS, GENESIS_BAJTY)
        for i, surowy in enumerate(self.lancuch_sztuczny[:5], 1):
            self.lancuch.dodaj(i, odczytaj_headers(zbuduj_varint(1) + surowy + b"\x00")[0])
        w, p = self.polacz()
        self.assertIn("wyslano inv: 1 x block", self.ekran(cli.polecenie_inv, ["block", GENESIS], p))
        self.assertIn(f"wyslano tx {txid}", self.ekran(cli.polecenie_sendtx, [calosc.hex()], p))
        self.assertIn("wyslano block", self.ekran(cli.polecenie_sendblock, [GENESIS], p))
        self.assertIn("wyslano headers: 5", self.ekran(cli.polecenie_headers, [GENESIS], p))
        self.assertTrue(czekaj_az(lambda: {"inv", "tx", "block", "headers"} <= set(w.odebrane)))
        tresci = dict(w.odebrane_tresci)
        self.assertEqual(tresci["tx"], calosc)
        self.assertEqual(tresci["block"], GENESIS_BAJTY)
        self.assertEqual(odczytaj_wektory_inventories(tresci["inv"])[0]["hash"], GENESIS)
        self.assertEqual(len(odczytaj_headers(tresci["headers"])), 5)
        # sendtx z hashem: transakcja trafila do magazynu
        self.assertIn(txid, self.ekran(cli.polecenie_sendtx, [], p))


if __name__ == "__main__":
    unittest.main()
