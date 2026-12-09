"""Bloki: sprawdzanie poprawnosci (proof-of-work, Merkle Root) i znany fragment lancucha"""

import threading

from .wiadomosci import MAX_HEADERS, podwojny_sha256, zbuduj_varint

GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

# Punkty kontrolne: hashe blokow co 50 000 (sprawdzone pobraniem calego lancucha naglowkow od
# genesis). Szukanie bloku zaczyna od najblizszego z nich, a nie od zera - jak checkpointy
# w Bitcoin Core.
PUNKTY_KONTROLNE = {
    0: GENESIS,
    50000: "000000001aeae195809d120b5d66a39c83eb48792e068f8ea1fea19d84a4278a",
    100000: "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506",
    150000: "0000000000000a3290f20e75860d505ce0e948a1d1d846bec7e39015d242884b",
    200000: "000000000000034a7dedef4a161fa058a2d67a173a90155f3a2fe6fc132e0ebf",
    250000: "000000000000003887df1f29024b06fc2200b55f8af8f35453d7be294df2d214",
    300000: "000000000000000082ccf8f1557c5d40b21edabb18d2d691cfbf87118bac7254",
    350000: "0000000000000000053cf64f0400bb38e0c4b3872c38795ddde27acb40a112bb",
    400000: "000000000000000004ec466ce4732fe6f1ed1cddc2ed4b328fff5224276e3f6f",
    450000: "0000000000000000014083723ed311a461c648068af8cef8a19dcd620c07a20b",
    500000: "00000000000000000024fb37364cbf81fd49cc2d51c09c75c35433c3a1945d04",
    550000: "000000000000000000223b7a2298fb1c6c75fb0efc28a4c56853ff4112ec6bc9",
    600000: "00000000000000000007316856900e76b4f7a9139cfbfba89842c8d196cd5f91",
    650000: "0000000000000000000060e32d547b6ae2ded52aadbc6310808e4ae42b08cc6a",
    700000: "0000000000000000000590fc0f3eba193a278534220b2b37e9849e1a770ca959",
    750000: "0000000000000000000592a974b1b9f087cb77628bb4a097d5c2c11b3476a58e",
    800000: "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054",
    850000: "00000000000000000002a0b5db2a7f8d9087464c2586b546be7bce8eb53b8187",
    900000: "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a",
    950000: "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff",
}

MAKS_WAGA_BLOKU = 4_000_000
CEL_MAKSYMALNY = 0x00000000FFFF << 208 # najlatwiejszy cel (trudnosc 1), bits = 0x1d00ffff


def cel_z_bits(bits):
    """Pole bits naglowka to zapisany w skrocie cel: hash bloku musi byc <= cel"""
    wykladnik = bits >> 24
    mantysa = bits & 0x007FFFFF
    if bits & 0x00800000: # bit znaku - cel ujemny jest niepoprawny
        return 0
    if wykladnik <= 3:
        return mantysa >> (8 * (3 - wykladnik))
    return mantysa << (8 * (wykladnik - 3))


def trudnosc(bits):
    cel = cel_z_bits(bits)
    return CEL_MAKSYMALNY / cel if cel else 0.0


def sprawdz_pow(naglowek80):
    """Proof-of-work: hash naglowka (jako liczba) <= cel z pola bits"""
    bits = int.from_bytes(naglowek80[72:76], "little")
    cel = cel_z_bits(bits)
    hash_liczba = int.from_bytes(podwojny_sha256(naglowek80), "little")
    return 0 < cel <= CEL_MAKSYMALNY and hash_liczba <= cel


def merkle_root(tx_hashes):
    """Korzen drzewa Merkle z hashy transakcji (hex, jak w eksploratorach)"""
    if not tx_hashes:
        return None
    poziom = [bytes.fromhex(h)[::-1] for h in tx_hashes]
    while len(poziom) > 1:
        if len(poziom) % 2: # nieparzysta liczba: ostatni hash laczymy z samym soba
            poziom.append(poziom[-1])
        poziom = [podwojny_sha256(poziom[i] + poziom[i + 1]) for i in range(0, len(poziom), 2)]
    return poziom[0][::-1].hex()


def sprawdz_blok(blok):
    """Sprawdza poprawnosc odczytanego bloku. Zwraca liste (nazwa, ok, opis)"""
    wyniki = []
    ok = sprawdz_pow(blok["naglowek"])
    wyniki.append(("proof-of-work", ok,
                   f"hash {'<=' if ok else '>'} cel z bits {blok['bits']:#010x} "
                   f"(trudnosc {trudnosc(blok['bits']):,.0f})".replace(",", " ")))

    policzony = merkle_root(blok["tx_hashes"])
    wyniki.append(("Merkle Root", policzony == blok["merkle_root"],
                   "zgodny z transakcjami" if policzony == blok["merkle_root"]
                   else f"z transakcji wychodzi {policzony}"))

    transakcje = blok["transakcje"]
    coinbase = [i for i, tx in enumerate(transakcje)
                if len(tx["lista_wejsc"]) == 1 and tx["lista_wejsc"][0]["coinbase"]]
    wyniki.append(("coinbase", coinbase == [0],
                   "pierwsza transakcja i tylko ona tworzy nowe monety" if coinbase == [0]
                   else f"transakcje coinbase na pozycjach {coinbase} (powinna byc tylko 0)"))

    # waga = 4 * (naglowek + licznik transakcji) + wagi transakcji
    waga = 4 * (80 + len(zbuduj_varint(len(transakcje)))) + sum(tx["waga"] for tx in transakcje)
    wyniki.append(("waga", waga <= MAKS_WAGA_BLOKU, f"{waga} <= {MAKS_WAGA_BLOKU}"
                   if waga <= MAKS_WAGA_BLOKU else f"{waga} > {MAKS_WAGA_BLOKU}"))

    wysokosc = lancuch.wysokosc(blok["prev_hash"])
    if wysokosc is not None:
        wyniki.append(("poprzedni blok", True, f"znany, wysokosc {wysokosc}"))
    return wyniki


def sprawdz_naglowki(naglowki, poprzedni_hash):
    """Czy naglowki tworza lancuch od poprzedni_hash i kazdy ma poprawny proof-of-work.
    Zwraca opis bledu albo None"""
    for i, n in enumerate(naglowki):
        if n["prev_hash"] != poprzedni_hash:
            return f"naglowek {i + 1} nie laczy sie z poprzednim"
        if not sprawdz_pow(n["surowy"]):
            return f"naglowek {i + 1} ({n['hash']}) ma zly proof-of-work"
        poprzedni_hash = n["hash"]
    return None


class Lancuch:
    """Znane naglowki glownego lancucha: wysokosc <-> hash (+ surowe 80 bajtow, jesli je mamy)

    Uzywaja go: findblock (zapisuje pobrane naglowki), odpowiedz na getheaders od wezla
    (watek sieci) i sprawdzanie bloku - stad blokada.
    """

    def __init__(self):
        self._blokada = threading.Lock()
        self._hash_na_wysokosci = dict(PUNKTY_KONTROLNE)
        self._wysokosc_hasha = {h: w for w, h in PUNKTY_KONTROLNE.items()}
        self._surowe = {}

    def dodaj(self, wysokosc, naglowek):
        with self._blokada:
            self._hash_na_wysokosci[wysokosc] = naglowek["hash"]
            self._wysokosc_hasha[naglowek["hash"]] = wysokosc
            self._surowe[naglowek["hash"]] = naglowek["surowy"]

    def hash_na(self, wysokosc):
        with self._blokada:
            return self._hash_na_wysokosci.get(wysokosc)

    def wysokosc(self, hash_hex):
        with self._blokada:
            return self._wysokosc_hasha.get(hash_hex)

    def najblizszy_ponizej(self, wysokosc):
        """Najwyzszy znany punkt lancucha na wysokosci <= wysokosc: (wysokosc, hash)"""
        with self._blokada:
            w = max(x for x in self._hash_na_wysokosci if x <= wysokosc)
            return w, self._hash_na_wysokosci[w]

    def ile_naglowkow(self):
        with self._blokada:
            return len(self._surowe)

    def naglowki_po(self, locatory, hash_stop="0" * 64, limit=MAX_HEADERS):
        """Do odpowiedzi na getheaders: surowe naglowki po pierwszym znanym locatorze"""
        with self._blokada:
            start = next((self._wysokosc_hasha[h] for h in locatory if h in self._wysokosc_hasha), None)
            if start is None:
                return []
            wynik = []
            w = start + 1
            while len(wynik) < limit:
                h = self._hash_na_wysokosci.get(w)
                if h is None or h not in self._surowe:
                    break
                wynik.append(self._surowe[h])
                if h == hash_stop:
                    break
                w += 1
            return wynik


lancuch = Lancuch()
