"""Transakcje i bloki, ktore program ma i moze wyslac innym wezlom (tx, block, getdata)

Trafia tu wszystko, co przyszlo w wiadomosciach tx i block. Wspolny dla wszystkich polaczen:
transakcje pobrana od jednego wezla mozna ogloscic i wyslac innemu.
"""

import collections
import threading

ILE_TRANSAKCJI = 1000
ILE_BLOKOW = 20 # bloki sa duze (do kilku MB)


class Magazyn:

    def __init__(self):
        self._blokada = threading.Lock()
        self._transakcje = collections.OrderedDict() # txid -> bajty (z witness)
        self._bloki = collections.OrderedDict() # hash -> bajty

    @staticmethod
    def _dodaj(slownik, klucz, bajty, limit):
        slownik[klucz] = bytes(bajty)
        slownik.move_to_end(klucz)
        while len(slownik) > limit:
            slownik.popitem(last=False) # najstarszy

    def dodaj_tx(self, txid, bajty):
        with self._blokada:
            self._dodaj(self._transakcje, txid, bajty, ILE_TRANSAKCJI)

    def dodaj_block(self, hash_hex, bajty):
        with self._blokada:
            self._dodaj(self._bloki, hash_hex, bajty, ILE_BLOKOW)

    def tx(self, txid):
        with self._blokada:
            return self._transakcje.get(txid)

    def block(self, hash_hex):
        with self._blokada:
            return self._bloki.get(hash_hex)

    def ostatnie(self):
        """(lista txid, lista hashy blokow), najnowsze na koncu"""
        with self._blokada:
            return list(self._transakcje), list(self._bloki)


magazyn = Magazyn()
