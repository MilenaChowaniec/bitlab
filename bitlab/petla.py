"""Petla zdarzen: jeden watek ("siec"), ktory obsluguje wszystkie polaczenia naraz"""

import queue     
import selectors  
import socket   
import threading 

from .logi import log


class PetlaZdarzen:
    """Jeden watek, ktory pilnuje gniazd WSZYSTKICH polaczen naraz

    gniazd polaczen dotyka TYLKO watek sieci. Watek glowny niczego nie wysyla sam - zleca to petli przez zlec()
    """

    def __init__(self):
        self.selector = selectors.DefaultSelector()

        self._zadania = queue.SimpleQueue() # kolejka zadan
        self._budzik_odbior, self._budzik_nadawanie = socket.socketpair()
        self._budzik_odbior.setblocking(False) # recv() nie bedzie czekac, gdy nic nie ma
        self.selector.register(self._budzik_odbior, selectors.EVENT_READ, None)

    def start(self):
        """Uruchamia watek sieci"""
        watek = threading.Thread(target=self._dzialaj, name="siec", daemon=True)
        watek.start()

    def zlec(self, funkcja, *argumenty):
        """Wolane z watku glownego: 'wykonaj funkcja(*argumenty) w watku sieci'"""
        zrobione = threading.Event() 
        self._zadania.put((funkcja, argumenty, zrobione)) # wkladamy zadanie do kolejki
        self._budzik_nadawanie.send(b"!")  
        return zrobione 

    # Ponizsze trzy metody wola juz tylko watek sieci (bezposrednio albo przez zlec)

    def pilnuj(self, polaczenie):
        """Pilnowanie gniazda. data to caly Polaczenie"""
        self.selector.register(polaczenie.gniazdo, selectors.EVENT_READ, polaczenie)

    def chce_pisac(self, polaczenie, tak):
        """Wlacza/wylacza budzenie 'mozna pisac' dla tego polaczenia
        Wlaczamy tylko wtedy, gdy w kolejce wysylania cos czeka.
        """
        zdarzenia = selectors.EVENT_READ | selectors.EVENT_WRITE if tak else selectors.EVENT_READ
        try:
            if self.selector.get_key(polaczenie.gniazdo).events != zdarzenia:
                self.selector.modify(polaczenie.gniazdo, zdarzenia, polaczenie)
        except (KeyError, ValueError):
            pass  # gniazdo juz nie jest pilnowane 

    def przestan_pilnowac(self, polaczenie):
        """Usuwa gniazdo z listy pilnowanych"""
        try:
            self.selector.unregister(polaczenie.gniazdo)
        except (KeyError, ValueError):
            pass 

    #  wewnetrzne

    def _dzialaj(self):
        """Czekaj, az ktores gniazdo cos dostanie, i obsluz je"""
        log.debug("petla zdarzen wystartowala")
        while True:
            for klucz, co in self.selector.select(): 
                if klucz.data is None: # zadzwonil budzik
                    self._wykonaj_zadania()
                    continue

                polaczenie = klucz.data # ktore polaczenie sie obudzilo
                if co & selectors.EVENT_READ: 
                    polaczenie.mozna_czytac()
                if co & selectors.EVENT_WRITE and polaczenie.stan != "zamkniete":
                    polaczenie.mozna_pisac()

    def _wykonaj_zadania(self):
        """Wyjmuje bajty budzika i wykonuje wszystkie zlecone zadania"""
        try:
            self._budzik_odbior.recv(1024)  # wylaczamy budzik
        except BlockingIOError:
            pass # nic nie bylo do odebrania

        # wykonujemy wszystko, co czeka w kolejce
        while True:
            try:
                funkcja, argumenty, zrobione = self._zadania.get_nowait() 
            except queue.Empty:
                return  # kolejka zadan pusta
            try:
                funkcja(*argumenty) 
            except Exception:
                log.exception("blad w zadaniu zleconym petli")  # blad zadania nie zabija petli
            zrobione.set() 
