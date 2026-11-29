"""Logi BitLaba"""

import logging 
import sys     

POZIOMY = {
    "debug": logging.DEBUG,  
    "info": logging.INFO,     
    "warning": logging.WARNING,  
    "error": logging.ERROR,   
}

PLIK_LOGU = "bitlab.log"

log = logging.getLogger("bitlab")

_ekran = None # poziom na ekranie


def skonfiguruj(poziom_ekranu="info"):
    """Wlacza logi"""

    global _ekran # zmieniamy zmienna z gory pliku
    log.setLevel(logging.DEBUG)

    plik = logging.FileHandler(PLIK_LOGU, encoding="utf-8") 
    plik.setLevel(logging.DEBUG)
    plik.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s [%(threadName)s] %(message)s"))
    log.addHandler(plik) # podpinamy plik do loggera

    _ekran = logging.StreamHandler(sys.stdout)
    _ekran.setLevel(POZIOMY[poziom_ekranu]) 
    _ekran.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    log.addHandler(_ekran) # podpinamy ekran do loggera


def ustaw_poziom(nazwa):
    """Zmienia, od ktorego poziomu wpisy pokazuja się na ekranie"""
    _ekran.setLevel(POZIOMY[nazwa])


def aktualny_poziom():
    """Zwraca nazwę obecnego poziomu ekranu"""
    for nazwa, poziom in POZIOMY.items():
        if poziom == _ekran.level:
            return nazwa
