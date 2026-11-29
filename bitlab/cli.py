"""shell, gdzie wpisuje sie polecenia"""

import sys   
import time 

from . import logi                             
from .logi import log                          
from .petla import PetlaZdarzen                
from .polaczenie import LIMIT_PINGU, PORT, Polaczenie  
from .wiadomosci import opisz_uslugi           

# wszystkie polaczenia: numer -> Polaczenie
polaczenia = {}
nastepny_numer = 1 # numer, ktory dostanie kolejne polaczenie

petla = PetlaZdarzen()


def usun_zerwane():
    """Wyrzuca z listy polaczenia, ktore sie zakonczyly """
    for numer, p in list(polaczenia.items()):
        if not p.aktywne: # wezel nas rozlaczyl albo wystapil blad
            print(f"polaczenie nr {numer} ({p.adres}:{p.port}) zostalo zakonczone")
            del polaczenia[numer]


def wybierz_polaczenie(argumenty):
    """Zwraca polaczenie wskazane numerem w argumentach albo jedyne, jakie jest"""
    usun_zerwane() # najpierw sprzatamy, zeby nie wybrac martwego polaczenia

    if not polaczenia: # slownik pusty: nie ma z czego wybierac
        print("nie jestes polaczony z zadnym wezlem (wpisz: connect <adres>)")
        return None

    if not argumenty: # bez numeru
        if len(polaczenia) == 1:
            return next(iter(polaczenia.values())) # jedyne polaczenie
        print(f"masz {len(polaczenia)} polaczenia, podaj numer: {', '.join(map(str, polaczenia))}"
              " (lista: status)")
        return None

    # jesli nie ma takiego polaczenia
    if not argumenty[0].isdigit() or int(argumenty[0]) not in polaczenia:
        print(f"nie ma polaczenia nr {argumenty[0]} (lista: status)")
        return None
    return polaczenia[int(argumenty[0])]


def wypisz_version(w):
    """Wypisuje dane z wiadomosci version w konsoli"""

    print(f"  program wezla: {w['nazwa']}")           
    print(f"  wersja protokolu: {w['wersja']}")       
    print(f"  liczba bloków: {w['wysokosc']}")       
    print(f"  uslugi: {w['uslugi']}")                
    for opis in opisz_uslugi(w["uslugi"]):      
        print(f"                    - {opis}")
    print(f"  zegar wezla: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(w['czas']))}")
    print(f"  widzi nas jako: {w['widzi_nas']['ip']} port {w['widzi_nas']['port']}")


# polecenia

def polecenie_connect(argumenty):
    global nastepny_numer # to sprawi, ze bedziemy edytowac ta sama zmienna caly czas

    if len(argumenty) not in (1, 2): # jesli polecenie jest blednie wpisane, tzn samo "connect"
        print("popraw polecenie, poprawne uzycie: connect <adres> [port]")
        return

    adres = argumenty[0] # adres wezla

    port = PORT # port bitcoina

    if len(argumenty) == 2: # uzytkownik podal tez port
        if not argumenty[1].isdigit(): # port sklada sie z samych cyfr
            print(f"port sklada sie z samych cyfr, niepoprawny port: {argumenty[1]}")
            return

        port = int(argumenty[1])

    usun_zerwane()
    for numer, p in polaczenia.items(): # z tym samym wezlem drugi raz sie nie laczymy
        if p.adres == adres and p.port == port:
            print(f"juz jestes polaczony z {adres}:{port} (polaczenie nr {numer})")
            return

    print(f"laczenie z wezlem: {adres}:{port} ... ")
    nowe = Polaczenie(adres, port, petla) # tworzenie obiektu Polaczenie, ktore zawiera wszystkie dane, w razie nieudanego polaczenia

    try:
        # polacz() czeka, az skonczy sie przywitanie (version/verack) albo minie limit czasu
        nowe.polacz()
    except (OSError, ValueError) as blad:
        log.error(f"nie udalo sie polaczyć z wezlem: {adres}:{port}: {blad}")
        return

    numer = nastepny_numer
    nastepny_numer += 1
    polaczenia[numer] = nowe # dopisujemy do listy polaczen
    print(f"--- polaczenie nr {numer}, version wezla:")
    wypisz_version(nowe.version) # dane, ktore wezel przyslal o sobie przy przywitaniu


def polecenie_status(argumenty):
    if not argumenty: # bez numeru: lista wszystkich polaczen
        usun_zerwane()
        if not polaczenia:
            print("nie jestes polaczony z zadnym wezlem")
            return
        if len(polaczenia) > 1: 
            adresy = {numer: f"{p.adres}:{p.port}" for numer, p in polaczenia.items()}
            szer = max(len(a) for a in adresy.values()) 
            print(f" nr  {'adres':<{szer}}  {'program wezla':<24}  ping")
            for numer, p in polaczenia.items():
                ping = "-" if p.ostatni_ping is None else f"{p.ostatni_ping * 1000:.0f} ms"
                print(f" {numer:>2}  {adresy[numer]:<{szer}}  {p.version['nazwa']:<24}  {ping}")
            print("szczegoly jednego polaczenia: status <nr>")
            return

    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return

    print(f"polaczony z {polaczenie.adres}:{polaczenie.port}")
    print(f"  po przywitaniu odebrano {polaczenie.odebrane} wiadomosci, "
          f"odpowiedziano na {polaczenie.pingi} pingow")

    if polaczenie.ostatni_ping is None:
        print("  ostatni ping: jeszcze nie wyslano zadnego (wpisz: ping)")
    else:
        print(f"  ostatni ping: {polaczenie.ostatni_ping * 1000:.0f} ms")
    wypisz_version(polaczenie.version)


def polecenie_ping(argumenty):
    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return

    print(f"wyslano ping do {polaczenie.adres}, czekam na pong...")

    try:
        czas = polaczenie.wyslij_ping()
    except OSError as blad:
        log.error(f"nie udalo sie wyslac pingu: {blad}")
        return

    if czas is not None: # pong przyszedl
        print(f"pong odebrany, czas odpowiedzi: {czas * 1000:.0f} ms")
    elif not polaczenie.aktywne: # w trakcie czekania wezel nas rozlaczyl
        print("polaczenie zostalo zerwane, zanim przyszedl pong")
    else: # polaczenie dziala, ale wezel nie odpowiedzial na czas
        print(f"brak odpowiedzi w ciagu {LIMIT_PINGU} sekund")


def polecenie_disconnect(argumenty):
    polaczenie = wybierz_polaczenie(argumenty) # numer z argumentu albo jedyne polaczenie
    if polaczenie is None:
        return
    polaczenie.rozlacz() # zleca zamkniecie gniazda watkowi sieci
    for numer, p in list(polaczenia.items()): 
        if p is polaczenie: 
            del polaczenia[numer]


def polecenie_loglevel(argumenty):
    if not argumenty: # samo "loglevel": pokazujemy obecny poziom
        print(f"obecny poziom logow na ekranie: {logi.aktualny_poziom()}")
        print(f"dostepne poziomy: {', '.join(logi.POZIOMY)}")
        return

    poziom = argumenty[0].lower() 

    if poziom not in logi.POZIOMY:
        print(f"nieznany poziom: {poziom} (dostepne: {', '.join(logi.POZIOMY)})")
        return

    logi.ustaw_poziom(poziom) # zmienia tylko to, co widac na ekranie

    print(f"poziom logów na ekranie: {poziom} (plik {logi.PLIK_LOGU} dostaje zawsze wszystko)")


def polecenie_help(argumenty):
    print("polecenia:")
    print("     connect <adres> [port]  polacz sie z wezlem Bitcoina (mozna z kilkoma naraz)")
    print("     status [nr]             lista polaczen albo dane jednego wezla")
    print("     ping [nr]               sprawdz, czy wezel odpowiada, i zmierz czas odpowiedzi")
    print("     disconnect [nr]         rozlacz sie z wezlem")
    print("                             [nr] mozna pominac, gdy jest tylko jedno polaczenie")
    print("     loglevel [poziom]       pokaz albo zmień poziom logów na ekranie")
    print("                             (debug, info, warning, error)")
    print("     help                    pomoc")
    print("     exit                    wyjscie")

POLECENIA = {
    "connect": polecenie_connect,
    "status": polecenie_status,
    "ping": polecenie_ping,
    "disconnect": polecenie_disconnect,
    "loglevel": polecenie_loglevel,
    "help": polecenie_help,
}


# podpowiadanie polecen klawiszem TAB

try:
    import msvcrt 
    readline = None
except ImportError:
    msvcrt = None
    try:
        import readline
    except ImportError:
        readline = None


def pasujace_polecenia(tekst):
    """Lista polecen zaczynajacych sie od tekstu"""
    return [nazwa for nazwa in list(POLECENIA) + ["exit"] if nazwa.startswith(tekst)]


def podpowiedz(tekst, numer):
    """readline wola te funkcje po wcisnieciu TAB: numer = 0, 1, 2..."""

    if readline is not None and " " in readline.get_line_buffer().lstrip():
        return None  # podpowiadamy tylko pierwsze slowo

    pasujace = pasujace_polecenia(tekst)
    if numer < len(pasujace):
        return pasujace[numer] + " "
    return None


def wlacz_podpowiadanie():
    """Podpina funkcje podpowiedz() pod klawisz TAB"""
    if msvcrt is not None:
        return # na Windowsie TAB obsluguje wczytaj_linie()
    if readline is None:
        log.info("brak biblioteki readline, TAB nie dziala")
        return
    readline.set_completer(podpowiedz)
    readline.parse_and_bind("tab: complete")


def pisz(tekst):
    """Wypisuje tekst bez przechodzenia do nowej linii i od razu pokazuje go na ekranie"""
    sys.stdout.write(tekst)
    sys.stdout.flush()


def wczytaj_linie(zacheta):
    """na Windowsie z podpowiadaniem TAB"""
    if msvcrt is None or not sys.stdin.isatty():
        return input(zacheta)

    pisz(zacheta)
    linia = "" # to, co uzytkownik do tej pory wpisal
    while True:
        znak = msvcrt.getwch()

        if znak == "\r": # Enter
            pisz("\n")
            return linia
        if znak == "\x03": # Ctrl+C
            raise KeyboardInterrupt
        if znak == "\x1a": # Ctrl+Z 
            raise EOFError
        if znak in ("\x00", "\xe0"): 
            msvcrt.getwch() 
            continue

        if znak == "\x08": 
            if linia:
                linia = linia[:-1]
                pisz("\b \b") 
            continue

        if znak == "\t": # TAB
            if " " in linia:
                continue # podpowiadamy tylko pierwsze slowo 
            pasujace = pasujace_polecenia(linia)
            if len(pasujace) == 1: # jedno pasujace
                dopisz = pasujace[0][len(linia):] + " "
                linia += dopisz
                pisz(dopisz)
            elif len(pasujace) > 1: 
                pisz("\n" + "  ".join(pasujace) + "\n" + zacheta + linia)
            continue

        if znak.isprintable():
            linia += znak
            pisz(znak) 


#  pętla poleceń

def main():
    """Start programu"""
    logi.skonfiguruj()      
    wlacz_podpowiadanie()   
    petla.start() # uruchamia watek "siec" z petla zdarzen
    log.debug("BitLab uruchomiony")

    # adres wezla podany przy starcie
    argumenty_startu = sys.argv[1:] 
    if argumenty_startu:
        polecenie_connect(argumenty_startu)
    while True: 
        try:
            linia = wczytaj_linie("bitlab> ").split()
        except (EOFError, KeyboardInterrupt): 
            print()
            break
        if not linia: # pusty Enter: nic nie robimy
            continue

        nazwa, argumenty = linia[0], linia[1:] # pierwsze slowo to polecenie, reszta to argumenty
        log.debug(f"polecenie: {' '.join(linia)}")
        if nazwa == "exit":
            break
        if nazwa in POLECENIA:
            POLECENIA[nazwa](argumenty) 
        else:
            print(f"nieznane polecenie: {nazwa}")

    for p in polaczenia.values(): # przy wyjsciu zamykamy wszystkie polaczenia
        if p.aktywne:
            p.rozlacz()
    log.debug("BitLab zakonczony")
    print("papa")


if __name__ == "__main__":
    main()
